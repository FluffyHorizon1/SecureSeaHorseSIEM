// ThreatIntelEngine / IoCStore matching and feed loading.
// Domain indicators match the listed domain and its subdomains. A lookup
// probes the host name and each parent domain, one hash lookup per label,
// so its cost does not grow with the size of the domain feed (it used to
// scan the whole feed for every host name in every report).
// Feed lines the matcher cannot use (unknown types, user agents, anything
// that is not IPv4 for ip/cidr) are rejected with a log line instead of
// being stored wrongly, and '#' starts a comment only at the start of a line.
#include "test_util.h"
#include "threat_intel.h"

#include <filesystem>
#include <fstream>
#include <memory>
#include <string>
#include <vector>

#ifndef SEAHORSE_SOURCE_DIR
#define SEAHORSE_SOURCE_DIR "."
#endif

static std::filesystem::path fresh_dir(const std::string& name) {
    auto dir = std::filesystem::temp_directory_path() / name;
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
    std::filesystem::create_directories(dir);
    return dir;
}

static IoCEntry domain_entry(const std::string& value, const std::string& severity = "high") {
    IoCEntry e;
    e.type = IoCType::IoC_DOMAIN;
    e.value = value;
    e.severity = severity;
    return e;
}

// The subdomain rule, written out the long way: `name` matches `key` when it
// is the key or ends with "." + key.
static bool covers(const std::string& key, const std::string& name) {
    if (name == key) return true;
    return name.size() > key.size() &&
           name.compare(name.size() - key.size(), key.size(), key) == 0 &&
           name[name.size() - key.size() - 1] == '.';
}

static bool matched(const std::vector<IoCMatch>& ms, const std::string& value) {
    for (const auto& m : ms)
        if (m.ioc.value == value) return true;
    return false;
}

// One feed file in a fresh directory; every rejected line lands in `log`.
static std::unique_ptr<ThreatIntelEngine> load_feed_text(const std::string& dir_name,
                                                         const std::string& body,
                                                         std::vector<std::string>& log) {
    auto dir = fresh_dir(dir_name);
    {
        std::ofstream out(dir / "feed.csv", std::ios::binary | std::ios::trunc);
        out << body;
    }
    ThreatIntelEngine::Config cfg;
    cfg.feeds_dir = dir.string();
    return std::make_unique<ThreatIntelEngine>(
        cfg, [&log](const std::string& m) { log.push_back(m); });
}

static bool logged(const std::vector<std::string>& log, const std::string& a,
                   const std::string& b) {
    for (const auto& m : log)
        if (m.find(a) != std::string::npos && m.find(b) != std::string::npos) return true;
    return false;
}

static void check_bad_ipv4(const char* s) {
    uint32_t v = 0;
    const std::string what = std::string("rejects IPv4 '") + s + "'";
    ::seahorse_test::check(!parse_ipv4(s, v), what.c_str(), __FILE__, __LINE__);
}

static void print_log(const std::vector<std::string>& log) {
    for (const auto& m : log) std::printf("    log: %s\n", m.c_str());
}

int main() {
    std::printf("test_threat_intel\n");

    // 1. Subdomain semantics.
    {
        IoCStore store;
        store.add(domain_entry("evil.com"));
        store.add(domain_entry("cdn.bad.net", "critical"));
        store.add(domain_entry("bad.net", "medium"));
        IoCEntry out;
        CHECK(store.lookup_domain("evil.com", out) && out.value == "evil.com");
        CHECK(store.lookup_domain("a.evil.com", out) && out.value == "evil.com");
        CHECK(store.lookup_domain("x.y.a.evil.com", out) && out.value == "evil.com");
        CHECK(store.lookup_domain("A.Evil.COM", out) && out.value == "evil.com");
        CHECK(!store.lookup_domain("notevil.com", out));
        CHECK(!store.lookup_domain("evil.com.au", out));
        CHECK(!store.lookup_domain("evil.co", out));
        CHECK(!store.lookup_domain("com", out));
        // The most specific listed domain wins.
        CHECK(store.lookup_domain("x.cdn.bad.net", out) && out.value == "cdn.bad.net");
        CHECK(store.lookup_domain("www.bad.net", out) && out.value == "bad.net");
    }

    // 2. Cost: a lookup probes the name and each parent domain, one key per
    //    label, and nothing else.
    {
        const std::vector<std::string> keys = domain_match_keys("cdn.a.evil.com");
        CHECK((keys == std::vector<std::string>{"cdn.a.evil.com", "a.evil.com", "evil.com", "com"}));
        CHECK((domain_match_keys("notevil.com") == std::vector<std::string>{"notevil.com", "com"}));
        CHECK((domain_match_keys("localhost") == std::vector<std::string>{"localhost"}));
        CHECK(domain_match_keys("").empty());
        // Every host name in an ordinary 512-byte report costs a few probes.
        size_t probes = 0;
        for (const char* n : {"web01.corp.example.org", "cron.service", "error.log",
                              "api.internal.example.org"})
            probes += domain_match_keys(n).size();
        CHECK(probes == 12);
    }

    // 3. A large feed: names under any listed domain are found, every other
    //    name is not, and the answer agrees with the subdomain rule above.
    {
        const int kDomains = 200000;
        auto dir = fresh_dir("seahorse_ti_domains");
        {
            std::ofstream out(dir / "domains.csv");
            for (int i = 0; i < kDomains; ++i)
                out << "domain|bad" << i << ".example-threat.net|high|blocklist entry||\n";
        }
        ThreatIntelEngine::Config cfg;
        cfg.feeds_dir = dir.string();
        ThreatIntelEngine ti(cfg);
        CHECK(ti.domain_count() == static_cast<size_t>(kDomains));

        auto ms = ti.match("10.0.0.5", "h", "u", "dns: query cdn.bad17.example-threat.net A");
        CHECK(ms.size() == 1 && matched(ms, "bad17.example-threat.net"));
        CHECK(matched(ti.match("10.0.0.5", "h", "u", "GET http://BAD199999.example-threat.net/x"),
                      "bad199999.example-threat.net"));
        CHECK(ti.match("10.0.0.5", "h", "u", "dns: query notbad17.example-threat.net A").empty());
        CHECK(ti.match("10.0.0.5", "h", "u", "dns: query bad17.example-threat.net.evil.org A").empty());

        const std::string log =
            "Dec  3 10:00:01 web01.corp.example.org systemd[1]: Started cron.service - Regular background program processing daemon.\n"
            "Dec  3 10:00:02 web01.corp.example.org systemd[1]: apt-daily.service: Deactivated successfully.\n"
            "Dec  3 10:00:03 web01.corp.example.org sshd[811]: Accepted publickey for deploy from 10.0.0.9 port 51234 ssh2\n"
            "Dec  3 10:00:04 web01.corp.example.org nginx[900]: upstream api.internal.example.org timed out, see error.log\n";
        CHECK(ti.match("10.0.0.5", "h", "u", log).empty());

        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }

    // 4. lookup_domain agrees with the subdomain rule on every pair drawn
    //    from a small set of keys and names.
    {
        const std::vector<std::string> keys = {"evil.com", "a.evil.com", "com", "x.org", "b.c.d.e"};
        const std::vector<std::string> names = {"evil.com", "a.evil.com", "b.a.evil.com", "aevil.com",
                                                "evil.com.org", "com", "x.org", "y.x.org", "xx.org",
                                                "c.d.e", "b.c.d.e", "z.b.c.d.e", "zb.c.d.e"};
        bool agree = true;
        for (const auto& key : keys) {
            IoCStore store;
            store.add(domain_entry(key));
            for (const auto& name : names) {
                IoCEntry out;
                if (store.lookup_domain(name, out) != covers(key, name)) {
                    agree = false;
                    std::printf("    key %s name %s: lookup and rule disagree\n", key.c_str(), name.c_str());
                }
            }
        }
        CHECK(agree);
    }

    // 5. IPv4 parsing used for ip and cidr values: four decimal octets 0-255.
    {
        uint32_t v = 0;
        CHECK(parse_ipv4("203.0.113.9", v) && v == 0xCB007109u);
        CHECK(parse_ipv4("0.0.0.0", v) && v == 0u);
        CHECK(parse_ipv4("255.255.255.255", v) && v == 0xFFFFFFFFu);
        for (const char* bad : {"", "1.2.3", "1.2.3.4.5", "256.1.1.1", "1.2.3.4 ", "1..2.3",
                                "1.2.3.4/8", "2001:db8::1", "a.b.c.d", "1234.1.1.1", "-1.2.3.4"}) {
            check_bad_ipv4(bad);
        }
        CHECK(ip_to_uint32("300.1.2.3") == 0u);
    }

    // 6. '#' starts a comment only at the start of a line; elsewhere it is
    //    data, and a value that used to lose a trailing "# note" is rejected
    //    (and logged) rather than stored with the note in it.
    {
        std::vector<std::string> log;
        auto ti = load_feed_text("seahorse_ti_hash",
            "# a comment\n"
            "   # an indented comment\n"
            "url | http://evil.example/panel/#/login | critical | Phishing kit #2 | T1566.002 | phishing\n"
            "domain | evil.example # retired | high\n", log);
        print_log(log);
        CHECK(ti->total_iocs() == 1);
        auto ms = ti->match("10.0.0.5", "host", "user", "proxy: GET http://evil.example/panel/#/login 200");
        CHECK(ms.size() == 1 && matched(ms, "http://evil.example/panel/#/login"));
        CHECK(ms.size() == 1 && ms[0].ioc.description == "Phishing kit #2" && ms[0].ioc.tags == "phishing");
        CHECK(ti->match("10.0.0.5", "host", "user", "proxy: GET http://evil.example/panel/ 200").empty());
        CHECK(logged(log, "feed.csv:4", "space"));
    }

    // 7. Unknown type strings (a header row, a typo) are rejected, not
    //    loaded as IP indicators.
    {
        std::vector<std::string> log;
        auto ti = load_feed_text("seahorse_ti_type",
            "type | value | severity | description\n"
            "domian | evil-typo.example | high | typo'd type\n"
            "ip | 203.0.113.50 | high | real\n", log);
        print_log(log);
        CHECK(ti->ip_count() == 1);
        CHECK(ti->domain_count() == 0);
        CHECK(ti->total_iocs() == 1);
        CHECK(logged(log, "feed.csv:1", "unknown"));
        CHECK(logged(log, "feed.csv:2", "domian"));
    }

    // 8. ip and cidr values must be IPv4. Anything else used to become a
    //    range anchored at 0.0.0.0 (2000::/3 matched 10.1.2.3, 1.1.1.1 and
    //    8.8.8.8) or an indicator nothing can match.
    {
        std::vector<std::string> log;
        auto ti = load_feed_text("seahorse_ti_cidr",
            "cidr | 2000::/3           | high | IPv6 global unicast\n"      // 1
            "cidr | fc00::/7           | high | IPv6 ULA\n"                 // 2
            "cidr | bogus/1            | high | typo\n"                     // 3
            "cidr | 10.0.0.0/255.0.0.0 | high | dotted netmask\n"           // 4
            "cidr | 10.0.0.0/33        | high | prefix out of range\n"      // 5
            "cidr | 300.1.2.0/24       | high | octet out of range\n"       // 6
            "ipv6 | 2001:db8:bad::1    | high | IPv6 address\n"             // 7
            "ip   | 10.0.0.0/8         | high | range given as ip\n"        // 8
            "ip   | 1.2.3              | high | short address\n"            // 9
            "cidr | 192.0.2.0/24       | high | TEST-NET-1\n"               // 10
            "cidr | 198.51.100.7       | high | bare address is a /32\n"    // 11
            "ip   | 203.0.113.9        | high | valid\n", log);             // 12
        print_log(log);
        CHECK(ti->ip_count() == 3);
        CHECK(ti->total_iocs() == 3);
        bool every_bad_line_logged = true;
        for (int n = 1; n <= 9; ++n)
            if (!logged(log, "feed.csv:" + std::to_string(n) + " ", "Skipping")) every_bad_line_logged = false;
        CHECK(every_bad_line_logged);
        CHECK(logged(log, "feed.csv:1 ", "IPv6"));
        CHECK(logged(log, "feed.csv:7 ", "IPv6"));

        auto ms = ti->match("10.1.2.3", "host", "user",
            "named: query from 10.1.2.3 forwarded to 1.1.1.1 and 8.8.8.8, peer 100.64.0.9");
        for (const auto& m : ms)
            std::printf("    false match: %s in %s -> %s\n", m.context.c_str(),
                        m.matched_in.c_str(), m.ioc.value.c_str());
        CHECK(ms.empty());

        ms = ti->match("10.1.2.3", "host", "user",
            "conn from 192.0.2.77, 198.51.100.7 and 203.0.113.9; not 198.51.100.8");
        CHECK(ms.size() == 3);
        CHECK(matched(ms, "192.0.2.0/24") && matched(ms, "198.51.100.7") && matched(ms, "203.0.113.9"));
    }

    // 9. User-agent indicators are rejected at load: nothing the server
    //    checks against feeds carries a user agent, so they could never match.
    {
        std::vector<std::string> log;
        auto ti = load_feed_text("seahorse_ti_ua",
            "useragent | evilbot/1.0 | high | Known C2 user agent | T1071.001 | c2\n"
            "ua | sqlmap/1.7 | medium | scanner\n"
            "domain | still-loads.example | high\n", log);
        print_log(log);
        CHECK(ti->total_iocs() == 1);
        CHECK(ti->domain_count() == 1);
        CHECK(logged(log, "feed.csv:1 ", "user-agent"));
        CHECK(logged(log, "feed.csv:2 ", "user-agent"));
    }

    // 10. A feed full of bad lines does not flood the log: the first few are
    //     listed, then one summary line counts them all.
    {
        std::vector<std::string> log;
        std::string body;
        for (int i = 0; i < 500; ++i) body += "ip | 2001:db8::" + std::to_string(i) + " | high\n";
        body += "ip | 203.0.113.1 | high\n";
        auto ti = load_feed_text("seahorse_ti_flood", body, log);
        CHECK(ti->total_iocs() == 1);
        CHECK(log.size() <= 12);
        CHECK(logged(log, "500 line(s) skipped", "1 indicator(s) loaded"));
    }

    // 11. Severities are stored as the playbooks compare them: in lower case,
    //     and one of the four known values.
    {
        std::vector<std::string> log;
        auto ti = load_feed_text("seahorse_ti_severity",
            "domain | upper.example | Critical | d\n"
            "domain | shout.example | LOW | d\n"
            "domain | absent.example\n"
            "domain | long.example | critical (confirmed) | d\n"
            "ip | 203.0.113.9 | x\"onclick=1 | d\n"
            "cidr | 198.51.100.0/24 | Medium | d\n", log);
        print_log(log);
        const auto severity_of = [&](const std::string& ip, const std::string& text) {
            const auto m = ti->match(ip, "", "", text);
            return m.size() == 1 ? m[0].ioc.severity : std::string("?");
        };
        CHECK(ti->total_iocs() == 6);
        CHECK(severity_of("", "query upper.example") == "critical");
        CHECK(severity_of("", "query shout.example") == "low");
        CHECK(severity_of("", "query absent.example") == "high");
        CHECK(severity_of("", "query long.example") == "high");
        CHECK(severity_of("203.0.113.9", "") == "high");
        CHECK(severity_of("198.51.100.7", "") == "medium");
        CHECK(log.size() == 2);
        CHECK(logged(log, "feed.csv:4 ", "unknown severity 'critical (confirmed)'"));
        CHECK(logged(log, "feed.csv:5 ", "Loaded as high"));

        // The warnings are bounded like the ones for skipped lines.
        std::string body;
        for (int i = 0; i < 50; ++i) body += "domain | h" + std::to_string(i) + ".example | urgent\n";
        log.clear();
        ti = load_feed_text("seahorse_ti_severity", body, log);
        CHECK(ti->total_iocs() == 50);
        CHECK(log.size() == 11);
        CHECK(logged(log, "50 line(s) with an unknown severity", "first 10 listed"));
    }

    // 12. A feeds_dir that does not exist is reported once and not created.
    //     Feeds put there later are picked up by the reload check.
    {
        auto parent = fresh_dir("seahorse_ti_missing");
        const auto dir = parent / "feeds";
        std::vector<std::string> log;
        ThreatIntelEngine::Config cfg;
        cfg.feeds_dir = dir.string();
        cfg.reload_interval_s = 0;
        ThreatIntelEngine ti(cfg, [&log](const std::string& m) { log.push_back(m); });
        print_log(log);
        CHECK(log.size() == 1);
        CHECK(logged(log, "feeds_dir not found", dir.string()));
        CHECK(!std::filesystem::exists(dir));
        CHECK(!ti.check_and_reload());
        CHECK(log.size() == 1);

        std::filesystem::create_directories(dir);
        std::ofstream(dir / "late.csv") << "domain | late.example | high\n";
        CHECK(ti.check_and_reload());
        CHECK(ti.total_iocs() == 1);
        CHECK(log.size() == 1);

        // Removing the directory drops its indicators, with one warning.
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
        CHECK(ti.check_and_reload());
        CHECK(ti.total_iocs() == 0);
        CHECK(!ti.check_and_reload());
        CHECK(log.size() == 2);

        // Nothing is said when the feature is off.
        log.clear();
        cfg.enabled = false;
        ThreatIntelEngine off(cfg, [&log](const std::string& m) { log.push_back(m); });
        CHECK(log.empty());
        std::filesystem::remove_all(parent, ec);
    }

    // 13. The sample feeds shipped in server/feeds load without a rejected
    //     line: every non-comment line is an indicator.
    {
        auto dir = fresh_dir("seahorse_ti_samples");
        size_t expected = 0;
        for (const auto& e : std::filesystem::directory_iterator(
                 std::filesystem::path(SEAHORSE_SOURCE_DIR) / "server" / "feeds")) {
            if (e.path().extension() != ".csv") continue;
            std::filesystem::copy_file(e.path(), dir / e.path().filename());
            std::ifstream in(e.path());
            std::string line;
            while (std::getline(in, line)) {
                const size_t b = line.find_first_not_of(" \t\r");
                if (b != std::string::npos && line[b] != '#') ++expected;
            }
        }
        std::vector<std::string> log;
        ThreatIntelEngine::Config cfg;
        cfg.feeds_dir = dir.string();
        ThreatIntelEngine ti(cfg, [&log](const std::string& m) { log.push_back(m); });
        print_log(log);
        std::printf("    sample feeds: %zu files, %zu indicators\n", ti.feed_count(), ti.total_iocs());
        CHECK(ti.feed_count() == 3);
        CHECK(expected > 0 && ti.total_iocs() == expected);
        CHECK(log.empty());

        // They are live on a default install, so they must not name things that
        // turn up in ordinary logs.
        for (const char* harmless : {
                 "da39a3ee5e6b4b0d3255bfef95601890afd80709",   // SHA-1 of an empty file
                 "d41d8cd98f00b204e9800998ecf8427e",           // MD5 of an empty file
                 "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8",   // SHA-1 of "password"
                 "098f6bcd4621d373cade4e832627b4f6",           // MD5 of "test"
                 "209.85.220.69",                              // Google's mail servers
                 "104.47.58.100"}) {                           // Microsoft's mail servers
            const auto hits = ti.match("", "", "", std::string("mail: connect from ") + harmless + " ok");
            CHECK(hits.empty());
        }
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }

    TEST_MAIN_RETURN();
}
