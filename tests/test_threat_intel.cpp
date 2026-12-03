// ThreatIntelEngine / IoCStore matching.
// Domain indicators match the listed domain and its subdomains. A lookup
// probes the host name and each parent domain, one hash lookup per label,
// so its cost does not grow with the size of the domain feed (it used to
// scan the whole feed for every host name in every report).
#include "test_util.h"
#include "threat_intel.h"

#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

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

    TEST_MAIN_RETURN();
}
