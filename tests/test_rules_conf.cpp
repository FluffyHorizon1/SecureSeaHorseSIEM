// rules.conf loading (RegexEngine::load_rules_file). The pattern is the rest
// of the line after the third '|', so regex alternation survives. A pattern
// that does not compile is reported through the log callback, is not counted
// as loaded and never replaces a working rule of the same name. Every example
// shipped (commented out) in server/config/rules.conf loads and matches what
// its comment says.
#include "test_util.h"
#include "regex_engine.h"

#include <filesystem>
#include <fstream>
#include <map>
#include <regex>
#include <set>
#include <string>
#include <vector>

#ifndef SEAHORSE_SOURCE_DIR
#define SEAHORSE_SOURCE_DIR "."
#endif

static std::filesystem::path write_temp(const std::string& name, const std::string& body) {
    auto dir = std::filesystem::temp_directory_path() / "seahorse_rules_conf_tests";
    std::filesystem::create_directories(dir);
    auto p = dir / name;
    std::ofstream out(p, std::ios::binary | std::ios::trunc);
    out << body;
    return p;
}

// Loads `body` as a rules file; every line the loader rejects lands in `log`.
static RegexEngine load(const std::string& name, const std::string& body,
                        std::vector<std::string>& log) {
    return RegexEngine(write_temp(name, body).string(),
                       [&log](const std::string& m) { log.push_back(m); });
}

static const SecurityEvent* event_for(const std::vector<SecurityEvent>& evs,
                                      const std::string& rule) {
    for (const auto& e : evs)
        if (e.rule_name == rule) return &e;
    return nullptr;
}

static bool fires(const RegexEngine& eng, const std::string& rule, const std::string& line) {
    return event_for(eng.analyze(line + "\n"), rule) != nullptr;
}

static size_t rules_named(const RegexEngine& eng, const std::string& name) {
    size_t n = 0;
    for (const auto& r : eng.rules())
        if (r.name == name) ++n;
    return n;
}

static const DetectionRule* rule_named(const RegexEngine& eng, const std::string& name) {
    for (const auto& r : eng.rules())
        if (r.name == name) return &r;
    return nullptr;
}

static bool mentions(const std::vector<std::string>& log, const std::string& a,
                     const std::string& b) {
    for (const auto& m : log)
        if (m.find(a) != std::string::npos && m.find(b) != std::string::npos) return true;
    return false;
}

static void check_named(bool ok, const std::string& what) {
    ::seahorse_test::check(ok, what.c_str(), __FILE__, __LINE__);
}

int main() {
    std::printf("test_rules_conf\n");

    const size_t builtins = RegexEngine().builtin_count();

    // 1. The examples shipped (commented out) in server/config/rules.conf,
    //    uncommented as an operator would, load and match what their
    //    comments say.
    {
        struct Example {
            std::vector<std::string> hits;    // lines the rule must match
            std::vector<std::string> misses;  // lines it must not match
        };
        const std::map<std::string, Example> expected = {
            // Overrides the built-in with a pattern that also needs the port.
            {"ssh_failed_password", {
                {"sshd[811]: Failed password for root from 203.0.113.9 port 51234 ssh2"},
                {"sshd[811]: Failed password for root from 203.0.113.9"}}},
            {"vpn_auth_failure", {
                {"openvpn[402]: authentication failed for user alice"},
                {"sshd[811]: authentication failed for user alice"}}},
            {"webapp_sqli_detect", {
                {"GET /item?id=1 UNION SELECT password FROM users",
                 "GET /login?u=admin' OR 1=1 --",
                 "POST /api q=1; DROP TABLE users"},
                {"GET /union-station/select-a-seat 200"}}},
            {"disk_smart_warning", {
                {"smartd[1021]: Device: /dev/sdb [SAT], temperature limit reached, warning"},
                {"smartd[1021]: Device: /dev/sdb [SAT], opened"}}},
            {"custom_app_error", {
                {"myapp[77]: fatal: config missing",
                 "myapp[77]: panic in worker 3",
                 "myapp[77]: unrecoverable state"},
                {"myapp[77]: started"}}},
            {"win_audit_policy_changed_4719", {
                {"<EventID>4719</EventID>", "Event ID: 4719"},
                {"Event ID: 47190", "<EventID>4720</EventID>"}}},
            {"win_firewall_rule_changed_4950", {
                {"<EventID>4950</EventID>", "Event ID: 4950"},
                {"Event ID: 49501", "<EventID>4951</EventID>"}}},
        };

        const auto conf = std::filesystem::path(SEAHORSE_SOURCE_DIR) / "server" / "config" / "rules.conf";
        std::ifstream in(conf);
        CHECK(in.is_open());
        // An example is a comment line that holds a whole rule:
        //   # name | severity | category | pattern
        const std::regex example_line(
            R"(^#\s*(([A-Za-z0-9_]+)\s*\|\s*(low|medium|high|critical)\s*\|[^|]*\|.*)$)");
        std::string line, body;
        std::set<std::string> shipped;
        while (std::getline(in, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            std::smatch m;
            if (!std::regex_match(line, m, example_line)) continue;
            body += m[1].str() + "\n";
            shipped.insert(m[2].str());
        }
        for (const auto& name : shipped)
            if (!expected.count(name))
                std::printf("    example %s has no expectations in this test\n", name.c_str());
        CHECK(shipped.size() == expected.size());

        std::vector<std::string> log;
        RegexEngine eng = load("shipped_examples.conf", body, log);
        for (const auto& m : log) std::printf("    rejected: %s\n", m.c_str());
        CHECK(log.empty());
        CHECK(eng.user_rules_loaded() == expected.size());

        for (const auto& kv : expected) {
            const std::string& name = kv.first;
            bool ok = shipped.count(name) == 1 && rules_named(eng, name) == 1;
            for (const auto& l : kv.second.hits)
                if (!fires(eng, name, l)) { ok = false; std::printf("    %s misses: %s\n", name.c_str(), l.c_str()); }
            for (const auto& l : kv.second.misses)
                if (fires(eng, name, l)) { ok = false; std::printf("    %s matches: %s\n", name.c_str(), l.c_str()); }
            check_named(ok, "shipped example " + name + " loads and matches its comment");
        }
        // The ssh example replaces the built-in of that name.
        const DetectionRule* ssh = rule_named(eng, "ssh_failed_password");
        CHECK(ssh != nullptr && !ssh->is_builtin);
        CHECK(eng.builtin_count() == builtins - 1);
    }

    // 2. An unparenthesised alternation keeps every alternative.
    {
        std::vector<std::string> log;
        RegexEngine eng = load("alt.conf",
            "two_words | high | custom | alpha-token|beta-token\n"
            "spaced    | low  | custom |   gamma-token | delta-token   \n", log);
        CHECK(log.empty());
        CHECK(eng.user_rules_loaded() == 2);
        CHECK(fires(eng, "two_words", "saw alpha-token here"));
        CHECK(fires(eng, "two_words", "saw beta-token here"));
        CHECK(!fires(eng, "two_words", "saw alpha-beta here"));
        // Leading and trailing blanks of the pattern are trimmed; the blanks
        // around the inner '|' belong to the pattern.
        CHECK(fires(eng, "spaced", "gamma-token "));
        CHECK(fires(eng, "spaced", "x delta-token"));
        CHECK(!fires(eng, "spaced", "gamma-token"));
    }

    // 3. Copying a built-in that uses alternation to change its severity
    //    overrides it and keeps it working.
    {
        std::vector<std::string> log;
        RegexEngine eng = load("override.conf",
            "win_logon_failure_4625 | critical | auth_failure | (<EventID>4625</EventID>|event\\s*id[:\\s]*4625\\b)\n",
            log);
        CHECK(log.empty());
        CHECK(eng.user_rules_loaded() == 1);
        CHECK(rules_named(eng, "win_logon_failure_4625") == 1);
        CHECK(eng.builtin_count() == builtins - 1);
        auto evs = eng.analyze("<EventID>4625</EventID>\n");
        const SecurityEvent* ev = event_for(evs, "win_logon_failure_4625");
        CHECK(ev != nullptr && ev->severity == "critical");
        CHECK(fires(eng, "win_logon_failure_4625", "event id: 4625"));
        CHECK(!fires(eng, "win_logon_failure_4625", "event id: 46250"));
    }

    // 4. A pattern that does not compile is rejected and reported, is not
    //    counted, and leaves the rule it would have replaced in place.
    {
        std::vector<std::string> log;
        RegexEngine eng = load("broken.conf",
            "# comment\n"
            "ssh_failed_password | low | auth_failure | failed password for (\\S+\n"
            "brand_new | high | custom | [unclosed\n"
            "mine | medium | custom | first-version\n"
            "mine | high | custom | second(version\n"
            "kept | medium | custom | kept-token\n", log);
        for (const auto& m : log) std::printf("    log: %s\n", m.c_str());
        CHECK(eng.user_rules_loaded() == 2);   // "mine" (first) and "kept"
        CHECK(log.size() == 3);
        CHECK(mentions(log, ":2", "ssh_failed_password"));
        CHECK(mentions(log, ":3", "brand_new"));
        CHECK(mentions(log, ":5", "mine"));

        // The built-in survives with its own severity and still matches.
        const DetectionRule* ssh = rule_named(eng, "ssh_failed_password");
        CHECK(ssh != nullptr && ssh->is_builtin && ssh->severity == "high");
        CHECK(rules_named(eng, "ssh_failed_password") == 1);
        CHECK(eng.builtin_count() == builtins);
        CHECK(fires(eng, "ssh_failed_password", "sshd[1]: Failed password for root from 10.0.0.1 port 22 ssh2"));

        // A broken new rule is not added.
        CHECK(rules_named(eng, "brand_new") == 0);

        // A broken redefinition keeps the earlier user rule.
        const DetectionRule* mine = rule_named(eng, "mine");
        CHECK(rules_named(eng, "mine") == 1 && mine != nullptr && mine->severity == "medium");
        CHECK(fires(eng, "mine", "first-version"));
        CHECK(fires(eng, "kept", "kept-token"));
        CHECK(eng.rule_count() == builtins + 2);
    }

    // 5. The other rejected lines go to the same log, one line each.
    {
        std::vector<std::string> log;
        RegexEngine eng = load("rejects.conf",
            "only|three|fields\n"
            "empty_pat | high | auth_failure |\n"
            "badsev | bananas | auth_failure | needle\n"
            "ok_rule | medium | custom | a-valid-pattern\n", log);
        for (const auto& m : log) std::printf("    log: %s\n", m.c_str());
        CHECK(eng.user_rules_loaded() == 1);
        CHECK(log.size() == 3);
        CHECK(mentions(log, ":1", "expected"));
        CHECK(mentions(log, ":2", "empty"));
        CHECK(mentions(log, ":3", "bananas"));
    }

    // 6. A configured path that does not exist is reported, with the full
    //    path; an empty rules_file means there are no custom rules.
    {
        std::vector<std::string> log;
        const auto collect = [&log](const std::string& m) { log.push_back(m); };
        RegexEngine missing("no-such-dir/rules.conf", collect);
        for (const auto& m : log) std::printf("    log: %s\n", m.c_str());
        CHECK(log.size() == 1);
        CHECK(mentions(log, "rules_file not found",
                       (std::filesystem::current_path() / "no-such-dir" / "rules.conf").string()));
        CHECK(missing.user_rules_loaded() == 0);
        CHECK(missing.rule_count() == missing.builtin_count());

        log.clear();
        RegexEngine none("", collect);
        CHECK(log.empty());
    }

    TEST_MAIN_RETURN();
}
