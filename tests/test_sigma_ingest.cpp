// End-to-end: SigmaPipeline + AlertEngine, the same hook server.cpp uses.
// Feeds log lines through evaluate_and_alert and checks the alert log.
#include "test_util.h"
#include "sigma_ingest.h"
#include "alert_engine.h"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <string>
#include <utility>
#include <vector>

static std::filesystem::path temp_dir(const std::string& name) {
    auto dir = std::filesystem::temp_directory_path() / name;
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
    std::filesystem::create_directories(dir);
    return dir;
}

static void write_file(const std::filesystem::path& p, const std::string& body) {
    std::ofstream out(p, std::ios::binary | std::ios::trunc);
    out << body;
}

static std::string slurp(const std::filesystem::path& p) {
    std::ifstream in(p, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)),
                       std::istreambuf_iterator<char>());
}

int main() {
    std::printf("test_sigma_ingest\n");

    auto work = temp_dir("seahorse_sigma_ingest");
    auto rules = work / "rules";
    std::filesystem::create_directories(rules);

    write_file(rules / "ssh_fail.yml",
        "title: SSH failed password\n"
        "id: e2e-ssh-fail\n"
        "level: high\n"
        "detection:\n"
        "  selection:\n"
        "    - 'Failed password'\n"
        "  condition: selection\n");
    write_file(rules / "ps_enc.yml",
        "title: Encoded PowerShell\n"
        "id: e2e-ps-enc\n"
        "level: high\n"
        "detection:\n"
        "  selection_img:\n"
        "    Image|endswith: '\\powershell.exe'\n"
        "  selection_cmd:\n"
        "    CommandLine|contains: '-EncodedCommand'\n"
        "  condition: selection_img and selection_cmd\n");
    // Malformed: unsupported modifier, must be skipped, must not crash load.
    write_file(rules / "bad_cidr.yml",
        "title: Bad modifier\n"
        "id: e2e-bad\n"
        "detection:\n"
        "  s:\n"
        "    SourceIp|cidr: 10.0.0.0/8\n"
        "  condition: s\n");
    // Malformed YAML
    write_file(rules / "bad_yaml.yml",
        "title: tabs\n"
        "\tdetection: nope\n");

    const auto ssh_line =
        "sshd[10]: Failed password for root from 203.0.113.9 port 22 ssh2";
    const auto benign =
        "sshd[10]: Accepted publickey for alice from 192.0.2.10 port 22 ssh2";

    // Flag on: matching raw line fires an alert with id, title, level.
    {
        auto alert_path = work / "alerts_on.log";
        AlertConfig cfg;
        cfg.enabled = true;
        cfg.alert_log_path = alert_path.string();
        AlertEngine alerts(cfg);

        seahorse::sigma::SigmaPipeline pipe;
        seahorse::sigma::SigmaPipeline::Config sc;
        sc.enabled = true;
        sc.rules_dir = rules;
        std::vector<std::string> logs;
        size_t loaded = pipe.load(sc, [&](const std::string& m) { logs.push_back(m); });

        CHECK(pipe.enabled());
        CHECK(loaded == 2);                 // two good rules, two skipped
        CHECK(pipe.rule_count() == 2);
        CHECK(pipe.errors().size() >= 2);

        bool saw_skip = false;
        for (const auto& m : logs)
            if (m.find("sigma rule skipped") != std::string::npos) saw_skip = true;
        CHECK(saw_skip);

        auto hits = pipe.evaluate_and_alert(ssh_line, 7001, "10.0.0.5", &alerts);
        CHECK(hits.size() == 1);
        CHECK(hits.size() == 1 && hits[0].rule_id == "e2e-ssh-fail");
        CHECK(hits.size() == 1 && hits[0].title == "SSH failed password");
        CHECK(hits.size() == 1 && hits[0].level == "high");
        CHECK(hits.size() == 1 && hits[0].device_id == 7001);
        CHECK(alerts.total_alerts_fired() == 1);

        // Benign SSH line does not fire the failed-password rule.
        auto more = pipe.evaluate_and_alert(benign, 7001, "10.0.0.5", &alerts);
        CHECK(more.empty());
        CHECK(alerts.total_alerts_fired() == 1);
    }
    {
        std::string body = slurp(work / "alerts_on.log");
        CHECK(body.find("[ALERT]") != std::string::npos);
        CHECK(body.find("device=7001") != std::string::npos);
        CHECK(body.find("rule=e2e-ssh-fail") != std::string::npos);
        CHECK(body.find("title=SSH failed password") != std::string::npos);
        CHECK(body.find("level=high") != std::string::npos);
        CHECK(body.find("category=sigma") != std::string::npos);
        CHECK(body.find("Failed password") != std::string::npos);
        CHECK(body.find("e2e-bad") == std::string::npos); // skipped rule never fires
    }

    // Flag off: same matching line produces no alerts and loads no rules.
    {
        auto alert_path = work / "alerts_off.log";
        AlertConfig cfg;
        cfg.enabled = true;
        cfg.alert_log_path = alert_path.string();
        AlertEngine alerts(cfg);

        seahorse::sigma::SigmaPipeline pipe;
        seahorse::sigma::SigmaPipeline::Config sc;
        sc.enabled = false;
        sc.rules_dir = rules;
        size_t loaded = pipe.load(sc);
        CHECK(loaded == 0);
        CHECK(!pipe.enabled());
        CHECK(pipe.rule_count() == 0);

        auto hits = pipe.evaluate_and_alert(ssh_line, 7001, "10.0.0.5", &alerts);
        CHECK(hits.empty());
        CHECK(alerts.total_alerts_fired() == 0);
        std::string body = slurp(alert_path);
        CHECK(body.empty());
    }

    // Default Config (enabled=false) also fires nothing, even if a previous
    // mental model expected the shipped server.conf "true".
    {
        seahorse::sigma::SigmaPipeline pipe;
        CHECK(pipe.load(seahorse::sigma::SigmaPipeline::Config{}) == 0);
        CHECK(!pipe.enabled());
    }

    // Structured field-map event still works when the caller supplies fields
    // (process_report does not, today).
    {
        auto alert_path = work / "alerts_fields.log";
        AlertConfig cfg;
        cfg.enabled = true;
        cfg.alert_log_path = alert_path.string();
        AlertEngine alerts(cfg);

        seahorse::sigma::SigmaPipeline pipe;
        seahorse::sigma::SigmaPipeline::Config sc;
        sc.enabled = true;
        sc.rules_dir = rules;
        CHECK(pipe.load(sc) == 2);

        seahorse::sigma::SigmaEvent ev;
        ev.fields["Image"] = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
        ev.fields["CommandLine"] = "powershell.exe -EncodedCommand SQBFAFgA";
        auto hits = pipe.evaluate_and_alert(ev, 42, "192.0.2.1", &alerts);
        CHECK(hits.size() == 1);
        CHECK(hits.size() == 1 && hits[0].rule_id == "e2e-ps-enc");
        std::string body = slurp(alert_path);
        CHECK(body.find("rule=e2e-ps-enc") != std::string::npos);
        CHECK(body.find("title=Encoded PowerShell") != std::string::npos);
        CHECK(body.find("level=high") != std::string::npos);
        CHECK(body.find("device=42") != std::string::npos);
    }

    // Missing directory: no crash, zero rules, error logged, ingest stays quiet.
    {
        seahorse::sigma::SigmaPipeline pipe;
        seahorse::sigma::SigmaPipeline::Config sc;
        sc.enabled = true;
        sc.rules_dir = work / "no_such_rules";
        std::vector<std::string> logs;
        size_t n = 0;
        CHECK_NOTHROW(n = pipe.load(sc, [&](const std::string& m) { logs.push_back(m); }));
        CHECK(n == 0);
        CHECK(!logs.empty());
        auto hits = pipe.evaluate_and_alert(ssh_line, 1, "1.2.3.4", nullptr);
        CHECK(hits.empty());
    }

    // Load errors must not throw even with a mixed directory.
    {
        seahorse::sigma::SigmaPipeline pipe;
        seahorse::sigma::SigmaPipeline::Config sc;
        sc.enabled = true;
        sc.rules_dir = rules;
        CHECK_NOTHROW(pipe.load(sc));
        CHECK(pipe.rule_count() == 2);
    }

    // The level is stored in lower case; an unknown one becomes medium, the
    // default, and the warning names the rule.
    {
        auto dir = temp_dir("seahorse_sigma_level");
        const std::pair<const char*, const char*> cases[] = {
            {"level: Critical\n", "critical"}, {"level: HIGH\n", "high"},
            {"level: Informational\n", "informational"}, {"", "medium"},
            {"level: urgent\n", "medium"},
        };
        int n = 0;
        for (const auto& c : cases) {
            const std::string id = "level-" + std::to_string(n++);
            write_file(dir / (id + ".yml"), "title: T " + id + "\nid: " + id + "\n" + c.first
                       + "detection:\n  s:\n    - 'needle'\n  condition: s\n");
        }
        seahorse::sigma::SigmaPipeline pipe;
        seahorse::sigma::SigmaPipeline::Config sc;
        sc.enabled = true;
        sc.rules_dir = dir;
        std::vector<std::string> warnings;
        CHECK(pipe.load(sc, [&](const std::string& m) {
            if (m.find("sigma rule warning: ") == 0) warnings.push_back(m);
        }) == 5);
        const auto hits = pipe.evaluate_and_alert("a needle", 1, "192.0.2.1", nullptr);
        CHECK(hits.size() == 5);
        for (size_t i = 0; i < hits.size() && i < 5; ++i) CHECK(hits[i].level == cases[i].second);
        CHECK(warnings.size() == 1);
        CHECK(warnings.size() == 1
              && warnings[0].find("rule 'T level-4': unknown level 'urgent'") != std::string::npos);
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }

    // The server supplies the raw line and no fields. A rule that needs more
    // is named, and so is one whose exclusion can therefore never apply.
    {
        auto dir = temp_dir("seahorse_sigma_support");
        const auto rule = [&](const char* file, const std::string& detection) {
            write_file(dir / (std::string(file) + ".yml"), std::string("title: ") + file + "\nid: " + file
                       + "\nlevel: high\ndetection:\n" + detection);
        };
        const std::string evil = "  s:\n    - 'evil.exe'\n";
        const std::string user = "  filter:\n    User: 'SYSTEM'\n";
        const std::string quiet = "  filter:\n    - 'quiet'\n";
        rule("a_keywords", evil + "  condition: s\n");
        rule("b_raw_field", "  s:\n    _raw|contains: 'evil'\n    message|contains: 'exe'\n  condition: s\n");
        rule("c_field", "  s:\n    Image|endswith: 'evil.exe'\n  condition: s\n");
        rule("d_and_field", evil + user + "  condition: s and filter\n");
        rule("e_not_field", evil + user + "  condition: s and not filter\n");
        rule("f_not_raw", evil + quiet + "  condition: s and not filter\n");
        rule("g_not_one_of", evil + "  filter_a:\n    - 'quiet'\n  filter_b:\n    Image: x\n"
                             "  condition: s and not 1 of filter*\n");
        rule("h_not_undefined", evil + "  condition: s and not fliter\n");
        rule("i_or_field", evil + user + "  condition: s or filter\n");
        rule("j_double_not", evil + user + "  condition: s and not (not filter)\n");
        rule("k_all_of_them", evil + user + "  condition: all of them\n");
        rule("l_not_group", evil + user + "  condition: not (filter or s)\n");

        seahorse::sigma::SigmaPipeline pipe;
        seahorse::sigma::SigmaPipeline::Config sc;
        sc.enabled = true;
        sc.rules_dir = dir;
        std::vector<std::string> logs;
        CHECK(pipe.load(sc, [&](const std::string& m) { logs.push_back(m); }) == 12);
        CHECK(pipe.errors().empty());

        const auto warning = [&](const std::string& title) {
            std::string found;
            for (const auto& m : logs)
                if (m.find("sigma rule warning: ") == 0
                    && m.find("rule '" + title + "': ") != std::string::npos) found += m;
            return found;
        };
        const auto says = [&](const std::string& title, const std::string& what) {
            const std::string w = warning(title);
            const bool ok = w.find(what) != std::string::npos;
            if (!ok) std::printf("    %s: \"%s\"\n", title.c_str(), w.c_str());
            return ok;
        };
        const std::string over = "fires more often than it should, because the exclusion ";
        CHECK(warning("a_keywords").empty());
        CHECK(warning("b_raw_field").empty());
        CHECK(says("c_field", "can never match: the server does not supply the field 'image'"));
        CHECK(says("d_and_field", "can never match: the server does not supply the field 'user'"));
        CHECK(says("e_not_field", over + "'filter' is never applied: the server does not supply the field 'user'"));
        CHECK(warning("f_not_raw").empty());
        CHECK(says("g_not_one_of", over + "'filter_b' is never applied"));
        CHECK(says("h_not_undefined", over + "'fliter' is never applied: no selection is named 'fliter'"));
        CHECK(says("i_or_field", "can match only in part"));
        CHECK(says("j_double_not", "can never match"));
        CHECK(says("k_all_of_them", "can never match"));
        CHECK(says("l_not_group", over + "'filter' is never applied"));
        CHECK(!logs.empty() && logs.back().find("loaded 12 rule(s)") != std::string::npos);
        CHECK(!logs.empty() && logs.back().find("; 8 can match the raw log line") != std::string::npos);
        CHECK(pipe.matchable_count() == 8);

        // The count agrees with what the engine does on lines that satisfy the
        // raw parts of the rules above.
        std::vector<std::string> fired;
        for (const char* line : {"run evil.exe", "nothing"})
            for (const auto& h : pipe.evaluate_and_alert(line, 1, "192.0.2.1", nullptr))
                fired.push_back(h.rule_id);
        std::sort(fired.begin(), fired.end());
        fired.erase(std::unique(fired.begin(), fired.end()), fired.end());
        CHECK(fired.size() == 8);

        // `---` between two rules does not separate them here: say so. One at
        // the top or the end of a file is not worth a warning.
        write_file(dir / "m_two.yml", "---\ntitle: one\nid: m1\ndetection:\n" + evil
                   + "---  # next\ntitle: two\nid: m2\ndetection:\n" + quiet);
        write_file(dir / "n_one.yml", "# header\n---\ntitle: n\nid: n\ndetection:\n" + evil + "---\n");
        logs.clear();
        CHECK(pipe.load(sc, [&](const std::string& m) { logs.push_back(m); }) == 14);
        size_t several = 0;
        for (const auto& m : logs)
            if (m.find("holds several rules") != std::string::npos) {
                ++several;
                CHECK(m.find("sigma rule warning: ") == 0 && m.find("m_two.yml") != std::string::npos);
            }
        CHECK(several == 1);
        std::filesystem::remove(dir / "m_two.yml");
        std::filesystem::remove(dir / "n_one.yml");

        // A second load starts from zero.
        CHECK(pipe.load(sc) == 12);
        CHECK(pipe.matchable_count() == 8);
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }

    TEST_MAIN_RETURN();
}
