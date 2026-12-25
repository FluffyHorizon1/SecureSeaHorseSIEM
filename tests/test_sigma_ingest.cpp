// End-to-end: SigmaPipeline + AlertEngine, the same hook server.cpp uses.
// Feeds log lines through evaluate_and_alert and checks the alert log.
#include "test_util.h"
#include "sigma_ingest.h"
#include "alert_engine.h"

#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#ifndef SEAHORSE_SOURCE_DIR
#define SEAHORSE_SOURCE_DIR "."
#endif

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
        "logsource:\n"
        "  product: linux\n"
        "  service: sshd\n"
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
    // Unsupported modifier, must be skipped, must not crash load.
    write_file(rules / "bad_modifier.yml",
        "title: Bad modifier\n"
        "id: e2e-bad\n"
        "detection:\n"
        "  s:\n"
        "    Image|base64offset: QQ==\n"
        "  condition: s\n");
    // Invalid CIDR is a load error, not a match and not a crash.
    write_file(rules / "bad_cidr.yml",
        "title: Invalid CIDR\n"
        "id: e2e-bad-cidr\n"
        "detection:\n"
        "  s:\n"
        "    SourceIp|cidr: 10.0.0.0/99\n"
        "  condition: s\n");
    write_file(rules / "cidr.yml",
        "title: Bulletproof net\n"
        "id: e2e-cidr\n"
        "level: high\n"
        "logsource:\n"
        "  product: linux\n"
        "  category: firewall\n"
        "detection:\n"
        "  selection:\n"
        "    SourceIp|cidr: 203.0.113.0/24\n"
        "  condition: selection\n");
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
        CHECK(loaded == 3);                 // ssh, ps, cidr; three files skipped
        CHECK(pipe.rule_count() == 3);
        CHECK(pipe.errors().size() >= 3);
        bool saw_cidr = false;
        for (const auto& e : pipe.errors())
            if (e.message.find("invalid |cidr") != std::string::npos) saw_cidr = true;
        CHECK(saw_cidr);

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
        CHECK(body.find("e2e-bad-cidr") == std::string::npos);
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
        CHECK(pipe.load(sc) == 3);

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
        CHECK(pipe.rule_count() == 3);
    }

    // Pipeline hook used by process_report and the syslog sink: keyword rules
    // still fire with no logsource, a supplied logsource filters, and |cidr
    // raises an alert when the caller has a field.
    {
        auto alert_path = work / "alerts_pipeline.log";
        AlertConfig cfg;
        cfg.enabled = true;
        cfg.alert_log_path = alert_path.string();
        AlertEngine alerts(cfg);

        seahorse::sigma::SigmaPipeline pipe;
        seahorse::sigma::SigmaPipeline::Config sc;
        sc.enabled = true;
        sc.rules_dir = rules;
        CHECK(pipe.load(sc) == 3);

        // No logsource on the line: the rule's product/service do not filter.
        auto ssh = seahorse::sigma::evaluate_ingested_line(
            &pipe, ssh_line, 7001, "10.0.0.5", &alerts);
        CHECK(ssh.size() == 1);
        CHECK(ssh.size() == 1 && ssh[0].rule_id == "e2e-ssh-fail");

        auto linux_ssh = seahorse::sigma::evaluate_ingested_line(
            &pipe, ssh_line, 7001, "10.0.0.5", &alerts,
            "Linux", "", "sshd");
        CHECK(linux_ssh.size() == 1);

        auto wrong_os = seahorse::sigma::evaluate_ingested_line(
            &pipe, ssh_line, 7001, "10.0.0.5", &alerts,
            "windows", "", "sshd");
        CHECK(wrong_os.empty());

        auto wrong_svc = seahorse::sigma::evaluate_ingested_line(
            &pipe, ssh_line, 7001, "10.0.0.5", &alerts,
            "linux", "", "auth");
        CHECK(wrong_svc.empty());

        seahorse::sigma::SigmaEvent ev;
        ev.raw = "firewall drop";
        ev.fields["SourceIp"] = "203.0.113.44";
        ev.product = "linux";
        ev.category = "firewall";
        auto cidr = pipe.evaluate_and_alert(ev, 8, "198.51.100.2", &alerts);
        CHECK(cidr.size() == 1);
        CHECK(cidr.size() == 1 && cidr[0].rule_id == "e2e-cidr");

        ev.fields["SourceIp"] = "198.51.100.44";
        CHECK(pipe.evaluate_and_alert(ev, 8, "198.51.100.2", &alerts).empty());

        ev.fields["SourceIp"] = "203.0.113.44";
        ev.product = "windows";
        CHECK(pipe.evaluate_and_alert(ev, 8, "198.51.100.2", &alerts).empty());

        ev.fields["SourceIp"] = "not-an-ip";
        ev.product = "linux";
        CHECK_NOTHROW(pipe.evaluate_and_alert(ev, 8, "198.51.100.2", &alerts));
        CHECK(pipe.evaluate_and_alert(ev, 8, "198.51.100.2", &alerts).empty());

        CHECK(seahorse::sigma::evaluate_ingested_line(
            nullptr, ssh_line, 1, "1.2.3.4", nullptr).empty());

        std::string body = slurp(alert_path);
        CHECK(body.find("rule=e2e-cidr") != std::string::npos);
        CHECK(body.find("title=Bulletproof net") != std::string::npos);
        CHECK(body.find("e2e-bad-cidr") == std::string::npos);
    }

    // Both live ingest paths call the same helper. The syslog sink used to
    // run only the regex engine.
    {
        const auto src = slurp(std::filesystem::path(SEAHORSE_SOURCE_DIR) /
                               "server" / "src" / "server.cpp");
        CHECK(!src.empty());
        size_t calls = 0;
        const std::string needle = "evaluate_ingested_line(";
        for (size_t p = 0; (p = src.find(needle, p)) != std::string::npos; p += needle.size())
            ++calls;
        CHECK(calls >= 2);
        CHECK(src.find("regex_engine->analyze") != std::string::npos);
    }

    TEST_MAIN_RETURN();
}
