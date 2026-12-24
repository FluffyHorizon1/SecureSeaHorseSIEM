// Rule hits in a syslog message reach the alert engine and the server log.
// The message goes through parse() and the regex engine as in server.cpp.
#include "test_util.h"
#include "syslog_hits.h"

#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <utility>
#include <vector>

#ifndef SEAHORSE_SOURCE_DIR
#define SEAHORSE_SOURCE_DIR "."
#endif

using seahorse::syslog::SyslogEvent;
using seahorse::syslog::SyslogIngestor;
using seahorse::syslog::report_syslog_hits;

static std::string slurp(const std::filesystem::path& p) {
    std::ifstream in(p);   // as text: Windows ends lines with \r\n
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

static size_t count_of(const std::string& hay, const std::string& needle) {
    size_t n = 0;
    for (size_t at = hay.find(needle); at != std::string::npos; at = hay.find(needle, at + 1)) ++n;
    return n;
}

int main() {
    std::printf("test_syslog_hits\n");
    const auto path = std::filesystem::temp_directory_path() / "seahorse_syslog_hits_alerts.log";
    std::error_code ec;
    std::filesystem::remove(path, ec);

    RegexEngine rules;
    std::vector<std::pair<std::string, std::string>> logged;
    auto log = [&](const std::string& severity, const std::string& line) {
        logged.emplace_back(severity, line);
    };
    {
        AlertConfig cfg;
        cfg.alert_log_path = path.string();
        cfg.load_defaults();
        AlertEngine alerts(cfg);
        auto receive = [&](const std::string& raw) {
            SyslogEvent ev = SyslogIngestor::parse(raw);
            ev.device_id = 9000;
            ev.peer_ip = "192.0.2.10";
            report_syslog_hits(ev, rules.analyze(ev.raw), &alerts, log);
        };

        // The default auth_failure threshold is 5 in 300 s.
        const std::string fail =
            "<38>1 2026-12-23T10:00:00Z fw01 sshd 12 - - Failed password for root from 198.51.100.7";
        for (int i = 0; i < 4; ++i) receive(fail);
        CHECK(alerts.total_alerts_fired() == 0);
        receive(fail);
        CHECK(alerts.total_alerts_fired() == 1);
        CHECK(logged.size() == 5);
        CHECK(logged.size() == 5 && logged[0].first == "high");
        CHECK(logged.size() == 5 && logged[0].second.find(
            "[SYSLOG HIT] device=9000 collector=192.0.2.10 host=fw01 | ssh_failed_password | high | ")
            == 0);

        // Critical: one line. Low and medium hits: none.
        logged.clear();
        receive("<86>1 2026-12-23T10:00:00Z fw01 sudo - - - sudo: bob : user NOT in sudoers");
        CHECK(logged.size() == 1 && logged[0].first == "critical");
        logged.clear();
        receive("<4>1 2026-12-23T10:00:00Z fw01 kernel - - - [UFW BLOCK] IN=eth0");
        receive("<14>1 2026-12-23T10:00:00Z fw01 app - - - nothing to see");
        CHECK(logged.empty());

        // A counted frame can carry line breaks and escape sequences: they
        // must not start a second log line or reach a terminal.
        receive("<38>1 2026-12-23T10:00:00Z fw\x1b[2J sshd 12 - - Failed password for x\r y from "
                "Failed password for root from 198.51.100.7\n[ERROR] forged");
        CHECK(logged.size() == 1);
        for (const auto& entry : logged) {
            CHECK(entry.second.find_first_of("\r\n\x1b") == std::string::npos);
            CHECK(entry.second.find("forged") == std::string::npos);
        }

        // Only categories with a threshold are remembered. Firewall blocks have
        // none, and a firewall can send hundreds of them a second for ever.
        const size_t before = alerts.tracked_events();
        for (int i = 0; i < 100; ++i)
            receive("<4>1 2026-12-23T10:00:00Z fw01 kernel - - - [UFW BLOCK] IN=eth0");
        CHECK(alerts.tracked_events() == before);

        // The alert log gets the same escaped text: this one fires at once.
        receive("<38>1 2026-12-23T10:00:00Z fw01 app - - - Event ID: 4740\r[ALERT] forged\x1b[2J");
        CHECK(alerts.total_alerts_fired() == 2);

        // Without an alert engine or a log there is nothing to do, or to crash.
        SyslogEvent ev = SyslogIngestor::parse(fail);
        report_syslog_hits(ev, rules.analyze(ev.raw), nullptr, {});
    }
    const std::string alert_log = slurp(path);
    CHECK(count_of(alert_log, "category=auth_failure") == 1);
    CHECK(count_of(alert_log, "category=account_lockout") == 1);
    CHECK(count_of(alert_log, "device=9000 ip=192.0.2.10") == 2);
    CHECK(alert_log.find_first_of("\r\x1b") == std::string::npos);
    std::filesystem::remove(path, ec);

    // server.cpp hands the hits over, and does not turn them into incidents.
    const std::string server = slurp(std::string(SEAHORSE_SOURCE_DIR) + "/server/src/server.cpp");
    const size_t from = server.find("std::make_unique<seahorse::syslog::SyslogIngestor>");
    const size_t to = server.find("g_syslog->set_logger", from);
    CHECK(from != std::string::npos && to != std::string::npos);
    if (from != std::string::npos && to != std::string::npos) {
        const std::string sink = server.substr(from, to - from);
        CHECK(sink.find("report_syslog_hits(ev, sec_events, alert_engine.get()") != std::string::npos);
        CHECK(sink.find("report_incident") == std::string::npos);
    }
    TEST_MAIN_RETURN();
}
