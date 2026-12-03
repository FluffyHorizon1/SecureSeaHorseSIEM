// Default correlation rules against the events the server really emits.
//   * Every stage of every default rule names a source, category and minimum
//     severity that some producer emits. The producers are the real ones
//     (traffic classifier, network inspector, IoC feed match, FIM monitor,
//     process report, forwarded auth logs), turned into CorrEvents by the
//     event_routing.h functions that server.cpp calls.
//   * The rules that could never fire (category names no detector emits, and
//     no IoC / FIM / network-inspector feed) fire from that producer output.
//   * server.cpp feeds those producers to the correlator.
//   * multi_device_campaign needs four distinct high-severity events from at
//     least two devices.
#include "test_util.h"
#include "event_routing.h"
#include "log_batch.h"
#include "auth_log_ingest.h"

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#ifndef SEAHORSE_SOURCE_DIR
#define SEAHORSE_SOURCE_DIR "."
#endif

namespace cat = seahorse::category;

static int64_t now_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

static int sev_level(const std::string& s) {
    if (s == "critical") return 4;
    if (s == "high") return 3;
    if (s == "medium") return 2;
    if (s == "low") return 1;
    return 0;
}

static bool fired(const CorrelationEngine& c, const std::string& rule) {
    for (const auto& inc : c.get_recent_incidents(1000))
        if (inc.rule_name == rule) return true;
    return false;
}

static std::string read_file(const std::string& path) {
    std::ifstream in(path);
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

// ---- Real producers ---------------------------------------------------------

// One telemetry report through the classifier, as process_report runs it.
static std::vector<ThreatDetection> classify(int32_t dev, const std::string& log,
                                             int auth_failures) {
    ClassifierConfig cc;
    BaselineTracker::Config bc;
    TrafficClassifier cls(cc, bc);
    std::vector<SecurityEvent> evs;
    for (int i = 0; i < auth_failures; ++i)
        evs.push_back({"ssh_failed_password", "high", "auth_failure",
                       "Failed password for root from 203.0.113.9"});
    return cls.classify(dev, now_ms(), "10.0.0.5", 1000, 1000, 5.0, 20.0, log, evs);
}

static std::vector<CorrEvent> traffic_events(int32_t dev, const std::string& log,
                                             int auth_failures, const char* category) {
    std::vector<CorrEvent> out;
    for (const auto& t : classify(dev, log, auth_failures))
        if (t.category == category) out.push_back(corr_event_from_threat(t));
    return out;
}

static std::vector<CorrEvent> brute_force_events(int32_t dev) {
    return traffic_events(dev, "sshd: repeated failures", 6, cat::kBruteforce);
}
static std::vector<CorrEvent> portscan_events(int32_t dev) {
    return traffic_events(dev, "nmap scan report for 10.0.0.7", 0, cat::kPortscan);
}
static std::vector<CorrEvent> exfil_events(int32_t dev) {
    return traffic_events(dev, "dns tunnel session opened", 0, cat::kExfiltration);
}
static std::vector<CorrEvent> c2_events(int32_t dev) {
    return traffic_events(dev, "cobalt strike beacon loaded", 0, cat::kC2Beaconing);
}

static std::vector<CorrEvent> dns_tunnel_events(int32_t dev) {
    NetworkInspector::InspectorConfig cfg;
    NetworkInspector ni(cfg);
    std::vector<CorrEvent> out;
    for (const auto& nf : ni.inspect(
             "named[812]: client 10.0.0.5#5353: query: "
             "aa1.bb2.cc3.dd4.ee5.ff6.gg7.tunnel.example.com IN TXT +",
             dev, "10.0.0.5"))
        out.push_back(corr_event_from_network_finding(nf));
    return out;
}

// IoC hits through a real ThreatIntelEngine loaded from a feed file.
static std::vector<CorrEvent> ioc_events(int32_t dev) {
    const auto dir = std::filesystem::temp_directory_path() /
        ("seahorse_corr_rules_" + std::to_string(
            std::chrono::steady_clock::now().time_since_epoch().count()));
    std::filesystem::create_directories(dir);
    {
        std::ofstream f(dir / "test_feed.csv");
        f << "ip|198.51.100.23|high|Test C2 server|T1071|test\n";
    }
    ThreatIntelEngine::Config cfg;
    cfg.feeds_dir = dir.string();
    ThreatIntelEngine ti(cfg);
    std::vector<CorrEvent> out;
    for (const auto& m : ti.match("10.0.0.5", "", "",
                                  "conn to 198.51.100.23:443 established"))
        out.push_back(corr_event_from_ioc(dev, now_ms(), "10.0.0.5", m));
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
    return out;
}

// A FIM report against a baseline, as process_fim_report runs it.
static std::vector<CorrEvent> fim_events(int32_t dev) {
    FimMonitor fm;
    FimReport base;
    base.device_id = dev;
    base.timestamp_ms = now_ms();
    base.entries.push_back({"/etc/crontab", std::string(64, 'a'), 100, 1});
    fm.process(base, "10.0.0.5");
    FimReport changed = base;
    changed.entries[0].sha256 = std::string(64, 'b');
    changed.entries[0].mtime_epoch = 2;
    std::vector<CorrEvent> out;
    for (const auto& a : fm.process(changed, "10.0.0.5"))
        out.push_back(corr_event_from_fim(a));
    return out;
}

static CorrEvent suspicious_process_event(int32_t dev) {
    return corr_event_from_suspicious_process(dev, now_ms(), "10.0.0.5",
                                              "mimikatz.exe", "Known attack tool");
}

// Forwarded auth-log lines through the server's MSG_LOG_BATCH ingest path.
static void ingest_auth_lines(CorrelationEngine& corr, int32_t dev,
                              const std::vector<std::string>& lines) {
    LogBatch batch;
    batch.device_id = dev;
    batch.timestamp_ms = now_ms();
    for (const auto& l : lines) batch.records.push_back({kAuthSourceLinuxAuth, now_ms(), l});
    SessionScanner scanner;
    AuthIngestHooks hooks;
    hooks.correlator = &corr;
    ingest_log_batch(scanner, deserialize_log_batch(serialize_log_batch(batch)),
                     "10.0.0.5", hooks);
}

static const char* kFailedLine =
    "Dec  3 10:00:00 box sshd[9]: Failed password for bob from 198.51.100.7 port 22 ssh2";
static const char* kAcceptedLine =
    "Dec  3 10:00:05 box sshd[9]: Accepted password for bob from 198.51.100.7 port 22 ssh2";
static const char* kSudoLine =
    "Dec  3 10:00:09 box sudo: bob : TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/bin/id";

static void ingest_all(CorrelationEngine& corr, const std::vector<CorrEvent>& evs) {
    for (const auto& e : evs) corr.ingest(e);
}

static std::vector<CorrelatedIncident> incidents_of(const CorrelationEngine& c,
                                                    const std::string& rule) {
    std::vector<CorrelatedIncident> out;
    for (const auto& inc : c.get_recent_incidents(1000))
        if (inc.rule_name == rule) out.push_back(inc);
    return out;
}

int main() {
    std::printf("test_correlation_rules\n");

    // ---- Names shared with the agent's auth_event_str() ---------------------
    CHECK(auth_event_str(AuthEventType::AUTH_LOGIN_FAILED) == cat::kLoginFailed);
    CHECK(auth_event_str(AuthEventType::AUTH_PRIVILEGE_ESCALATION) == cat::kPrivEscalation);

    // ---- Everything the producers emit --------------------------------------
    const auto brute = brute_force_events(1);
    const auto scan  = portscan_events(2);
    const auto exfil = exfil_events(2);
    const auto c2    = c2_events(2);
    const auto dns   = dns_tunnel_events(3);
    const auto ioc   = ioc_events(4);
    const auto fim   = fim_events(5);
    CHECK(!brute.empty());
    CHECK(!scan.empty());
    CHECK(!exfil.empty());
    CHECK(!c2.empty());
    CHECK(!dns.empty());
    CHECK(!ioc.empty());
    CHECK(!fim.empty());

    std::vector<CorrEvent> emitted;
    for (const auto* v : {&brute, &scan, &exfil, &c2, &dns, &ioc, &fim})
        emitted.insert(emitted.end(), v->begin(), v->end());
    emitted.push_back(suspicious_process_event(6));
    {
        CorrelationEngine sink;
        ingest_auth_lines(sink, 7, {kFailedLine, kAcceptedLine, kSudoLine});
        const auto auth = sink.window_events();
        CHECK(auth.size() == 3);
        emitted.insert(emitted.end(), auth.begin(), auth.end());
    }

    // ---- Every stage of every default rule has a producer -------------------
    {
        CorrelationEngine corr;
        int stages = 0, missing = 0;
        for (const auto& rule : corr.rules()) {
            for (const auto& st : rule.stages) {
                ++stages;
                bool ok = false;
                for (const auto& e : emitted) {
                    if (!st.source.empty() && st.source != e.source) continue;
                    if (!st.category.empty() && st.category != e.category) continue;
                    if (sev_level(e.severity) < sev_level(st.min_severity)) continue;
                    ok = true;
                    break;
                }
                if (!ok) {
                    ++missing;
                    std::printf("    no producer emits %s stage %s/%s at %s or above\n",
                                rule.name.c_str(), st.source.c_str(),
                                st.category.c_str(), st.min_severity.c_str());
                }
            }
        }
        std::printf("    %zu rules, %d stages checked\n", corr.rules().size(), stages);
        CHECK(stages > 0);
        CHECK(missing == 0);
    }

    // ---- The rules that never fired now fire from real producer output -------
    {
        // Classifier brute force on one host, then logins on another.
        CorrelationEngine corr;
        ingest_all(corr, brute_force_events(201));
        ingest_auth_lines(corr, 202, {kAcceptedLine, kAcceptedLine});
        CHECK(fired(corr, "brute_force_then_login"));
    }
    {
        CorrelationEngine corr;
        ingest_all(corr, ioc_events(203));
        ingest_all(corr, exfil_events(203));
        CHECK(fired(corr, "ioc_then_exfil"));
    }
    {
        CorrelationEngine corr;
        ingest_all(corr, fim_events(204));
        ingest_all(corr, c2_events(204));
        CHECK(fired(corr, "fim_and_c2"));
    }
    {
        CorrelationEngine corr;
        ingest_all(corr, dns_tunnel_events(205));
        ingest_all(corr, exfil_events(205));
        CHECK(fired(corr, "dns_tunnel_exfil"));
    }
    {
        CorrelationEngine corr;
        ingest_auth_lines(corr, 206, {kSudoLine});
        corr.ingest(suspicious_process_event(206));
        CHECK(fired(corr, "privesc_suspicious_proc"));
    }
    {
        // Single-device rules stay on their device.
        CorrelationEngine corr;
        ingest_all(corr, ioc_events(207));
        ingest_all(corr, exfil_events(208));
        CHECK(!fired(corr, "ioc_then_exfil"));
    }

    // ---- multi_device_campaign: distinct events, several devices -----------
    {
        // An admin runs two sudo commands on one host.
        CorrelationEngine corr;
        ingest_auth_lines(corr, 7001, {kSudoLine, kSudoLine});
        CHECK(corr.window_size() == 2);
        CHECK(!fired(corr, "multi_device_campaign"));
    }
    {
        CorrelationEngine corr;
        for (int i = 0; i < 2; ++i) corr.ingest(suspicious_process_event(7002));
        CHECK(!fired(corr, "multi_device_campaign"));
        for (int i = 0; i < 2; ++i) corr.ingest(suspicious_process_event(7002));
        CHECK(!fired(corr, "multi_device_campaign"));   // 4 events, 1 device
    }
    {
        CorrelationEngine corr;
        corr.ingest(suspicious_process_event(7003));
        corr.ingest(suspicious_process_event(7004));
        corr.ingest(suspicious_process_event(7003));
        CHECK(!fired(corr, "multi_device_campaign"));   // 3 events, 2 devices
    }
    {
        CorrelationEngine corr;
        corr.ingest(suspicious_process_event(7005));
        corr.ingest(suspicious_process_event(7006));
        corr.ingest(suspicious_process_event(7007));
        corr.ingest(suspicious_process_event(7005));
        const auto incs = incidents_of(corr, "multi_device_campaign");
        CHECK(incs.size() == 1);
        CHECK(!incs.empty() && incs[0].device_ids.size() == 3);
        CHECK(!incs.empty() && incs[0].events.size() == 4);   // each event once
        CHECK(!incs.empty() &&
              incs[0].description.find("3 device(s), 4 events") != std::string::npos);
    }
    {
        // A single busy host must not use up the cooldown before a second
        // device makes it a campaign.
        CorrelationEngine corr;
        for (int i = 0; i < 3; ++i) corr.ingest(suspicious_process_event(7008));
        corr.ingest(suspicious_process_event(7009));
        const auto incs = incidents_of(corr, "multi_device_campaign");
        CHECK(incs.size() == 1);
        CHECK(!incs.empty() && incs[0].device_ids.size() == 2);
    }

    // ---- server.cpp feeds every producer to the correlator ------------------
    {
        const std::string server =
            read_file(std::string(SEAHORSE_SOURCE_DIR) + "/server/src/server.cpp");
        CHECK(!server.empty());
        CHECK(server.find("correlator->ingest(corr_event_from_threat(t))") != std::string::npos);
        CHECK(server.find("correlator->ingest(corr_event_from_ioc(") != std::string::npos);
        CHECK(server.find("correlator->ingest(corr_event_from_network_finding(nf))") != std::string::npos);
        CHECK(server.find("correlator->ingest(corr_event_from_fim(a))") != std::string::npos);
        CHECK(server.find("correlator->ingest(corr_event_from_suspicious_process(") != std::string::npos);
    }

    TEST_MAIN_RETURN();
}
