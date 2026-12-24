// Default correlation rules and incident-response playbooks against the
// events the server really emits.
//   * Every stage of every default rule, and every default playbook trigger,
//     names a source, category and minimum severity that some producer emits.
//     The producers are the real ones (traffic classifier, network inspector,
//     IoC feed match, FIM monitor, process report, forwarded auth logs),
//     turned into CorrEvents and Incidents by the event_routing.h functions
//     that server.cpp calls.
//   * The rules that could never fire (category names no detector emits, and
//     no IoC / FIM / network-inspector feed) fire from that producer output,
//     and so do the brute_force_block, c2_containment and exfil_throttle
//     playbooks.
//   * server.cpp feeds those producers to the correlator and the IR engine.
//   * multi_device_campaign needs four distinct high-severity events from at
//     least two devices.
//   * A correlation incident on one device reaches incident response with
//     that device's address, which is quarantined and not blocked; one that
//     spans devices has no address.
#include "test_util.h"
#include "event_routing.h"
#include "log_batch.h"
#include "auth_log_ingest.h"

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <set>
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

static std::vector<ThreatDetection> threats(int32_t dev, const std::string& log,
                                            int auth_failures, const char* category) {
    std::vector<ThreatDetection> out;
    for (const auto& t : classify(dev, log, auth_failures))
        if (t.category == category) out.push_back(t);
    return out;
}

static std::vector<ThreatDetection> brute_force_threats(int32_t dev) {
    return threats(dev, "sshd: repeated failures", 6, cat::kBruteforce);
}
static std::vector<ThreatDetection> portscan_threats(int32_t dev) {
    return threats(dev, "nmap scan report for 10.0.0.7", 0, cat::kPortscan);
}
static std::vector<ThreatDetection> exfil_threats(int32_t dev) {
    return threats(dev, "dns tunnel session opened", 0, cat::kExfiltration);
}
static std::vector<ThreatDetection> c2_threats(int32_t dev) {
    return threats(dev, "cobalt strike beacon loaded", 0, cat::kC2Beaconing);
}

static std::vector<CorrEvent> corr_events(const std::vector<ThreatDetection>& ts) {
    std::vector<CorrEvent> out;
    for (const auto& t : ts) out.push_back(corr_event_from_threat(t));
    return out;
}
static std::vector<CorrEvent> brute_force_events(int32_t dev) { return corr_events(brute_force_threats(dev)); }
static std::vector<CorrEvent> portscan_events(int32_t dev)    { return corr_events(portscan_threats(dev)); }
static std::vector<CorrEvent> exfil_events(int32_t dev)       { return corr_events(exfil_threats(dev)); }
static std::vector<CorrEvent> c2_events(int32_t dev)          { return corr_events(c2_threats(dev)); }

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

// IoC hits (one high, one critical) through a real ThreatIntelEngine loaded
// from a feed file.
static std::vector<IoCMatch> ioc_matches() {
    const auto dir = std::filesystem::temp_directory_path() /
        ("seahorse_corr_rules_" + std::to_string(
            std::chrono::steady_clock::now().time_since_epoch().count()));
    std::filesystem::create_directories(dir);
    {
        std::ofstream f(dir / "test_feed.csv");
        f << "ip|198.51.100.23|high|Test C2 server|T1071|test\n"
             "ip|198.51.100.24|critical|Test C2 server|T1071|test\n";
    }
    ThreatIntelEngine::Config cfg;
    cfg.feeds_dir = dir.string();
    std::vector<IoCMatch> out;
    {
        ThreatIntelEngine ti(cfg);
        out = ti.match("10.0.0.5", "", "",
                       "conn to 198.51.100.23:443 then 198.51.100.24:443");
    }
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
    return out;
}

static std::vector<CorrEvent> ioc_events(int32_t dev) {
    std::vector<CorrEvent> out;
    for (const auto& m : ioc_matches())
        out.push_back(corr_event_from_ioc(dev, now_ms(), "10.0.0.5", m));
    return out;
}

// A FIM report against a baseline, as process_fim_report runs it.
static std::vector<FimAlert> fim_alerts(int32_t dev) {
    FimMonitor fm;
    FimReport base;
    base.device_id = dev;
    base.timestamp_ms = now_ms();
    base.entries.push_back({"/etc/crontab", std::string(64, 'a'), 100, 1});
    fm.process(base, "10.0.0.5");
    FimReport changed = base;
    changed.entries[0].sha256 = std::string(64, 'b');
    changed.entries[0].mtime_epoch = 2;
    return fm.process(changed, "10.0.0.5");
}

static std::vector<CorrEvent> fim_events(int32_t dev) {
    return corr_events_from_fim_alerts(fim_alerts(dev));
}

// A report in which `per_dir` files changed in each of three directories the
// monitor rates critical, high and medium, `per_dir` files appeared and one
// was removed: what a package upgrade looks like.
static std::vector<FimAlert> fim_upgrade_alerts(int32_t dev, int per_dir) {
    FimMonitor fm;
    FimReport base;
    base.device_id = dev;
    base.timestamp_ms = now_ms();
    const char* dirs[] = {"/usr/sbin/tool", "/opt/app/lib", "/etc/app/conf"};
    for (const char* d : dirs)
        for (int i = 0; i < per_dir; ++i)
            base.entries.push_back({d + std::to_string(i), std::string(64, 'a'), 100, 1});
    base.entries.push_back({"/etc/app/removed.conf", std::string(64, 'a'), 100, 1});
    fm.process(base, "10.0.0.5");

    FimReport next;
    next.device_id = dev;
    next.timestamp_ms = now_ms();
    for (const auto& e : base.entries) {
        if (e.path == "/etc/app/removed.conf") continue;
        FimEntry changed = e;
        changed.sha256 = std::string(64, 'b');
        changed.mtime_epoch = 2;
        next.entries.push_back(changed);
    }
    for (int i = 0; i < per_dir; ++i)
        next.entries.push_back({"/etc/app/new" + std::to_string(i), std::string(64, 'c'), 100, 2});
    return fm.process(next, "10.0.0.5");
}

// Incidents through the default playbooks; returns the IR log lines.
static std::vector<std::string> run_playbooks(const std::vector<Incident>& incs) {
    std::vector<std::string> lines;
    std::mutex mu;
    IncidentResponseEngine ir([&](int, const std::string& m) {
        std::lock_guard<std::mutex> lock(mu);
        lines.push_back(m);
    });
    seahorse::IrGuardrailConfig live;   // the default is a dry run
    live.dry_run = false;
    live.allowlist = "192.0.2.1";
    ir.set_guardrails(live);
    ir.start();
    for (const auto& i : incs) ir.report_incident(i);
    ir.stop();   // runs every queued action before it returns
    return lines;
}

static bool has_line(const std::vector<std::string>& lines, const std::string& want) {
    for (const auto& l : lines)
        if (l.find(want) != std::string::npos) return true;
    return false;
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
    CHECK(auth_event_str(AuthEventType::AUTH_LOGIN_SUCCESS) == cat::kLoginSuccess);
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

    // ---- Every default playbook trigger has a producer ----------------------
    {
        std::vector<Incident> raised;
        for (const auto& ts : {brute_force_threats(8), portscan_threats(8),
                               exfil_threats(8), c2_threats(8)})
            for (const auto& t : ts) raised.push_back(incident_from_threat(t));
        for (const auto& m : ioc_matches())
            raised.push_back(incident_from_ioc(9, now_ms(), "10.0.0.5", m));
        for (const auto& a : fim_alerts(10)) raised.push_back(incident_from_fim(a));

        IncidentResponseEngine ir;
        int triggers = 0, missing = 0;
        for (const auto& pb : ir.playbooks()) {
            ++triggers;
            bool ok = false;
            for (const auto& i : raised) {
                if (!pb.match_source.empty() && pb.match_source != i.source) continue;
                if (!pb.match_category.empty() && pb.match_category != i.category) continue;
                if (sev_level(i.severity) < sev_level(pb.min_severity)) continue;
                ok = true;
                break;
            }
            if (!ok) {
                ++missing;
                std::printf("    no producer raises playbook %s trigger %s/%s at %s or above\n",
                            pb.name.c_str(), pb.match_source.c_str(),
                            pb.match_category.c_str(), pb.min_severity.c_str());
            }
        }
        std::printf("    %d playbook triggers checked\n", triggers);
        CHECK(triggers > 0);
        CHECK(missing == 0);
    }

    // ---- The category playbooks run for the classifier's detections ---------
    {
        std::vector<Incident> incs;
        for (const auto& t : brute_force_threats(301)) incs.push_back(incident_from_threat(t));
        for (const auto& t : c2_threats(302)) incs.push_back(incident_from_threat(t));
        for (const auto& t : exfil_threats(303)) incs.push_back(incident_from_threat(t));
        const auto lines = run_playbooks(incs);
        // The classifier sees counts, not addresses, so there is none to block.
        const std::string no_address = "Refused block_ip: no remote address in the incident";
        CHECK(has_line(lines, "block_ip | rule=brute_force_block | dev=301 | " + no_address));
        CHECK(has_line(lines, "block_ip | rule=c2_containment | dev=302 | " + no_address));
        CHECK(has_line(lines, "quarantine | rule=c2_containment | dev=302 | Device quarantined: 302"));
        CHECK(has_line(lines, "rate_limit | rule=exfil_throttle | dev=303 | Rate limit not applied: not implemented"));
    }

    // ---- The rules that never fired now fire from real producer output -------
    {
        // Classifier brute force on a host, then a login on it.
        CorrelationEngine corr;
        ingest_all(corr, brute_force_events(201));
        ingest_auth_lines(corr, 201, {kAcceptedLine, kAcceptedLine});
        CHECK(fired(corr, "brute_force_then_login"));
    }
    {
        // The failed logins every brute force consists of are no compromise, and
        // neither is somebody who logs in on another host meanwhile.
        CorrelationEngine corr;
        ingest_all(corr, brute_force_events(201));
        ingest_auth_lines(corr, 201, {kFailedLine, kFailedLine, kFailedLine, kFailedLine, kSudoLine});
        ingest_auth_lines(corr, 202, {kAcceptedLine, kAcceptedLine, kAcceptedLine});
        CHECK(!fired(corr, "brute_force_then_login"));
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

    // ---- Correlation incidents reach incident response with an address -----
    {
        std::vector<CorrelatedIncident> raised;
        std::mutex mu;
        auto keep = [&](const CorrelatedIncident& inc) {
            std::lock_guard<std::mutex> lock(mu);
            raised.push_back(inc);
        };
        {
            CorrelationEngine corr(keep);   // fim_and_c2 on one device
            ingest_all(corr, fim_events(401));
            ingest_all(corr, c2_events(401));
        }
        {
            // Newest contributing event that has an address wins.
            CorrelationEngine corr(keep);
            auto fim_402 = fim_events(402);
            for (auto& e : fim_402) e.machine_ip = "198.51.100.40";
            auto c2_402 = c2_events(402);
            for (auto& e : c2_402) e.machine_ip.clear();
            ingest_all(corr, fim_402);
            ingest_all(corr, c2_402);
        }
        {
            CorrelationEngine corr(keep);   // campaign over two devices
            corr.ingest(suspicious_process_event(403));
            corr.ingest(suspicious_process_event(404));
            corr.ingest(suspicious_process_event(403));
            corr.ingest(suspicious_process_event(404));
        }
        CHECK(raised.size() == 3);
        if (raised.size() == 3) {
            const CorrelatedIncident& one = raised[0];
            CHECK(one.rule_name == "fim_and_c2");
            CHECK(one.machine_ip == "10.0.0.5");
            const Incident ir_inc = incident_from_correlation(one);
            CHECK(ir_inc.source == "correlation");
            CHECK(ir_inc.category == "fim_and_c2");
            CHECK(ir_inc.severity == "critical");
            CHECK(ir_inc.device_id == 401);
            CHECK(ir_inc.machine_ip == "10.0.0.5");
            const auto lines = run_playbooks({ir_inc});
            CHECK(has_line(lines, "quarantine | rule=critical_response | dev=401 | Device quarantined: 401"));
            CHECK(!has_line(lines, "IP blocked"));   // it is the victim's address

            CHECK(raised[1].rule_name == "fim_and_c2");
            CHECK(raised[1].machine_ip == "198.51.100.40");

            const CorrelatedIncident& many = raised[2];
            CHECK(many.rule_name == "multi_device_campaign");
            CHECK(many.device_ids.size() == 2);
            CHECK(many.machine_ip.empty());
            const auto lines2 = run_playbooks({incident_from_correlation(many)});
            CHECK(has_line(lines2, "block_ip | rule=critical_response | dev=403 | "
                                   "Refused block_ip: no remote address in the incident"));
            CHECK(!has_line(lines2, "IP blocked"));
        }
    }

    // ---- A FIM report is a handful of correlation events, not one per file ---
    // Every event is checked against the whole window on ingest, so one event
    // per changed file made a large report cost seconds of rule evaluation and
    // pushed everything else out of the 50,000-event window.
    {
        const int per_dir = 2000;
        const auto alerts = fim_upgrade_alerts(601, per_dir);
        CHECK(alerts.size() == static_cast<size_t>(4 * per_dir + 1));

        const auto events = corr_events_from_fim_alerts(alerts);
        // modified x {critical, high, medium}, added x medium, deleted x medium
        CHECK(events.size() == 5);
        size_t modified = 0, added = 0, deleted = 0, stands_for_many = 0;
        std::set<std::string> kinds;
        for (const auto& e : events) {
            CHECK(e.device_id == 601);
            CHECK(e.source == seahorse::corr_source::kFim);
            CHECK(e.machine_ip == "10.0.0.5");
            CHECK(!e.indicator.empty());
            CHECK(kinds.insert(e.category + "/" + e.severity).second);
            if (e.category == "fim_modified") ++modified;
            if (e.category == "fim_added")    ++added;
            if (e.category == "fim_deleted")  ++deleted;
            if (e.detail.find("(+" + std::to_string(per_dir - 1) + " more in this report)")
                    != std::string::npos)
                ++stands_for_many;
        }
        CHECK(modified == 3);
        CHECK(added == 1);
        CHECK(deleted == 1);
        CHECK(stands_for_many == 4);   // the one deleted file stands for itself
        CHECK(kinds.count("fim_modified/critical") == 1);
        CHECK(kinds.count("fim_modified/high") == 1);
        CHECK(kinds.count("fim_modified/medium") == 1);

        // The window holds those five, and the rule that joins FIM with C2
        // still fires for the device.
        CorrelationEngine corr;
        ingest_all(corr, events);
        CHECK(corr.window_size() == events.size());
        ingest_all(corr, c2_events(601));
        CHECK(fired(corr, "fim_and_c2"));

        // One change is one event, with nothing appended.
        const auto single = corr_events_from_fim_alerts(fim_alerts(602));
        CHECK(single.size() == 1);
        CHECK(!single.empty() && single[0].detail.find("more in this report") == std::string::npos);
        CHECK(corr_events_from_fim_alerts({}).empty());
    }

    // ---- The window holds only events that some rule can use ----------------
    {
        CorrelationEngine corr;
        ingest_all(corr, ioc_events(701));
        const size_t useful = corr.window_size();
        CHECK(useful > 0);

        CorrEvent other;   // what a busy decoy sends all day; no rule names it
        other.device_id    = 702;
        other.timestamp_ms = now_ms();
        other.source       = "chimera";
        other.category     = "deception.session.start";
        other.severity     = "low";
        corr.ingest(other);
        CHECK(corr.window_size() == useful);
        if (corr.window_size() == useful) {
            // More of them than the window can hold leave the first half of an
            // incident where it is.
            for (int i = 0; i < 50000; ++i) corr.ingest(other);
            CHECK(corr.window_size() == useful);
            CHECK(corr.total_events() == useful + 50001);
            ingest_all(corr, exfil_events(701));
            CHECK(fired(corr, "ioc_then_exfil"));
        }
    }
    {
        // An event that is not kept still makes the engine look at the window.
        // Incidents held back by a cooldown come out that way. A rule added
        // late stands in for the end of a cooldown here.
        CorrelationEngine corr;
        ingest_auth_lines(corr, 703, {kSudoLine, kSudoLine});
        CorrelationRule late;
        late.name       = "two_sudo";
        late.severity   = "high";
        late.min_events = 2;
        late.stages.push_back({seahorse::corr_source::kSession, cat::kPrivEscalation, "medium"});
        corr.add_rule(late);
        CHECK(!fired(corr, "two_sudo"));

        CorrEvent unrelated;
        unrelated.device_id    = 703;
        unrelated.timestamp_ms = now_ms();
        unrelated.source       = "connection";
        unrelated.category     = "suspicious_connection";
        unrelated.severity     = "medium";
        const size_t kept = corr.window_size();
        corr.ingest(unrelated);
        CHECK(corr.window_size() == kept);
        CHECK(fired(corr, "two_sudo"));
    }
    {
        // 200 logins and one attack: the incident counts them all and lists 100.
        CorrEvent login;
        login.device_id    = 705;
        login.timestamp_ms = now_ms();
        login.source       = seahorse::corr_source::kSession;
        login.category     = "login_success";
        login.severity     = "low";
        CorrEvent attack = login;
        attack.source   = seahorse::corr_source::kTraffic;
        attack.category = cat::kBruteforce;
        attack.severity = "high";
        CorrelationEngine corr;
        for (int i = 0; i < 200; ++i) corr.ingest(login);
        CHECK(corr.total_incidents() == 0);
        CHECK(corr.window_walks() == 0);
        corr.ingest(attack);
        const auto incidents = corr.get_recent_incidents();
        CHECK(incidents.size() == 1 && incidents[0].rule_name == "brute_force_then_login");
        CHECK(incidents.size() == 1 && incidents[0].event_count == 201);
        CHECK(incidents.size() == 1 && incidents[0].events.size() == 100);
        CHECK(incidents.size() == 1 && incidents[0].events.back() == "traffic/bruteforce from device 705");
        CHECK(corr.incidents_to_json().find("\"event_count\":201,") != std::string::npos);

        // The flood goes on. The window is walked when a rule can fire, not for
        // every event: that made each one slower than the one before.
        for (int i = 1; i <= 20000; ++i) corr.ingest(i % 500 ? login : attack);
        CHECK(corr.window_size() == 20201);
        CHECK(corr.window_walks() == corr.total_incidents());
    }
    {
        // Rules that are switched off keep nothing.
        CorrEvent decoy;
        decoy.device_id    = 704;
        decoy.timestamp_ms = now_ms();
        decoy.source       = "chimera";
        decoy.category     = "deception.auth.attempt";
        decoy.severity     = "medium";
        CorrelationRule rule;
        rule.name    = "decoy_touched";
        rule.enabled = false;
        rule.stages.push_back({"chimera", "", "medium"});
        CorrelationEngine off;
        off.add_rule(rule);
        off.ingest(decoy);
        CHECK(off.window_size() == 0);
        rule.enabled = true;
        CorrelationEngine on;
        on.add_rule(rule);
        on.ingest(decoy);
        CHECK(on.window_size() == 1);
    }

    // ---- a DNS finding keeps the whole name as evidence --------------------
    {
        NetworkFinding nf;
        nf.indicator = std::string(240, 'q') + ".evil.net";
        CHECK(network_finding_evidence(nf) == nf.indicator);
        nf.raw_evidence = "snippet";
        CHECK(network_finding_evidence(nf) == "snippet");
    }

    // ---- server.cpp feeds the correlator and the IR engine through them -----
    {
        const std::string server =
            read_file(std::string(SEAHORSE_SOURCE_DIR) + "/server/src/server.cpp");
        CHECK(!server.empty());
        CHECK(server.find("correlator->ingest(corr_event_from_threat(t))") != std::string::npos);
        CHECK(server.find("correlator->ingest(corr_event_from_ioc(") != std::string::npos);
        CHECK(server.find("correlator->ingest(corr_event_from_network_finding(nf))") != std::string::npos);
        CHECK(server.find("network_finding_evidence(nf));") != std::string::npos);
        CHECK(server.find("corr_events_from_fim_alerts(alerts)) correlator->ingest(ce)") != std::string::npos);
        CHECK(server.find("correlator->ingest(corr_event_from_fim(") == std::string::npos);   // not per file
        CHECK(server.find("correlator->ingest(corr_event_from_suspicious_process(") != std::string::npos);
        CHECK(server.find("ir_engine->report_incident(incident_from_threat(t))") != std::string::npos);
        CHECK(server.find("ir_engine->report_incident(incident_from_ioc(") != std::string::npos);
        CHECK(server.find("ir_engine->report_incident(incident_from_fim(a))") != std::string::npos);
        CHECK(server.find("ir_engine->report_incident(incident_from_correlation(inc))") != std::string::npos);
    }

    TEST_MAIN_RETURN();
}
