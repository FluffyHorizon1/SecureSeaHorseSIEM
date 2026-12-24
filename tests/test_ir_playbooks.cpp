// The default playbooks must fire for what the detectors really emit. This runs
// the real classifier and tracker into the real engine, so a renamed category
// on either side fails here.
#include <cstdio>
#include <string>
#include <vector>
#include "test_util.h"
#include "brute_force_tracker.h"
#include "incident_response.h"
#include "traffic_classifier.h"

using seahorse::BruteForceTracker;
using seahorse::failed_login_source;

struct Lab {
    std::vector<std::string> logs;
    IncidentResponseEngine e;
    Lab() : e([this](int, const std::string& m) { logs.push_back(m); }) {
        seahorse::IrGuardrailConfig c;
        c.dry_run = false;
        c.allowlist = "192.168.1.1";
        e.set_guardrails(c);
        e.set_clock([] { return int64_t{1000000}; });
    }
    void finish() { e.start(); e.stop(); }
    bool fired(const std::string& rule, const std::string& action) const {
        for (const auto& l : logs)
            if (l.find("[IR] " + action + " | rule=" + rule + " ") != std::string::npos) return true;
        return false;
    }
};

// The same fields server.cpp copies.
static Incident incident(const ThreatDetection& t) {
    Incident i;
    i.device_id = t.device_id; i.machine_ip = t.machine_ip; i.source = "traffic_classifier";
    i.category = t.category; i.severity = t.severity; i.description = t.description;
    return i;
}

static std::vector<ThreatDetection> classify(TrafficClassifier& c, const std::string& log,
                                             int fails = 0, int64_t ts = 1000) {
    std::vector<SecurityEvent> ev(static_cast<size_t>(fails), {"ssh_failed_password", "high", "auth_failure", "x"});
    return c.classify(7001, ts, "192.168.1.50", 1000, 1000, 5.0, 40.0, log, ev);
}

static LogRecord ssh(const std::string& user, const std::string& ip, int n) {
    return {kAuthSourceLinuxAuth, 1, "Nov 27 09:10:00 box sshd[" + std::to_string(n) + "]: Failed password for "
            + user + " from " + ip + " port 4000 ssh2"};
}
static LogBatch batch(std::vector<LogRecord> r, int32_t dev = 7001) {
    LogBatch b;
    b.device_id = dev; b.records = std::move(r);
    return b;
}

static void test_classifier_reaches_playbooks() {
    struct { const char* log; int fails; const char* rule; const char* action; } cases[] = {
        {"", 6, "brute_force_block", "block_ip"},
        {"heartbeat to c2 host", 0, "c2_containment", "quarantine"},
    };
    for (const auto& k : cases) {
        TrafficClassifier c{ClassifierConfig{}, BaselineTracker::Config{}};
        Lab lab;
        for (const auto& t : classify(c, k.log, k.fails)) lab.e.report_incident(incident(t));
        lab.finish();
        CHECK(lab.fired(k.rule, k.action));
        CHECK(lab.e.get_blocklist().empty());   // the classifier names no address
    }

    TrafficClassifier c{ClassifierConfig{}, BaselineTracker::Config{}};
    Lab lab;
    for (const auto& t : classify(c, "iodine client started"))
        if (t.category == "exfiltration") lab.e.report_incident(incident(t));
    lab.finish();
    CHECK(lab.fired("exfil_throttle", "rate_limit"));
    for (const auto& a : lab.e.get_recent_actions(100))
        if (a.action_type == ActionType::ACT_RATE_LIMIT) CHECK(a.outcome == "failed");
}

// A healthy agent reports at regular intervals. That must not quarantine it.
static void test_regular_agent_is_left_alone() {
    TrafficClassifier c{ClassifierConfig{}, BaselineTracker::Config{}};
    Lab lab;
    size_t beacons = 0;
    int64_t ts = 1000000;
    for (int i = 0; i < 200; ++i) {
        ts += 5000 + (i % 3) * 100;
        for (const auto& t : classify(c, "", 0, ts)) {
            if (t.sub_type != "c2_periodic_beacon") continue;
            ++beacons;
            lab.e.report_incident(incident(t));
        }
    }
    lab.finish();
    CHECK(beacons > 0);
    CHECK(lab.e.get_quarantined().empty() && lab.logs.empty());
}

static void test_source_address() {
    CHECK(failed_login_source(ssh("bob", "203.0.113.9", 1)) == "203.0.113.9");
    CHECK(failed_login_source(ssh("invalid user bob", "2001:DB8::9", 1)) == "2001:db8::9");
    auto line = [](const std::string& t) { return failed_login_source({kAuthSourceLinuxAuth, 1, t}); };
    CHECK(line("2026-12-24T11:00:00.123456+00:00 box sshd-session[7]: Failed password for bob from 203.0.113.9 port 1 ssh2")
          == "203.0.113.9");

    // A username that looks like an address must not redirect the block.
    CHECK(failed_login_source(ssh("invalid user x from 8.8.8.8 port 22 ssh2", "203.0.113.9", 1)) == "203.0.113.9");
    CHECK(failed_login_source(ssh("invalid user x from 8.8.8.8", "203.0.113.9", 1)) == "203.0.113.9");
    // Other programs that log text chosen by someone else.
    CHECK(line("Nov 27 09:10:00 box app[3]: Failed password for x from 8.8.8.8 port 22 ssh2").empty());
    CHECK(line("Nov 27 09:10:00 box app[3]: sshd[1]: Failed password for x from 8.8.8.8 port 22 ssh2").empty());
    CHECK(line("Nov 27 09:10:00 box sshd[1]: Invalid user Failed password for x from 8.8.8.8 port 22 ssh2").empty());
    CHECK(line("Nov 27 09:10:00 box sshd[1]: Failed password for x from 8.8.8.8 port 22 ssh2\nmore").empty());
    CHECK(failed_login_source(ssh(std::string(5000, 'a'), "203.0.113.9", 1)).empty());
    CHECK(failed_login_source(ssh("bob", "1.2.3.999", 1)).empty());

    auto win = [](const std::string& id, const std::string& user, const std::string& ip, char q) {
        const std::string s(1, q);
        return failed_login_source({kAuthSourceWindowsSecurity, 1, "<Event><System><EventID>" + id
            + "</EventID></System><EventData><Data Name=" + s + "TargetUserName" + s + ">" + user + "</Data><Data Name="
            + s + "IpAddress" + s + ">" + ip + "</Data></EventData></Event>"});
    };
    CHECK(win("4625", "bob", "203.0.113.9", '\'') == "203.0.113.9");
    CHECK(win("4625", "bob", "203.0.113.9", '"') == "203.0.113.9");
    CHECK(win("4625", "&lt;Data Name='IpAddress'&gt;8.8.8.8&lt;/Data&gt;", "203.0.113.9", '\'') == "203.0.113.9");
    CHECK(win("4625", "bob", "-", '\'').empty());
    CHECK(win("4624", "bob", "203.0.113.9", '\'').empty());
}

static void test_tracker() {
    BruteForceTracker t;
    CHECK(t.ingest(batch({ssh("a", "203.0.113.9", 1), ssh("a", "203.0.113.9", 2),
                          ssh("a", "203.0.113.9", 3), ssh("a", "203.0.113.9", 4)}), 1000).empty());
    CHECK(t.ingest(batch({ssh("a", "203.0.113.9", 4)}), 1000).empty());         // same line from a second file
    CHECK(t.ingest(batch({ssh("a", "203.0.113.8", 5)}), 1000).empty());         // other address
    CHECK(t.ingest(batch({ssh("a", "203.0.113.9", 5)}, 7002), 1000).empty());   // other device
    CHECK(t.ingest(batch({ssh("a", "203.0.113.9", 5)}), 1000 + BruteForceTracker::kWindowMs).empty());  // too late

    BruteForceTracker u;
    std::vector<LogRecord> two;
    for (int i = 0; i < 5; ++i) {
        two.push_back(ssh("a", "203.0.113.1", i));
        two.push_back(ssh("a", "203.0.113.2", i));
        two.push_back(ssh("a", "192.168.1.1", i));
    }
    const auto hits = u.ingest(batch(two), 1000);
    CHECK(hits.size() == 3);

    Lab lab;
    for (const auto& ip : hits) {
        Incident i;
        i.device_id = 7001; i.machine_ip = "192.168.1.50"; i.source = "auth_log";
        i.category = "bruteforce"; i.severity = "high"; i.ioc_value = ip;
        lab.e.report_incident(i);
        lab.e.report_incident(i);
    }
    lab.finish();
    CHECK(lab.e.get_blocklist().size() == 2);           // both attackers, not the allowlisted one
    CHECK(lab.e.is_ip_blocked("203.0.113.1") && lab.e.is_ip_blocked("203.0.113.2"));
    size_t blocks = 0;
    for (const auto& a : lab.e.get_recent_actions(100)) blocks += a.action_type == ActionType::ACT_BLOCK_IP;
    CHECK(blocks == 3);                                 // the repeats were in cooldown
}

int main() {
    std::printf("test_ir_playbooks\n");
    test_classifier_reaches_playbooks();
    test_regular_agent_is_left_alone();
    test_source_address();
    test_tracker();
    TEST_MAIN_RETURN();
}
