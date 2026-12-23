// What the traffic classifier must not report: traffic after a gap or a reboot,
// and ordinary words in a log. And that it still reports the real thing. Every
// case runs the shipped defaults through TrafficClassifier::classify, the same
// entry point process_report uses, with counter series and log lines shaped
// like what a real agent sends. C2 has its own test: test_traffic_classifier.cpp.
#include "test_util.h"
#include "traffic_classifier.h"

#include <cstdint>
#include <string>
#include <vector>

static int count_category(const std::vector<ThreatDetection>& v, const std::string& cat) {
    int n = 0;
    for (const auto& t : v) if (t.category == cat) ++n;
    return n;
}

static bool has_sub(const std::vector<ThreatDetection>& v, const std::string& sub) {
    for (const auto& t : v) if (t.sub_type == sub) return true;
    return false;
}

// A host with steady traffic, about 100 kB/s in and 50 kB/s out, reporting
// on the agent's 2 s cadence. Counters are cumulative, as the agent sends
// them. Each report's traffic alternates 5 % above and below that rate; a
// fixed pattern rather than a random one, so every standard library sees
// the same series.
struct SteadyHost {
    int64_t  ts  = 1800000000000LL;
    uint64_t in  = 5000000000ULL;                          // bytes since boot
    uint64_t out = 2000000000ULL;
    int      n   = 0;
    static constexpr uint64_t kInPerCycle  = 200000;
    static constexpr uint64_t kOutPerCycle = 100000;

    // One report, `cycles` report intervals after the previous one, at the
    // unchanged rate.
    std::vector<ThreatDetection> report(TrafficClassifier& cls, uint64_t cycles = 1) {
        const bool up = (n++ % 2) == 0;
        ts  += static_cast<int64_t>(cycles) * 2000;
        in  += cycles * kInPerCycle  - 10000 + (up ? 20000 : 0);
        out += cycles * kOutPerCycle - 5000 + (up ? 0 : 10000);
        return cls.classify(1, ts, "10.0.0.5", in, out, 5.0, 30.0, "", {});
    }
};

static bool volume_or_ratio_alarm(const std::vector<ThreatDetection>& v) {
    return has_sub(v, "ddos_volumetric") || has_sub(v, "exfil_volume_anomaly")
        || has_sub(v, "exfil_large_transfer");
}

static void print_detections(const char* what, const std::vector<ThreatDetection>& v) {
    for (const auto& t : v)
        std::printf("    %s: %s/%s %s | %s\n", what, t.category.c_str(), t.sub_type.c_str(),
                    t.severity.c_str(), t.evidence.c_str());
}

// Four minutes of normal reports; nothing may fire while the rate is steady.
static bool warm_up(TrafficClassifier& cls, SteadyHost& h) {
    bool alarm = false;
    for (int i = 0; i < 120; ++i) alarm = volume_or_ratio_alarm(h.report(cls)) || alarm;
    return alarm;
}

// After a reporting gap (reconnect with backoff, an outage between agent and
// server) the first report carries the whole gap's traffic. At an unchanged
// rate that is not a spike.
static void reporting_gap_is_not_a_spike(uint64_t gap_cycles) {
    ClassifierConfig cc;
    BaselineTracker::Config bc;
    TrafficClassifier cls(cc, bc);
    SteadyHost h;
    CHECK(!warm_up(cls, h));
    auto t = h.report(cls, gap_cycles);
    std::printf("    gap of %d s at an unchanged rate: %zu detection(s)\n",
                static_cast<int>(gap_cycles * 2), t.size());
    print_detections("after gap", t);
    CHECK(!volume_or_ratio_alarm(t));
    // Reporting resumes on the usual cadence and is scored again.
    bool alarm = false;
    for (int i = 0; i < 30; ++i) alarm = volume_or_ratio_alarm(h.report(cls)) || alarm;
    CHECK(!alarm);
}

// A flapping link: a long outage, then a short one. The long one must not
// stretch the device's usual interval so far that the short one is scored.
static void second_gap_after_a_long_one_is_not_a_spike() {
    ClassifierConfig cc;
    BaselineTracker::Config bc;
    TrafficClassifier cls(cc, bc);
    SteadyHost h;
    CHECK(!warm_up(cls, h));
    bool alarm = volume_or_ratio_alarm(h.report(cls, 150));   // 300 s
    alarm = volume_or_ratio_alarm(h.report(cls)) || alarm;
    auto t = h.report(cls, 5);                                 // 10 s
    print_detections("after second gap", t);
    CHECK(!alarm);
    CHECK(!volume_or_ratio_alarm(t));
}

// The host reboots (or an interface goes away) and the cumulative counters
// restart from a small value. Nothing was sent, so nothing may be reported.
static void counter_restart_is_not_exfiltration() {
    ClassifierConfig cc;
    BaselineTracker::Config bc;
    TrafficClassifier cls(cc, bc);
    SteadyHost h;
    CHECK(!warm_up(cls, h));
    h.ts += 2000;
    h.in = 40000;
    h.out = 20000;
    auto t = cls.classify(1, h.ts, "10.0.0.5", h.in, h.out, 5.0, 30.0, "", {});
    print_detections("after counter restart", t);
    CHECK(count_category(t, "exfiltration") == 0);
    CHECK(count_category(t, "ddos") == 0);
    // The next report is measured from the restarted counters.
    bool alarm = false;
    for (int i = 0; i < 30; ++i) alarm = volume_or_ratio_alarm(h.report(cls)) || alarm;
    CHECK(!alarm);
}

// Skipping non-comparable reports must not blind the detector: a real inbound
// spike on the usual cadence, including the first report after a gap has been
// absorbed, is still reported.
static void spike_on_usual_cadence_is_still_reported() {
    ClassifierConfig cc;
    BaselineTracker::Config bc;
    TrafficClassifier cls(cc, bc);
    SteadyHost h;
    CHECK(!warm_up(cls, h));
    (void)h.report(cls, 150);          // a 300 s gap, not scored
    h.ts += 2000;
    h.in += 60000000;                  // 60 MB in 2 s, below the 100 MB cap
    h.out += SteadyHost::kOutPerCycle;
    auto t = cls.classify(1, h.ts, "10.0.0.5", h.in, h.out, 5.0, 30.0, "", {});
    CHECK(has_sub(t, "ddos_volumetric"));
}

// One log chunk through a fresh classifier (no baseline involved).
static std::vector<ThreatDetection> classify_log(const std::string& log) {
    ClassifierConfig cc;
    BaselineTracker::Config bc;
    TrafficClassifier cls(cc, bc);
    return cls.classify(1, 1000, "10.0.0.5", 1, 1, 1.0, 1.0, log, {});
}

// Keyword patterns match whole tokens, in the case the kernel and the tools
// write them. Each of these benign lines used to raise a port-scan or SYN
// flood detection: "RST" found inside "first", "burst" and "ServerStarted",
// "nmap" inside "munmap" and "unmap", fprintd's "Fingerprint", the GDM
// "gdm-fingerprint" PAM service, and the tcp_syncookies sysctl.
static void benign_lines_do_not_match_keywords() {
    const char* benign[] = {
        ("app: first boot complete; first user created; worst case burst=8; ClusterState ok; "
         "ServerStarted; understand request; firstboot.service: Succeeded; MasterState=up\n"),
        "systemd[1]: Starting Fingerprint Authentication Daemon...\n",
        "kernel: nvme0n1: munmap/unmap discard\n",
        "nginx[2211]: munmap_chunk(): invalid pointer\n",
        "sysctl[412]: net.ipv4.tcp_syncookies = 1\n",
        "gdm-fingerprint][1863]: gkr-pam: unable to locate daemon control file\n",
    };
    for (const char* line : benign) {
        auto t = classify_log(line);
        const int hits = count_category(t, "portscan") + count_category(t, "ddos");
        if (hits != 0) {
            std::printf("    benign line matched: %s", line);
            print_detections("  ", t);
        }
        CHECK(hits == 0);
    }
}

// The attack lines the keywords are there for still match.
static void attack_lines_still_match_keywords() {
    std::string rst;
    for (int i = 0; i < 8; ++i)
        rst += "kernel: [UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.9 DST=10.0.0.5 LEN=40 PROTO=TCP "
               "SPT=80 DPT=4431 WINDOW=0 RES=0x00 ACK RST URGP=0\n";
    CHECK(has_sub(classify_log(rst), "portscan_stealth"));
    CHECK(has_sub(classify_log("sudo:    alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; "
                               "COMMAND=/usr/bin/nmap -sS -p- 10.0.0.0/24\n"), "portscan_sequential"));
    CHECK(has_sub(classify_log("Starting Nmap 7.94 ( https://nmap.org ) at 2026-12-03 10:00 UTC\n"),
                  "portscan_sequential"));
    CHECK(has_sub(classify_log("suricata[812]: ET SCAN NMAP -sS window 1024 {TCP} "
                               "203.0.113.9:53122 -> 10.0.0.5:22\n"), "portscan_sequential"));
    CHECK(has_sub(classify_log("sudo:    bob : TTY=pts/1 ; PWD=/root ; USER=root ; "
                               "COMMAND=/usr/bin/masscan -p1-65535 10.0.0.0/8 --rate 10000\n"),
                  "portscan_sequential"));
    CHECK(has_sub(classify_log("snort[999]: SCAN nmap fingerprint attempt [Classification: Attempted "
                               "Information Leak] {TCP} 203.0.113.9:4000 -> 10.0.0.5:22\n"),
                  "portscan_service_enum"));
    CHECK(has_sub(classify_log("OS fingerprint not ideal because: Missing a closed TCP port so "
                               "results incomplete\n"), "portscan_service_enum"));
    CHECK(has_sub(classify_log("kernel: TCP: request_sock_TCP: Possible SYN flooding on port 80. "
                               "Sending cookies.  Check SNMP counters.\n"), "ddos_syn_flood"));
}

int main() {
    std::printf("test_classifier_false_alarms\n");
    reporting_gap_is_not_a_spike(5);       // 10 s
    reporting_gap_is_not_a_spike(150);     // 300 s
    second_gap_after_a_long_one_is_not_a_spike();
    counter_restart_is_not_exfiltration();
    spike_on_usual_cadence_is_still_reported();
    benign_lines_do_not_match_keywords();
    attack_lines_still_match_keywords();
    TEST_MAIN_RETURN();
}
