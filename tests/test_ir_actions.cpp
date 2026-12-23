// Incident-response actions never run on an empty or invalid target.
//   * block_ip and rate_limit need one host IP address (IPv4 or IPv6, not
//     the unspecified address, not loopback); quarantine needs a device id.
//   * A refused action is logged, recorded with success = false, and leaves
//     the blocklist and the quarantine set unchanged.
//   * rate_limit takes the same default target as block_ip.
#include "test_util.h"
#include "incident_response.h"

#include <cstdio>
#include <mutex>
#include <set>
#include <string>
#include <vector>

struct IrRun {
    std::vector<std::string> log;
    std::vector<ActionResult> actions;
    std::vector<BlockEntry> blocks;
    std::set<int32_t> quarantined;
};

// Runs the incidents through an engine with one extra playbook that matches
// source "unit" at any severity. The incidents are "low", below every default
// playbook, so only that playbook acts.
static IrRun run(const std::vector<Incident>& incs) {
    IrRun out;
    std::mutex mu;
    IncidentResponseEngine ir([&](int, const std::string& m) {
        std::lock_guard<std::mutex> lock(mu);
        out.log.push_back(m);
    });
    PlaybookRule pb;
    pb.name = "unit_contain";
    pb.match_source = "unit";
    pb.cooldown_seconds = 0;
    pb.actions.push_back({ActionType::ACT_BLOCK_IP, "", "", 60});
    pb.actions.push_back({ActionType::ACT_RATE_LIMIT, "", "", 60});
    pb.actions.push_back({ActionType::ACT_QUARANTINE, "", "", 0});
    ir.add_rule(pb);
    ir.start();
    for (const auto& i : incs) ir.report_incident(i);
    ir.stop();   // runs every queued action before it returns
    out.actions = ir.get_recent_actions(1000);
    out.blocks = ir.get_blocklist();
    out.quarantined = ir.get_quarantined();
    return out;
}

static Incident unit_incident(int32_t dev, const std::string& ip,
                              const std::string& ioc = "") {
    Incident i;
    i.device_id = dev;
    i.timestamp_ms = 1;
    i.machine_ip = ip;
    i.ioc_value = ioc;
    i.source = "unit";
    i.category = "unit";
    i.severity = "low";
    i.description = "unit";
    return i;
}

static const ActionResult* action(const IrRun& r, int32_t dev, ActionType t) {
    for (const auto& a : r.actions)
        if (a.device_id == dev && a.action_type == t) return &a;
    return nullptr;
}

static bool succeeded(const IrRun& r, int32_t dev, ActionType t) {
    const ActionResult* a = action(r, dev, t);
    return a && a->success;
}

static bool refused(const IrRun& r, int32_t dev, ActionType t, const std::string& why) {
    const ActionResult* a = action(r, dev, t);
    return a && !a->success && a->detail == "Refused: " + why;
}

static bool blocked(const IrRun& r, const std::string& ip) {
    for (const auto& b : r.blocks)
        if (b.ip == ip) return true;
    return false;
}

static bool logged(const IrRun& r, const std::string& want) {
    for (const auto& l : r.log)
        if (l.find(want) != std::string::npos) return true;
    return false;
}

int main() {
    std::printf("test_ir_actions\n");

    // ---- Address check -------------------------------------------------------
    for (const char* ok : {"198.51.100.1", "10.0.0.5", "255.255.255.254",
                           "2001:db8::1", "2001:DB8:0:0:0:0:0:1", "1:2:3:4:5:6:7:8",
                           "1::", "fe80::1", "::ffff:198.51.100.1",
                           "1:2:3:4:5:6:198.51.100.1"}) {
        const std::string why = ir_ip_target_problem(ok);
        if (!why.empty()) std::printf("    %s refused: %s\n", ok, why.c_str());
        CHECK(why.empty());
    }
    for (const char* bad : {"1.2.3", "1.2.3.4.5", "256.0.0.1", "1.2.3.4:80", " 1.2.3.4",
                            "1.2.3.4 ", "1..2.3", "a.b.c.d", "unknown", "evil.example.com",
                            "203.0.113.0/24", "1:2:3:4:5:6:7:8:9", "1::2::3", ":::",
                            "12345::", "fe80::1%eth0", "[::1]", "1:", ":1",
                            "1:2:3:4:5:6:7", "::ffff:1.2.3", "1:2:3:4:5:6:7:1.2.3.4",
                            "0123456789abcdef0123456789abcdef"}) {
        const std::string why = ir_ip_target_problem(bad);
        if (why != "target is not an IP address")
            std::printf("    %s: \"%s\"\n", bad, why.c_str());
        CHECK(why == "target is not an IP address");
    }
    CHECK(ir_ip_target_problem("") == "no IP address for this incident");
    CHECK(ir_ip_target_problem("0.0.0.0") == "0.0.0.0 is the unspecified address");
    CHECK(ir_ip_target_problem("::") == ":: is the unspecified address");
    CHECK(ir_ip_target_problem("127.0.0.1") == "127.0.0.1 is a loopback address");
    CHECK(ir_ip_target_problem("127.8.0.9") == "127.8.0.9 is a loopback address");
    CHECK(ir_ip_target_problem("::1") == "::1 is a loopback address");
    CHECK(ir_ip_target_problem("0:0:0:0:0:0:0:1") == "0:0:0:0:0:0:0:1 is a loopback address");
    CHECK(ir_ip_target_problem("::ffff:127.0.0.1") == "::ffff:127.0.0.1 is a loopback address");

    // ---- Engine: valid targets act, invalid ones are refused -----------------
    const IrRun r = run({
        unit_incident(1, "203.0.113.7"),
        unit_incident(2, "2001:db8::7"),
        unit_incident(3, ""),
        unit_incident(4, "unknown"),
        unit_incident(5, "127.0.0.1"),
        unit_incident(6, "0.0.0.0"),
        unit_incident(7, "10.0.0.8", "evil.example.com"),   // ioc_value wins
        unit_incident(8, "", "203.0.113.0/24"),
        unit_incident(9, "", "198.51.100.66"),
        unit_incident(0, "203.0.113.10"),
    });

    CHECK(succeeded(r, 1, ActionType::ACT_BLOCK_IP));
    CHECK(succeeded(r, 1, ActionType::ACT_RATE_LIMIT));
    CHECK(succeeded(r, 1, ActionType::ACT_QUARANTINE));
    CHECK(blocked(r, "203.0.113.7"));
    CHECK(logged(r, "rate_limit | rule=unit_contain | dev=1 | Rate limit applied: 203.0.113.7"));
    CHECK(succeeded(r, 2, ActionType::ACT_BLOCK_IP));
    CHECK(blocked(r, "2001:db8::7"));
    CHECK(succeeded(r, 9, ActionType::ACT_BLOCK_IP));
    CHECK(blocked(r, "198.51.100.66"));

    CHECK(refused(r, 3, ActionType::ACT_BLOCK_IP, "no IP address for this incident"));
    CHECK(refused(r, 3, ActionType::ACT_RATE_LIMIT, "no IP address for this incident"));
    CHECK(succeeded(r, 3, ActionType::ACT_QUARANTINE));
    CHECK(logged(r, "block_ip | rule=unit_contain | dev=3 | Refused: no IP address for this incident"));
    CHECK(refused(r, 4, ActionType::ACT_BLOCK_IP, "target is not an IP address"));
    CHECK(refused(r, 5, ActionType::ACT_BLOCK_IP, "127.0.0.1 is a loopback address"));
    CHECK(refused(r, 5, ActionType::ACT_RATE_LIMIT, "127.0.0.1 is a loopback address"));
    CHECK(refused(r, 6, ActionType::ACT_BLOCK_IP, "0.0.0.0 is the unspecified address"));
    CHECK(refused(r, 7, ActionType::ACT_BLOCK_IP, "target is not an IP address"));
    CHECK(refused(r, 8, ActionType::ACT_BLOCK_IP, "target is not an IP address"));

    CHECK(succeeded(r, 0, ActionType::ACT_BLOCK_IP));
    CHECK(refused(r, 0, ActionType::ACT_QUARANTINE, "no device id for this incident"));
    CHECK(r.quarantined.count(0) == 0);

    // Only the four valid addresses reach the blocklist.
    CHECK(r.blocks.size() == 4);
    CHECK(blocked(r, "203.0.113.10"));
    for (const auto& b : r.blocks) CHECK(ir_ip_target_problem(b.ip).empty());

    TEST_MAIN_RETURN();
}
