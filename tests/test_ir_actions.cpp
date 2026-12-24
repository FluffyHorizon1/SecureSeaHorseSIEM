// Which address or device an incident-response action acts on, and what happens
// without one (address parsing and the guardrails: test_ir_guardrails.cpp).
//   * block_ip acts on the remote address of the detection only.
//   * rate_limit acts on that, or on the reporting device when there is none, and
//     needs one usable address as well.
//   * quarantine needs a device id.
//   * A refused action is logged, recorded with success = false, and leaves
//     the blocklist and the quarantine set unchanged.
//   * webhook and script are not implemented and never count as done.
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

// The default is a dry run, in which nothing is applied.
static seahorse::IrGuardrailConfig live_guardrails() {
    seahorse::IrGuardrailConfig live;
    live.dry_run = false;
    live.allowlist = "192.0.2.1";
    live.max_actions = 1000;
    return live;
}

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
    ir.set_guardrails(live_guardrails());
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

static bool done(const IrRun& r, int32_t dev, ActionType t, const std::string& target) {
    const ActionResult* a = action(r, dev, t);
    return a && a->success && a->outcome == "done" && a->target == target;
}

static bool refused(const IrRun& r, int32_t dev, ActionType t, const std::string& why) {
    const ActionResult* a = action(r, dev, t);
    return a && !a->success && a->outcome == "refused"
        && a->detail == "Refused " + action_type_str(t) + ": " + why;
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
    const auto block = ActionType::ACT_BLOCK_IP;
    const auto limit = ActionType::ACT_RATE_LIMIT;
    const auto quarantine = ActionType::ACT_QUARANTINE;

    const IrRun r = run({
        unit_incident(1, "203.0.113.7", "198.51.100.66"),   // detection with a remote address
        unit_incident(2, "2001:DB8::7"),                    // only the device's own
        unit_incident(3, ""),
        unit_incident(4, "unknown"),
        unit_incident(5, "127.0.0.1"),
        unit_incident(6, "10.0.0.8", "evil.example.com"),
        unit_incident(7, "192.0.2.1"),                      // on ir_allowlist
        unit_incident(8, "", "203.0.113.0/24"),
        unit_incident(0, "203.0.113.10"),
    });

    CHECK(done(r, 1, block, "198.51.100.66"));
    CHECK(done(r, 1, limit, "198.51.100.66"));
    CHECK(done(r, 1, quarantine, "1"));
    CHECK(logged(r, "rate_limit | rule=unit_contain | dev=1 | Rate limit applied: 198.51.100.66"));

    // The reporting device is not blocked, but it can be slowed down.
    CHECK(refused(r, 2, block, "no remote address in the incident"));
    CHECK(done(r, 2, limit, "2001:db8::7"));
    CHECK(done(r, 2, quarantine, "2"));

    CHECK(refused(r, 3, block, "no remote address in the incident"));
    CHECK(refused(r, 3, limit, "no remote address in the incident"));
    CHECK(done(r, 3, quarantine, "3"));
    CHECK(logged(r, "rate_limit | rule=unit_contain | dev=3 | Refused rate_limit: "
                    "no remote address in the incident"));
    CHECK(refused(r, 4, limit, "target is not a single IP address"));
    CHECK(refused(r, 5, limit, "target is in a protected system range"));
    CHECK(refused(r, 6, block, "target is not a single IP address"));
    CHECK(refused(r, 6, limit, "target is not a single IP address"));
    CHECK(refused(r, 7, limit, "target is on ir_allowlist"));
    CHECK(refused(r, 8, limit, "target is not a single IP address"));

    CHECK(done(r, 0, limit, "203.0.113.10"));
    CHECK(refused(r, 0, quarantine, "no device in the incident"));
    CHECK(r.quarantined.count(0) == 0);

    CHECK(r.blocks.size() == 1);
    CHECK(blocked(r, "198.51.100.66"));

    // ---- Webhook and script do nothing, and say so ---------------------------
    {
        const std::string secret = "https://hooks.example/T000/SECRET";
        std::mutex mu;
        std::vector<std::string> log;
        IncidentResponseEngine ir([&](int, const std::string& m) {
            std::lock_guard<std::mutex> lock(mu);
            log.push_back(m);
        });
        ir.set_guardrails(live_guardrails());
        ir.set_webhook_url(secret);
        ir.set_script_dir("scripts");
        PlaybookRule pb;
        pb.name = "unit_notify";
        pb.match_source = "unit";
        pb.actions.push_back({ActionType::ACT_WEBHOOK, "", "", 0});
        pb.actions.push_back({ActionType::ACT_SCRIPT, "contain.sh", "", 0});
        ir.add_rule(pb);
        ir.start();
        ir.report_incident(unit_incident(1, "203.0.113.7"));
        ir.stop();
        const auto recorded = ir.get_recent_actions(10);
        CHECK(recorded.size() == 2);
        for (const auto& a : recorded) {
            CHECK(!a.success);
            CHECK(a.detail.find("not implemented") != std::string::npos);
            CHECK(a.target.find("SECRET") == std::string::npos);
            CHECK(a.detail.find("SECRET") == std::string::npos);
        }
        CHECK(log.size() == 2);
        for (const auto& l : log) {
            CHECK(l.find("not implemented") != std::string::npos);
            CHECK(l.find("SECRET") == std::string::npos);
        }
    }

    TEST_MAIN_RETURN();
}
