// Phase 36: guardrails in front of automatic response actions. The clock is
// injected, and stop() drains the queue, so no sleeping.
#include <atomic>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>
#include "test_util.h"
#include "incident_response.h"

using seahorse::IpAddr;
using seahorse::IpRange;
using seahorse::IrGuardrailConfig;
using seahorse::IrGuardrails;

static std::string canon(const std::string& s) {
    IpAddr a;
    return seahorse::parse_ip(s, a) ? a.str() : "invalid";
}

static bool in_range(const std::string& range, const std::string& ip) {
    IpRange r; IpAddr a;
    return seahorse::parse_ip_range(range, r) && seahorse::parse_ip(ip, a) && r.contains(a);
}

static IrGuardrailConfig live_cfg() {
    IrGuardrailConfig c;
    c.dry_run = false;
    c.allowlist = "192.168.1.1, 10.0.0.0/8, 2001:db8::/32";
    return c;
}

static Incident ioc(const std::string& target, int32_t dev = 7001) {
    Incident i;
    i.device_id = dev; i.machine_ip = "192.168.1.50";
    i.source = "threat_intel"; i.category = "ioc_match"; i.severity = "critical";
    i.description = "test"; i.ioc_value = target;
    return i;
}

// One engine with only the rule under test, run to completion by finish().
struct Lab {
    std::atomic<int64_t> now{1000000};
    std::vector<std::pair<int, std::string>> logs;
    IncidentResponseEngine e;

    explicit Lab(const IrGuardrailConfig& c)
        : e([this](int l, const std::string& m) { logs.emplace_back(l, m); }) {
        e.set_clock([this] { return now.load(); });
        e.set_guardrails(c);
    }
    void run(const std::vector<Incident>& in) {
        for (const auto& i : in) e.report_incident(i);
        e.start();
        e.stop();
    }
    size_t outcomes(ActionType t, const std::string& o) const {
        size_t n = 0;
        for (const auto& a : e.get_recent_actions(10000))
            if (a.action_type == t && a.outcome == o) ++n;
        return n;
    }
};

int main() {
    std::printf("test_ir_guardrails\n");

    // ---- address parsing ----------------------------------------------------
    CHECK(canon("203.0.113.5") == "203.0.113.5");
    CHECK(canon("::ffff:203.0.113.5") == "203.0.113.5");
    CHECK(canon("2001:DB8:0:0::1") == "2001:db8::1");
    for (const char* bad : {"", "1.2.3", "1.2.3.4.5", "256.1.1.1", "1.2.3.4:80", "1.2.3.4/24",
                            "evil.example", "fe80::1%eth0", "1.2.3.4 ; drop", "::g"})
        CHECK(canon(bad) == "invalid");
    CHECK(in_range("10.0.0.0/8", "10.255.0.1"));
    CHECK(!in_range("10.0.0.0/8", "11.0.0.1"));
    CHECK(in_range("192.168.1.128/25", "192.168.1.200"));
    CHECK(!in_range("192.168.1.128/25", "192.168.1.127"));
    CHECK(in_range("0.0.0.0/0", "8.8.8.8"));
    CHECK(!in_range("0.0.0.0/0", "2001:db8::1"));
    CHECK(in_range("fe80::/10", "febf::1"));
    CHECK(!in_range("fe80::/10", "fec0::1"));
    for (const char* bad : {"10.0.0.0/", "10.0.0.0/33", "10.0.0.0/-1", "::/129", "10.0.0.0/8/8", "/8"}) {
        IpRange r;
        CHECK(!seahorse::parse_ip_range(bad, r));
    }

    // ---- block targets --------------------------------------------------------
    {
        IrGuardrails g(live_cfg());
        CHECK(!g.dry_run());
        CHECK(g.check_block("203.0.113.5", "192.168.1.50").allowed);
        CHECK(!g.check_block("", "192.168.1.50").allowed);
        CHECK(!g.check_block("evil.example", "192.168.1.50").allowed);
        CHECK(!g.check_block("203.0.113.0/24", "192.168.1.50").allowed);
        CHECK(!g.check_block("192.168.1.50", "192.168.1.50").allowed);
        CHECK(!g.check_block("::ffff:192.168.1.50", "192.168.1.50").allowed);
        CHECK(!g.check_block("192.168.1.1", "").allowed);
        CHECK(!g.check_block("::ffff:10.1.2.3", "").allowed);
        CHECK(!g.check_block("2001:db8::9", "").allowed);
        for (const char* p : {"0.0.0.0", "127.0.0.1", "169.254.1.1", "224.0.0.251",
                              "255.255.255.255", "::", "::1", "fe80::1", "ff02::1"})
            CHECK(!g.check_block(p, "").allowed);
    }

    // ---- config that cannot be trusted stays in dry run ---------------------------
    {
        IrGuardrailConfig c;
        CHECK(IrGuardrails(c).dry_run());
        c.dry_run = false;
        CHECK(IrGuardrails(c).dry_run());            // no allowlist
        c.allowlist = "192.168.1.1, 192.168.1.300";
        CHECK(IrGuardrails(c).dry_run());            // typo
        CHECK(IrGuardrails(c).problems().size() == 1);
        c.allowlist = "192.168.1.1";
        CHECK(!IrGuardrails(c).dry_run());
        c.protected_devices = "7001, seven";
        CHECK(IrGuardrails(c).dry_run());
    }

    // ---- sliding window -------------------------------------------------------
    {
        IrGuardrailConfig c = live_cfg();
        c.max_actions = 2; c.window_s = 10;
        IrGuardrails g(c);
        CHECK(g.take_slot(0));
        CHECK(g.take_slot(5000));
        CHECK(!g.take_slot(9999));
        CHECK(g.take_slot(10000));                   // first one aged out
        CHECK(!g.take_slot(10001));
        CHECK(!g.take_slot(1000));                   // clock set back: still full
        CHECK(g.take_slot(11000));                   // and it drains from there
        c.max_actions = 0;
        CHECK(!IrGuardrails(c).take_slot(0));
    }

    // ---- lifetimes --------------------------------------------------------------
    {
        IrGuardrails g(live_cfg());
        CHECK(g.block_lifetime_ms(3600) == 3600 * 1000LL);
        CHECK(g.block_lifetime_ms(0) == 86400 * 1000LL);
        CHECK(g.block_lifetime_ms(1000000) == 86400 * 1000LL);
    }

    // ---- engine: dry run changes nothing but is audited ---------------------------
    {
        IrGuardrailConfig c = live_cfg();
        c.dry_run = true;
        Lab lab(c);
        lab.run({ioc("203.0.113.5")});
        CHECK(lab.e.get_blocklist().empty());
        CHECK(lab.e.get_quarantined().empty());
        CHECK(lab.outcomes(ActionType::ACT_BLOCK_IP, "dry_run") == 2);  // two playbooks match
        CHECK(lab.outcomes(ActionType::ACT_QUARANTINE, "dry_run") == 1);
        CHECK(lab.outcomes(ActionType::ACT_LOG, "done") == 3);
        CHECK(lab.e.guardrail_status().slots_used == 2);  // one address + one device
    }

    // ---- engine: live ---------------------------------------------------------------
    {
        Lab lab(live_cfg());
        lab.run({ioc("::ffff:203.0.113.5")});
        CHECK(lab.e.is_ip_blocked("203.0.113.5"));
        CHECK(lab.e.is_device_quarantined(7001));
        CHECK(lab.e.blocked_count() == 1);
        // critical_response asks for 1 h, ioc_critical_block for 24 h.
        CHECK(lab.e.get_blocklist()[0].expires_at_ms == 1000000 + 86400 * 1000LL);
        // A later 1 h request must not shorten it (cooldown is over by then).
        lab.now += 601 * 1000;
        Incident again = ioc("203.0.113.5");
        again.source = "traffic_classifier";
        lab.run({again});
        CHECK(lab.e.get_blocklist()[0].expires_at_ms == 1000000 + 86400 * 1000LL);
        lab.now = 1000000 + 86400 * 1000LL;
        CHECK(!lab.e.is_ip_blocked("203.0.113.5"));
        CHECK(lab.e.blocked_count() == 0);
    }

    // ---- engine: the reporting device is never the target ---------------------------
    {
        Lab lab(live_cfg());
        Incident i = ioc("");
        Incident own = ioc("192.168.1.50", 7002);
        lab.run({i, own});
        CHECK(lab.e.get_blocklist().empty());
        CHECK(lab.outcomes(ActionType::ACT_BLOCK_IP, "refused") == 4);
    }

    // ---- engine: a storm hits the cap, and is announced once ------------------------
    {
        IrGuardrailConfig c = live_cfg();
        c.max_actions = 5;
        Lab lab(c);
        std::vector<Incident> storm;
        for (int n = 1; n <= 40; ++n) storm.push_back(ioc("203.0.113." + std::to_string(n), n));
        lab.run(storm);
        CHECK(lab.e.blocked_count() + lab.e.quarantined_count() == 5);
        size_t announced = 0;
        for (const auto& l : lab.logs)
            if (l.second.find("BLAST-RADIUS") != std::string::npos) { ++announced; CHECK(l.first == 2); }
        CHECK(announced == 1);
    }

    // ---- engine: protected device ---------------------------------------------------
    {
        IrGuardrailConfig c = live_cfg();
        c.protected_devices = "7001";
        Lab lab(c);
        lab.run({ioc("203.0.113.5"), ioc("203.0.113.6", 7002)});
        CHECK(!lab.e.is_device_quarantined(7001));
        CHECK(lab.e.is_device_quarantined(7002));
    }

    // ---- release ----------------------------------------------------------------------
    {
        Lab lab(live_cfg());
        lab.run({ioc("203.0.113.5")});
        CHECK(!lab.e.release_ip("203.0.113.6", "alice"));
        CHECK(!lab.e.release_ip("nonsense", "alice"));
        CHECK(lab.e.release_ip("::ffff:203.0.113.5", "alice"));
        CHECK(!lab.e.is_ip_blocked("203.0.113.5"));
        CHECK(lab.e.release_device(7001, "alice"));
        CHECK(!lab.e.release_device(7001, "alice"));
        CHECK(lab.e.get_recent_actions().back().detail.find("alice") != std::string::npos);
    }

    // ---- kill switch --------------------------------------------------------------------
    {
        const std::string path = "test_ir_kill_switch.tmp";
        std::error_code ec;
        std::filesystem::remove(path, ec);
        IrGuardrailConfig c = live_cfg();
        c.kill_switch_file = path;
        {
            Lab lab(c);
            lab.run({ioc("203.0.113.5")});
            CHECK(lab.e.blocked_count() == 1);
            CHECK(lab.e.engage_kill_switch("alice"));
            CHECK(std::filesystem::exists(path));
            CHECK(lab.e.blocked_count() == 0);
            CHECK(lab.e.quarantined_count() == 0);
            lab.run({ioc("203.0.113.9", 7003)});
            CHECK(lab.e.blocked_count() == 0);
            CHECK(lab.outcomes(ActionType::ACT_BLOCK_IP, "refused") == 2);
        }
        {
            Lab lab(c);   // a restarted server
            lab.run({ioc("203.0.113.5")});
            CHECK(lab.e.kill_switch_engaged());
            CHECK(lab.e.blocked_count() == 0);
            CHECK(lab.e.release_kill_switch("bob"));
            CHECK(!std::filesystem::exists(path));
            lab.run({ioc("203.0.113.8", 7004)});
            CHECK(lab.e.is_ip_blocked("203.0.113.8"));
            { std::ofstream f(path); f << "x"; }     // thrown from a shell
            lab.run({ioc("203.0.113.7", 7005)});
            CHECK(lab.e.blocked_count() == 0);
        }
        std::filesystem::remove(path, ec);

        // A missing parent directory is created, and no probe is left behind.
        const std::string dir = "test_ir_kill_dir.tmp";
        std::filesystem::remove_all(dir, ec);
        c.kill_switch_file = dir + "/ir_kill_switch";
        {
            Lab lab(c);
            CHECK(!lab.e.guardrail_status().dry_run);
            CHECK(std::filesystem::is_empty(dir));
            CHECK(lab.e.engage_kill_switch("alice"));
        }
        std::filesystem::remove_all(dir, ec);

        // In-memory only: engaged, but does not claim to survive a restart.
        c.kill_switch_file.clear();
        {
            Lab lab(c);
            CHECK(!lab.e.engage_kill_switch("alice"));
            CHECK(lab.e.kill_switch_engaged());
        }

        // The file cannot be written (its parent is a file): forced to dry run
        // at startup. Engaging still holds, and says it will not persist.
        { std::ofstream f(dir); f << "x"; }
        c.kill_switch_file = dir + "/ir_kill_switch";
        Lab lab(c);
        CHECK(lab.e.guardrail_status().dry_run);
        CHECK(lab.e.guardrail_status().problems.size() == 1);
        CHECK(!lab.e.engage_kill_switch("alice"));
        lab.run({ioc("203.0.113.5")});
        CHECK(lab.e.kill_switch_engaged());
        CHECK(lab.e.blocked_count() == 0);
        std::filesystem::remove(dir, ec);
    }

    // ---- release in dry run ---------------------------------------------------------------
    {
        IrGuardrailConfig c = live_cfg();
        c.dry_run = true;
        Lab lab(c);
        lab.run({ioc("203.0.113.5")});
        CHECK(lab.e.release_ip("203.0.113.5", "alice"));
        CHECK(!lab.e.release_ip("203.0.113.5", "alice"));
        CHECK(lab.e.release_device(7001, "alice"));
        CHECK(!lab.e.release_device(7001, "alice"));
    }

    TEST_MAIN_RETURN();
}
