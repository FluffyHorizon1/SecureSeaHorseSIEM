// FimMonitor severity classification of agent FIM reports.
//
// classify_severity ran std::regex over the whole agent-supplied path, and
// the built-in roaming-profile pattern held a '.*'. libstdc++'s matcher
// recurses once per character that '.*' consumes, so a changed entry with
// about 26 KB after "\users\" overflowed the 8 MiB stack of a pool worker
// and killed the server. Operator patterns from fim_critical_paths and
// fim_high_paths were compiled the same way. Each case sends two reports
// for one device through FimReport::serialize / deserialize and
// FimMonitor::process on a std::thread, as process_fim_report() does on a
// pool worker; the first report only sets the baseline.
#include "test_util.h"
#include "fim_common.h"
#include "fim_monitor.h"

#include <string>
#include <thread>
#include <vector>

static FimEntry entry(const std::string& path, char hash) {
    return {path, std::string(64, hash), 10, 20};
}

static std::vector<FimAlert> changes_on_worker(FimMonitor& mon, int32_t device,
                                               const std::vector<FimEntry>& before,
                                               const std::vector<FimEntry>& after) {
    auto wire = [&](const std::vector<FimEntry>& entries, int64_t ts) {
        FimReport r;
        r.device_id = device;
        r.timestamp_ms = ts;
        r.entries = entries;
        return r.serialize();
    };
    const std::string first = wire(before, 1);
    const std::string second = wire(after, 2);
    std::vector<FimAlert> alerts;
    bool parsed = false, baseline_quiet = false;
    std::thread worker([&] {
        FimReport r1, r2;
        parsed = FimReport::deserialize(first, r1) && FimReport::deserialize(second, r2);
        if (!parsed) return;
        baseline_quiet = mon.process(r1, "192.0.2.1").empty();
        alerts = mon.process(r2, "192.0.2.1");
    });
    worker.join();
    CHECK(parsed && baseline_quiet);
    return alerts;
}

// Severity of the alert for a file that appears in the second report.
static std::string severity_of_new(FimMonitor& mon, int32_t device, const std::string& path) {
    auto alerts = changes_on_worker(mon, device, {entry("/etc/hostname", 'a')},
                                    {entry("/etc/hostname", 'a'), entry(path, 'b')});
    if (alerts.size() != 1 || alerts[0].path != path ||
        alerts[0].change_type != FimChangeType::FIM_ADDED)
        return "no alert";
    return alerts[0].severity;
}

int main() {
    std::printf("test_fim_severity\n");
    const std::string run(40 * 1024, 'a');
    int32_t dev = 7000;
    FimMonitor mon;

    // ---- Built-in table, short paths ---------------------------------------
    CHECK(severity_of_new(mon, ++dev, "/etc/shadow") == "critical");
    CHECK(severity_of_new(mon, ++dev, "/etc/pam.d/sshd") == "critical");
    CHECK(severity_of_new(mon, ++dev, "/etc/pamxd/sshd") == "medium");   // '.' is a dot
    CHECK(severity_of_new(mon, ++dev, "/etc/nginx/nginx.conf") == "high");
    CHECK(severity_of_new(mon, ++dev, "/home/bob/notes.txt") == "medium");
    CHECK(severity_of_new(mon, ++dev, "C:\\Windows\\System32\\config\\SAM") == "critical");
    CHECK(severity_of_new(mon, ++dev, "C:\\Users\\bob\\AppData\\Roaming\\x.exe") == "high");
    CHECK(severity_of_new(mon, ++dev, "C:\\Users\\bob\\AppData\\Local\\x.exe") == "medium");
    CHECK(severity_of_new(mon, ++dev, "C:\\Users\\AppData\\Roaming\\x.exe") == "medium");

    // ---- Long paths are classified, not dropped ----------------------------
    CHECK(severity_of_new(mon, ++dev, "\\users\\" + run) == "medium");
    CHECK(severity_of_new(mon, ++dev, "C:\\Users\\" + run + "\\AppData\\Roaming\\evil.exe") == "high");
    CHECK(severity_of_new(mon, ++dev, "/etc/sudoers.d/" + run) == "critical");
    {
        const std::string p = "C:\\Users\\" + run + "\\AppData\\Roaming\\run.lnk";
        auto alerts = changes_on_worker(mon, ++dev, {entry(p, 'a')}, {entry(p, 'b')});
        CHECK(alerts.size() == 1 && alerts[0].change_type == FimChangeType::FIM_MODIFIED);
        CHECK(alerts.size() == 1 && alerts[0].severity == "high");
        CHECK(alerts.size() == 1 && alerts[0].path == p);
    }
    {
        const std::string p = "\\users\\" + run;
        auto alerts = changes_on_worker(mon, ++dev, {entry(p, 'a')}, {});
        CHECK(alerts.size() == 1 && alerts[0].change_type == FimChangeType::FIM_DELETED);
        CHECK(alerts.size() == 1 && alerts[0].severity == "medium");
    }
    {
        // A path that fills most of a 1 MiB frame.
        const std::string p = "C:\\Users\\" + std::string(1000 * 1024, 'a') +
                              "\\AppData\\Roaming\\x.exe";
        CHECK(severity_of_new(mon, ++dev, p) == "high");
    }

    // ---- Operator patterns are path fragments, not regular expressions -----
    FimMonitorConfig cfg;
    cfg.critical_paths = {"/srv/Payroll/"};
    cfg.high_paths = {"/srv/.*/keys/"};
    cfg.default_severity = "low";
    FimMonitor op(cfg);
    CHECK(severity_of_new(op, ++dev, "/srv/payroll/" + run) == "critical");
    CHECK(severity_of_new(op, ++dev, "/SRV/PAYROLL/q4.xlsx") == "critical");
    CHECK(severity_of_new(op, ++dev, "/srv/.*/keys/id_rsa") == "high");
    CHECK(severity_of_new(op, ++dev, "/srv/" + run + "/keys/id_rsa") == "low");
    CHECK(severity_of_new(op, ++dev, "/srv/data/keys/id_rsa") == "low");
    CHECK(severity_of_new(op, ++dev, "/etc/shadow") == "critical");     // built-ins stay

    TEST_MAIN_RETURN();
}
