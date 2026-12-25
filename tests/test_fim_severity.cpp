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
//
// Windows agents send paths with '/' separators (see as_sent_by_agent), so
// the built-in Windows patterns, written with '\', never matched them: SAM
// and SYSTEM hive or driver changes came out "medium".
#include "test_util.h"
#include "fim_common.h"
#include "fim_monitor.h"

#include <algorithm>
#include <string>
#include <thread>
#include <vector>

// FimScanner::scan_file (client/src/fim_scanner.h) turns every '\' of the
// absolute path into '/' before the path leaves the endpoint.
static std::string as_sent_by_agent(std::string native) {
    std::replace(native.begin(), native.end(), '\\', '/');
    return native;
}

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

    // ---- Windows paths exactly as the agent sends them ----------------------
    struct { const char* native; const char* severity; } windows[] = {
        {R"(C:\Windows\System32\config\SAM)", "critical"},
        {R"(C:\Windows\System32\config\SYSTEM)", "critical"},
        {R"(C:\Windows\System32\drivers\evil.sys)", "critical"},
        {R"(C:\Windows\System32\drivers\etc\hosts)", "critical"},
        {R"(C:\Windows\System32\cmd.exe)", "critical"},
        {R"(C:\Windows\SysWOW64\wow.dll)", "critical"},
        {R"(C:\Boot\BCD)", "critical"},
        {R"(S:\EFI\Microsoft\Boot\BCD)", "critical"},
        {R"(C:\inetpub\wwwroot\shell.aspx)", "high"},
        {R"(C:\Program Files\App\app.exe)", "high"},
        {R"(C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\x.lnk)", "high"},
        {R"(C:\Users\alice\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\evil.lnk)", "high"},
        // Paths that only look similar keep the default severity.
        {R"(C:\Windows\System32_old\config\SAM)", "medium"},
        {R"(C:\Users\alice\Documents\System32\config.txt)", "medium"},
        {R"(C:\Users\alice\AppData\Local\Temp\x.exe)", "medium"},
        {R"(C:\Users\AppData\Roaming\x.exe)", "medium"},
        {R"(C:\inetpub_old\wwwroot\x.aspx)", "medium"},
        {R"(C:\Program Files Backup\x.exe)", "medium"},
        {R"(D:\Backup\ProgramData.zip)", "medium"},
    };
    for (const auto& w : windows) {
        const std::string sent = as_sent_by_agent(w.native);
        const std::string got = severity_of_new(mon, ++dev, sent);
        std::printf("  %s -> %s\n", sent.c_str(), got.c_str());
        CHECK(got == w.severity);
    }
    CHECK(severity_of_new(mon, ++dev,
          as_sent_by_agent("C:\\Users\\" + run + "\\AppData\\Roaming\\evil.exe")) == "high");
    {
        // A changed SAM hive maps to the critical-path MITRE technique.
        const std::string sam = as_sent_by_agent(R"(C:\Windows\System32\config\SAM)");
        auto alerts = changes_on_worker(mon, ++dev, {entry(sam, 'a')}, {entry(sam, 'b')});
        CHECK(alerts.size() == 1 && alerts[0].severity == "critical");
        CHECK(alerts.size() == 1 && alerts[0].mitre_id == "T1565.001");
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
    {
        // Either separator, in the fragment or in the path.
        FimMonitorConfig wcfg;
        wcfg.critical_paths = {R"(D:\Finance\)"};
        wcfg.high_paths = {"e:/shares/hr/"};
        FimMonitor wop(wcfg);
        CHECK(severity_of_new(wop, ++dev, as_sent_by_agent(R"(D:\Finance\q4.xlsx)")) == "critical");
        CHECK(severity_of_new(wop, ++dev, R"(E:\Shares\HR\x.docx)") == "high");
    }

    // ---- Entries written as regular expressions are recognised -----------
    // (the server warns about them at startup; they match literally now)
    CHECK(fim_fragment_has_regex_syntax("/srv/.*/keys/"));
    CHECK(fim_fragment_has_regex_syntax(R"(/home/admin/\.ssh)"));
    CHECK(fim_fragment_has_regex_syntax(R"(\\windows\\temp\\)"));
    CHECK(fim_fragment_has_regex_syntax("^/srv/"));
    CHECK(fim_fragment_has_regex_syntax("/srv/data$"));
    CHECK(fim_fragment_has_regex_syntax("/opt/(app|svc)/conf"));
    CHECK(fim_fragment_has_regex_syntax("/var/log/[a-z]+/"));
    CHECK(!fim_fragment_has_regex_syntax(""));
    CHECK(!fim_fragment_has_regex_syntax("/opt/myapp/config"));
    CHECK(!fim_fragment_has_regex_syntax("/home/admin/.ssh"));
    CHECK(!fim_fragment_has_regex_syntax(R"(D:\Finance\)"));
    CHECK(!fim_fragment_has_regex_syntax("c:/program files (x86)/vendor/"));
    CHECK(!fim_fragment_has_regex_syntax("/srv/c++/builds/"));

    TEST_MAIN_RETURN();
}
