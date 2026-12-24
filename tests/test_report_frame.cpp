// The agent's send-or-skip check for scanner reports (client/src/
// report_frame.h). The server closes the session on a protocol-v2 payload
// above seahorse::wire::kMaxPayloadBytes, so a report bigger than that must
// be skipped with an error rather than sent. Reports the agent produces at
// its own documented limits can be that big: a FIM snapshot at the default
// fim_max_files, or a process list at max_processes with long command lines.
#include "test_util.h"
#include "report_frame.h"
#include "fim_common.h"
#include "process_monitor.h"

#include <cstdio>
#include <string>

static const char* kFimRemedy = "Lower fim_max_files or narrow fim_watch_paths in client.conf.";

static FimReport snapshot(int files) {
    FimReport r;
    r.device_id = 7001;
    r.timestamp_ms = 1764000000000LL;
    for (int i = 0; i < files; ++i) {
        char path[64];
        std::snprintf(path, sizeof(path), "/etc/app/conf.d/site-%05d/settings.conf", i);
        r.entries.push_back({path, std::string(64, 'a'), 4096, 1764000000});
    }
    return r;
}

int main() {
    std::printf("test_report_frame\n");
    const size_t cap = seahorse::wire::kMaxPayloadBytes;

    // The boundary is the server's frame limit.
    CHECK(report_frame_error("FIM report", 0, kFimRemedy).empty());
    CHECK(report_frame_error("FIM report", cap, kFimRemedy).empty());
    {
        const std::string e = report_frame_error("FIM report (9 files)", cap + 1, kFimRemedy);
        CHECK(!e.empty());
        CHECK(e.rfind("FIM report (9 files) not sent: ", 0) == 0);
        CHECK(e.find(std::to_string(cap + 1)) != std::string::npos);
        CHECK(e.find("fim_max_files") != std::string::npos);
    }

    // A FIM snapshot at the default fim_max_files (50000) is about 6 MB with
    // 40-byte paths: skipped, with the setting to lower named.
    {
        const FimReport big = snapshot(50000);
        const std::string payload = big.serialize();
        std::printf("  FIM snapshot of 50000 files: %zu bytes (limit %zu)\n", payload.size(), cap);
        const std::string e = report_frame_error(
            "FIM report (" + std::to_string(big.entries.size()) + " files)", payload.size(), kFimRemedy);
        CHECK(payload.size() > cap);
        CHECK(e.find("FIM report (50000 files) not sent") != std::string::npos);
        CHECK(e.find("fim_max_files") != std::string::npos);
    }
    // A snapshot that fits is sent, and the server's parser takes all of it.
    {
        const FimReport small = snapshot(5000);
        const std::string payload = small.serialize();
        CHECK(report_frame_error("FIM report", payload.size(), kFimRemedy).empty());
        FimReport out;
        CHECK(FimReport::deserialize(payload, out));
        CHECK(out.entries.size() == 5000);
    }

    // max_processes processes with 300-byte command lines do not fit; the
    // same list without command lines does.
    {
        ProcessReport r;
        r.device_id = 7001;
        for (uint32_t i = 0; i < ProcessMonitorConfig{}.max_processes; ++i) {
            ProcessEntry p;
            p.pid = 1000 + i;
            p.ppid = 1;
            p.name = "java";
            p.path = "/usr/lib/jvm/bin/java";
            p.user = "svc";
            p.cmdline = std::string(300, 'x');
            r.processes.push_back(p);
        }
        const size_t with_cmdline = serialize_process_report(r).size();
        for (auto& p : r.processes) p.cmdline.clear();
        const size_t without_cmdline = serialize_process_report(r).size();
        std::printf("  %zu processes: %zu bytes with command lines, %zu without\n",
                    r.processes.size(), with_cmdline, without_cmdline);
        CHECK(!report_frame_error("Process report", with_cmdline,
                                  "Set process_track_cmdline = false.").empty());
        CHECK(report_frame_error("Process report", without_cmdline,
                                 "Set process_track_cmdline = false.").empty());
    }

    // So the agent sends such a report without them, changes included, and
    // leaves one that fits alone.
    {
        ProcessReport r;
        r.device_id = 7001;
        for (uint32_t i = 0; i < ProcessMonitorConfig{}.max_processes; ++i) {
            ProcessEntry p;
            p.pid = 1000 + i;
            p.name = i == 17 ? "xmrig" : "java";
            p.cmdline = std::string(300, 'x');
            r.processes.push_back(p);
        }
        r.changes = ProcessScanner().diff(r.processes);
        const size_t full = serialize_process_report(r).size();
        CHECK(full > cap);
        size_t dropped = 0;
        const std::string sent = serialize_process_report_to_fit(r, dropped);
        CHECK(dropped == full);
        CHECK(sent.size() <= cap);
        const ProcessReport out = deserialize_process_report(sent);
        CHECK(out.processes.size() == r.processes.size());
        CHECK(out.changes.size() == r.processes.size() + 1);
        CHECK(!out.changes.empty() && out.changes.back().type == ProcessChangeType::PROC_SUSPICIOUS);

        r.processes.resize(10);
        r.changes.clear();
        for (auto& p : r.processes) p.cmdline = "java -jar app.jar";
        const std::string small = serialize_process_report_to_fit(r, dropped);
        CHECK(dropped == 0);
        CHECK(small == serialize_process_report(r));
        CHECK(small.find("java -jar app.jar") != std::string::npos);
    }

    TEST_MAIN_RETURN();
}
