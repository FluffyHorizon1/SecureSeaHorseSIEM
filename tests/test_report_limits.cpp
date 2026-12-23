// Row limits in the line-oriented report parsers. A report row costs the
// server an object of 80-200 bytes, so a parser that made one per line (empty
// lines included) or trusted the row count in the header turned one 1 MiB
// frame into about a million rows. Empty and malformed lines are skipped, and
// a report with more rows than the agent can send is rejected: device_id 0
// for the process / connection / session / software reports (every handler
// skips it) and false from FimReport::deserialize.
//
// Agent limits: ProcessMonitorConfig::max_processes, SoftwareScannerConfig::
// max_entries and SessionScannerConfig::max_auth_events cap those rows on the
// agent, and fim_max_files defaults to 50000. Connections and sessions have
// no cap on the agent; one 1 MiB frame is what bounds them.
#include "test_util.h"
#include "process_monitor.h"
#include "connection_inventory.h"
#include "session_tracker.h"
#include "software_inventory.h"
#include "fim_common.h"

#include <cstdint>
#include <cstdio>
#include <string>

static const size_t kFrame = 1048576;          // server.cpp: larger v2 frames are refused
static const size_t kEmptyLines = 500000;
static const uint32_t kFimMaxFilesDefault = 50000;  // client.conf fim_max_files

static std::string with_empty_lines(std::string head, size_t n = kEmptyLines) {
    head.append(n, '\n');
    return head;
}

static std::string repeat_line(const std::string& line, size_t n) {
    std::string s;
    s.reserve((line.size() + 1) * n);
    for (size_t i = 0; i < n; ++i) { s += line; s += '\n'; }
    return s;
}

static void process_reports() {
    const uint32_t max_procs = ProcessMonitorConfig{}.max_processes;
    // A process can be new, terminated and suspicious in one scan.
    const uint32_t max_changes = 3 * max_procs;

    // Header within the limit, then nothing but empty lines: no rows.
    {
        auto r = deserialize_process_report(
            with_empty_lines("PROC|7001|1|" + std::to_string(max_procs) + "\n"));
        CHECK(r.device_id == 7001);
        CHECK(r.processes.empty());
        CHECK(r.changes.empty());
    }
    // Header far beyond the limit: rejected.
    {
        auto r = deserialize_process_report(with_empty_lines("PROC|7001|1|4000000000\n"));
        CHECK(r.device_id == 0);
        CHECK(r.processes.empty());
    }
    // Empty and malformed lines inside the change list are not changes (an
    // unknown type used to come out as PROC_SUSPICIOUS).
    {
        auto r = deserialize_process_report(
            "PROC|7001|1|1\n"
            "42|1|sshd|/usr/sbin/sshd|root|1024|1|sshd -D\n"
            "PROC_CHANGES|4\n"
            "\n"
            "garbage\n"
            "\n"
            "suspicious|43|mimikatz|Matches suspicious name: mimikatz\n"
            "PROC_END\n");
        CHECK(r.device_id == 7001);
        CHECK(r.processes.size() == 1);
        CHECK(r.changes.size() == 1);
        CHECK(r.changes.size() == 1 && r.changes[0].process.pid == 43);
    }
    // A full report at the agent's limits parses completely ...
    ProcessReport full;
    full.device_id = 7001;
    full.timestamp_ms = 1764000000000LL;
    for (uint32_t i = 0; i < max_procs; ++i) {
        ProcessEntry p;
        p.pid = 1000 + i;
        p.ppid = 1;
        p.name = "worker";
        p.path = "/usr/bin/worker";
        p.user = "svc";
        p.cmdline = "worker --id " + std::to_string(i);
        full.processes.push_back(p);
    }
    for (uint32_t i = 0; i < max_changes; ++i) {
        ProcessChange c;
        c.type = ProcessChangeType::PROC_NEW;
        c.process = full.processes[i % max_procs];
        c.reason = "New process started";
        full.changes.push_back(c);
    }
    {
        auto r = deserialize_process_report(serialize_process_report(full));
        CHECK(r.device_id == 7001);
        CHECK(r.processes.size() == max_procs);
        CHECK(r.changes.size() == max_changes);
    }
    // ... and one row more in either section is rejected.
    {
        ProcessReport over = full;
        over.processes.push_back(full.processes[0]);
        CHECK(deserialize_process_report(serialize_process_report(over)).device_id == 0);
    }
    {
        ProcessReport over = full;
        over.changes.push_back(full.changes[0]);
        CHECK(deserialize_process_report(serialize_process_report(over)).device_id == 0);
    }
}

static void connection_reports() {
    {
        auto r = deserialize_connection_report(with_empty_lines("CONN|7001|1|1000|0\n"));
        CHECK(r.device_id == 7001);
        CHECK(r.connections.empty());
        CHECK(r.changes.empty());
    }
    {
        auto r = deserialize_connection_report(with_empty_lines("CONN|7001|1|4000000000|0\n"));
        CHECK(r.device_id == 0);
        CHECK(r.connections.empty());
    }
    {
        auto r = deserialize_connection_report(
            "CONN|7001|1|3|1\n"
            "\n"
            "tcp|10.0.0.1|22|10.0.0.2|51000|ESTABLISHED|0|\n"
            "junk\n"
            "CONN_CHANGES\n"
            "\n"
            "suspicious|tcp|10.0.0.9|4444|Suspicious remote port: 4444\n"
            "CONN_END\n");
        CHECK(r.device_id == 7001);
        CHECK(r.connections.size() == 1);
        CHECK(r.changes.size() == 1);
    }
    // A busy host: 20000 sockets with changes still fit one frame and parse.
    ConnectionReport busy;
    busy.device_id = 7001;
    for (uint32_t i = 0; i < 20000; ++i) {
        ConnectionEntry c;
        c.protocol = "tcp";
        c.local_addr = "10.0.0.5";
        c.local_port = 443;
        c.remote_addr = "203.0.113." + std::to_string(i % 250);
        c.remote_port = static_cast<uint16_t>(1024 + i % 60000);
        c.state = "TIME_WAIT";
        busy.connections.push_back(c);
    }
    for (uint32_t i = 0; i < 2000; ++i) {
        ConnectionChange ch;
        ch.type = ConnChangeType::CONN_CLOSED;
        ch.reason = "Connection closed";
        busy.changes.push_back(ch);
    }
    {
        const std::string wire = serialize_connection_report(busy);
        CHECK(wire.size() <= kFrame);
        auto r = deserialize_connection_report(wire);
        CHECK(r.device_id == 7001);
        CHECK(r.connections.size() == 20000);
        CHECK(r.changes.size() == 2000);
    }
    // One frame of 5-byte change rows is far more rows than the agent can
    // put in a frame (its rows are at least 19 bytes): rejected.
    {
        std::string p = "CONN|7001|1|0|0\nCONN_CHANGES\n";
        p += repeat_line("||||", (kFrame - p.size()) / 5);
        CHECK(p.size() <= kFrame);
        auto r = deserialize_connection_report(p);
        CHECK(r.device_id == 0);
        CHECK(r.changes.empty());
    }
}

static void session_reports() {
    const uint32_t max_auth = static_cast<uint32_t>(SessionScannerConfig{}.max_auth_events);
    {
        auto r = deserialize_session_report(with_empty_lines("SESS|7001|1|100|0|0\n"));
        CHECK(r.device_id == 7001);
        CHECK(r.active_sessions.empty());
        CHECK(r.auth_events.empty());
    }
    {
        auto r = deserialize_session_report(with_empty_lines("SESS|7001|1|4000000000|0|0\n"));
        CHECK(r.device_id == 0);
        CHECK(r.active_sessions.empty());
    }
    // Empty lines after SESS_AUTH used to become login_success events.
    {
        auto r = deserialize_session_report(
            with_empty_lines("SESS|7001|1|0|0|0\nSESS_AUTH\n") + "SESS_END\n");
        CHECK(r.device_id == 7001);
        CHECK(r.auth_events.empty());
    }
    // A frame of 7-byte session rows: more than a frame of real rows (at
    // least 13 bytes each) can hold. Rejected.
    {
        const size_t rows = (kFrame - 64) / 7;
        std::string p = "SESS|7001|1|" + std::to_string(rows) + "|0|0\n";
        p += repeat_line("||||||", rows);
        p += "SESS_AUTH\nSESS_END\n";
        CHECK(p.size() <= kFrame);
        auto r = deserialize_session_report(p);
        CHECK(r.device_id == 0);
        CHECK(r.active_sessions.empty());
    }
    SessionReport s;
    s.device_id = 7001;
    SessionEntry e;
    e.username = "alice";
    e.session_type = "ssh";
    e.source_ip = "198.51.100.7";
    e.terminal = "pts/0";
    e.login_time_ms = 1764000000000LL;
    s.active_sessions.push_back(e);
    for (uint32_t i = 0; i < max_auth; ++i) {
        AuthEvent a;
        a.type = AuthEventType::AUTH_LOGIN_FAILED;
        a.timestamp_ms = 1764000000000LL + i;
        a.username = "alice";
        a.source_ip = "198.51.100.7";
        a.session_type = "ssh";
        a.detail = "SSH failed password";
        s.auth_events.push_back(a);
    }
    {
        auto r = deserialize_session_report(serialize_session_report(s));
        CHECK(r.device_id == 7001);
        CHECK(r.active_sessions.size() == 1);
        CHECK(r.auth_events.size() == max_auth);
    }
    {
        SessionReport over = s;
        over.auth_events.push_back(s.auth_events[0]);
        CHECK(deserialize_session_report(serialize_session_report(over)).device_id == 0);
    }
}

static void software_reports() {
    const uint32_t max_sw = SoftwareScannerConfig{}.max_entries;
    // A package can be installed or updated, and another removed, per scan.
    const uint32_t max_changes = 2 * max_sw;
    {
        auto r = deserialize_software_report(with_empty_lines("SWRPT|7001|1|10|0\n"));
        CHECK(r.device_id == 7001);
        CHECK(r.software.empty());
        CHECK(r.changes.empty());
    }
    {
        auto r = deserialize_software_report(with_empty_lines("SWRPT|7001|1|4000000000|0\n"));
        CHECK(r.device_id == 0);
        CHECK(r.software.empty());
    }
    SoftwareReport full;
    full.device_id = 7001;
    for (uint32_t i = 0; i < max_sw; ++i) {
        SoftwareEntry e;
        e.name = "pkg" + std::to_string(i);
        e.version = "1.0";
        e.publisher = "dpkg";
        full.software.push_back(e);
    }
    for (uint32_t i = 0; i < max_changes; ++i) {
        SoftwareChange c;
        c.type = SoftwareChangeType::SW_INSTALLED;
        c.software = full.software[i % max_sw];
        full.changes.push_back(c);
    }
    {
        auto r = deserialize_software_report(serialize_software_report(full));
        CHECK(r.device_id == 7001);
        CHECK(r.software.size() == max_sw);
        CHECK(r.changes.size() == max_changes);
    }
    {
        SoftwareReport over = full;
        over.software.push_back(full.software[0]);
        CHECK(deserialize_software_report(serialize_software_report(over)).device_id == 0);
    }
    {
        SoftwareReport over = full;
        over.changes.push_back(full.changes[0]);
        CHECK(deserialize_software_report(serialize_software_report(over)).device_id == 0);
    }
    // Empty and short lines among the changes are skipped.
    {
        auto r = deserialize_software_report(
            "SWRPT|7001|1|0|1\nSW_CHANGES\n\nx\n\nremoved|telnetd|0.17|\nSW_END\n");
        CHECK(r.device_id == 7001);
        CHECK(r.changes.size() == 1);
        CHECK(r.changes.size() == 1 && r.changes[0].type == SoftwareChangeType::SW_REMOVED);
    }
}

static void fim_reports() {
    {
        FimReport out;
        CHECK(FimReport::deserialize(with_empty_lines("FIM|7001|1|10\n") + "FIM_END\n", out));
        CHECK(out.entries.empty());
    }
    std::string body;
    for (uint32_t i = 0; i < kFimMaxFilesDefault; ++i)
        body += "/f" + std::to_string(i) + "|h|1|1\n";
    {
        FimReport out;
        CHECK(FimReport::deserialize(
            "FIM|7001|1|" + std::to_string(kFimMaxFilesDefault) + "\n" + body + "FIM_END\n", out));
        CHECK(out.entries.size() == kFimMaxFilesDefault);
    }
    {
        FimReport out;
        CHECK(!FimReport::deserialize(
            "FIM|7001|1|" + std::to_string(kFimMaxFilesDefault + 1) + "\n" + body +
            "/one-more|h|1|1\nFIM_END\n", out));
    }
}

int main() {
    std::printf("test_report_limits\n");
    process_reports();
    connection_reports();
    session_reports();
    software_reports();
    fim_reports();
    TEST_MAIN_RETURN();
}
