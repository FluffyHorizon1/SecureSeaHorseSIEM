// From new log lines to MSG_LOG_BATCH messages (client/src/log_collect.h).
// The agent sent the first 32 lines of a read and marked the whole read as
// done: 40 failed logins followed by a successful one hid the success, and a
// burst in auth.log kept syslog lines from being sent at all.
#include "test_util.h"
#include "log_collect.h"

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#ifndef _WIN32
#include <unistd.h>
#endif

static std::vector<std::string> texts(const std::vector<LogBatch>& batches) {
    std::vector<std::string> out;
    for (const auto& b : batches)
        for (const auto& r : b.records) out.push_back(r.text);
    return out;
}

static void test_batches() {
    std::vector<LogRecord> records;
    for (int i = 0; i < 70; ++i) records.push_back({ kAuthSourceLinuxAuth, 5, "line " + std::to_string(i) });
    const auto batches = make_log_batches(records, 32, 9);
    CHECK(batches.size() == 3);
    CHECK(batches.size() == 3 && batches[0].records.size() == 32 && batches[1].records.size() == 32 &&
          batches[2].records.size() == 6);
    const auto sent = texts(batches);
    bool in_order = sent.size() == records.size();
    for (size_t i = 0; in_order && i < sent.size(); ++i) in_order = sent[i] == records[i].text;
    CHECK(in_order);
    for (auto b : batches) {
        b.device_id = 7001;
        const LogBatch back = deserialize_log_batch(serialize_log_batch(b));
        CHECK(back.device_id == 7001 && back.timestamp_ms == 9);
        CHECK(back.records.size() == b.records.size());
    }
    CHECK(make_log_batches({}, 32, 9).empty());

    // Long records: every message stays readable for the server, and the
    // text is complete.
    std::vector<LogRecord> big;
    big.push_back({ kAuthSourceLinuxSyslog, 5, std::string(100, 'a') });
    big.push_back({ kAuthSourceLinuxSyslog, 5, std::string(1000000, 'b') });
    for (int i = 0; i < 10; ++i) big.push_back({ kAuthSourceLinuxSyslog, 5, std::string(100000, 'c') });
    std::string whole;
    for (const auto& r : big) whole += r.text;
    std::string got;
    bool all_read = true;
    for (auto b : make_log_batches(big, 32, 9)) {
        b.device_id = 7001;
        const std::string payload = serialize_log_batch(b);
        CHECK(payload.size() < kLogBatchMaxBytes + 4096);
        const LogBatch back = deserialize_log_batch(payload);
        all_read = all_read && back.device_id == 7001 && back.records.size() == b.records.size();
        for (const auto& r : back.records) got += r.text;
    }
    CHECK(all_read);
    CHECK(got == whole);
}

// A backlog of thousands of messages must not outlast the heartbeat timeout:
// the server answers a PING only when it has handled what came before it.
static void test_pings_in_between() {
    std::vector<LogRecord> records;
    for (int i = 0; i < 32 * 200; ++i) records.push_back({ kAuthSourceLinuxAuth, 5, "line" });
    auto batches = make_log_batches(records, 32, 9);
    size_t sent = 0, pings = 0, waiting = 0, most_waiting = 0;
    auto send = [&](LogBatch&) { ++sent; most_waiting = std::max(most_waiting, ++waiting); return true; };
    auto ping = [&] { ++pings; waiting = 0; return true; };
    CHECK(send_with_pings(batches, send, ping));
    CHECK(sent == 200);
    CHECK(most_waiting == kLogBatchesPerPing);
    CHECK(pings == 199 / kLogBatchesPerPing);

    // An ordinary cycle needs none of its own.
    batches.resize(3);
    pings = 0;
    CHECK(send_with_pings(batches, send, ping) && pings == 0);

    // The first failed write ends it.
    sent = 0;
    CHECK(!send_with_pings(batches, [&](LogBatch&) { return ++sent < 2; }, ping));
    CHECK(sent == 2);
    batches = make_log_batches(records, 32, 9);
    sent = 0;
    CHECK(!send_with_pings(batches, send, [] { return false; }));
    CHECK(sent == kLogBatchesPerPing);
}

#ifndef _WIN32
static void append(const std::string& path, const std::string& body) {
    std::ofstream(path, std::ios::app) << body;
}

static void test_files() {
    const auto dir = std::filesystem::temp_directory_path() / ("seahorse_collect_" + std::to_string(getpid()));
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    const std::string auth = (dir / "auth.log").string();
    const std::string syslog = (dir / "syslog").string();
    const std::vector<LogSource> sources = { { auth, kAuthSourceLinuxAuth }, { syslog, kAuthSourceLinuxSyslog } };
    append(auth, "history\n");
    append(syslog, "history\n");
    LogTailTracker tail((dir / "state").string());

    // The first look sends no history.
    CHECK(collect_new_log_lines(tail, sources, 4096, 1).records.empty());

    // A brute force, then the login it was for, and one line in the other file.
    for (int i = 0; i < 40; ++i)
        append(auth, "sshd[9]: Failed password for invalid user u" + std::to_string(i) + " from 198.51.100.7 port 1 ssh2\n");
    append(auth, "sshd[9]: Accepted password for root from 198.51.100.7 port 99 ssh2\n");
    append(syslog, "kernel: one line\n");
    const CollectedLogs got = collect_new_log_lines(tail, sources, 65536, 1);
    CHECK(got.records.size() == 42);
    CHECK(got.records.size() == 42 && got.records[40].text.find("Accepted password for root") != std::string::npos);
    CHECK(got.records.size() == 42 && got.records[41].source == kAuthSourceLinuxSyslog);
    CHECK(make_log_batches(got.records, 32, 1).size() == 2);
    CHECK(got.read_to.size() == 2);
    // Nothing is marked as done until it has been sent.
    CHECK(collect_new_log_lines(tail, sources, 65536, 1).records.size() == 42);
    for (const auto& c : got.read_to) tail.commit(c);
    CHECK(collect_new_log_lines(tail, sources, 65536, 1).records.empty());

    // A flood in auth.log leaves the other file its own share of every read,
    // and arrives completely over the following ones.
    for (int i = 0; i < 2000; ++i) append(auth, "flood " + std::to_string(i) + "\n");
    append(syslog, "kernel: still here\n");
    size_t flood = 0;
    size_t reads = 0;
    bool syslog_first_read = false;
    for (; reads < 100; ++reads) {
        const CollectedLogs part = collect_new_log_lines(tail, sources, 4096, 1);
        if (part.records.empty()) break;
        for (const auto& r : part.records) {
            if (r.source == kAuthSourceLinuxSyslog) syslog_first_read = syslog_first_read || reads == 0;
            else if (r.text == "flood " + std::to_string(flood)) ++flood;
        }
        for (const auto& c : part.read_to) tail.commit(c);
    }
    std::printf("  2000 lines in %zu reads\n", reads);
    CHECK(syslog_first_read);
    CHECK(flood == 2000);
    std::filesystem::remove_all(dir);
}
#endif

int main() {
    std::printf("test_log_collect\n");
    test_batches();
    test_pings_in_between();
#ifndef _WIN32
    test_files();
#endif
    TEST_MAIN_RETURN();
}
