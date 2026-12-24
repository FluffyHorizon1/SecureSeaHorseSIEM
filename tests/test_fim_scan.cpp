// The agent's FIM scan (client/src/fim_scanner.h, fim_worker.h).
//  - A file exchanged for a FIFO after the scanner had checked it stopped the
//    agent for good: the open waited for a writer.
//  - The scan ran on the thread that sends telemetry and PINGs. One longer
//    than the heartbeat timeout ended the session and started again in the
//    next one.
//  - Directories with a leading dot were skipped without a word, and a file
//    that no longer fitted into fim_max_files or fim_max_file_size was
//    reported as deleted.
#include "test_util.h"
#include "fim_worker.h"
#include "fim_monitor.h"

#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

#ifndef _WIN32
#include <sys/stat.h>
#include <unistd.h>
#endif

using Clock = std::chrono::steady_clock;

static void write_file(const std::filesystem::path& p, const std::string& body) {
    std::ofstream(p, std::ios::binary) << body;
}

static const FimEntry* find(const std::vector<FimEntry>& s, const std::string& suffix) {
    for (const auto& e : s)
        if (e.path.size() >= suffix.size() &&
            e.path.compare(e.path.size() - suffix.size(), suffix.size(), suffix) == 0)
            return &e;
    return nullptr;
}

static const char* const kShaOfAbc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

static void test_hash(const std::filesystem::path& dir) {
    const std::string file = (dir / "abc").string();
    write_file(file, "abc");
    uint64_t size = 0;
    CHECK(sha256_file(file, 0, &size) == kShaOfAbc);
    CHECK(size == 3);
    CHECK(sha256_file((dir / "none").string()).empty());
    const std::string big = (dir / "blocks").string();
    write_file(big, std::string(100000, 'x'));
    CHECK(sha256_file(big, 0, &size).size() == 64);
    CHECK(size == 100000);
    CHECK(sha256_file(big, 99999).empty());
    const std::atomic<bool> stop{true};
    CHECK(sha256_file(big, 0, nullptr, &stop).empty());

#ifndef _WIN32
    // What the scanner meets when the file is exchanged between its check and
    // the open. alarm() turns waiting for ever into a failure.
    const std::string fifo = (dir / "fifo").string();
    CHECK(mkfifo(fifo.c_str(), 0600) == 0);
    alarm(10);
    CHECK(sha256_file(fifo).empty());
    CHECK(sha256_file("/dev/null").empty());
    CHECK(sha256_file(dir.string()).empty());
    alarm(0);

    // Links to regular files are watched.
    std::filesystem::create_symlink(file, dir / "link");
    CHECK(sha256_file((dir / "link").string()) == kShaOfAbc);
    FimScannerConfig cfg;
    cfg.watch_paths = { dir.string() };
    FimScanner scanner(cfg);
    const auto snapshot = scanner.scan();
    CHECK(snapshot.size() == 3);
    CHECK(find(snapshot, "/link") && find(snapshot, "/link")->sha256 == kShaOfAbc);
    CHECK(!find(snapshot, "/fifo"));
#endif
}

#ifndef _WIN32
static double seconds_since(Clock::time_point t) {
    return std::chrono::duration<double>(Clock::now() - t).count();
}

static void test_worker(const std::filesystem::path& dir) {
    // Eight files of 64 GiB, no space on disk: hours of work.
    for (int i = 0; i < 8; ++i) {
        const std::string p = (dir / ("huge" + std::to_string(i))).string();
        write_file(p, "");
        CHECK(truncate(p.c_str(), off_t{1} << 36) == 0);
    }
    FimScannerConfig cfg;
    cfg.watch_paths = { dir.string() };
    cfg.max_file_size = uint64_t{1} << 40;
    FimScanner slow(cfg);
    alarm(60);
    auto t0 = Clock::now();
    {
        FimScanWorker worker(slow);
        CHECK(!worker.running() && !worker.finished());
        CHECK(worker.start());
        CHECK(seconds_since(t0) < 5.0);  // the caller goes on
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        CHECK(worker.running() && !worker.finished());
        // A new session asks again: still the one scan.
        worker.discard_finished();
        CHECK(!worker.start());
        CHECK(worker.running());
        t0 = Clock::now();
    }  // the agent stops
    std::printf("  running scan ended after %.3f s\n", seconds_since(t0));
    CHECK(seconds_since(t0) < 5.0);
    alarm(0);
    CHECK(slow.files_hashed() == 0);
}
#endif

static void test_worker_result(const std::filesystem::path& dir) {
    write_file(dir / "abc", "abc");
    FimScannerConfig cfg;
    cfg.watch_paths = { dir.string() };
    FimScanner scanner(cfg);
    FimScanWorker worker(scanner);
    CHECK(worker.start());
    for (int i = 0; i < 1000 && !worker.finished(); ++i)
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    CHECK(worker.finished() && !worker.running());
    CHECK(!worker.start());  // the result comes first
    const auto snapshot = worker.take();
    CHECK(snapshot.size() == 1 && snapshot[0].sha256 == kShaOfAbc);
    CHECK(!worker.finished());

    // Finished while the agent was offline: scanned again, not sent late.
    CHECK(worker.start());
    for (int i = 0; i < 1000 && !worker.finished(); ++i)
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    worker.discard_finished();
    CHECK(!worker.finished());
    CHECK(worker.start());
}

// Alerts the server raises for the difference between two reports.
static std::vector<FimAlert> report(FimMonitor& server, const std::vector<FimEntry>& snapshot) {
    FimReport out, in;
    out.device_id = 7001;
    out.entries = snapshot;
    CHECK(FimReport::deserialize(out.serialize(), in));
    CHECK(in.entries.size() == snapshot.size());
    return server.process(in, "192.0.2.1");
}

static size_t count(const std::vector<FimAlert>& alerts, FimChangeType type) {
    size_t n = 0;
    for (const auto& a : alerts) if (a.change_type == type) ++n;
    return n;
}

static void test_dot_directories(const std::filesystem::path& dir) {
    std::filesystem::create_directories(dir / "skel" / ".ssh");
    std::filesystem::create_directories(dir / "skel" / ".config" / "systemd" / "user");
    write_file(dir / "skel" / ".bashrc", "a");
    write_file(dir / "skel" / ".ssh" / "authorized_keys", "k");
    write_file(dir / "skel" / ".config" / "systemd" / "user" / "x.service", "u");
    FimScannerConfig cfg;
    // Overlapping watch paths report a file once.
    cfg.watch_paths = { dir.string(), (dir / "skel").string() };
    const auto snapshot = FimScanner(cfg).scan();
    CHECK(snapshot.size() == 3);
    CHECK(find(snapshot, "/.bashrc"));
    CHECK(find(snapshot, "/.ssh/authorized_keys"));
    CHECK(find(snapshot, "/.config/systemd/user/x.service"));
}

static void test_file_limit(const std::filesystem::path& dir) {
    for (int i = 0; i < 40; ++i) write_file(dir / ("f" + std::to_string(i)), std::to_string(i));
    FimScannerConfig cfg;
    cfg.watch_paths = { dir.string() };
    cfg.max_files = 30;
    FimScanner agent(cfg);
    FimMonitor server;
    auto snapshot = agent.scan();
    CHECK(snapshot.size() == 30);
    CHECK(agent.files_left_out() == 10);
    CHECK(report(server, snapshot).empty());
    agent.update_baseline(snapshot);

    // New files push nothing out: no alert, because nothing watched changed.
    for (int i = 0; i < 40; ++i) write_file(dir / ("new" + std::to_string(i)), "n");
    auto next = agent.scan();
    CHECK(next.size() == 30);
    CHECK(agent.files_left_out() == 50);
    CHECK(report(server, next).empty());
    agent.update_baseline(next);

    // A deletion is still one, and its place goes to another file.
    std::filesystem::remove(snapshot[0].path);
    next = agent.scan();
    const auto alerts = report(server, next);
    CHECK(count(alerts, FimChangeType::FIM_DELETED) == 1);
    CHECK(count(alerts, FimChangeType::FIM_ADDED) == 1);
    CHECK(alerts.size() == 2);
    CHECK(next.size() == 30 && agent.files_left_out() == 49);

    FimScannerConfig none = cfg;
    none.max_files = -1;
    CHECK(FimScanner(none).scan().empty());
}

static void test_report_limit(const std::filesystem::path& dir) {
    // A snapshot goes out as one message. One that does not fit is not sent at
    // all, so it has to stay below the limit.
    for (int i = 0; i < 90; ++i) write_file(dir / ("f" + std::to_string(i)), std::to_string(i));
    FimScannerConfig cfg;
    cfg.watch_paths = { dir.string() };
    cfg.max_report_bytes = 9000;
    FimScanner agent(cfg);
    FimMonitor server;
    const auto wire_size = [](const std::vector<FimEntry>& snapshot) {
        FimReport r;
        r.device_id = -2147483647;
        r.timestamp_ms = INT64_MIN;
        r.entries = snapshot;
        return r.serialize().size();
    };
    auto snapshot = agent.scan();
    CHECK(snapshot.size() > 30 && snapshot.size() < 90);
    CHECK(agent.files_left_out() == 90 - snapshot.size());
    CHECK(wire_size(snapshot) <= 9000);
    size_t entries = 0;
    for (const auto& e : snapshot) entries += FimScanner::report_bytes(e);
    FimReport header;
    header.device_id = 7001;
    header.entries = snapshot;
    CHECK(header.serialize().size() ==
          entries + std::string("FIM|7001|0|").size() + std::to_string(snapshot.size()).size() + 1 +
          std::string("FIM_END\n").size());
    CHECK(report(server, snapshot).empty());
    agent.update_baseline(snapshot);

    // The watched files get longer entries, and new ones arrive: nothing is
    // pushed out, so nothing looks deleted.
    for (const auto& e : snapshot) write_file(e.path, std::string(1000, 'x'));
    for (int i = 0; i < 40; ++i) write_file(dir / ("a_new" + std::to_string(i)), "n");
    auto next = agent.scan();
    CHECK(wire_size(next) <= 9000);
    const auto alerts = report(server, next);
    CHECK(count(alerts, FimChangeType::FIM_MODIFIED) == snapshot.size());
    CHECK(count(alerts, FimChangeType::FIM_DELETED) == 0);

    cfg.max_report_bytes = 0;
    CHECK(FimScanner(cfg).scan().empty());
}

static void test_dot_directories_come_last(const std::filesystem::path& dir) {
    // Four dot directories with more files than there is room for, most of them
    // deep down. What was watched before dot directories were included stays
    // watched, and the upper level of each comes before the depths of any.
    for (int d = 0; d < 4; ++d) {
        const auto dot = dir / ("." + std::to_string(d));
        std::filesystem::create_directories(dot / "a" / "b");
        write_file(dot / ("key" + std::to_string(d)), "k");
        for (int i = 0; i < 20; ++i) write_file(dot / "a" / "b" / std::to_string(i), "c");
    }
    std::filesystem::create_directories(dir / "sub" / "deep" / "er");
    write_file(dir / "sub" / "deep" / "er" / "conf", "x");
    write_file(dir / "top", "t");
    FimScannerConfig cfg;
    cfg.watch_paths = { (dir / ".2" / "a" / "b" / "7").string(), dir.string() };
    cfg.max_files = 7;
    FimScanner agent(cfg);
    const auto snapshot = agent.scan();
    CHECK(snapshot.size() == 7);
    CHECK(find(snapshot, "/.2/a/b/7"));   // named in the configuration
    CHECK(find(snapshot, "/top"));
    CHECK(find(snapshot, "/sub/deep/er/conf"));
    for (int d = 0; d < 4; ++d) CHECK(find(snapshot, "/key" + std::to_string(d)));
    CHECK(agent.files_left_out() == 79);
}

static void test_big_file(const std::filesystem::path& dir) {
    const auto file = dir / "journal";
    write_file(file, std::string(4000, 'x'));
    write_file(dir / "small", "s");
    FimScannerConfig cfg;
    cfg.watch_paths = { dir.string() };
    cfg.max_file_size = 5000;
    FimScanner agent(cfg);
    FimMonitor server;
    CHECK(report(server, agent.scan()).empty());

    // Grown past the limit: changed, not deleted.
    write_file(file, std::string(6000, 'x'));
    auto snapshot = agent.scan();
    CHECK(snapshot.size() == 2 && agent.files_hashed() == 1 && agent.scan_errors() == 0);
    const FimEntry* e = find(snapshot, "/journal");
    CHECK(e && e->sha256.empty() && e->size_bytes == 6000);
    auto alerts = report(server, snapshot);
    CHECK(alerts.size() == 1);
    CHECK(alerts.size() == 1 && alerts[0].change_type == FimChangeType::FIM_MODIFIED &&
          alerts[0].new_hash.empty() && alerts[0].old_size == 4000 && alerts[0].new_size == 6000);
    // Without a hash there is nothing more to compare until it shrinks.
    CHECK(report(server, agent.scan()).empty());
    write_file(file, std::string(100, 'x'));
    alerts = report(server, agent.scan());
    CHECK(alerts.size() == 1 && alerts[0].change_type == FimChangeType::FIM_MODIFIED &&
          alerts[0].new_hash.size() == 64);
}

int main() {
    std::printf("test_fim_scan\n");
    const auto base = std::filesystem::temp_directory_path() /
        ("seahorse_fim_scan_" + std::to_string(Clock::now().time_since_epoch().count()));
    for (const char* sub : { "hash", "huge", "result", "dot", "last", "limit", "bytes", "big" })
        std::filesystem::create_directories(base / sub);
    test_hash(base / "hash");
#ifndef _WIN32
    test_worker(base / "huge");
#endif
    test_worker_result(base / "result");
    test_dot_directories(base / "dot");
    test_dot_directories_come_last(base / "last");
    test_file_limit(base / "limit");
    test_report_limit(base / "bytes");
    test_big_file(base / "big");
    std::filesystem::remove_all(base);
    TEST_MAIN_RETURN();
}
