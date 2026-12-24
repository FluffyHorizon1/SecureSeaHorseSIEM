// Process names chosen by a local user must not hurt the agent. A name with
// ")" directly before a newline made ProcessScanner::scan() cut a string past
// its end; the exception ended the agent. Such a name also must not break or
// forge a row of the line-based report, and a huge command line must not make
// the report too big to send.
#include "test_util.h"
#include "process_monitor.h"
#include "scan_guard.h"

#include <chrono>
#include <cstdio>
#include <stdexcept>
#include <string>
#include <vector>

#ifdef __linux__
#include <csignal>
#include <fcntl.h>
#include <sys/prctl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

static ProcessEntry named(const std::string& name) {
    ProcessEntry p;
    p.pid = 4242;
    p.ppid = 1;
    p.name = name;
    p.path = "/opt/" + name;
    p.user = "nobody";
    p.cmdline = name + " --flag";
    return p;
}

static void test_report_rows() {
    // Forged row, forged end marker, extra field, terminal escape.
    const std::vector<std::string> names = {
        "x)\n", "a\n1|1|init|/sbin/init|root|0|1|", "b\nPROC_END", "c|d", "e\r\n\x1b[2J\x7f" };
    ProcessReport r;
    r.device_id = 7001;
    r.timestamp_ms = 1;
    for (const auto& n : names) {
        r.processes.push_back(named(n));
        ProcessChange c;
        c.type = ProcessChangeType::PROC_SUSPICIOUS;
        c.process = named(n);
        c.reason = "Matches suspicious name: " + n;
        r.changes.push_back(c);
    }
    r.total_count = static_cast<uint32_t>(r.processes.size());

    const ProcessReport out = deserialize_process_report(serialize_process_report(r));
    CHECK(out.processes.size() == names.size());
    CHECK(out.changes.size() == names.size());
    for (const auto& p : out.processes) {
        CHECK(p.pid == 4242 && p.ppid == 1 && p.user == "nobody");
        bool clean = true;
        for (char c : p.name + p.path + p.cmdline)
            if (static_cast<unsigned char>(c) < 0x20 || c == 0x7f || c == '|') clean = false;
        CHECK(clean);
    }
    for (const auto& c : out.changes) CHECK(c.process.pid == 4242);
    if (!out.processes.empty()) CHECK(out.processes[0].name == "x) ");
}

static void test_parse_stat() {
    std::string name;
    uint32_t ppid = 0;
    CHECK(ProcessScanner::parse_proc_stat("12 (sshd) S 7 12 12 0 -1", name, ppid));
    CHECK(name == "sshd" && ppid == 7);
    CHECK(ProcessScanner::parse_proc_stat("12 (x)\n) S 8 12 12\n", name, ppid));
    CHECK(name == "x)\n" && ppid == 8);
    CHECK(ProcessScanner::parse_proc_stat("12 (a) R 1 (b) S 9 12\n", name, ppid));
    CHECK(name == "a) R 1 (b" && ppid == 9);
    // Cut off or not a stat line: no exception, whatever the length.
    const std::string whole = "12 (x)\n) S 8 12 12\n";
    for (size_t n = 0; n <= whole.size(); ++n)
        CHECK_NOTHROW(ProcessScanner::parse_proc_stat(whole.substr(0, n), name, ppid));
    CHECK(!ProcessScanner::parse_proc_stat("", name, ppid));
    CHECK(!ProcessScanner::parse_proc_stat(")(", name, ppid));
}

#ifdef __linux__
static void test_live_process() {
    int ready[2];
    if (pipe(ready) != 0) { CHECK(false); return; }
    const pid_t child = fork();
    if (child == 0) {
        prctl(PR_SET_NAME, "x)\n", 0, 0, 0);
        const char ok = '1';
        if (write(ready[1], &ok, 1) != 1) _exit(1);
        for (;;) pause();
    }
    char c = 0;
    CHECK(read(ready[0], &c, 1) == 1);

    ProcessScanner scanner;
    std::vector<ProcessEntry> procs;
    CHECK_NOTHROW(procs = scanner.scan());
    bool found = false;
    for (const auto& p : procs) {
        if (p.pid != static_cast<uint32_t>(child)) continue;
        found = true;
        CHECK(p.name == "x)\n");
        CHECK(p.ppid == static_cast<uint32_t>(getpid()));
    }
    CHECK(found);

    kill(child, SIGKILL);
    waitpid(child, nullptr, 0);
    close(ready[0]);
    close(ready[1]);
}
#endif

#ifdef __linux__
// What the scanner reports for this program started with `args`.
static std::string scanned_cmdline(const std::vector<std::string>& args) {
    int started[2];  // closed by the exec, which is when the arguments are in place
    if (pipe2(started, O_CLOEXEC) != 0) return "pipe failed";
    std::vector<char*> argv;
    for (const auto& a : args) argv.push_back(const_cast<char*>(a.c_str()));
    argv.push_back(nullptr);
    const pid_t child = fork();
    if (child == 0) {
        execv("/proc/self/exe", argv.data());
        _exit(1);
    }
    close(started[1]);
    char c = 0;
    const bool replaced = read(started[0], &c, 1) == 0;
    close(started[0]);

    std::string found = replaced ? "not found" : "no exec";
    for (const auto& p : ProcessScanner().scan())
        if (p.pid == static_cast<uint32_t>(child)) found = p.cmdline;
    kill(child, SIGKILL);
    waitpid(child, nullptr, 0);
    return found;
}

static void test_cmdline_limit() {
    CHECK(scanned_cmdline({ "sleeper", "--wait", "a b", "c" }) == "sleeper --wait a b c ");

    // 1.1 MB of arguments, more than fits in one frame to the server.
    std::vector<std::string> args = { "sleeper", "--wait", "first" };
    for (int i = 0; i < 100000; ++i) args.push_back("0123456789");
    args.push_back("last");
    size_t whole = 0;
    for (const auto& a : args) whole += a.size() + 1;
    const std::string cmd = scanned_cmdline(args);
    std::printf("  command line of %zu bytes reported as %zu\n", whole, cmd.size());
    CHECK(cmd.size() > 4096 && cmd.size() < 4096 + 64);
    CHECK(cmd.rfind("sleeper --wait first 0123456789 ", 0) == 0);
    CHECK(cmd.size() > 5 && cmd.compare(cmd.size() - 5, 5, "last ") == 0);
    CHECK(cmd.find(" [... " + std::to_string(whole - 4096) + " bytes left out ...] ") == 3072);
    CHECK(scanned_cmdline(args) == cmd);

    // Exactly at the limit nothing is cut; one byte more is.
    const size_t fixed = std::string("sleeper --wait  ").size();
    CHECK(scanned_cmdline({ "sleeper", "--wait", std::string(4096 - fixed, 'x') }).size() == 4096);
    CHECK(scanned_cmdline({ "sleeper", "--wait", std::string(4097 - fixed, 'x') })
              .find(" [... 1 bytes left out ...] ") == 3072);
}
#endif

static void test_guard() {
    std::vector<std::string> errors;
    auto log = [&errors](const std::string& e) { errors.push_back(e); };

    ScanGuard guard(log, std::chrono::hours(1));
    int ran = 0;
    CHECK(guard.run("Process scan", [&] { ++ran; }));
    CHECK(errors.empty());

    // A scanner that fails is named, and the caller carries on.
    CHECK(!guard.run("Process scan", [&] { ++ran; throw std::out_of_range("bad entry"); }));
    CHECK(errors.size() == 1);
    CHECK(errors[0].find("Process scan") != std::string::npos);
    CHECK(errors[0].find("bad entry") != std::string::npos);

    // The same scanner failing again does not fill the log; another one is
    // still reported, whatever it throws.
    for (int i = 0; i < 50; ++i)
        guard.run("Process scan", [] { throw std::runtime_error("bad entry"); });
    CHECK(errors.size() == 1);
    CHECK(!guard.run("Software scan", [] { throw 42; }));
    CHECK(errors.size() == 2);
    CHECK(errors[1].find("Software scan") != std::string::npos);
    CHECK(ran == 2);

    // Once the quiet period is over the next error says how many were not
    // logged.
    errors.clear();
    ScanGuard brief(log, std::chrono::milliseconds(0));
    brief.run("Session scan", [] { throw std::runtime_error("a"); });
    brief.run("Session scan", [] { throw std::runtime_error("b"); });
    CHECK(errors.size() == 2);
}

int main(int argc, char** argv) {
#ifdef __linux__
    if (argc > 1 && std::string(argv[1]) == "--wait")
        for (;;) pause();
#else
    (void)argc;
    (void)argv;
#endif
    std::printf("test_process_scan\n");
    test_report_rows();
    test_parse_stat();
#ifdef __linux__
    test_live_process();
    test_cmdline_limit();
#endif
    test_guard();
    TEST_MAIN_RETURN();
}
