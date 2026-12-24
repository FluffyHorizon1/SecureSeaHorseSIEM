// Unit tests for Linux offset tracking, first-run baseline, and rotation.
// Skipped on Windows: this tailer is inode/offset based and is not used
// on the Windows scrape path (see win_event_log.h).
#include "test_util.h"

#ifdef _WIN32
int main() {
    std::printf("test_log_tail: skipped on Windows (Linux inode/offset tailer)\n");
    return 0;
}
#else
#include "log_tail.h"

#include <csignal>
#include <filesystem>
#include <fstream>
#include <string>
#include <sys/resource.h>
#include <unistd.h>

static void write_file(const std::string& path, const std::string& body, bool append = false) {
    std::ofstream f(path, append ? std::ios::app : std::ios::trunc);
    f << body;
}

int main() {
    std::printf("test_log_tail\n");
    auto dir = std::filesystem::temp_directory_path() /
               ("seahorse_tail_" + std::to_string(getpid()));
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    const std::string log = (dir / "auth.log").string();
    const std::string state = (dir / "log_tail.state").string();

    write_file(log, "old line 1\nold line 2\n");
    LogTailTracker t(state);

    // First sight: baseline at EOF, no historical flood.
    auto r1 = t.read_new(log, 65536);
    CHECK(r1.baseline);
    CHECK(r1.data.empty());
    t.commit(r1.cursor);

    // Append two new lines; only those should appear.
    write_file(log, "Failed password for alice from 192.0.2.1 port 22 ssh2\n", true);
    write_file(log, "Accepted publickey for alice from 192.0.2.1 port 22 ssh2\n", true);
    auto r2 = t.read_new(log, 65536);
    CHECK(!r2.baseline);
    CHECK(r2.data.find("Failed password") != std::string::npos);
    CHECK(r2.data.find("Accepted publickey") != std::string::npos);
    CHECK(r2.data.find("old line") == std::string::npos);
    t.commit(r2.cursor);

    // Re-read with no new data.
    auto r3 = t.read_new(log, 65536);
    CHECK(r3.data.empty());

    // Rotation: rename to .1, new file with a new line. Leftover on .1
    // should be drained if we append to the old file first, then rotate.
    write_file(log, "leftover-on-rotated\n", true);
    std::filesystem::rename(log, log + ".1");
    write_file(log, "new-file-line\n");
    auto r4 = t.read_new(log, 65536);
    CHECK(r4.rotated);
    CHECK(r4.data.find("leftover-on-rotated") != std::string::npos);
    CHECK(r4.data.find("new-file-line") != std::string::npos);
    t.commit(r4.cursor);

    // State file survives reload.
    {
        LogTailTracker t2(state);
        auto r5 = t2.read_new(log, 65536);
        CHECK(r5.data.empty());
        CHECK(!r5.baseline);
    }

    // copytruncate-style shrink: same inode, smaller size, reset to 0.
    // The replacement must be shorter than the committed offset.
    write_file(log, "x\n");
    auto r6 = t.read_new(log, 65536);
    CHECK(r6.rotated);
    CHECK(r6.data.find("x") != std::string::npos);

    // A line that is still being written waits for its end; what is already
    // complete goes out.
    {
        const std::string p = (dir / "partial.log").string();
        write_file(p, "");
        LogTailTracker t3((dir / "partial.state").string());
        t3.commit(t3.read_new(p, 65536).cursor);
        write_file(p, "whole\nFailed password for al", true);
        auto a = t3.read_new(p, 65536);
        CHECK(a.data == "whole\n");
        t3.commit(a.cursor);
        CHECK(t3.read_new(p, 65536).data.empty());
        write_file(p, "ice from 192.0.2.1\n", true);
        auto b = t3.read_new(p, 65536);
        CHECK(b.data == "Failed password for alice from 192.0.2.1\n");
        t3.commit(b.cursor);
    }

    // A line longer than one read does not stop the tail, and small reads
    // lose nothing.
    {
        const std::string p = (dir / "long.log").string();
        write_file(p, "");
        LogTailTracker t3((dir / "long.state").string());
        t3.commit(t3.read_new(p, 100).cursor);
        const std::string body = "before\n" + std::string(450, 'x') + "\nafter 1\nafter 2\n";
        write_file(p, body, true);
        std::string seen;
        for (int i = 0; i < 20; ++i) {
            auto r = t3.read_new(p, 100);
            CHECK(r.data.size() <= 100);
            seen += r.data;
            t3.commit(r.cursor);
        }
        CHECK(seen == body);
    }

    // More left in the rotated file than one read holds: all of it arrives,
    // then the new file's lines. The rotated file's last line has no newline.
    {
        const std::string p = (dir / "burst.log").string();
        write_file(p, "");
        LogTailTracker t3((dir / "burst.state").string());
        t3.commit(t3.read_new(p, 100).cursor);
        std::string old_body;
        for (int i = 0; i < 40; ++i) old_body += "old line " + std::to_string(i) + "\n";
        write_file(p, old_body + "cut off", true);
        std::filesystem::rename(p, p + ".1");
        write_file(p, "new line\n");
        std::string seen;
        for (int i = 0; i < 20; ++i) {
            auto r = t3.read_new(p, 100);
            seen += r.data;
            t3.commit(r.cursor);
        }
        CHECK(seen == old_body + "cut off\nnew line\n");
    }

    // The disk is full while a position is saved: the last one that was saved
    // stays, so a restart repeats a line and loses none.
    {
        const std::string p = (dir / "full.log").string();
        const std::string full_state = (dir / "full.state").string();
        write_file(p, "");
        LogTailTracker before(full_state);
        before.commit(before.read_new(p, 100).cursor);
        write_file(p, "one line\n", true);
        const auto r = before.read_new(p, 100);
        CHECK(r.data == "one line\n");
        rlimit usual{};
        CHECK(getrlimit(RLIMIT_FSIZE, &usual) == 0);
        rlimit none = usual;
        none.rlim_cur = 0;
        std::signal(SIGXFSZ, SIG_IGN);
        CHECK(setrlimit(RLIMIT_FSIZE, &none) == 0);
        before.commit(r.cursor);
        CHECK(setrlimit(RLIMIT_FSIZE, &usual) == 0);
        LogTailTracker after(full_state);
        CHECK(after.read_new(p, 100).data == "one line\n");
        CHECK(!std::filesystem::exists(full_state + ".new"));
    }

    auto lines = split_log_lines("a\n\nb\r\nc\n");
    CHECK(lines.size() == 3);
    CHECK(lines[0] == "a" && lines[1] == "b" && lines[2] == "c");

    std::filesystem::remove_all(dir);
    TEST_MAIN_RETURN();
}
#endif
