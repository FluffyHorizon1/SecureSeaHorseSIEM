// Which log lines count as delivered (client/src/delivery_ledger.h). The
// agent saved the file offset as soon as the bytes were in its own socket
// buffer, so on a link that had died every line up to the reconnect was
// marked as sent and lost. Now only a PONG confirms what was sent before its
// PING.
#include "test_util.h"
#include "delivery_ledger.h"

#include <chrono>
#include <cstdio>
#include <string>
#include <thread>

#ifndef _WIN32
#include "log_collect.h"
#include <filesystem>
#include <fstream>
#include <unistd.h>
#endif

using Clock = std::chrono::steady_clock;

static void test_ledger() {
    DeliveryLedger<int> l;
    CHECK(!l.unconfirmed());

    l.sent("auth", 10);
    l.sent("auth", 20);
    l.sent("syslog", 5);
    CHECK(l.unconfirmed() && l.unpinged());
    CHECK(l.take_confirmed().empty());  // written is not delivered
    l.ping(0);
    CHECK(l.unconfirmed() && !l.unpinged());
    CHECK(l.take_confirmed().empty());

    // Sent after the PING: its PONG says nothing about this.
    l.sent("auth", 30);
    l.pong(0);
    auto got = l.take_confirmed();
    CHECK(got.size() == 2 && got["auth"] == 20 && got["syslog"] == 5);
    CHECK(l.take_confirmed().empty());
    CHECK(l.unconfirmed());

    // A PING with nothing new, then one PONG that covers two PINGs.
    l.ping(1);
    l.ping(2);
    l.sent("auth", 40);
    l.ping(3);
    l.pong(3);
    got = l.take_confirmed();
    CHECK(got.size() == 1 && got["auth"] == 40);
    CHECK(!l.unconfirmed());

    // An unanswered PING is not covered by an older PONG.
    l.sent("auth", 50);
    l.ping(4);
    l.pong(3);
    CHECK(l.take_confirmed().empty());
    CHECK(l.unconfirmed());
    CHECK(!l.wait_until_confirmed(Clock::now() + std::chrono::milliseconds(20)));

    // The session ended: numbers start again at 0 and confirm nothing old.
    l.reset();
    CHECK(!l.unconfirmed());
    l.sent("auth", 45);
    l.ping(0);
    std::thread receiver([&l] {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
        l.pong(0);
    });
    CHECK(l.wait_until_confirmed(Clock::now() + std::chrono::seconds(10)));
    receiver.join();
    got = l.take_confirmed();
    CHECK(got.size() == 1 && got["auth"] == 45);
}

// The server sends the PING's payload back as it came.
static void test_pong_seq() {
    HeartbeatPayload ping;
    ping.seq = host_to_network32(0x01020304u);
    const char* bytes = reinterpret_cast<const char*>(&ping);
    uint32_t seq = 0;
    CHECK(read_pong_seq(bytes, sizeof(ping), seq) && seq == 0x01020304u);
    CHECK(!read_pong_seq(bytes, sizeof(ping) - 1, seq));
    CHECK(!read_pong_seq(bytes, 0, seq));
}

#ifndef _WIN32
// The agent's use of it: lines written into a dead link are sent again.
static void test_dead_link() {
    const auto dir = std::filesystem::temp_directory_path() / ("seahorse_ledger_" + std::to_string(getpid()));
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    const std::string log = (dir / "auth.log").string();
    const std::string state = (dir / "state").string();
    const std::vector<LogSource> sources = { { log, kAuthSourceLinuxAuth } };
    auto write = [&log](const std::string& line) { std::ofstream(log, std::ios::app) << line << "\n"; };
    write("history");
    LogTailTracker tail(state);
    DeliveryLedger<FileCursor> ledger;
    auto send = [&]() -> std::string {
        CollectedLogs got = collect_new_log_lines(tail, sources, 65536, 1);
        std::string lines;
        for (const auto& r : got.records) lines += r.text + ";";
        for (const auto& c : got.read_to) {
            tail.advance(c);
            ledger.sent(c.path, c);
        }
        return lines;
    };
    auto save = [&] { for (const auto& c : ledger.take_confirmed()) tail.commit(c.second); };
    auto after_restart = [&]() -> std::string {
        LogTailTracker t(state);
        std::string lines;
        for (const auto& r : collect_new_log_lines(t, sources, 65536, 1).records) lines += r.text + ";";
        return lines;
    };

    CHECK(send().empty());
    write("a");
    write("b");
    CHECK(send() == "a;b;");
    CHECK(send().empty());  // read once, although nothing is saved yet
    save();
    CHECK(after_restart() == "a;b;");
    ledger.ping(0);
    write("c");
    CHECK(send() == "c;");
    ledger.pong(0);
    save();
    CHECK(after_restart() == "c;");

    // The link dies: this PING is never answered. The log is rotated on top.
    ledger.ping(1);
    write("d");
    CHECK(send() == "d;");
    std::filesystem::rename(log, log + ".1");
    write("e");
    CHECK(send() == "e;");
    save();
    ledger.reset();
    tail.rewind();
    CHECK(send() == "c;d;e;");
    CHECK(send().empty());
    ledger.ping(0);
    ledger.pong(0);
    save();
    CHECK(after_restart().empty());
    std::filesystem::remove_all(dir);
}
#endif

int main() {
    std::printf("test_delivery_ledger\n");
    test_ledger();
    test_pong_seq();
#ifndef _WIN32
    test_dead_link();
#endif
    TEST_MAIN_RETURN();
}
