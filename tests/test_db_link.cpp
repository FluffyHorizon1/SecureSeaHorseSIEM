// PgLink against a stand-in for libpq (fake_libpq.h): the session, the clock of
// the server, waiting for an answer, and a connection that ends.
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <functional>
#include <string>
#include <thread>

#include "fake_libpq.h"
#include "test_util.h"
#include "db_link.h"

using Clock = std::chrono::steady_clock;

static double seconds_since(Clock::time_point t0) {
    return std::chrono::duration<double>(Clock::now() - t0).count();
}

static PgLink::KeepWaiting for_ms(int ms) {
    return [ms](Clock::duration waited) { return waited < std::chrono::milliseconds(ms); };
}

static int64_t wall_us() {
    return std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

// The limits outlive the statement that sets them, and a host that has gone is
// noticed.
static void a_link_prepares_its_session() {
    std::printf(" the session\n");
    fake_pg::reset();
    PgLink link(1234, 56, nullptr);
    std::string why;
    CHECK(link.open(DbConfig{}, true, for_ms(1000), why) && link.up());
    CHECK(link.exchange("SELECT n FROM t", nullptr, for_ms(1000)).ok());
    auto st = fake_pg::statements("SELECT n FROM t");
    CHECK(st.size() == 1 && st[0].settings["statement_timeout"] == "1234"
          && st[0].settings["lock_timeout"] == "56" && st[0].settings["client_min_messages"] == "warning");
    auto connect = fake_pg::last_connect();
    CHECK(connect["keepalives"] == "1");
    for (const char* k : {"connect_timeout", "keepalives_idle", "keepalives_interval", "keepalives_count"})
        CHECK(std::atoi(connect[k].c_str()) >= 1 && std::atoi(connect[k].c_str()) <= 60);
    CHECK(std::atoi(connect["tcp_user_timeout"].c_str()) >= 1000);
    CHECK(connect["target_session_attrs"] == "read-write");

    // A standby takes queries, but no rows.
    fake_pg::set_read_only(true);
    CHECK(!link.open(DbConfig{}, true, for_ms(1000), why) && !link.up()
          && fake_pg::contains(why, "takes no rows"));
    CHECK(link.open(DbConfig{}, false, for_ms(1000), why) && link.up());
    CHECK(fake_pg::last_connect()["target_session_attrs"] == "any");
    fake_pg::set_read_only(false);

    // The connection ends behind the answer: there is no session.
    fake_pg::set_hook([](pg_conn*, const std::string& sql, pg_result& res) {
        if (!fake_pg::contains(sql, "set_config(")) return false;
        res.status = PGRES_TUPLES_OK;
        res.names = {"a", "b", "c", "d"};
        res.rows = {{"", "", "", "off"}};
        res.then_lost = true;
        return true;
    });
    why.clear();
    CHECK(!link.open(DbConfig{}, true, for_ms(1000), why) && !link.up() && !why.empty());
}

// Rows get the time of the server, also after its clock was set, or on another
// server.
static void a_link_follows_the_clock_of_the_server() {
    std::printf(" the clock of the server\n");
    fake_pg::reset();
    const int64_t hour = 3600ll * 1000000;
    const auto ahead = [](const PgLink& l) { return l.server_time_us(Clock::now()) - wall_us(); };
    const auto close_to = [](int64_t a, int64_t b) { return a - b < 500000 && b - a < 500000; };
    const auto asked = [] { return fake_pg::statements("clock_timestamp()").size(); };
    fake_pg::set_clock_ahead_us(hour);
    PgLink link(1000, 100, nullptr);
    std::string why;
    CHECK(link.open(DbConfig{}, true, for_ms(1000), why));
    CHECK(link.compare_clocks(std::chrono::hours(1), for_ms(1000)) && close_to(ahead(link), hour) && asked() == 1);
    fake_pg::set_clock_ahead_us(-hour);
    CHECK(link.compare_clocks(std::chrono::hours(1), for_ms(1000)) && close_to(ahead(link), hour) && asked() == 1);
    CHECK(link.compare_clocks(std::chrono::seconds(0), for_ms(1000)) && close_to(ahead(link), -hour) && asked() == 2);
    // On a new connection the last comparison does not count.
    fake_pg::set_clock_ahead_us(0);
    CHECK(link.open(DbConfig{}, true, for_ms(1000), why));
    CHECK(link.compare_clocks(std::chrono::hours(1), for_ms(1000)) && close_to(ahead(link), 0) && asked() == 3);

    // An answer that took long is asked for again, but not for ever: the way to
    // the server can be long. The quickest one counts.
    int question = 0;
    fake_pg::set_hook([&](pg_conn*, const std::string& sql, pg_result&) {
        if (!fake_pg::contains(sql, "clock_timestamp()")) return false;
        const int ms[] = {1200, 150, 900};
        std::this_thread::sleep_for(std::chrono::milliseconds(ms[question++ % 3]));
        return false;
    });
    CHECK(link.compare_clocks(std::chrono::seconds(0), for_ms(5000)) && question == 3);
    CHECK(ahead(link) > -250000 && ahead(link) < 250000);

    // No answer, and an answer that is no number.
    fake_pg::set_hook([](pg_conn*, const std::string& sql, pg_result& res) {
        if (!fake_pg::contains(sql, "clock_timestamp()")) return false;
        res.status = PGRES_TUPLES_OK;
        res.names = {"clock"};
        res.rows = {{"soon"}};
        return true;
    });
    CHECK(!link.compare_clocks(std::chrono::seconds(0), for_ms(1000)));
    fake_pg::set_hook(nullptr);
    fake_pg::hold("clock_timestamp()");
    CHECK(!link.compare_clocks(std::chrono::seconds(0), for_ms(50)) && !link.up());
    fake_pg::release();
}

// A large statement goes out as fast as the socket takes it, and a wait costs no
// processor time.
static void a_link_waits_in_steps() {
    std::printf(" waiting for an answer\n");
    fake_pg::reset();
    PgLink link(1000, 100, nullptr);
    std::string why;
    CHECK(link.open(DbConfig{}, true, for_ms(1000), why));
    fake_pg::set_flushes(12);
    auto t0 = Clock::now();
    CHECK(link.exchange("SELECT n FROM t", nullptr, for_ms(5000)).ok());
    CHECK(seconds_since(t0) < 0.9);
    fake_pg::set_flushes(0);
    t0 = Clock::now();
    bool all = true;
    for (int i = 0; i < 300; ++i) all = all && link.exchange("SELECT n FROM t", nullptr, for_ms(5000)).ok();
    CHECK(all && seconds_since(t0) < 1.5);                      // a round trip costs next to nothing

    fake_pg::hold("SELECT n");
    t0 = Clock::now();
#ifndef _WIN32
    const std::clock_t busy = std::clock();
#endif
    PgLink::Answer a = link.exchange("SELECT n FROM t", nullptr, for_ms(300));
    CHECK(a.given_up && !a.lost && !a.ok() && a.why == "no answer" && !link.up());
    CHECK(seconds_since(t0) >= 0.3 && seconds_since(t0) < 2.0);
#ifndef _WIN32
    CHECK(static_cast<double>(std::clock() - busy) / CLOCKS_PER_SEC < 0.15);
#endif
    fake_pg::release();
    a = link.exchange("SELECT n FROM t", nullptr, for_ms(300));
    CHECK(a.lost && !a.ok() && !a.why.empty());                 // it was closed

    CHECK(link.open(DbConfig{}, true, for_ms(1000), why));
    fake_pg::drop_connections();
    a = link.exchange("SELECT n FROM t", nullptr, for_ms(300));
    CHECK(a.lost && !link.up() && a.state() == "57P01");
    CHECK(fake_pg::contains(a.why, "server closed the connection"));
}

#ifndef _WIN32      // its timers are not fine enough for this
// An answer that takes a moment is taken when it comes, and not at the next step.
static void an_answer_is_taken_when_it_comes() {
    std::printf(" answers that take a moment\n");
    fake_pg::reset();
    PgLink link(1000, 100, nullptr);
    std::string why;
    CHECK(link.open(DbConfig{}, true, for_ms(1000), why));
    std::atomic<bool> over{false};
    std::thread server([&] {
        while (!over) {
            std::this_thread::sleep_for(std::chrono::microseconds(300));
            if (fake_pg::held_statements() == 1) fake_pg::release();
        }
    });
    const auto t0 = Clock::now();
    bool all = true;
    for (int i = 0; i < 300; ++i) {
        fake_pg::hold("SELECT n");
        all = all && link.exchange("SELECT n FROM t", nullptr, for_ms(5000)).ok();
    }
    const double took = seconds_since(t0);
    over = true;
    server.join();
    CHECK(all && took < 1.5);
}
#endif

// What the statement did, and whether it is committed.
static void an_answer_is_complete_or_it_is_not() {
    std::printf(" the end of an answer\n");
    fake_pg::reset();
    PgLink link(1000, 100, nullptr);
    std::string why;
    const auto ask = [&](const std::function<void(pg_result&)>& how) {
        fake_pg::set_hook([how](pg_conn*, const std::string& sql, pg_result& res) {
            if (sql != "DELETE FROM t") return false;
            how(res);
            return true;
        });
        CHECK(link.up() || link.open(DbConfig{}, true, for_ms(1000), why));
        return link.exchange("DELETE FROM t", nullptr, for_ms(1000));
    };
    PgLink::Answer a = ask([](pg_result&) {});
    CHECK(a.ok() && a.ran && !a.lost && a.state().empty() && link.up());
    a = ask([](pg_result& r) { r.then_ends = true; });
    CHECK(a.ok() && a.ran);                                      // the end came behind it
    CHECK(!link.still_there(why));
    a = ask([](pg_result& r) { r.then_lost = true; });
    CHECK(!a.ok() && a.ran && a.lost && a.state().empty() && !link.up());
    a = ask([](pg_result& r) { r.then_sqlstate = "40001"; });
    CHECK(!a.ok() && a.ran && !a.lost && a.state() == "40001" && a.why == "refused at commit" && link.up());
    a = ask([](pg_result& r) { fake_pg::refuse(r, "57P01", "FATAL:  bye"); r.then_lost = true; });
    CHECK(!a.ok() && !a.ran && a.lost && a.state() == "57P01");
    a = ask([](pg_result& r) { r.lost = true; });
    CHECK(!a.ok() && !a.ran && a.lost && a.state().empty() && !a.why.empty());
}

static void an_idle_link_notices_its_end() {
    std::printf(" an idle connection ends\n");
    fake_pg::reset();
    std::string said, why;
    PgLink link(1000, 100, [&](const std::string& m) { said = m; });
    CHECK(link.open(DbConfig{}, true, for_ms(1000), why) && link.still_there(why) && link.up());
    fake_pg::drop_connections();
    CHECK(!link.still_there(why) && !link.up());                 // the first time it is asked
    CHECK(said == "FATAL: terminating connection due to administrator command");
    CHECK(fake_pg::contains(why, "server closed the connection unexpectedly"));
    CHECK(why.back() != ' ' && why.find('\n') == std::string::npos);
}

int main() {
    std::printf("test_db_link\n");
    a_link_prepares_its_session();
    a_link_follows_the_clock_of_the_server();
    a_link_waits_in_steps();
#ifndef _WIN32
    an_answer_is_taken_when_it_comes();
#endif
    an_answer_is_complete_or_it_is_not();
    an_idle_link_notices_its_end();
    CHECK(fake_pg::misuse() == 0);
    TEST_MAIN_RETURN();
}
