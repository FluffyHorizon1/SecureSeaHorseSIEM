// PgStore against a stand-in for libpq (fake_libpq.h): what reaches the
// database, and what happens to a row when the database is not well.
//
// Rows are stored by PgStore's own thread, so a test waits for it with
// wait_until_stored() before it looks at what arrived.
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <memory>
#include <mutex>
#include <new>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "fake_libpq.h"
#include "test_util.h"
#include "db_layer.h"
#include "db_rest.h"

using Clock = std::chrono::steady_clock;
using Texts = std::vector<std::string>;
using Label = PgStore::LabelResult;

static std::mutex& log_mu() { static std::mutex m; return m; }
static Texts& db_log() { static Texts l; return l; }
// The next line that contains this cannot be written, as when there is no memory.
static std::string& log_fails_at() { static std::string s; return s; }

// server.cpp supplies this in the product.
void PgStore::log_msg(const std::string& msg, bool) {
    (void)logger_;
    std::lock_guard<std::mutex> lock(log_mu());
    if (!log_fails_at().empty() && fake_pg::contains(msg, log_fails_at())) {
        log_fails_at().clear();
        throw std::bad_alloc();
    }
    db_log().push_back(msg);
}

static void reset() {
    fake_pg::reset();
    std::lock_guard<std::mutex> lock(log_mu());
    db_log().clear();
}

static size_t log_lines(const std::string& text) {
    std::lock_guard<std::mutex> lock(log_mu());
    size_t n = 0;
    for (const auto& l : db_log()) if (fake_pg::contains(l, text)) ++n;
    return n;
}

static bool logged(const std::string& text) { return log_lines(text) > 0; }

static void sleep_ms(int ms) { std::this_thread::sleep_for(std::chrono::milliseconds(ms)); }

static int64_t wall_us() {
    return std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

static double seconds_since(Clock::time_point t0) {
    return std::chrono::duration<double>(Clock::now() - t0).count();
}

static bool wait_for(const std::function<bool()>& happened, int ms = 10000) {
    const auto until = Clock::now() + std::chrono::milliseconds(ms);
    while (!happened()) {
        if (Clock::now() >= until) return false;
        sleep_ms(5);
    }
    return true;
}

// With a twentieth of the pauses the product makes.
static DbConfig quick() {
    DbConfig cfg;
    cfg.pause_ms = 100;
    return cfg;
}

static bool stored(PgStore& db) { return db.wait_until_stored(10000); }

// Value number `index` of every row that is in `table`, in the order it was stored.
static Texts values_in(const std::string& table, size_t index) {
    Texts out;
    for (const auto& row : fake_pg::rows_in(table)) out.push_back(row.size() > index ? row[index] : "<none>");
    return out;
}

static std::string last_value(const std::string& table, size_t index) {
    const Texts v = values_in(table, index);
    return v.empty() ? "<none>" : v.back();
}

static size_t rows_stored() {
    size_t n = 0;
    for (const auto& s : fake_pg::statements("INSERT INTO ")) if (s.stored) n += s.rows.size();
    return n;
}

static const char* const kTableNames[6] = {
    "telemetry", "security_events", "threat_detections", "ioc_matches", "fim_events", "alert_history"
};
// Where insert_into() puts its text, and how many values a row has.
static const size_t kTextAt[6] = {2, 3, 4, 4, 4, 3};
static const size_t kValues[6] = {14, 8, 13, 12, 13, 9};

static bool insert_into(PgStore& db, size_t table, const std::string& text, int32_t device = 1) {
    const char* ip = "192.0.2.1";
    switch (table) {
    case 0:  return db.insert_telemetry(device, 1, text.c_str(), ip, "u", 1.0, 1, 1, 1, 1, 1, 1, ip);
    case 1:  return db.insert_security_event(device, 1, ip, text, "high", "c", "m");
    case 2:  return db.insert_threat_detection(device, 1, ip, "c", text, "high", 0.5, "T1", "n", "t", "d", "e");
    case 3:  return db.insert_ioc_match(device, 1, ip, "ip", text, "high", "feed", "log", "T1", "d", "tags");
    case 4:  return db.insert_fim_event(device, 1, ip, "added", text, "", "h", 0, 1, "high", "T1", "d");
    default: return db.insert_alert(device, 1, ip, text, "c", "high", "T1", "d");
    }
}

static Texts texts_in(size_t table) { return values_in(kTableNames[table], kTextAt[table]); }

// The constructor does not wait for the tables. This waits until they are made
// and the writer has nothing to do; it leaves a row in alert_history.
static bool ready(PgStore& db) { return insert_into(db, 5, "ready", 9) && stored(db); }

static bool store_event(PgStore& db, const std::string& text) {
    return db.insert_security_event(7001, 1, "192.0.2.1", "rule", "high", "auth_failure", text);
}

static Texts events() { return values_in("security_events", 6); }

static size_t inserts_into(const std::string& table) {
    return fake_pg::statements("INSERT INTO " + table + " ").size();
}

static Texts numbered(const std::string& name, int from, int to) {
    Texts t;
    for (int i = from; i < to; ++i) t.push_back(name + std::to_string(i));
    return t;
}

// Whether a statement brings a row with this text.
static bool brings(const pg_conn* c, const std::string& text) {
    return std::find(c->sent_params.begin(), c->sent_params.end(), text) != c->sent_params.end();
}

static bool refuse_with(pg_result& res, const std::string& sqlstate) {
    res.status = PGRES_FATAL_ERROR;
    res.sqlstate = sqlstate;
    res.error = "ERROR:  refused with " + sqlstate + "\nDETAIL:  a second line\n";
    return true;
}

// ---- what a row looks like in the database --------------------------------------

// One ill-formed byte used to cost the whole row.
static void ill_formed_text_is_stored() {
    std::printf(" ill-formed text\n");
    reset();
    PgStore db(quick(), nullptr);
    const std::string fffd = "\xEF\xBF\xBD";

    CHECK(store_event(db, "Failed password for invalid user \xE9mile") && stored(db));
    CHECK(events().back() == "Failed password for invalid user " + fffd + "mile");

    CHECK(db.insert_fim_event(7001, 1, "192.0.2.1", "added", "/etc/cron.d/bad\xFF",
                              "", "h", 0, 1, "critical", "T1053", "new file") && stored(db));
    CHECK(last_value("fim_events", 4) == "/etc/cron.d/bad" + fffd);

    CHECK(db.insert_telemetry(7001, 1, "h\xFCte", "192.0.2.1", "M\xFCller", 1.0,
                              1, 1, 1, 1, 1, 1, "192.0.2.1") && stored(db));
    CHECK(last_value("telemetry", 2) == "h" + fffd + "te");
    CHECK(last_value("telemetry", 4) == "M" + fffd + "ller");

    // An agent's 511-byte tail can end inside a character.
    CHECK(store_event(db, "caf\xC3") && stored(db));
    CHECK(events().back() == "caf" + fffd);
    // Text is bound as a C string: a NUL would silently cut off what follows.
    CHECK(store_event(db, std::string("a\0b", 3)) && stored(db));
    CHECK(events().back() == "ab");
    // Well-formed text is not touched.
    CHECK(store_event(db, "caf\xC3\xA9 \xF0\x9F\x94\x92") && stored(db));
    CHECK(events().back() == "caf\xC3\xA9 \xF0\x9F\x94\x92");
    CHECK(db.rows_lost() == 0);

    db.query_json("SELECT n FROM security_events WHERE matched_text = $1", {"M\xFCller"}, 5);
    const auto q = fake_pg::statements("matched_text = $1");
    CHECK(q.size() == 1 && q[0].params.size() == 1 && q[0].params[0] == "M" + fffd + "ller");
}

// A value longer than its column also cost the whole row. The stand-in reads
// the widths from the CREATE TABLE statements, so every column is covered.
static void long_values_are_cut() {
    std::printf(" values longer than their column\n");
    const std::string fffd = "\xEF\xBF\xBD";
    std::string accented;                       // 600 characters, 1200 bytes
    for (int i = 0; i < 600; ++i) accented += "\xC3\xA9";
    const std::string plain(600, 'x');
    const std::string bad(600, '\xFF');

    for (const char* encoding : {"UTF8", "SQL_ASCII"}) {
        for (const std::string& v : {plain, accented, bad}) {
            reset();
            fake_pg::set_encoding(encoding);
            PgStore db(quick(), nullptr);
            const char* c = v.c_str();
            CHECK(db.insert_telemetry(1, 1, c, c, c, 1.0, 1, 1, 1, 1, 1, 1, c));
            CHECK(db.insert_security_event(1, 1, c, v, v, v, v));
            CHECK(db.insert_threat_detection(1, 1, c, v, v, v, 0.5, v, v, v, v, v));
            CHECK(db.insert_ioc_match(1, 1, c, v, v, v, v, v, v, v, v));
            CHECK(db.insert_fim_event(1, 1, c, v, v, v, v, 1, 1, v, v, v));
            CHECK(db.insert_alert(1, 1, c, v, v, v, v, v));
            CHECK(stored(db));
            CHECK(rows_stored() == 6 && db.rows_lost() == 0);
            CHECK(db.set_alert_disposition("1", "benign", v) == Label::Done);
        }
    }

    reset();
    {
        PgStore db(quick(), nullptr);
        // A tunnelling-style DNS name of 249 characters.
        const std::string name = std::string(240, 'q') + ".evil.net";
        CHECK(db.insert_threat_detection(1, 1, "192.0.2.1", "dns_tunnel", name, "high", 0.9,
                                         "T1071.004", "", "", "d", name) && stored(db));
        CHECK(last_value("threat_detections", 4) == name.substr(0, 128));
        CHECK(last_value("threat_detections", 11) == name);
        // Whole characters, counted as PostgreSQL counts them.
        CHECK(store_event(db, accented) && stored(db));
        CHECK(events().back() == accented.substr(0, 1024));

        // A counter above the BIGINT range is refused by PostgreSQL as well.
        CHECK(db.insert_telemetry(1, 1, "h", "i", "u", 1.0, ~0ull, 1, 1, 1, 1, 1, "") && stored(db));
        CHECK(last_value("telemetry", 6) == "9223372036854775807");
    }

    // A database that counts bytes is only known once it is connected, which
    // can be long after the row was taken.
    reset();
    fake_pg::set_encoding("SQL_ASCII");
    fake_pg::set_reachable(false);
    PgStore late(quick(), nullptr);
    CHECK(store_event(late, accented) && store_event(late, "short") && store_event(late, accented + "x"));
    fake_pg::set_reachable(true);
    CHECK(stored(late));
    CHECK(events() == (Texts{accented.substr(0, 512), "short", accented.substr(0, 512)}));
    CHECK(late.rows_lost() == 0);
}

// received_at is when the server took the row, on the clock of the database,
// and grows with every row of a table, also when many arrive at once.
static void the_time_a_row_was_taken_is_kept() {
    std::printf(" received_at\n");
    const auto now_us = [] {
        return std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
    };
    const int64_t hour = 3600ll * 1000000, slack = 300000;
    reset();
    fake_pg::set_clock_ahead_us(hour);
    PgStore db(quick(), nullptr);
    const int64_t before = now_us();
    bool taken = true;
    for (size_t t = 0; t < 6; ++t) taken = taken && insert_into(db, t, "now");
    CHECK(taken && stored(db));
    bool right = true, as_designed = true;
    for (size_t t = 0; t < 6; ++t) {
        const auto st = fake_pg::statements(std::string("INSERT INTO ") + kTableNames[t] + " ");
        as_designed = as_designed && st.size() == 1 && st[0].params.size() == kValues[t]
            && fake_pg::contains(st[0].sql, "received_at) VALUES")
            && fake_pg::contains(st[0].sql, "TIMESTAMPTZ 'epoch' + $" + std::to_string(kValues[t])
                                            + "::bigint * INTERVAL '1 microsecond')");
        const int64_t at = std::stoll(last_value(kTableNames[t], kValues[t] - 1)) - hour;
        right = right && at > before - slack && at < now_us() + slack;
    }
    CHECK(as_designed);
    CHECK(right);

    // Rows that waited, and rows that were taken together.
    fake_pg::hold("INSERT INTO telemetry");
    const int64_t first = now_us();
    CHECK(insert_into(db, 0, "sent and held"));
    CHECK(wait_for([] { return fake_pg::held_statements() == 1; }));
    for (int i = 0; i < 200; ++i) insert_into(db, 0, "waits");
    const int64_t last = now_us();
    sleep_ms(500);
    fake_pg::release();
    CHECK(stored(db));
    const Texts times = values_in("telemetry", kValues[0] - 1);
    CHECK(times.size() == 202);
    bool grows = true;
    for (size_t i = 1; i < times.size(); ++i) grows = grows && std::stoll(times[i]) > std::stoll(times[i - 1]);
    CHECK(grows);
    CHECK(std::stoll(times[1]) - hour > first - slack);
    CHECK(std::stoll(times.back()) - hour < last + slack);       // not the 500 ms later

    // PgBouncer holds back the first question until PostgreSQL is there. An answer
    // that took long says little about the time.
    reset();
    std::atomic<int> asked{0};
    fake_pg::set_hook([&](pg_conn*, const std::string& sql, pg_result&) {
        if (fake_pg::contains(sql, "clock_timestamp()") && ++asked == 1) sleep_ms(1000);
        return false;
    });
    PgStore late(quick(), nullptr);
    const int64_t then = now_us();
    CHECK(insert_into(late, 0, "during it") && stored(late) && asked == 2);
    CHECK(std::llabs(std::stoll(last_value("telemetry", kValues[0] - 1)) - then) < slack);
}

// ---- connecting -------------------------------------------------------------------

// The settings used to be pasted into one string, so a space in db_pass broke
// the connection and put part of the password in server.log.
static void settings_are_not_parsed() {
    std::printf(" connection settings\n");
    reset();
    DbConfig cfg;
    cfg.host = "db.example";
    cfg.dbname = "sea horse=1";
    cfg.password = "two words' host=203.0.113.1 \\";
    PgStore db(cfg, nullptr);
    auto got = fake_pg::last_connect();
    CHECK(got["host"] == "db.example");
    CHECK(got["port"] == "5432");
    CHECK(got["user"] == "seahorse");
    CHECK(got["password"] == cfg.password);
    CHECK(got["dbname"] == cfg.dbname);
    CHECK(fake_pg::last_expand_dbname() == 0);
    CHECK(got.count("connect_timeout") == 1);
}

// A value in single quotes was the only way to get a space through. It has to
// go on working after an upgrade.
static void quoted_settings_keep_their_meaning() {
    std::printf(" values in quotes\n");
    struct Row { const char* written; const char* means; };
    for (const Row& r : { Row{"'two words'", "two words"}, Row{R"('it\'s a \\')", R"(it's a \)"},
                          Row{"''", ""}, Row{"plain", "plain"}, Row{"it's", "it's"},
                          Row{"'", "'"}, Row{"'open", "'open"}, Row{R"('open\')", R"('open\')"},
                          Row{"'a' b", "'a' b"} }) {
        reset();
        DbConfig cfg;
        cfg.password = r.written;
        PgStore db(cfg, nullptr);
        CHECK(fake_pg::last_connect()["password"] == r.means);
        CHECK(!logged("further setting"));
    }
    reset();
    {
        DbConfig all;
        all.host = "'h'"; all.port = "'1'"; all.dbname = "'d'"; all.user = "'u'";
        PgStore db(all, nullptr);
        auto c = fake_pg::last_connect();
        CHECK(c["host"] == "h" && c["port"] == "1" && c["dbname"] == "d" && c["user"] == "u");
    }
    reset();
    DbConfig cfg;
    cfg.password = "secret sslmode=verify-full";
    PgStore db(cfg, nullptr);
    CHECK(fake_pg::last_connect()["password"] == cfg.password);
    CHECK(logged("db_pass has a further setting"));
    CHECK(!logged("secret"));
}

// db_queue_mb: nothing else than what is written, and never without a word.
static void queue_size_setting() {
    std::printf(" db_queue_mb\n");
    const size_t mb = 1024 * 1024;
    struct Row { const char* written; bool fine; unsigned long long used; };
    for (const Row& r : { Row{"64", true, 64}, Row{"1", true, 1}, Row{"2048", true, 2048},
                          Row{"4096", true, 4096}, Row{"0", false, 1}, Row{"4097", false, 4096},
                          Row{"99999999999999999999999", false, 4096}, Row{"", false, 64},
                          Row{"1G", false, 64}, Row{"64MB", false, 64}, Row{"1,024", false, 64},
                          Row{"-5", false, 64}, Row{"0.5", false, 64}, Row{"unlimited", false, 64} }) {
        size_t bytes = 0;
        CHECK(read_queue_mb(r.written, bytes) == r.fine);
        CHECK(static_cast<unsigned long long>(bytes) / mb == r.used);
    }
}

// The time limits that are in force for a row, a query, and the tables.
static void time_limits() {
    std::printf(" time limits\n");
    reset();
    PgStore db(quick(), nullptr);
    CHECK(store_event(db, "one") && stored(db));
    auto st = fake_pg::statements("INSERT INTO security_events");
    CHECK(st.size() == 1 && st[0].settings["statement_timeout"] == "5000");
    CHECK(st.size() == 1 && st[0].settings["lock_timeout"] == "200");
    CHECK(db.query_json("SELECT n FROM t").status == DbStatus::Ok);
    st = fake_pg::statements("SELECT n FROM t");
    CHECK(st.size() == 1 && st[0].settings["statement_timeout"] == "30000");
    CHECK(st.size() == 1 && st[0].settings["lock_timeout"] == "2000");
    // Building an index on a large table takes as long as it takes, but nobody
    // stands in line for a lock for long: everyone else would wait behind.
    bool as_designed = true;
    for (auto& ddl : fake_pg::statements("CREATE "))
        as_designed = as_designed && ddl.settings["statement_timeout"] == "0"
            && ddl.settings["lock_timeout"] == "10000";
    CHECK(as_designed);
    CHECK(fake_pg::statements("CREATE TABLE").size() == 6);
    CHECK(fake_pg::statements("ON telemetry (received_at)").size() == 1);
    // When the limits for rows cannot be set after that, nothing is sent without.
    reset();
    std::atomic<int> set{0};
    fake_pg::set_hook([&](pg_conn*, const std::string& sql, pg_result& res) {
        return fake_pg::contains(sql, "set_config(") && ++set == 2 && refuse_with(res, "53200");
    });
    PgStore again(quick(), nullptr);
    CHECK(store_event(again, "one") && stored(again) && fake_pg::connect_attempts() == 2);
    st = fake_pg::statements("INSERT INTO security_events");
    CHECK(st.size() == 1 && st[0].settings["statement_timeout"] == "5000");
}

// Every table and every index is made, on columns that exist.
static void tables_and_indexes() {
    std::printf(" tables and indexes\n");
    reset();
    PgStore db(quick(), nullptr);
    CHECK(ready(db));
    CHECK(logged("Database schema verified with indexes.") && !logged("DB exec failed"));
    CHECK(log_lines("Schema OK: ") == 6);
    CHECK(fake_pg::indexes() == (Texts{
        "idx_telemetry_device_ts", "idx_telemetry_received", "idx_events_device_ts", "idx_events_rule",
        "idx_threats_device_ts", "idx_threats_category", "idx_threats_mitre", "idx_ioc_device_ts",
        "idx_ioc_type", "idx_ioc_feed", "idx_fim_device_ts", "idx_fim_change", "idx_fim_path",
        "idx_alert_disposition", "idx_alert_device_ts"}));

    // An index that is there already, because PostgreSQL finished it after the
    // server that had asked for it was stopped, is no error.
    reset();
    fake_pg::set_hook([](pg_conn*, const std::string& sql, pg_result& res) {
        return (fake_pg::contains(sql, "idx_events_rule") && refuse_with(res, "42P07"))
            || (fake_pg::contains(sql, "idx_fim_path") && refuse_with(res, "23505"));
    });
    PgStore again(quick(), nullptr);
    CHECK(ready(again) && logged("Database schema verified with indexes.") && !logged("DB exec failed"));

    // One that could not be made because somebody else was changing the table is
    // made later, on the same connection.
    reset();
    std::atomic<int> locked{2};
    fake_pg::set_hook([&](pg_conn*, const std::string& sql, pg_result& res) {
        return fake_pg::contains(sql, "idx_telemetry_received") && locked-- > 0 && refuse_with(res, "55P03");
    });
    DbConfig cfg = quick();
    cfg.tables_again_ms = 50;
    PgStore later(cfg, nullptr);
    CHECK(ready(later));                                // rows do not wait for it
    CHECK(wait_for([] { return logged("Database schema verified with indexes."); }));
    CHECK(fake_pg::statements("idx_telemetry_received").size() == 3 && fake_pg::indexes().size() > 15);
    CHECK(fake_pg::indexes().back() == "idx_alert_device_ts" && fake_pg::connect_attempts() == 1);
    CHECK(log_lines("Database schema is incomplete") == 1 && log_lines("DB exec failed") == 1);
}

// Rows used to be lost for as long as the database was not there, and the
// tables were only made when the very first connect worked.
static void rows_wait_for_a_database_that_is_late() {
    std::printf(" database not up at start\n");
    reset();
    fake_pg::set_reachable(false);
    const auto t0 = Clock::now();
    PgStore db(quick(), nullptr);
    CHECK(seconds_since(t0) < 3.0);
    CHECK(!db.is_connected());
    CHECK(logged("PostgreSQL connection failed (inserts): connection refused Is it running?"));

    // The rows are kept and no caller waits.
    bool taken = true;
    double slowest = 0;
    for (int i = 0; i < 50; ++i) {
        const auto before = Clock::now();
        taken = taken && store_event(db, "kept " + std::to_string(i));
        slowest = (std::max)(slowest, seconds_since(before));
    }
    CHECK(taken);
    CHECK(slowest < 0.5);
    CHECK(db.backlog().rows == 50 && db.rows_lost() == 0);
    CHECK(fake_pg::connect_attempts() <= 4);
    CHECK(!db.wait_until_stored(300));

    fake_pg::set_reachable(true);
    CHECK(stored(db));
    CHECK(db.is_connected());
    CHECK(fake_pg::statements("CREATE TABLE").size() == 6);
    CHECK(events() == numbered("kept ", 0, 50));
    CHECK(db.backlog().rows == 0 && db.rows_lost() == 0);
    CHECK(!logged("Rows not stored"));
    CHECK(log_lines("PostgreSQL connected (inserts)") == 1);
}

// A server without agent traffic notices by itself that the database is
// there, and that it has gone.
static void the_writer_looks_after_its_connection() {
    std::printf(" without traffic\n");
    reset();
    fake_pg::set_reachable(false);
    PgStore db(quick(), nullptr);
    CHECK(!db.is_connected());
    fake_pg::set_reachable(true);
    CHECK(wait_for([&] { return db.is_connected(); }));
    CHECK(wait_for([] { return logged("Database schema verified"); }));
    CHECK(fake_pg::statements("CREATE TABLE").size() == 6);
    CHECK(wait_for([] { return logged("PostgreSQL connected (inserts)"); }));
    CHECK(ready(db));

    fake_pg::set_reachable(false);
    fake_pg::drop_connections();
    CHECK(wait_for([&] { return !db.is_connected(); }, 4000));
    // Why it ended is in the log, and not on stderr. That it did is not said
    // again: the log has a line about this connection that is seconds old.
    CHECK(logged("PostgreSQL says: FATAL: terminating connection due to administrator command"));
    CHECK(!logged("PostgreSQL connection lost"));
    fake_pg::set_reachable(true);
    CHECK(wait_for([&] { return db.is_connected(); }));
    // The tables are not checked again on every reconnect.
    CHECK(fake_pg::statements("CREATE TABLE").size() == 6);
    CHECK(db.rows_lost() == 0);
}

// The server used to accept no agent until every index was built.
static void start_does_not_wait_for_the_tables() {
    std::printf(" tables and indexes on a busy database\n");
    reset();
    fake_pg::hold("ON telemetry (received_at)");
    const auto t0 = Clock::now();
    DbConfig cfg = quick();
    cfg.silent_after_ms = 200;
    PgStore db(cfg, nullptr);
    CHECK(seconds_since(t0) < 3.0);
    CHECK(wait_for([] { return fake_pg::held_statements() == 1; }));

    CHECK(store_event(db, "one") && insert_into(db, 0, "two") && store_event(db, "three"));
    CHECK(db.backlog().rows == 3);
    CHECK(!db.wait_until_stored(500));
    CHECK(rows_stored() == 0);
    // This is no outage.
    CHECK(db.is_connected());
    CHECK(logged("PostgreSQL has been busy with the tables and indexes for"));
    CHECK(!logged("has not answered an INSERT"));

    fake_pg::release();
    CHECK(stored(db));
    CHECK(rows_stored() == 3 && logged("PostgreSQL has finished with the tables and indexes."));
    CHECK(log_lines("PostgreSQL has been busy with the tables") == 1);
    CHECK(events() == (Texts{"one", "three"}));
    // The limits for rows were set after the tables, and before the first row.
    auto rows = fake_pg::statements("INSERT INTO ");
    CHECK(!rows.empty() && rows[0].settings["statement_timeout"] == "5000");
    CHECK(db.rows_lost() == 0);
}

// A standby answers and takes no rows. That is not a reason to give rows up.
static void a_server_that_takes_no_rows() {
    std::printf(" read-only server\n");
    reset();
    fake_pg::set_read_only(true);
    PgStore db(quick(), nullptr);
    CHECK(!db.is_connected());
    CHECK(logged("the server takes no rows"));
    CHECK(fake_pg::statements("CREATE ").empty());
    CHECK(store_event(db, "one"));
    // It can still be read from.
    CHECK(db.query_json("SELECT n FROM t").status == DbStatus::Ok);
    fake_pg::set_read_only(false);
    CHECK(stored(db) && events() == (Texts{"one"}) && db.is_connected());

    // It becomes a standby while it is in use, and another one takes over.
    fake_pg::set_read_only(true);
    CHECK(store_event(db, "two"));
    CHECK(wait_for([&] { return !db.is_connected(); }));
    sleep_ms(300);
    CHECK(db.backlog().rows == 1 && db.rows_lost() == 0);
    fake_pg::set_read_only(false);
    CHECK(stored(db) && events() == (Texts{"one", "two"}) && db.rows_lost() == 0);
}

// ---- failures -----------------------------------------------------------------------

// A row used to be lost for each time the database had been restarted.
static void rows_survive_a_restart() {
    std::printf(" database restarted\n");
    reset();
    PgStore db(quick(), nullptr);
    CHECK(store_event(db, "one") && stored(db));
    CHECK(db.query_json("SELECT n FROM t").status == DbStatus::Ok);
    CHECK(fake_pg::connect_attempts() == 2);            // inserts and queries

    fake_pg::drop_connections();
    CHECK(store_event(db, "two") && stored(db));
    CHECK(events() == (Texts{"one", "two"}));
    CHECK(db.rows_lost() == 0);

    const DbQueryResult q = db.query_json("SELECT n FROM t");
    CHECK(q.status == DbStatus::Ok);
    CHECK(q.json == "[{\"n\":7}]");
    int64_t n = 0;
    fake_pg::drop_connections();
    CHECK(db.count_table("fim_events", n) && n == 7);
    fake_pg::drop_connections();
    CHECK(db.set_alert_disposition("1", "benign", "alice") == Label::Done);

    // The tables are not checked again on every reconnect.
    CHECK(fake_pg::statements("CREATE TABLE").size() == 6);
}

// PostgreSQL says that a row was inserted before it commits. After that it can
// still refuse the row, or the connection can end: a server that is stopped at
// once, or whose other process has crashed, sends "INSERT 0 1" and stores
// nothing. So the row is sent again, although it may be there already.
static void answers_in_two_parts() {
    std::printf(" answers in two parts\n");
    reset();
    std::atomic<int> sent{0};
    fake_pg::set_hook([&](pg_conn* c, const std::string& sql, pg_result& res) {
        if (!fake_pg::contains(sql, "INSERT INTO ")) return false;
        ++sent;
        const bool first = sent == 1;
        if (brings(c, "not committed")) { res.then_lost = first; res.committed = !first; }
        if (brings(c, "committed, but")) res.then_lost = first;
        if (brings(c, "last words")) res.then_ends = true;
        if (brings(c, "refused")) res.then_sqlstate = "23503";      // a deferred constraint
        if (brings(c, "not yet") && first) res.then_sqlstate = "40001";
        return true;
    });
    PgStore db(quick(), nullptr);
    const auto send = [&](const char* text) {
        sent = 0;
        return store_event(db, text) && stored(db);
    };
    CHECK(send("not committed") && sent == 2 && events() == (Texts{"not committed"}));
    CHECK(send("committed, but") && sent == 2 && events().size() == 3);
    // Here the answer is complete, and the connection ends behind it.
    CHECK(send("last words") && sent == 1 && events().size() == 4);
    CHECK(db.rows_lost() == 0);
    CHECK(send("refused") && sent == 1 && events().size() == 4 && db.rows_lost() == 1);
    CHECK(send("not yet") && sent == 2 && events().back() == "not yet" && db.rows_lost() == 1);
}

// When PostgreSQL says why it ends the connection, or had run the INSERT, it is
// hardly the row. It gets more tries than one that ends it without a word, but
// not for ever.
static void a_connection_that_ends_for_a_reason() {
    std::printf(" the connection ends, and PostgreSQL says why\n");
    reset();
    std::atomic<int> sent{0}, times{0};
    fake_pg::set_hook([&](pg_conn* c, const std::string&, pg_result& res) {
        if (!brings(c, "told") && !brings(c, "ran")) return false;
        if (++sent > times) return false;
        if (brings(c, "told")) fake_pg::refuse(res, "57P01", "terminating connection due to administrator command");
        res.then_lost = true;
        res.committed = false;
        return true;
    });
    DbConfig cfg = quick();
    cfg.pause_ms = 8;                                   // the writer connects at most 1000 times a second
    PgStore db(cfg, nullptr);
    Texts expect;
    for (const char* text : {"told", "ran"}) {
        sent = 0;
        times = 9;
        CHECK(store_event(db, text) && stored(db));
        expect.push_back(text);
        CHECK(sent == 10 && events() == expect && db.rows_lost() == 0);
    }
    for (const char* text : {"told", "ran"}) {
        const uint64_t lost = db.rows_lost();
        sent = 0;
        times = 1000;
        CHECK(store_event(db, text) && stored(db));
        CHECK(sent == 10 && events() == expect && db.rows_lost() == lost + 1);
    }
}

// A row whose statement ends the connection every time (a filter between the
// two machines that sees an attack in it, or a row PostgreSQL cannot survive)
// would keep every other row out of the database for ever.
static void a_row_that_ends_the_connection_is_given_up() {
    std::printf(" a row that ends the connection\n");
    reset();
    std::atomic<int> sent{0};
    fake_pg::set_hook([&](pg_conn* c, const std::string&, pg_result& res) {
        if (!brings(c, "poison")) return false;
        ++sent;
        res.lost = true;
        return true;
    });
    fake_pg::set_reachable(false);
    PgStore db(quick(), nullptr);
    for (int i = 0; i < 5; ++i) store_event(db, "before " + std::to_string(i));
    store_event(db, "poison");
    for (int i = 0; i < 26; ++i) store_event(db, "after " + std::to_string(i));
    for (int i = 0; i < 10; ++i) insert_into(db, 0, "t" + std::to_string(i));
    fake_pg::set_reachable(true);
    CHECK(stored(db));
    Texts expect = numbered("before ", 0, 5);
    for (const auto& t : numbered("after ", 0, 26)) expect.push_back(t);
    CHECK(events() == expect);                          // each once, and in order
    CHECK(texts_in(0) == numbered("t", 0, 10));
    CHECK(sent == 2 && db.rows_lost() == 1);            // with the others, and alone
    CHECK(logged("security_events failed, the row is given up: the connection ended every time"));

    // An attacker can send many of them. The rows of all other tables go first.
    for (int i = 0; i < 40; ++i) store_event(db, "poison");
    for (int i = 0; i < 200; ++i) insert_into(db, 0, "u" + std::to_string(i));
    CHECK(wait_for([] { return texts_in(0).size() == 210; }));
    CHECK(db.rows_lost() < 20);
    CHECK(store_event(db, "last"));
    CHECK(stored(db));
    CHECK(db.rows_lost() == 41 && events().back() == "last");
    CHECK(log_lines("PostgreSQL connection lost") <= 1);
}

// A connection that ended is made again at once, and is not made again and
// again in a loop when every one of them ends.
static void connections_that_go_on_ending() {
    std::printf(" every connection ends\n");
    reset();
    fake_pg::set_hook([](pg_conn*, const std::string& sql, pg_result& res) {
        res.lost = fake_pg::contains(sql, "INSERT INTO ");
        return res.lost;
    });
    {
        PgStore db(DbConfig{}, nullptr);                // with the pauses of the product
        const auto t0 = Clock::now();
        for (int i = 0; i < 100; ++i) store_event(db, "x");
        sleep_ms(1500);
        const int attempts = fake_pg::connect_attempts();
        CHECK(attempts >= 3 && attempts <= 2 + static_cast<int>(4 * seconds_since(t0)));
        CHECK(db.backlog().rows > 80);
    }

    // A connection that has stored a row was of use. Then there is no reason to wait.
    reset();
    fake_pg::set_hook([](pg_conn* c, const std::string&, pg_result& res) {
        return res.lost = brings(c, "poison");
    });
    fake_pg::hold("INSERT INTO ");
    PgStore other(DbConfig{}, nullptr);
    for (int i = 0; i < 30; ++i) { store_event(other, "poison"); store_event(other, "good"); }
    const auto t1 = Clock::now();
    fake_pg::release();
    CHECK(stored(other) && events() == Texts(30, "good") && other.rows_lost() == 30);
    CHECK(seconds_since(t1) < 4.0);                     // and not a quarter of a second for each
}

// One locked table: its rows wait, in order, and the other tables go on.
// Its rows used to be given up.
static void a_locked_table_waits_alone() {
    std::printf(" one table locked\n");
    reset();
    std::atomic<bool> locked{true};
    fake_pg::set_hook([&](pg_conn*, const std::string& sql, pg_result& res) {
        return locked && fake_pg::contains(sql, "INSERT INTO security_events") && refuse_with(res, "55P03");
    });
    DbConfig cfg = quick();
    cfg.pause_ms = 200;
    PgStore db(cfg, nullptr);
    const auto t0 = Clock::now();
    CHECK(store_event(db, "e1") && store_event(db, "e2"));
    CHECK(insert_into(db, 5, "a1") && insert_into(db, 0, "t1"));
    CHECK(wait_for([] { return texts_in(5).size() == 1 && texts_in(0).size() == 1; }));
    // Tried, then left alone for a while: 0.2 seconds, then 0.4.
    CHECK(inserts_into("security_events") <= 2 || seconds_since(t0) > 0.5);
    CHECK(wait_for([&] { return db.backlog().rows == 2; }) && db.rows_lost() == 0);
    CHECK(db.is_connected());
    CHECK(fake_pg::connect_attempts() == 1);
    CHECK(insert_into(db, 5, "a2"));
    CHECK(wait_for([] { return texts_in(5).size() == 2; }));
    // One line, on one line.
    CHECK(log_lines("DB INSERT into security_events has to wait: ERROR: refused with 55P03 DETAIL: a second line") == 1);

    // The longer it lasts the less often it is tried: after 0.2, 0.4, 0.8 seconds.
    sleep_ms(1200);
    CHECK(inserts_into("security_events") <= 5);
    locked = false;
    CHECK(stored(db));
    CHECK(events() == (Texts{"e1", "e2"}));
    CHECK(db.rows_lost() == 0);
}

// What becomes of a row depends on what PostgreSQL said: the first row for
// each table gets the answer, the second is taken.
static void the_answer_decides() {
    std::printf(" answers that pass, and answers that do not\n");
    const auto first_gets = [](const Texts& codes, bool passes) {
        fake_pg::set_hook([codes, passes](pg_conn* c, const std::string& sql, pg_result& res) {
            for (size_t t = 0; t < codes.size(); ++t)
                if (fake_pg::contains(sql, std::string("INSERT INTO ") + kTableNames[t] + " ")
                    && brings(c, "first " + std::to_string(t))) {
                    // Once for what passes, always for what does not.
                    const auto before = fake_pg::statements(std::string("INSERT INTO ") + kTableNames[t] + " ");
                    if (passes && !before.empty()) return false;
                    if (!passes) res.constraint = "c";
                    return refuse_with(res, codes[t]);
                }
            return false;
        });
    };

    // A lock, a serialization failure, no memory or disk, an I/O error: the row is
    // kept and stored later, and no other row of its table is stored before it.
    for (const Texts& codes : {Texts{"55P03", "40001", "53100", "58030", "40P01", "53200"}}) {
        reset();
        first_gets(codes, true);
        PgStore db(quick(), nullptr);
        bool taken = true;
        for (size_t t = 0; t < 6; ++t)
            taken = taken && insert_into(db, t, "first " + std::to_string(t)) && insert_into(db, t, "second");
        CHECK(taken);
        CHECK(stored(db));
        bool kept = true;
        for (size_t t = 0; t < 6; ++t) kept = kept && texts_in(t) == (Texts{"first " + std::to_string(t), "second"});
        CHECK(kept);
        CHECK(db.rows_lost() == 0);
        CHECK(fake_pg::connect_attempts() == 1);
        CHECK(log_lines("has to wait: ERROR: refused with") == 6);
    }

    // A time limit, an internal error, a missing table, column or right; a column
    // that was added or changed, no partition for the row, an error nobody has
    // thought of: it can be the row or the table. Neither row is lost.
    for (const Texts& codes : {Texts{"57014", "XX000", "42P01", "42703", "42501", "42804"},
                               Texts{"23502", "23514", "42883", "0A000", "HV00N", "55000"}}) {
        reset();
        first_gets(codes, true);
        PgStore db(quick(), nullptr);
        bool taken = true;
        for (size_t t = 0; t < 6; ++t)
            taken = taken && insert_into(db, t, "first " + std::to_string(t)) && insert_into(db, t, "second");
        CHECK(taken);
        CHECK(stored(db));
        bool kept = true;
        for (size_t t = 0; t < 6; ++t) {
            Texts both = texts_in(t);
            std::sort(both.begin(), both.end());
            kept = kept && both == (Texts{"first " + std::to_string(t), "second"});
        }
        CHECK(kept);
        CHECK(db.rows_lost() == 0 && fake_pg::connect_attempts() == 1);
    }

    // A value PostgreSQL will not take, a row a constraint or a trigger refuses:
    // the same row would be refused again. It is given up, and the next one is
    // not held up.
    {
        reset();
        first_gets({"22001", "22P02", "23503", "23514", "P0001", "54000"}, false);
        PgStore db(quick(), nullptr);
        const auto t0 = Clock::now();
        bool taken = true;
        for (size_t t = 0; t < 6; ++t)
            taken = taken && insert_into(db, t, "first " + std::to_string(t)) && insert_into(db, t, "second");
        CHECK(taken);
        CHECK(stored(db));
        CHECK(seconds_since(t0) < 5.0);
        bool gone = true;
        for (size_t t = 0; t < 6; ++t) gone = gone && texts_in(t) == (Texts{"second"});
        CHECK(gone);
        CHECK(db.rows_lost() == 6);
        CHECK(fake_pg::connect_attempts() == 1);
        CHECK(log_lines("failed, the row is given up: ERROR: refused with") == 6);
        CHECK(wait_for([] { return logged("(0 for lack of room, "); }));
    }

    // The connection is of no use: a protocol error, a server that shuts down.
    // The row is stored on a new one.
    for (const char* code : {"08006", "57P01", "57P05"}) {
        reset();
        first_gets({code}, true);
        PgStore db(quick(), nullptr);
        CHECK(insert_into(db, 0, "first 0") && insert_into(db, 0, "second"));
        CHECK(stored(db));
        CHECK(texts_in(0) == (Texts{"first 0", "second"}));
        CHECK(fake_pg::connect_attempts() == 2);
        CHECK(db.rows_lost() == 0);
    }
}

// PostgreSQL refuses one row every time, for a reason that can be the table as
// well: a policy or a trigger that does not take the rows of one device, a row for
// which a trigger never comes to an end. As long as nothing else can be tried it
// waits. When others of its table are stored, it was the row.
static void one_row_does_not_hold_up_its_table() {
    std::printf(" a row that never works\n");
    for (const char* code : {"42501", "57014", "42P01", "HV00N"}) {
        reset();
        std::atomic<int> sent{0};
        fake_pg::set_hook([&, code](pg_conn* c, const std::string&, pg_result& res) {
            return brings(c, "bad") && ++sent && refuse_with(res, code);
        });
        DbConfig cfg = quick();
        cfg.pause_ms = 50;
        PgStore db(cfg, nullptr);
        CHECK(ready(db));
        CHECK(insert_into(db, 4, "bad", 7));
        CHECK(wait_for([&] { return sent >= 3; }));
        CHECK(db.backlog().rows == 1 && db.rows_lost() == 0);
        CHECK(log_lines("fim_events has to wait: ERROR: refused with") == 1);
        for (int i = 0; i < 8; ++i) insert_into(db, 4, "good", 8);
        CHECK(stored(db) && db.rows_lost() == 1 && texts_in(4) == Texts(8, "good"));
        CHECK(logged(std::string("fim_events failed, the row is given up: ERROR: refused with ") + code));
    }

    // One device sends many of them. The others do not have to wait until they are
    // through.
    reset();
    fake_pg::set_hook([](pg_conn* c, const std::string&, pg_result& res) {
        return brings(c, "bad") && refuse_with(res, "42501");
    });
    PgStore db(quick(), nullptr);
    CHECK(ready(db));
    for (int i = 0; i < 300; ++i) insert_into(db, 4, "bad", 7);
    const auto t0 = Clock::now();
    for (int i = 0; i < 20; ++i) insert_into(db, 4, "good " + std::to_string(i), 10 + i);
    CHECK(wait_for([] { return texts_in(4).size() == 20; }));
    CHECK(seconds_since(t0) < 3.0);
    CHECK(db.rows_lost() < 300);
}

// The same reasons when it is the table: nothing is lost, however long it lasts.
static void a_table_that_takes_nothing_loses_nothing() {
    std::printf(" a table that takes nothing\n");
    reset();
    std::atomic<bool> broken{true};
    fake_pg::set_hook([&](pg_conn*, const std::string& sql, pg_result& res) {
        return broken && fake_pg::contains(sql, "INSERT INTO fim_events") && refuse_with(res, "42501");
    });
    DbConfig cfg = quick();
    cfg.pause_ms = 5;                                   // so that it is tried often
    cfg.tables_again_ms = 100000;
    PgStore db(cfg, nullptr);
    CHECK(ready(db));
    for (int i = 0; i < 100; ++i) insert_into(db, 4, "row " + std::to_string(i), i % 10);
    CHECK(wait_for([] { return inserts_into("fim_events") > 25; }));
    CHECK(insert_into(db, 0, "other table") && wait_for([] { return texts_in(0).size() == 1; }));
    CHECK(db.backlog().rows == 100 && db.rows_lost() == 0);
    broken = false;
    CHECK(stored(db));
    Texts all = texts_in(4), expect = numbered("row ", 0, 100);
    std::sort(all.begin(), all.end());
    std::sort(expect.begin(), expect.end());
    CHECK(all == expect && db.rows_lost() == 0);
}

// Every reason is in the log, also when another line about the table was written
// a moment ago.
static void the_log_has_every_reason() {
    std::printf(" the reasons in the log\n");
    reset();
    std::atomic<bool> locked{true};
    fake_pg::set_hook([&](pg_conn* c, const std::string& sql, pg_result& res) {
        if (!fake_pg::contains(sql, "INSERT INTO security_events")) return false;
        if (locked) return refuse_with(res, "55P03");
        if (brings(c, "too long")) return refuse_with(res, "22001");
        return brings(c, "over the quota") && refuse_with(res, "P0001");
    });
    PgStore db(quick(), nullptr);
    CHECK(store_event(db, "too long") && wait_for([] { return logged("security_events has to wait"); }));
    for (int i = 0; i < 5; ++i) store_event(db, "over the quota");
    CHECK(store_event(db, "too long") && store_event(db, "fits"));
    locked = false;
    CHECK(stored(db) && events() == (Texts{"fits"}) && db.rows_lost() == 7);
    CHECK(log_lines("security_events has to wait: ERROR: refused with 55P03") == 1);
    CHECK(log_lines("security_events failed, the row is given up: ERROR: refused with 22001") == 1);
    CHECK(log_lines("security_events failed, the row is given up: ERROR: refused with P0001") == 1);
}

// A missing table is made again, and its rows wait for that. They used to be
// given up, and nothing was made until the server was restarted.
static void a_missing_table_is_made_again() {
    std::printf(" a table that is gone\n");
    reset();
    DbConfig cfg = quick();
    cfg.tables_again_ms = 100;
    // Somebody has dropped the table, or a column of it.
    for (const char* code : {"42P01", "42703"}) {
        reset();
        PgStore db(cfg, nullptr);
        CHECK(insert_into(db, 4, "one") && stored(db));
        std::atomic<bool> gone{true};
        fake_pg::set_hook([&, code](pg_conn*, const std::string& sql, pg_result& res) {
            if (fake_pg::contains(sql, "CREATE TABLE IF NOT EXISTS fim_events")) gone = false;
            return gone && fake_pg::contains(sql, "INSERT INTO fim_events") && refuse_with(res, code);
        });
        CHECK(insert_into(db, 4, "two") && insert_into(db, 0, "t1"));
        CHECK(stored(db));
        CHECK(texts_in(4) == (Texts{"one", "two"}) && db.rows_lost() == 0);
        CHECK(fake_pg::statements("CREATE TABLE IF NOT EXISTS fim_events").size() == 2);
    }

    // The statement that makes an index ends the connection every time. The rows
    // are stored all the same.
    reset();
    fake_pg::set_hook([&](pg_conn*, const std::string& sql, pg_result& res) {
        return res.lost = fake_pg::contains(sql, "idx_fim_path");
    });
    cfg.tables_again_ms = 60000;
    {
        PgStore db(cfg, nullptr);
        for (size_t t = 0; t < 6; ++t) insert_into(db, t, "row");
        CHECK(stored(db) && rows_stored() == 6 && db.rows_lost() == 0);
        CHECK(fake_pg::statements("idx_fim_path").size() == 2 && fake_pg::connect_attempts() == 3);
    }
    cfg.tables_again_ms = 100;

    // Without the right to make it, that is tried now and then and said once.
    reset();
    fake_pg::set_hook([&](pg_conn*, const std::string& sql, pg_result& res) {
        return (fake_pg::contains(sql, "CREATE ") || fake_pg::contains(sql, "INSERT INTO fim_events"))
            && refuse_with(res, "42501");
    });
    PgStore poor(cfg, nullptr);
    CHECK(insert_into(poor, 4, "one"));
    CHECK(wait_for([] { return logged("Database schema is incomplete"); }));
    const size_t errors = log_lines("DB exec failed: ERROR: refused with 42501");
    CHECK(errors >= 6);
    CHECK(wait_for([] { return fake_pg::statements("CREATE TABLE IF NOT EXISTS telemetry").size() >= 4; }));
    CHECK(log_lines("Database schema is incomplete") == 1);      // it is said once
    CHECK(log_lines("DB exec failed: ERROR: refused with 42501") == errors);
    CHECK(poor.backlog().rows == 1 && poor.rows_lost() == 0);
}

// PostgreSQL keeps the connection open and does not answer: a stopped process,
// storage that hangs, a synchronous standby that is not there. Every agent's
// report used to wait behind the one INSERT.
static void a_silent_database_is_waited_for() {
    std::printf(" database that does not answer\n");
    reset();
    DbConfig cfg = quick();
    cfg.silent_after_ms = 400;
    cfg.answer_within_ms = 400;
    PgStore db(cfg, nullptr);
    CHECK(store_event(db, "before") && stored(db));

    fake_pg::hold("INSERT INTO ");
    bool taken = true;
    double slowest = 0;
    for (int i = 0; i < 20; ++i) {
        const auto before = Clock::now();
        taken = taken && store_event(db, "row " + std::to_string(i));
        slowest = (std::max)(slowest, seconds_since(before));
    }
    CHECK(taken);
    CHECK(slowest < 1.0);
    CHECK(wait_for([&] { return !db.is_connected(); }));
    CHECK(wait_for([] { return logged("PostgreSQL has not answered an INSERT for"); }));
    CHECK(logged("(its process is 1"));
    sleep_ms(500);
    CHECK(db.backlog().rows == 20 && db.rows_lost() == 0);
    CHECK(log_lines("PostgreSQL has not answered an INSERT for") == 1);
    // It is not asked again on a new connection: that would wait in the same
    // place, and could store the row twice.
    CHECK(fake_pg::connect_attempts() == 1);
    CHECK(fake_pg::statements("INSERT INTO ").size() == 1);
    // Queries have their own connection.
    CHECK(db.query_json("SELECT n FROM t").status == DbStatus::Ok);

    fake_pg::release();
    CHECK(stored(db));
    CHECK(db.is_connected());
    CHECK(wait_for([] { return logged("PostgreSQL answers again"); }));
    Texts expect = {"before"};
    for (const auto& t : numbered("row ", 0, 20)) expect.push_back(t);
    CHECK(events() == expect);                          // every row once
    CHECK(db.rows_lost() == 0);

    // A query is given up instead: nothing is lost by that. The next ones are
    // turned away at once for a while, and not kept waiting one after the other.
    fake_pg::hold("SELECT n FROM t");
    auto t0 = Clock::now();
    CHECK(db.query_json("SELECT n FROM t").status == DbStatus::Unavailable);
    CHECK(seconds_since(t0) > 0.3 && seconds_since(t0) < 3.0);
    t0 = Clock::now();
    for (int i = 0; i < 20; ++i) CHECK(db.query_json("SELECT n FROM t").status == DbStatus::Unavailable);
    CHECK(seconds_since(t0) < 0.7);
    CHECK(db.is_connected());                           // for rows
    fake_pg::release();
    CHECK(wait_for([&] { return db.query_json("SELECT n FROM t").status == DbStatus::Ok; }));
}

// When the whole server hangs, an INSERT notices that sooner than a query does.
// The query does not wait to its own end then.
static void a_query_does_not_wait_for_a_silent_database() {
    std::printf(" query on a database that does not answer\n");
    reset();
    DbConfig cfg = quick();
    cfg.silent_after_ms = 100;
    cfg.answer_within_ms = 20000;                       // a tenth of it is left
    PgStore db(cfg, nullptr);
    CHECK(store_event(db, "before") && stored(db));
    CHECK(db.query_json("SELECT n FROM t").status == DbStatus::Ok);
    fake_pg::hold("");                                  // nothing is answered any more
    const auto t0 = Clock::now();
    CHECK(store_event(db, "after"));
    CHECK(db.query_json("SELECT n FROM t").status == DbStatus::Unavailable);
    CHECK(seconds_since(t0) > 1.5 && seconds_since(t0) < 15.0);
    CHECK(!db.is_connected());
    fake_pg::release();
    CHECK(stored(db) && events() == (Texts{"before", "after"}));
    // Queries are not turned away any longer than that.
    CHECK(db.query_json("SELECT n FROM t").status == DbStatus::Ok);
}

// ---- many rows -----------------------------------------------------------------------

// Rows that wait are stored together, and one that is refused costs only itself.
static void waiting_rows_are_stored_together() {
    std::printf(" batches\n");
    reset();
    fake_pg::set_flushes(2);                            // a large statement is sent in parts
    fake_pg::set_hook([](pg_conn* c, const std::string&, pg_result& res) {
        return (brings(c, "row 70") || brings(c, "row 71")) && refuse_with(res, "22021");
    });
    fake_pg::set_reachable(false);
    PgStore db(quick(), nullptr);
    for (int i = 0; i < 300; ++i) store_event(db, "row " + std::to_string(i));
    fake_pg::set_reachable(true);
    CHECK(stored(db));
    Texts expect = numbered("row ", 0, 70);
    for (const auto& t : numbered("row ", 72, 300)) expect.push_back(t);
    CHECK(events() == expect);
    CHECK(db.rows_lost() == 2);
    // 64, then 64 in which two are bad, those one by one, and the rest.
    const auto st = fake_pg::statements("INSERT INTO security_events");
    CHECK(st.size() == 1 + 1 + 64 + 2 + 2 + 1 || st.size() < 75);
    size_t largest = 0;
    for (const auto& s : st) largest = (std::max)(largest, s.rows.size());
    CHECK(largest == 64);
    CHECK(fake_pg::connect_attempts() < 10);

    // Detections do not wait behind a backlog, and a row that comes alone is stored
    // at once.
    reset();
    PgStore other(quick(), nullptr);
    CHECK(ready(other));
    fake_pg::hold("INSERT INTO ");
    for (int i = 0; i < 1000; ++i) insert_into(other, 0, "t", i % 10);
    for (size_t t : {2u, 3u, 5u}) insert_into(other, t, "detection");
    fake_pg::release();
    CHECK(stored(other));
    size_t at = 0, last_detection = 0, last_telemetry = 0;
    for (const auto& s : fake_pg::statements("INSERT INTO ")) {
        ++at;
        (fake_pg::contains(s.sql, "INSERT INTO telemetry") ? last_telemetry : last_detection) = at;
    }
    CHECK(last_detection > 1 && last_detection <= 9 && last_telemetry > 15);
    const auto t0 = Clock::now();
    for (int i = 0; i < 6; ++i) CHECK(store_event(other, "one") && stored(other));
    CHECK(seconds_since(t0) < 2.0);
}

// Rows that PostgreSQL refuses, those of a device that is not in somebody's
// inventory for example, go as fast as it can refuse them. The rows of the
// others behind them must not have to wait.
static void refused_rows_do_not_hold_up_the_others() {
    std::printf(" many rows refused\n");
    reset();
    fake_pg::set_hook([&](pg_conn* c, const std::string& sql, pg_result& res) {
        if (!fake_pg::contains(sql, "INSERT INTO fim_events") || !brings(c, "unknown")) return false;
        res.constraint = "fk_device";
        return refuse_with(res, "23503");
    });
    DbConfig cfg = quick();
    cfg.pause_ms = 60000;
    PgStore db(cfg, nullptr);
    CHECK(ready(db));
    for (int i = 0; i < 2000; ++i) insert_into(db, 4, "unknown", 7);
    insert_into(db, 4, "known", 8);
    CHECK(stored(db));
    CHECK(texts_in(4) == (Texts{"known"}) && db.rows_lost() == 2000);
    CHECK(log_lines("fim_events failed, the row is given up") == 1);
}

// The table whose rows were being stored when the connection ended lets the
// others go first, but not for as long as they have rows.
static void a_restart_does_not_hold_up_a_table() {
    std::printf(" busy tables after a lost connection\n");
    reset();
    std::atomic<bool> ends{true};
    fake_pg::set_hook([&](pg_conn* c, const std::string& sql, pg_result& res) {
        if (!fake_pg::contains(sql, "INSERT INTO ")) return false;
        if (brings(c, "detection") && ends.exchange(false)) { res.lost = true; return true; }
        sleep_ms(1);
        return false;
    });
    PgStore db(quick(), nullptr);
    CHECK(ready(db));
    std::atomic<bool> busy{true};
    std::vector<std::thread> load;
    for (size_t table : {0u, 1u, 3u, 4u, 5u})
        load.emplace_back([&, table] {
            for (int i = 0; busy; ++i) { insert_into(db, table, "x", 10 + static_cast<int32_t>(table)); if (i > 500) sleep_ms(1); }
        });
    sleep_ms(200);
    CHECK(insert_into(db, 2, "detection"));
    CHECK(wait_for([] { return texts_in(2).size() == 1; }, 5000));
    CHECK(!ends && db.backlog().rows > 0);
    busy = false;
    for (auto& t : load) t.join();
    CHECK(stored(db));
}

// The memory for waiting rows is limited. When it is used up, telemetry goes
// first, oldest rows first, and a detection last.
static void no_room_left() {
    std::printf(" no room left\n");
    reset();
    fake_pg::set_reachable(false);
    DbConfig cfg = quick();
    cfg.queue_bytes = 30000;
    PgStore db(cfg, nullptr);
    // Twenty agents with one detection and twenty telemetry rows each.
    for (int i = 0; i < 20; ++i) insert_into(db, 2, "d" + std::to_string(i), i);
    for (int i = 0; i < 400; ++i) insert_into(db, 0, "t" + std::to_string(i), i % 20);
    const uint64_t lost = db.rows_lost();
    CHECK(lost > 200 && lost < 400);
    const PgStore::Backlog b = db.backlog();
    CHECK(b.rows == 420 - lost && b.percent >= 98 && b.percent <= 100);
    CHECK(wait_for([] { return logged("Rows not stored: ") && logged(" for lack of room, 0 refused)"); }));

    fake_pg::set_reachable(true);
    CHECK(stored(db));
    CHECK(texts_in(2) == numbered("d", 0, 20));
    // The newest of every agent, in order: none is older than what a row each
    // makes of a difference.
    const Texts left = texts_in(0);
    CHECK(left.size() == 400 - lost && left.back() == "t399");
    bool newest = true;
    for (size_t i = 0; i < left.size(); ++i) {
        const int n = std::stoi(left[i].substr(1));
        newest = newest && n >= static_cast<int>(lost) - 20
            && (i == 0 || n > std::stoi(left[i - 1].substr(1)));
    }
    CHECK(newest);
    CHECK(db.rows_lost() == lost);
    // What was worth most was stored first.
    const auto st = fake_pg::statements("INSERT INTO ");
    CHECK(!st.empty() && fake_pg::contains(st[0].sql, "threat_detections"));
}

// An agent that sends faster than its rows can be stored waits for them, as it
// did before there was a queue: a deployment that changes 100,000 files must
// not cost rows while the database is well. The others are not held up.
static void one_agent_that_floods_waits_for_itself() {
    std::printf(" one agent floods\n");
    reset();
    std::atomic<bool> slow{true};
    fake_pg::set_hook([&](pg_conn*, const std::string& sql, pg_result&) {
        if (slow && fake_pg::contains(sql, "INSERT INTO ")) sleep_ms(2);
        return false;
    });
    DbConfig cfg = quick();
    cfg.queue_bytes = 100000;                           // about 350 rows
    PgStore db(cfg, nullptr);
    CHECK(ready(db));
    fake_pg::drop_connections();                        // also on a second connection
    CHECK(ready(db) && fake_pg::connect_attempts() == 2);
    std::atomic<bool> flooding{true};
    std::thread flood([&] {
        for (int i = 0; i < 5000; ++i) insert_into(db, 4, "file " + std::to_string(i), 7);
        flooding = false;
    });
    double slowest = 0;
    int others = 0;
    while (flooding) {
        const auto before = Clock::now();
        insert_into(db, 0, "t" + std::to_string(others++), 8);
        slowest = (std::max)(slowest, seconds_since(before));
        sleep_ms(1);
    }
    flood.join();
    CHECK(slowest < 1.0);
    CHECK(stored(db));
    CHECK(db.rows_lost() == 0);
    CHECK(texts_in(4) == numbered("file ", 0, 5000));
    CHECK(texts_in(0) == numbered("t", 0, others));

    // Nobody waits for a database that stores nothing.
    slow = false;
    fake_pg::hold("INSERT INTO ");
    insert_into(db, 0, "held", 8);
    CHECK(wait_for([] { return fake_pg::held_statements() == 1; }));
    sleep_ms(1100);
    const auto t0 = Clock::now();
    for (int i = 0; i < 2000; ++i) insert_into(db, 4, "more " + std::to_string(i), 7);
    CHECK(seconds_since(t0) < 2.0);
    CHECK(db.rows_lost() > 1000);
    fake_pg::release();
    CHECK(stored(db));
}

// The whole fleet was updated, and every agent reports its changed files at the
// same moment. The database is well, so that costs no row either.
static void many_agents_flood_at_once() {
    std::printf(" many agents flood\n");
    reset();
    fake_pg::set_hook([&](pg_conn*, const std::string& sql, pg_result&) {
        if (fake_pg::contains(sql, "INSERT INTO ")) sleep_ms(1);
        return false;
    });
    DbConfig cfg = quick();
    cfg.queue_bytes = 1000000;                          // about 7000 rows
    PgStore db(cfg, nullptr);
    CHECK(ready(db));
    std::vector<std::thread> agents;
    for (int32_t a = 0; a < 10; ++a)
        agents.emplace_back([&db, a] { for (int i = 0; i < 2000; ++i) insert_into(db, 4, "file", 100 + a); });
    for (auto& t : agents) t.join();
    CHECK(stored(db) && db.rows_lost() == 0 && texts_in(4).size() == 20000);
}

// Rows for a table that is locked do not get fewer by waiting. So a device that
// has many of them does not wait, whatever table its next row is for.
static void a_locked_table_slows_nobody_down() {
    std::printf(" one table locked, and one agent floods it\n");
    reset();
    fake_pg::set_hook([&](pg_conn*, const std::string& sql, pg_result& res) {
        return fake_pg::contains(sql, "INSERT INTO fim_events") && refuse_with(res, "55P03");
    });
    DbConfig cfg = quick();
    cfg.pause_ms = 60000;
    cfg.queue_bytes = 100000;                           // about 400 rows
    PgStore db(cfg, nullptr);
    CHECK(ready(db));
    CHECK(insert_into(db, 4, "first", 7) && wait_for([] { return logged("fim_events has to wait"); }));
    const auto t0 = Clock::now();
    for (int i = 0; i < 1000; ++i) insert_into(db, 4, "file", 7);
    for (int i = 0; i < 20; ++i) insert_into(db, 2, "detection", 7);
    CHECK(seconds_since(t0) < 3.0);
    CHECK(db.rows_lost() > 0);
    CHECK(wait_for([] { return texts_in(2).size() == 20; }));
}

// When the server is about to stop, the report that floods the queue has to come
// to its end. Its rows make room for each other then.
static void a_stop_does_not_wait_for_a_flood() {
    std::printf(" one agent floods, and the server stops\n");
    reset();
    fake_pg::set_hook([&](pg_conn*, const std::string& sql, pg_result&) {
        if (fake_pg::contains(sql, "INSERT INTO ")) sleep_ms(10);
        return false;
    });
    DbConfig cfg = quick();
    cfg.queue_bytes = 100000;                           // about 350 rows
    PgStore db(cfg, nullptr);
    CHECK(ready(db));
    std::atomic<int> sent{0};
    std::thread report([&] {
        for (int i = 0; i < 40000; ++i, ++sent) insert_into(db, 4, "file " + std::to_string(i), 7);
    });
    sleep_ms(300);
    CHECK(sent < 10000);                                // 64 rows in 10 ms: it has to wait
    const auto asked = Clock::now();
    db.hurry();
    report.join();
    CHECK(seconds_since(asked) < 5.0);                  // and not the 6 seconds they would take
    CHECK(stored(db) && db.rows_lost() > 0 && texts_in(4).size() + db.rows_lost() == 40000);
}

// Eight callers at once while the database is restarted again and again: every
// row is stored once, and each caller's rows for a table in the order it gave them.
static void many_callers_at_once() {
    std::printf(" many callers\n");
    reset();
    const int callers = 8, each = 1500;
    {
        PgStore db(quick(), nullptr);
        std::vector<std::thread> threads;
        for (int c = 0; c < callers; ++c) threads.emplace_back([&db, c] {
            for (int i = 0; i < 1500; ++i)
                insert_into(db, static_cast<size_t>((c + i) % 3),
                            "c" + std::to_string(c) + "-" + std::to_string(i), c);
        });
        for (int k = 0; k < 10; ++k) {
            sleep_ms(10);
            fake_pg::drop_connections();
        }
        for (auto& t : threads) t.join();
        CHECK(db.wait_until_stored(30000));
        // Ten times within a tenth of a second, the connection can end twice while
        // the same row is being stored. That row is given up, and no other.
        CHECK(db.rows_lost() <= 10);
        CHECK(rows_stored() + db.rows_lost() == static_cast<size_t>(callers * each));
    }
    std::set<std::string> seen;
    bool once = true, in_order = true;
    for (size_t t = 0; t < 3; ++t) {
        std::vector<int> last(static_cast<size_t>(callers), -1);
        for (const std::string& tag : texts_in(t)) {
            once = once && seen.insert(tag).second;
            const size_t dash = tag.find('-');
            const size_t c = static_cast<size_t>(std::stoi(tag.substr(1, dash - 1)));
            const int i = std::stoi(tag.substr(dash + 1));
            in_order = in_order && i > last[c];
            last[c] = i;
        }
    }
    CHECK(once);
    CHECK(in_order);
}

// ---- stopping --------------------------------------------------------------------------

// A stopping server stores what is waiting, if the database takes it, and does
// not wait for a database that does not.
static void stopping() {
    std::printf(" stopping\n");
    // The database is well: everything is stored.
    reset();
    {
        PgStore db(quick(), nullptr);
        CHECK(store_event(db, "first") && stored(db));
        fake_pg::hold("INSERT INTO ");
        for (int i = 0; i < 300; ++i) store_event(db, "row " + std::to_string(i));
        CHECK(db.backlog().rows == 300);
        fake_pg::release();
    }
    CHECK(rows_stored() == 301);
    CHECK(!logged("Rows not stored") && !logged("still waiting"));

    // It does not answer: the time for stopping is limited, and one line says
    // what was lost, the rows that were being stored included.
    reset();
    {
        DbConfig cfg = quick();
        cfg.shutdown_wait_ms = 300;
        auto db = std::make_unique<PgStore>(cfg, nullptr);
        CHECK(store_event(*db, "first") && stored(*db));
        fake_pg::hold("INSERT INTO ");
        for (int i = 0; i < 5; ++i) store_event(*db, "row " + std::to_string(i));
        CHECK(wait_for([] { return fake_pg::held_statements() == 1; }));
        const auto t0 = Clock::now();
        db.reset();
        CHECK(seconds_since(t0) > 0.25 && seconds_since(t0) < 3.0);
        CHECK(logged("5 rows were still waiting for the database when the server stopped"));
        CHECK(!logged("Rows not stored"));               // it is said once
        CHECK(!logged("No rows are waiting"));
        fake_pg::release();
    }

    // What was refused since the last line about it is in the log too.
    reset();
    {
        fake_pg::set_hook([](pg_conn* c, const std::string&, pg_result& res) {
            return brings(c, "bad") && refuse_with(res, "22001");
        });
        PgStore db(quick(), nullptr);
        for (int i = 0; i < 3; ++i) CHECK(store_event(db, "bad") && stored(db));
        CHECK(wait_for([] { return log_lines("Rows not stored: 1 since the last report") == 1; }));
        CHECK(log_lines("Rows not stored") == 1);
    }
    CHECK(logged("Rows not stored: 2 since the last report (0 for lack of room, 2 refused), 3 since the server started"));

    // It is not there: nothing is tried.
    reset();
    {
        fake_pg::set_reachable(false);
        DbConfig cfg = quick();
        cfg.pause_ms = 60000;
        auto db = std::make_unique<PgStore>(cfg, nullptr);
        for (int i = 0; i < 5; ++i) store_event(*db, "row " + std::to_string(i));
        const auto t0 = Clock::now();
        db.reset();
        CHECK(seconds_since(t0) < 3.0);
        CHECK(logged("5 rows were still waiting for the database when the server stopped"));
        CHECK(fake_pg::connect_attempts() == 1);
    }

    // It is busy with an index, or with a query: nothing is lost by leaving.
    reset();
    {
        fake_pg::hold("ON telemetry (received_at)");
        auto db = std::make_unique<PgStore>(quick(), nullptr);
        CHECK(wait_for([] { return fake_pg::held_statements() == 1; }));
        const auto t0 = Clock::now();
        db.reset();
        CHECK(seconds_since(t0) < 3.0);
        CHECK(!logged("Rows not stored") && !logged("schema"));
    }
    reset();
    {
        fake_pg::hold("pg_sleep");
        auto db = std::make_unique<PgStore>(quick(), nullptr);
        PgStore* store = db.get();
        std::thread reader([store] { store->query_json("SELECT pg_sleep(60)"); });
        CHECK(wait_for([] { return fake_pg::held_statements() == 1; }));
        const auto t0 = Clock::now();
        db.reset();                                     // waits for the query, which is told to end
        CHECK(seconds_since(t0) < 3.0);
        reader.join();
    }

    // A table that is locked is not waited for; the others are stored.
    reset();
    {
        fake_pg::set_hook([](pg_conn*, const std::string& sql, pg_result& res) {
            return fake_pg::contains(sql, "INSERT INTO fim_events") && refuse_with(res, "55P03");
        });
        DbConfig cfg = quick();
        cfg.pause_ms = 60000;
        auto db = std::make_unique<PgStore>(cfg, nullptr);
        CHECK(ready(*db));
        fake_pg::hold("INSERT INTO ");
        for (int i = 0; i < 10; ++i) { insert_into(*db, 4, "f"); insert_into(*db, 0, "t"); }
        fake_pg::release();
        const auto t0 = Clock::now();
        db.reset();
        CHECK(seconds_since(t0) < 2.0);
        CHECK(texts_in(0).size() == 10);
        CHECK(logged("10 rows were still waiting for the database when the server stopped"));
    }
}

// ---- the REST API ------------------------------------------------------------------------

// An analyst's label goes over the query connection: it does not wait behind
// rows that are queued, or for an INSERT that is not answered.
static void labels() {
    std::printf(" labels\n");
    reset();
    PgStore db(quick(), nullptr);
    CHECK(store_event(db, "first") && stored(db));
    fake_pg::hold("INSERT INTO ");
    CHECK(store_event(db, "held"));
    CHECK(wait_for([] { return fake_pg::held_statements() == 1; }));
    const auto t0 = Clock::now();
    CHECK(db.set_alert_disposition("1", "benign", "alice") == Label::Done);
    CHECK(seconds_since(t0) < 3.0);
    CHECK(db.query_json("SELECT n FROM t").status == DbStatus::Ok);
    const auto update = fake_pg::statements("UPDATE alert_history");
    const auto query = fake_pg::statements("SELECT n FROM t");
    const auto row = fake_pg::statements("INSERT INTO ");
    CHECK(update.size() == 1 && query.size() == 1 && row.size() == 1);
    CHECK(update.size() == 1 && query.size() == 1 && update[0].conn_id == query[0].conn_id);
    CHECK(update.size() == 1 && row.size() == 1 && update[0].conn_id != row[0].conn_id);
    fake_pg::release();
    CHECK(stored(db));

    // An alert that is not there, and a database that is not there, are two things.
    fake_pg::set_hook([](pg_conn* c, const std::string& sql, pg_result& res) {
        if (!fake_pg::contains(sql, "UPDATE")) return false;
        if (brings(c, "99999999999999999999")) return refuse_with(res, "22003");
        res.affected = "0";
        return true;
    });
    CHECK(db.set_alert_disposition("2", "benign", "alice") == Label::NoSuchAlert);
    CHECK(db.set_alert_disposition("99999999999999999999", "benign", "alice") == Label::NoSuchAlert);
    CHECK(db.set_alert_disposition("2; DROP TABLE x", "benign", "alice") == Label::NoSuchAlert);
    CHECK(db.set_alert_disposition("2", "nonsense", "alice") == Label::NoSuchAlert);
    fake_pg::set_reachable(false);
    fake_pg::drop_connections();
    CHECK(db.set_alert_disposition("2", "benign", "alice") == Label::Unavailable);
    CHECK(label_response(Label::Done).status_code == 200
          && label_response(Label::Done).body == "{\"ok\":true}");
    CHECK(label_response(Label::NoSuchAlert).status_code == 404);
    CHECK(label_response(Label::Unavailable).status_code == 503);
}

// A query that takes long must not hold up a detection.
static void slow_query_does_not_block_inserts() {
    std::printf(" slow query\n");
    reset();
    PgStore db(quick(), nullptr);
    fake_pg::hold("pg_sleep");
    std::thread reader([&] { db.query_json("SELECT pg_sleep(60)"); });
    CHECK(wait_for([] { return fake_pg::held_statements() == 1; }));
    const auto t0 = Clock::now();
    CHECK(store_event(db, "meanwhile") && stored(db));
    CHECK(db.is_connected());
    CHECK(seconds_since(t0) < 2.0);
    fake_pg::release();
    reader.join();
}

static void failed_queries_say_so() {
    std::printf(" failed queries\n");
    reset();
    std::mutex code_mu;
    std::string code;
    const auto set_code = [&](const char* c) { std::lock_guard<std::mutex> lock(code_mu); code = c; };
    fake_pg::set_hook([&](pg_conn*, const std::string& sql, pg_result& res) {
        if (!fake_pg::contains(sql, "SELECT 1") && !fake_pg::contains(sql, "COUNT")) return false;
        std::lock_guard<std::mutex> lock(code_mu);
        refuse_with(res, code);
        res.error = "operator does not exist: integer ~~* unknown";
        return true;
    });
    PgStore db(quick(), nullptr);
    int64_t n = 5;
    for (const char* c : {"22P02", "22003", "42883"}) {
        set_code(c);
        CHECK(db.query_json("SELECT 1").status == DbStatus::Rejected);
    }
    // The database restarts: the query is sent again on a new connection.
    std::atomic<bool> once{true};
    fake_pg::set_hook([&](pg_conn*, const std::string& sql, pg_result& res) {
        return fake_pg::contains(sql, "SELECT 2") && once.exchange(false) && refuse_with(res, "57P01");
    });
    const int before = fake_pg::connect_attempts();
    CHECK(db.query_json("SELECT 2").status == DbStatus::Ok && fake_pg::connect_attempts() == before + 1);
    fake_pg::set_hook([&](pg_conn*, const std::string& sql, pg_result& res) {
        if (!fake_pg::contains(sql, "SELECT 1") && !fake_pg::contains(sql, "COUNT")) return false;
        std::lock_guard<std::mutex> lock(code_mu);
        refuse_with(res, code);
        res.error = "operator does not exist: integer ~~* unknown";
        return true;
    });

    // A hunt PostgreSQL refuses is the analyst's to correct. The answer names
    // no table or column; the log has the details.
    const HttpResponse refused = hunt_response(db.query_json("SELECT 1"));
    CHECK(refused.status_code == 400);
    CHECK(!fake_pg::contains(refused.body, "operator"));
    for (const char* c : {"42P01", "42501", "57014", "55P03", "53200", "XX000"}) {
        set_code(c);
        CHECK(db.query_json("SELECT 1").status == DbStatus::Unavailable);
        CHECK(!db.count_table("telemetry", n) && n == 0);
    }
    CHECK(logged("operator does not exist"));
    fake_pg::set_hook(nullptr);
    fake_pg::set_reachable(false);
    fake_pg::drop_connections();
    CHECK(db.query_threats().status == DbStatus::Unavailable);
    CHECK(db.query_threats().json == "[]");
    CHECK(db.rows_lost() == 0);                     // a query costs no row

    // An outage is not an empty list.
    const HttpResponse down = db_response(db.query_threats());
    CHECK(down.status_code == 503 && down.status_text == "Service Unavailable");
    CHECK(down.body.find("\"error\":") != std::string::npos);
    CHECK(!fake_pg::contains(down.body, "operator"));
    DbQueryResult empty;
    CHECK(hunt_response(db.query_threats()).status_code == 503);
    CHECK(hunt_response(empty).status_code == 200);
    CHECK(db_response(empty).status_code == 200 && db_response(empty).body == "[]");

    // db_enabled = false: nothing is wrong, there is just nothing to show.
    DbConfig off;
    off.enabled = false;
    const int attempts = fake_pg::connect_attempts();
    {
        PgStore none(off, nullptr);
        CHECK(!store_event(none, "x"));
        CHECK(none.query_threats().status == DbStatus::Ok);
        CHECK(none.query_threats().json == "[]");
        CHECK(db_response(none.query_threats()).status_code == 200);
        CHECK(!none.enabled() && !none.is_connected() && none.rows_lost() == 0 && none.backlog().rows == 0);
        CHECK(none.set_alert_disposition("1", "benign", "alice") == Label::Unavailable);
        CHECK(none.wait_until_stored(0));
    }
    CHECK(fake_pg::connect_attempts() <= attempts + 1);      // the other store may try again
}

static std::string row_by_name(const std::string& table) {
    std::string s;
    for (const auto& st : fake_pg::statements("INSERT INTO " + table + " "))
        for (const auto& row : st.rows)
            for (size_t c = 0; c + 1 < row.size(); ++c) s += (s.empty() ? "" : " ") + st.columns[c] + "=" + row[c];
    return s;
}

static void every_value_has_its_column() {
    std::printf(" values and columns\n");
    reset();
    PgStore db(quick(), nullptr);
    const uint64_t huge = ~0ull;
    db.insert_telemetry(1, 11, "name", "ip", "user", 1.5, 21, 22, 23, 24, 25, 26, "peer");
    db.insert_security_event(2, 12, "ip", "rule", "sev", "cat", "text");
    db.insert_threat_detection(3, 13, "ip", "cat", "sub", "sev", 0.5, "T1", "mname", "tactic", "desc", "evid");
    db.insert_ioc_match(4, 14, "ip", "type", "value", "sev", "feed", "in", "T1", "desc", "tags");
    db.insert_fim_event(5, 15, "ip", "change", "path", "old", "new", 31, 32, "sev", "T1", "desc");
    db.insert_alert(6, 16, "ip", "src", "cat", "sev", "T1", "desc");
    CHECK(stored(db));
    CHECK(row_by_name("telemetry") == "device_id=1 timestamp_ms=11 machine_name=name machine_ip=ip os_user=user "
          "cpu_usage_pct=1.500000 ram_total_bytes=21 ram_avail_bytes=22 disk_total_bytes=23 disk_free_bytes=24 "
          "net_bytes_in=25 net_bytes_out=26 peer_ip=peer");
    CHECK(row_by_name("security_events") == "device_id=2 timestamp_ms=12 machine_ip=ip rule_name=rule severity=sev "
          "category=cat matched_text=text");
    CHECK(row_by_name("threat_detections") == "device_id=3 timestamp_ms=13 machine_ip=ip category=cat sub_type=sub "
          "severity=sev confidence=0.500000 mitre_id=T1 mitre_name=mname mitre_tactic=tactic description=desc evidence=evid");
    CHECK(row_by_name("ioc_matches") == "device_id=4 timestamp_ms=14 machine_ip=ip ioc_type=type ioc_value=value "
          "severity=sev feed_source=feed matched_in=in mitre_id=T1 description=desc tags=tags");
    CHECK(row_by_name("fim_events") == "device_id=5 timestamp_ms=15 machine_ip=ip change_type=change file_path=path "
          "old_hash=old new_hash=new old_size=31 new_size=32 severity=sev mitre_id=T1 description=desc");
    CHECK(row_by_name("alert_history") == "device_id=6 timestamp_ms=16 machine_ip=ip source=src category=cat "
          "severity=sev mitre_id=T1 description=desc");
    // Every counter, not only the first one, can be above what a BIGINT holds.
    CHECK(db.insert_telemetry(1, 1, "h", "i", "u", 1.0, huge, huge, huge, huge, huge, huge, nullptr));
    CHECK(db.insert_fim_event(1, 1, "i", "added", "p", "", "", huge, huge, "high", "T1", "d"));
    CHECK(stored(db) && db.rows_lost() == 0);
    // All the space a column has is used.
    const std::string wide(600, 'x');
    const char* w = wide.c_str();
    reset();
    PgStore cut(quick(), nullptr);
    cut.insert_telemetry(1, 1, w, w, w, 1.0, 1, 1, 1, 1, 1, 1, w);
    cut.insert_security_event(1, 1, w, wide, wide, wide, wide);
    cut.insert_threat_detection(1, 1, w, wide, wide, wide, 0.5, wide, wide, wide, wide, wide);
    cut.insert_ioc_match(1, 1, w, wide, wide, wide, wide, wide, wide, wide, wide);
    cut.insert_fim_event(1, 1, w, wide, wide, wide, wide, 1, 1, wide, wide, wide);
    cut.insert_alert(1, 1, w, wide, wide, wide, wide, wide);
    CHECK(stored(cut) && cut.rows_lost() == 0);
    bool full = true;
    for (const char* table : kTableNames)
        for (const auto& st : fake_pg::statements(std::string("INSERT INTO ") + table + " "))
            for (size_t c = 0; c < st.columns.size(); ++c) {
                const size_t width = fake_pg::width_of(table, st.columns[c]);
                full = full && (!width || st.rows[0][c].size() == width);
            }
    CHECK(full);
}

// An error inside the writer (no memory, most likely) costs neither the server nor
// a row, unless it is the same row every time.
static void the_writer_survives_an_error() {
    std::printf(" an error in the writer\n");
    reset();
    std::atomic<bool> at_first{true}, hung{false};
    fake_pg::set_hook([&](pg_conn*, const std::string& sql, pg_result&) {
        if (at_first && fake_pg::contains(sql, "set_config(")) throw std::runtime_error("no memory at first");
        return false;
    });
    std::thread limit([&] { if (!wait_for([&] { return !at_first; })) { hung = true; at_first = false; } });
    PgStore db(quick(), nullptr);                       // comes back although every attempt fails
    at_first = false;
    limit.join();
    CHECK(!hung);
    CHECK(wait_for([] { return logged("The database writer met an error and goes on: no memory at first"); }));
    CHECK(store_event(db, "one") && stored(db));
    std::atomic<bool> once{true};
    fake_pg::set_hook([&](pg_conn* c, const std::string&, pg_result&) {
        if (brings(c, "boom") || (brings(c, "never mind") && once.exchange(false)))
            throw std::runtime_error("no memory");
        return false;
    });
    CHECK(store_event(db, "never mind") && stored(db) && db.rows_lost() == 0);
    CHECK(store_event(db, "boom") && store_event(db, "two"));
    CHECK(stored(db) && events() == (Texts{"one", "never mind", "two"}) && db.rows_lost() == 1);
    CHECK(wait_for([] { return logged("The database writer met an error and goes on: no memory"); }));

    // The same when it is told of a refused row: that row is not taken off the books twice.
    fake_pg::set_hook([](pg_conn* c, const std::string&, pg_result& res) {
        return brings(c, "bad") && refuse_with(res, "22001");
    });
    PgStore other(quick(), nullptr);
    { std::lock_guard<std::mutex> lock(log_mu()); log_fails_at() = "Rows not stored"; }
    CHECK(store_event(other, "bad"));
    CHECK(wait_for([&] { return other.rows_lost() == 1; }));
    CHECK(wait_for([] { std::lock_guard<std::mutex> lock(log_mu()); return log_fails_at().empty(); }));
    CHECK(store_event(other, "three") && stored(other));
    CHECK(other.backlog().rows == 0 && other.rows_lost() == 1 && events().back() == "three");

    // Nor is one that is given up while the line about it cannot be written.
    { std::lock_guard<std::mutex> lock(log_mu()); log_fails_at() = "failed, the row is given up"; }
    fake_pg::set_hook([](pg_conn* c, const std::string&, pg_result& res) {
        return brings(c, "bad") && refuse_with(res, "22003");
    });
    CHECK(store_event(other, "bad") && stored(other) && store_event(other, "four") && stored(other));
    CHECK(other.rows_lost() == 2 && events().back() == "four");
}

// No room for all: a device gives up what it is worth least. Telemetry counts four
// times, events and file changes twice, and the three tables of detections once.
static void what_is_given_up_first() {
    std::printf(" what is given up first\n");
    reset();
    fake_pg::set_reachable(false);
    const size_t each = 100;
    DbConfig cfg = quick();
    cfg.queue_bytes = 60000;                            // for about four and a half of the six
    PgStore db(cfg, nullptr);
    for (size_t i = 0; i < each; ++i)
        for (size_t t = 0; t < 6; ++t) insert_into(db, t, "r" + std::to_string(i), static_cast<int32_t>(i % 4));
    fake_pg::set_reachable(true);
    CHECK(stored(db));
    size_t kept[6];
    for (size_t t = 0; t < 6; ++t) kept[t] = texts_in(t).size();
    CHECK(kept[2] == each && kept[3] == each && kept[5] == each);
    CHECK(kept[1] < each && kept[4] < each && kept[0] > 0);
    CHECK(3 * kept[0] < 2 * kept[1] && 3 * kept[0] < 2 * kept[4]);
}

// Whatever table a device floods, its rows count for it and for nobody else.
static void a_flood_costs_its_own_rows_in_every_table() {
    std::printf(" one agent floods each table\n");
    for (size_t table = 0; table < 6; ++table) {
        reset();
        fake_pg::set_reachable(false);
        DbConfig cfg = quick();
        cfg.queue_bytes = 30000;                        // about 200 rows
        PgStore db(cfg, nullptr);
        for (int32_t device = 1; device <= 5; ++device)
            for (size_t t = 0; t < 6; ++t) insert_into(db, t, "other", device);
        for (int i = 0; i < 400; ++i) insert_into(db, table, "flood", 7);
        fake_pg::set_reachable(true);
        CHECK(stored(db) && db.rows_lost() > 150);
        size_t others = 0;
        for (size_t t = 0; t < 6; ++t)
            for (const std::string& text : texts_in(t)) others += text == "other" ? 1u : 0u;
        CHECK(others == 30);
    }
}

// How long a table is left alone: longer with each failure in a row and with what a failure cost, but
// not without end, and from the beginning again once it has stored something.
static void pauses_have_an_end() {
    std::printf(" how long a pause is\n");
    reset();
    std::atomic<int> failures{1};
    fake_pg::set_hook([&](pg_conn*, const std::string& sql, pg_result& res) {
        return fake_pg::contains(sql, "INSERT INTO fim_events") && failures > 0 && failures-- > 0 && refuse_with(res, "55P03");
    });
    DbConfig cfg = quick();
    cfg.pause_ms = 20;                                  // never more than 300 ms
    PgStore db(cfg, nullptr);
    CHECK(insert_into(db, 0, "t") && stored(db));
    fake_pg::hold("INSERT INTO fim_events");
    CHECK(insert_into(db, 4, "a") && wait_for([] { return fake_pg::held_statements() == 1; }));
    sleep_ms(500);                                      // twice that is a second
    fake_pg::release();
    auto t0 = Clock::now();
    CHECK(stored(db) && seconds_since(t0) > 0.25 && seconds_since(t0) < 0.8);
    failures = 4;                                       // 20, 40, 80, 160 ms
    CHECK(insert_into(db, 4, "b") && stored(db));
    failures = 1;
    t0 = Clock::now();
    CHECK(insert_into(db, 4, "c") && stored(db) && seconds_since(t0) < 0.2);
    CHECK(texts_in(4) == (Texts{"a", "b", "c"}) && db.rows_lost() == 0);
}

// A trigger that takes long for every row: 64 of them run out of time together.
// The batches get smaller, and larger again when that has gone well for a while.
static void batches_fit_the_time_limit() {
    std::printf(" slow rows\n");
    reset();
    std::atomic<size_t> most{20};
    std::atomic<int> timeouts{0};
    fake_pg::set_hook([&](pg_conn* c, const std::string& sql, pg_result& res) {
        if (!fake_pg::contains(sql, "INSERT INTO fim_events")) return false;
        if (c->sent_params.size() <= most * kValues[4]) return false;
        ++timeouts;
        return refuse_with(res, "57014");
    });
    fake_pg::hold("INSERT INTO telemetry");             // so that rows can gather
    DbConfig cfg = quick();
    cfg.pause_ms = 5000;                                // nothing of this is a reason to wait
    PgStore db(cfg, nullptr);
    CHECK(insert_into(db, 0, "t") && wait_for([] { return fake_pg::held_statements() == 1; }));
    for (int i = 0; i < 1500; ++i) insert_into(db, 4, "row " + std::to_string(i), i % 10);
    fake_pg::release();
    CHECK(db.wait_until_stored(4000) && db.rows_lost() == 0);
    CHECK(texts_in(4) == numbered("row ", 0, 1500));
    CHECK(timeouts == 2);                               // 64, 32, and then 16 at a time
    const auto largest = [] {
        size_t n = 0;
        for (const auto& st : fake_pg::statements("INSERT INTO fim_events ")) if (st.stored) n = (std::max)(n, st.rows.size());
        return n;
    };
    CHECK(largest() == 16);
    most = 1000;
    fake_pg::hold("INSERT INTO telemetry");
    CHECK(insert_into(db, 0, "t") && wait_for([] { return fake_pg::held_statements() == 1; }));
    for (int i = 0; i < 4500; ++i) insert_into(db, 4, "more", i % 10);
    fake_pg::release();
    CHECK(db.wait_until_stored(15000));
    CHECK(largest() == 64 && db.rows_lost() == 0);
}

// A batch that ran out of time: the rows go one by one.
static void a_batch_that_runs_out_of_time_is_divided() {
    std::printf(" a batch runs out of time\n");
    reset();
    fake_pg::set_hook([](pg_conn* c, const std::string& sql, pg_result& res) {
        return fake_pg::contains(sql, "INSERT INTO ") && c->sent_params.size() > kValues[1] && refuse_with(res, "57014");
    });
    fake_pg::set_reachable(false);
    DbConfig cfg = quick();
    PgStore db(cfg, nullptr);
    for (int i = 0; i < 8; ++i) store_event(db, "r" + std::to_string(i));
    fake_pg::set_reachable(true);
    CHECK(wait_for([] { return inserts_into("security_events") >= 1; }));
    CHECK(stored(db) && events() == numbered("r", 0, 8) && db.rows_lost() == 0);
    CHECK(inserts_into("security_events") == 9);
}

// A table that cannot be made keeps its own rows waiting and no others. It is tried again on the next
// connection, and what waited for it goes at once.
static void a_table_that_cannot_be_made() {
    std::printf(" a table that cannot be made\n");
    reset();
    std::atomic<bool> refused{true};
    fake_pg::set_hook([&](pg_conn*, const std::string& sql, pg_result& res) {
        return refused && fake_pg::contains(sql, "CREATE TABLE IF NOT EXISTS fim_events") && refuse_with(res, "42501");
    });
    PgStore db(quick(), nullptr);
    CHECK(insert_into(db, 4, "f") && store_event(db, "e") && insert_into(db, 0, "t"));
    CHECK(wait_for([] { return events().size() == 1 && texts_in(0).size() == 1; }));
    sleep_ms(150);
    CHECK(db.backlog().rows == 1 && db.is_connected() && db.rows_lost() == 0);
    CHECK(fake_pg::statements("CREATE TABLE IF NOT EXISTS telemetry").size() == 1);
    refused = false;
    fake_pg::drop_connections();
    CHECK(store_event(db, "e2") && stored(db));
    CHECK(texts_in(4) == (Texts{"f"}) && db.rows_lost() == 0);

    reset();
    std::atomic<bool> gone{false};
    fake_pg::set_hook([&](pg_conn*, const std::string& sql, pg_result& res) {
        if (fake_pg::contains(sql, "CREATE TABLE IF NOT EXISTS fim_events")) gone = false;
        return gone && fake_pg::contains(sql, "INSERT INTO fim_events") && refuse_with(res, "42P01");
    });
    DbConfig cfg = quick();
    cfg.pause_ms = 800;
    cfg.tables_again_ms = 1;
    PgStore again(cfg, nullptr);
    CHECK(insert_into(again, 4, "one") && stored(again));
    gone = true;
    const auto t0 = Clock::now();
    CHECK(insert_into(again, 4, "two") && stored(again) && seconds_since(t0) < 0.6);
}

// A trigger can say something for every row.
static void notices_do_not_fill_the_log() {
    std::printf(" notices\n");
    reset();
    fake_pg::set_hook([](pg_conn* c, const std::string& sql, pg_result&) {
        if (fake_pg::contains(sql, "INSERT INTO ") && c->notice) c->notice(c->notice_arg, "WARNING:  from a trigger\n");
        return false;
    });
    PgStore db(quick(), nullptr);
    for (int i = 0; i < 20; ++i) CHECK(store_event(db, "x") && stored(db));
    CHECK(log_lines("PostgreSQL says: WARNING: from a trigger") == 1);
}

// A server that stops while the session is being set up again, and one that has said a moment ago that
// rows were lost: it does not wait, and the last line still comes.
static void stopping_without_a_session() {
    std::printf(" stopping without a session\n");
    reset();
    fake_pg::set_hook([](pg_conn* c, const std::string&, pg_result& res) {
        return brings(c, "bad") && refuse_with(res, "22001");
    });
    DbConfig cfg = quick();
    cfg.shutdown_wait_ms = 100;
    auto db = std::make_unique<PgStore>(cfg, nullptr);
    CHECK(store_event(*db, "bad") && stored(*db));
    CHECK(wait_for([] { return logged("Rows not stored: 1 since the last report"); }));
    fake_pg::hold("set_config(");
    fake_pg::drop_connections();
    CHECK(store_event(*db, "left"));
    CHECK(wait_for([] { return fake_pg::held_statements() == 1; }));
    const auto t0 = Clock::now();
    db.reset();
    CHECK(seconds_since(t0) < 1.5);
    CHECK(logged("1 rows were still waiting for the database when the server stopped"));
    CHECK(log_lines("Rows not stored") == 1);
    fake_pg::release();
}

// What the API asks for reaches the database as it was asked.
static void queries_and_labels_say_what_they_mean() {
    std::printf(" the statements of the API\n");
    reset();
    PgStore db(quick(), nullptr);
    CHECK(insert_into(db, 5, "a") && stored(db));
    db.query_json("SELECT n FROM t", {}, 7);
    db.query_json("SELECT n FROM u LIMIT 3", {}, 7);
    db.query_threats(5, 7001);
    CHECK(fake_pg::statements("SELECT n FROM t LIMIT 7").size() == 1);
    CHECK(fake_pg::statements("SELECT n FROM u LIMIT 3").size() == 1 && fake_pg::statements("LIMIT 3 LIMIT").empty());
    const auto q = fake_pg::statements("FROM threat_detections WHERE device_id = $1 ORDER BY received_at DESC LIMIT 5");
    CHECK(q.size() == 1 && q[0].params == (Texts{"7001"}));
    CHECK(db.set_alert_disposition("1", "benign", "alice") == Label::Done);
    const auto u = fake_pg::statements("UPDATE alert_history SET disposition = $2, analyst_id = $3");
    CHECK(u.size() == 1 && u[0].params == (Texts{"1", "benign", "alice"}) && fake_pg::contains(u[0].sql, " WHERE id = $1"));
    CHECK(db.set_alert_disposition("1", "benign", std::string(600, 'x')) == Label::Done);
    fake_pg::set_hook([](pg_conn*, const std::string& sql, pg_result& res) {
        return fake_pg::contains(sql, "UPDATE") && refuse_with(res, "55P03");
    });
    CHECK(db.set_alert_disposition("1", "benign", "alice") == Label::Unavailable && logged("DB update failed: ERROR: refused with 55P03"));
}

// One device floods while nothing can be stored: the connection is lost, or the
// database was never there. None of its calls may wait.
static void a_flood_does_not_wait_for_nothing() {
    std::printf(" a flood while nothing is stored\n");
    DbConfig cfg = quick();
    cfg.queue_bytes = 100000;
    const auto flood = [](PgStore& db, size_t table) {
        const auto t0 = Clock::now();
        for (int i = 0; i < 1500; ++i) insert_into(db, table, "f" + std::to_string(i), 7);
        return seconds_since(t0);
    };
    reset();
    {
        PgStore db(cfg, nullptr);
        CHECK(insert_into(db, 0, "t") && stored(db));
        fake_pg::set_reachable(false);
        fake_pg::drop_connections();
        CHECK(wait_for([&] { return !db.is_connected(); }));
        CHECK(flood(db, 4) < 1.0 && db.rows_lost() > 500);
        fake_pg::set_reachable(true);
        CHECK(stored(db));
    }
    reset();
    fake_pg::set_reachable(false);
    {
        PgStore db(cfg, nullptr);
        CHECK(flood(db, 4) < 1.0 && db.rows_lost() > 500);
    }
}

// The time for stopping is limited also when the database goes on taking rows, only slowly; and with
// a table that is missing, the tables are not made first: the other rows are stored.
static void stopping_has_an_end() {
    std::printf(" stopping has an end\n");
    reset();
    fake_pg::set_hook([](pg_conn*, const std::string& sql, pg_result&) {
        if (fake_pg::contains(sql, "INSERT INTO ")) sleep_ms(10);
        return false;
    });
    DbConfig cfg = quick();
    cfg.shutdown_wait_ms = 200;
    auto db = std::make_unique<PgStore>(cfg, nullptr);
    CHECK(store_event(*db, "first") && stored(*db));
    for (int i = 0; i < 12800; ++i) insert_into(*db, 0, "t", i % 100);     // 200 batches: two seconds
    auto t0 = Clock::now();
    db.reset();
    CHECK(seconds_since(t0) > 0.15 && seconds_since(t0) < 1.0);
    const size_t left = 12801 - rows_stored();
    CHECK(left > 1000 && logged(std::to_string(left) + " rows were still waiting for the database"));

    reset();
    std::atomic<bool> gone{false};
    fake_pg::set_hook([&](pg_conn*, const std::string& sql, pg_result& res) {
        return gone && fake_pg::contains(sql, "INSERT INTO fim_events") && refuse_with(res, "42P01");
    });
    cfg.shutdown_wait_ms = 5000;
    cfg.tables_again_ms = 150;
    db = std::make_unique<PgStore>(cfg, nullptr);
    CHECK(store_event(*db, "first") && stored(*db));
    gone = true;
    fake_pg::hold("INSERT INTO telemetry");
    CHECK(insert_into(*db, 4, "f") && wait_for([] { return logged("fim_events has to wait"); }));
    for (int i = 0; i < 9; ++i) insert_into(*db, 0, "t" + std::to_string(i));
    CHECK(wait_for([] { return fake_pg::held_statements() == 1; }));
    std::thread stop([&] { db.reset(); });
    sleep_ms(200);
    fake_pg::hold("CREATE TABLE");                      // the INSERT is answered now, a schema step would not be
    stop.join();
    CHECK(texts_in(0) == numbered("t", 0, 9));
    fake_pg::release();
}

// What an operator reads in the log about the connection.
static void the_log_tells_what_happens() {
    std::printf(" what the log says\n");
    reset();
    DbConfig cfg = quick();
    cfg.silent_after_ms = 100;
    PgStore db(cfg, nullptr);
    CHECK(store_event(db, "one") && stored(db));
    fake_pg::drop_connections();
    CHECK(store_event(db, "two") && stored(db));
    CHECK(log_lines("PostgreSQL connection lost (inserts): ") == 1);
    CHECK(logged("PostgreSQL connection lost (inserts): FATAL: terminating connection due to administrator command")
          || logged("PostgreSQL connection lost (inserts): server closed the connection unexpectedly"));
    CHECK(log_lines("PostgreSQL connected (inserts): 127.0.0.1:5432/seahorse") == 2);
    // Two silences, one after the other, and one that ends with the connection.
    for (int i = 0; i < 2; ++i) {
        fake_pg::hold("INSERT INTO ");
        CHECK(store_event(db, "held") && wait_for([&] { return !db.is_connected(); }));
        fake_pg::release();
        CHECK(stored(db) && db.is_connected());
    }
    CHECK(log_lines("PostgreSQL has not answered an INSERT for") == 2);
    CHECK(log_lines("PostgreSQL answers again.") == 2);
    fake_pg::hold("INSERT INTO ");
    CHECK(store_event(db, "held") && wait_for([&] { return !db.is_connected(); }));
    fake_pg::drop_connections();
    CHECK(wait_for([] { return fake_pg::connect_attempts() == 3; }));
    CHECK(wait_for([&] { return db.is_connected() || fake_pg::held_statements() == 1; }));
    fake_pg::release();
    CHECK(stored(db));
    CHECK(log_lines("PostgreSQL answers again.") <= 3);
}

// received_at grows also when the clock of the database is behind where it was, by a little. When it
// was set back by more, the new time counts, and not the old one for hours.
static void received_at_grows_when_the_clock_is_set() {
    std::printf(" received_at after the clock was set\n");
    reset();
    const int64_t hour = 3600ll * 1000000;
    fake_pg::set_clock_ahead_us(700000);
    PgStore db(quick(), nullptr);
    CHECK(store_event(db, "a") && stored(db));
    fake_pg::set_clock_ahead_us(0);
    fake_pg::drop_connections();                        // the clocks are compared on the new connection
    CHECK(store_event(db, "b") && stored(db) && store_event(db, "c") && stored(db));
    fake_pg::set_clock_ahead_us(-hour);
    fake_pg::drop_connections();
    CHECK(store_event(db, "d") && stored(db));
    CHECK(events() == (Texts{"a", "b", "c", "d"}));
    const Texts at = values_in("security_events", 7);
    CHECK(at.size() == 4 && std::stoll(at[1]) > std::stoll(at[0]) && std::stoll(at[2]) > std::stoll(at[1]));
    CHECK(at.size() == 4 && std::stoll(at[3]) < wall_us() - hour + 500000 && std::stoll(at[3]) > wall_us() - hour - 5000000);
}

// While an INSERT is not answered, what is given up for lack of room is in the log all the same.
static void losses_are_told_while_the_database_is_silent() {
    std::printf(" losses while the database is silent\n");
    reset();
    DbConfig cfg = quick();
    cfg.queue_bytes = 20000;
    cfg.report_ms = 100;
    PgStore db(cfg, nullptr);
    CHECK(insert_into(db, 0, "t") && stored(db));
    fake_pg::hold("INSERT INTO ");
    CHECK(insert_into(db, 0, "t") && wait_for([] { return fake_pg::held_statements() == 1; }));
    for (int i = 0; i < 400; ++i) insert_into(db, 0, "t", i % 20);
    CHECK(db.rows_lost() > 100);
    CHECK(wait_for([] { return logged("Rows not stored: "); }, 2000));
    CHECK(fake_pg::held_statements() == 1);
    fake_pg::release();
    CHECK(stored(db));
    // Each of them once, however long the server goes on.
    CHECK(wait_for([&] { return logged("), " + std::to_string(db.rows_lost()) + " since the server started"); }));
    const auto told = log_lines("Rows not stored: ");
    for (int i = 0; i < 3; ++i) {
        sleep_ms(cfg.report_ms + 5);
        CHECK(insert_into(db, 0, "t") && stored(db));
    }
    CHECK(log_lines("Rows not stored: ") == told);
}

// Once a minute the clocks are compared before an INSERT. That statement can find that the connection is
// gone, or get no answer. The rows were not sent then, and wait.
static void rows_survive_a_failed_comparison() {
    std::printf(" the clocks cannot be compared\n");
    reset();
    DbConfig cfg = quick();
    cfg.compare_clocks_ms = 0;
    cfg.session_ms = 150;
    PgStore db(cfg, nullptr);
    CHECK(store_event(db, "one") && stored(db));
    fake_pg::drop_connections();
    CHECK(store_event(db, "two") && stored(db));
    fake_pg::hold("SELECT (EXTRACT(EPOCH");
    CHECK(store_event(db, "three") && store_event(db, "four"));
    CHECK(wait_for([] { return fake_pg::connect_attempts() >= 3; }));
    CHECK(db.backlog().rows == 2 && db.rows_lost() == 0);
    fake_pg::release();
    CHECK(stored(db) && events() == (Texts{"one", "two", "three", "four"}) && db.rows_lost() == 0);
    // The clock of the database was set meanwhile.
    fake_pg::set_clock_ahead_us(3600ll * 1000000);
    CHECK(store_event(db, "five") && stored(db));
    CHECK(std::stoll(last_value("security_events", 7)) > wall_us() + 3500ll * 1000000);
}

// It lets us in and then says nothing: the SIEM server starts all the same.
static void a_server_that_says_nothing_at_start() {
    std::printf(" no answer at start\n");
    reset();
    fake_pg::hold("set_config(");
    DbConfig cfg = quick();
    cfg.session_ms = 200;
    const auto t0 = Clock::now();
    PgStore db(cfg, nullptr);
    CHECK(seconds_since(t0) > 0.15 && seconds_since(t0) < 2.0 && !db.is_connected());
    CHECK(logged("PostgreSQL connection failed (inserts): no answer"));
    CHECK(store_event(db, "one"));
    fake_pg::release();
    CHECK(stored(db) && events() == (Texts{"one"}));
}

static void waiting_rows_are_told() {
    std::printf(" lines about waiting rows\n");
    reset();
    fake_pg::set_reachable(false);
    DbConfig cfg = quick();
    cfg.backlog_ms = 900;                               // the age is in whole seconds: from one second on
    {
        PgStore db(cfg, nullptr);
        for (int i = 0; i < 3; ++i) store_event(db, "x");
        CHECK(!logged("Rows waiting"));
        CHECK(wait_for([] { return logged("Rows waiting for the database: 3 (0 % of db_queue_mb), the oldest for 1 s."); }, 3000));
        sleep_ms(300);
        CHECK(log_lines("Rows waiting") == 1 && !logged("No rows are waiting"));
        fake_pg::set_reachable(true);
        CHECK(stored(db) && wait_for([] { return logged("No rows are waiting for the database any more."); }));
        for (int i = 0; i < 3; ++i) CHECK(store_event(db, "y") && stored(db));
        CHECK(log_lines("No rows are waiting") == 1);
    }
    reset();
    fake_pg::set_reachable(false);
    {
        PgStore db(cfg, nullptr);
        store_event(db, "z");
        CHECK(wait_for([] { return logged("Rows waiting for the database: 1 "); }, 3000));
    }
    CHECK(logged("1 rows were still waiting for the database when the server stopped") && !logged("No rows are waiting"));
}

// A device that floods waits for its own rows, but one call not for longer than it says.
static void one_call_waits_for_a_limited_time() {
    std::printf(" how long one call waits\n");
    reset();
    fake_pg::set_hook([](pg_conn*, const std::string& sql, pg_result&) {
        if (fake_pg::contains(sql, "INSERT INTO fim_events")) sleep_ms(500);
        return false;
    });
    DbConfig cfg = quick();
    cfg.queue_bytes = 10000;
    cfg.pace_ms = 150;
    PgStore db(cfg, nullptr);
    CHECK(insert_into(db, 0, "t") && stored(db));
    double slowest = 0;
    for (int i = 0; i < 80; ++i) {
        const auto before = Clock::now();
        insert_into(db, 4, "f", 7);
        slowest = (std::max)(slowest, seconds_since(before));
        if (slowest > 0.1) break;
    }
    CHECK(slowest > 0.1 && slowest < 0.4);
}

struct Test { const char* name; void (*run)(); };
static const Test kTests[] = {
    {"ill_formed_text_is_stored", ill_formed_text_is_stored},
    {"long_values_are_cut", long_values_are_cut},
    {"the_time_a_row_was_taken_is_kept", the_time_a_row_was_taken_is_kept},
    {"settings_are_not_parsed", settings_are_not_parsed},
    {"quoted_settings_keep_their_meaning", quoted_settings_keep_their_meaning},
    {"queue_size_setting", queue_size_setting},
    {"time_limits", time_limits},
    {"tables_and_indexes", tables_and_indexes},
    {"rows_wait_for_a_database_that_is_late", rows_wait_for_a_database_that_is_late},
    {"the_writer_looks_after_its_connection", the_writer_looks_after_its_connection},
    {"start_does_not_wait_for_the_tables", start_does_not_wait_for_the_tables},
    {"a_server_that_takes_no_rows", a_server_that_takes_no_rows},
    {"rows_survive_a_restart", rows_survive_a_restart},
    {"answers_in_two_parts", answers_in_two_parts},
    {"a_connection_that_ends_for_a_reason", a_connection_that_ends_for_a_reason},
    {"a_row_that_ends_the_connection_is_given_up", a_row_that_ends_the_connection_is_given_up},
    {"connections_that_go_on_ending", connections_that_go_on_ending},
    {"a_locked_table_waits_alone", a_locked_table_waits_alone},
    {"the_answer_decides", the_answer_decides},
    {"one_row_does_not_hold_up_its_table", one_row_does_not_hold_up_its_table},
    {"a_table_that_takes_nothing_loses_nothing", a_table_that_takes_nothing_loses_nothing},
    {"the_log_has_every_reason", the_log_has_every_reason},
    {"a_missing_table_is_made_again", a_missing_table_is_made_again},
    {"a_silent_database_is_waited_for", a_silent_database_is_waited_for},
    {"a_query_does_not_wait_for_a_silent_database", a_query_does_not_wait_for_a_silent_database},
    {"waiting_rows_are_stored_together", waiting_rows_are_stored_together},
    {"refused_rows_do_not_hold_up_the_others", refused_rows_do_not_hold_up_the_others},
    {"a_restart_does_not_hold_up_a_table", a_restart_does_not_hold_up_a_table},
    {"no_room_left", no_room_left},
    {"one_agent_that_floods_waits_for_itself", one_agent_that_floods_waits_for_itself},
    {"many_agents_flood_at_once", many_agents_flood_at_once},
    {"a_locked_table_slows_nobody_down", a_locked_table_slows_nobody_down},
    {"a_stop_does_not_wait_for_a_flood", a_stop_does_not_wait_for_a_flood},
    {"many_callers_at_once", many_callers_at_once},
    {"stopping", stopping},
    {"labels", labels},
    {"slow_query_does_not_block_inserts", slow_query_does_not_block_inserts},
    {"failed_queries_say_so", failed_queries_say_so},
    {"every_value_has_its_column", every_value_has_its_column},
    {"the_writer_survives_an_error", the_writer_survives_an_error},
    {"what_is_given_up_first", what_is_given_up_first},
    {"a_flood_costs_its_own_rows_in_every_table", a_flood_costs_its_own_rows_in_every_table},
    {"pauses_have_an_end", pauses_have_an_end},
    {"batches_fit_the_time_limit", batches_fit_the_time_limit},
    {"a_batch_that_runs_out_of_time_is_divided", a_batch_that_runs_out_of_time_is_divided},
    {"a_table_that_cannot_be_made", a_table_that_cannot_be_made},
    {"notices_do_not_fill_the_log", notices_do_not_fill_the_log},
    {"stopping_without_a_session", stopping_without_a_session},
    {"queries_and_labels_say_what_they_mean", queries_and_labels_say_what_they_mean},
    {"a_flood_does_not_wait_for_nothing", a_flood_does_not_wait_for_nothing},
    {"stopping_has_an_end", stopping_has_an_end},
    {"the_log_tells_what_happens", the_log_tells_what_happens},
    {"received_at_grows_when_the_clock_is_set", received_at_grows_when_the_clock_is_set},
    {"losses_are_told_while_the_database_is_silent", losses_are_told_while_the_database_is_silent},
    {"rows_survive_a_failed_comparison", rows_survive_a_failed_comparison},
    {"a_server_that_says_nothing_at_start", a_server_that_says_nothing_at_start},
    {"waiting_rows_are_told", waiting_rows_are_told},
    {"one_call_waits_for_a_limited_time", one_call_waits_for_a_limited_time},
};

// All of them, or the ones that are named.
int main(int argc, char** argv) {
    std::printf("test_db_layer\n");
    for (const Test& t : kTests) {
        const bool named = std::find_if(argv + 1, argv + argc, [&](const char* a) {
            return std::string(a) == t.name; }) != argv + argc;
        if (argc > 1 && !named) continue;
        const auto t0 = Clock::now();
        t.run();
        std::printf("   %.1f s  %s\n", seconds_since(t0), t.name);
    }
    // PgStore never made a call that the real library would have waited in, or
    // refused.
    CHECK(fake_pg::misuse() == 0);
    TEST_MAIN_RETURN();
}
