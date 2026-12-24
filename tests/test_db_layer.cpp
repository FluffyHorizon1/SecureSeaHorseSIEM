// PgStore against a stand-in for libpq (fake_libpq.h): what reaches the
// database, and what happens to a row when the database is not well.
#include <atomic>
#include <chrono>
#include <cstdio>
#include <string>
#include <thread>
#include <vector>

#include "fake_libpq.h"
#include "test_util.h"
#include "db_layer.h"
#include "db_rest.h"

static std::vector<std::string>& db_log() { static std::vector<std::string> l; return l; }

// server.cpp supplies this in the product.
void PgStore::log_msg(const std::string& msg, bool) {
    (void)logger_;
    db_log().push_back(msg);
}

static void reset() {
    fake_pg::State& s = fake_pg::state();
    s.reachable = true;
    s.server_encoding = "UTF8";
    s.connect_attempts = 0;
    s.log.clear();
    s.widths.clear();
    s.hook = nullptr;
    db_log().clear();
}

static std::string last_param(const std::string& table, size_t index) {
    const auto st = fake_pg::statements("INSERT INTO " + table);
    return st.empty() || st.back().params.size() <= index ? "<none>" : st.back().params[index];
}

static bool store_event(PgStore& db, const std::string& text) {
    return db.insert_security_event(7001, 1, "192.0.2.1", "rule", "high", "auth_failure", text);
}

// One ill-formed byte used to cost the whole row.
static void ill_formed_text_is_stored() {
    std::printf(" ill-formed text\n");
    reset();
    PgStore db(DbConfig{}, nullptr);
    const std::string fffd = "\xEF\xBF\xBD";

    CHECK(store_event(db, "Failed password for invalid user \xE9mile"));
    CHECK(last_param("security_events", 6) == "Failed password for invalid user " + fffd + "mile");

    CHECK(db.insert_fim_event(7001, 1, "192.0.2.1", "added", "/etc/cron.d/bad\xFF",
                              "", "h", 0, 1, "critical", "T1053", "new file"));
    CHECK(last_param("fim_events", 4) == "/etc/cron.d/bad" + fffd);

    CHECK(db.insert_telemetry(7001, 1, "h\xFCte", "192.0.2.1", "M\xFCller", 1.0,
                              1, 1, 1, 1, 1, 1, "192.0.2.1"));
    CHECK(last_param("telemetry", 2) == "h" + fffd + "te");
    CHECK(last_param("telemetry", 4) == "M" + fffd + "ller");

    // An agent's 511-byte tail can end inside a character.
    CHECK(store_event(db, "caf\xC3"));
    CHECK(last_param("security_events", 6) == "caf" + fffd);
    // Text is bound as a C string: a NUL would silently cut off what follows.
    CHECK(store_event(db, std::string("a\0b", 3)));
    CHECK(last_param("security_events", 6) == "ab");
    // Well-formed text is not touched.
    CHECK(store_event(db, "caf\xC3\xA9 \xF0\x9F\x94\x92"));
    CHECK(last_param("security_events", 6) == "caf\xC3\xA9 \xF0\x9F\x94\x92");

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
            fake_pg::state().server_encoding = encoding;
            PgStore db(DbConfig{}, nullptr);
            const char* c = v.c_str();
            CHECK(db.insert_telemetry(1, 1, c, c, c, 1.0, 1, 1, 1, 1, 1, 1, c));
            CHECK(db.insert_security_event(1, 1, c, v, v, v, v));
            CHECK(db.insert_threat_detection(1, 1, c, v, v, v, 0.5, v, v, v, v, v));
            CHECK(db.insert_ioc_match(1, 1, c, v, v, v, v, v, v, v, v));
            CHECK(db.insert_fim_event(1, 1, c, v, v, v, v, 1, 1, v, v, v));
            CHECK(db.insert_alert(1, 1, c, v, v, v, v, v));
            CHECK(db.set_alert_disposition("1", "benign", v));
        }
    }

    reset();
    PgStore db(DbConfig{}, nullptr);
    // A tunnelling-style DNS name of 249 characters.
    const std::string name = std::string(240, 'q') + ".evil.net";
    CHECK(db.insert_threat_detection(1, 1, "192.0.2.1", "dns_tunnel", name, "high", 0.9,
                                     "T1071.004", "", "", "d", name));
    CHECK(last_param("threat_detections", 4) == name.substr(0, 128));
    CHECK(last_param("threat_detections", 11) == name);
    // Whole characters, counted as PostgreSQL counts them.
    CHECK(store_event(db, accented));
    CHECK(last_param("security_events", 6) == accented.substr(0, 1024));

    // A counter above the BIGINT range is refused by PostgreSQL as well.
    CHECK(db.insert_telemetry(1, 1, "h", "i", "u", 1.0, ~0ull, 1, 1, 1, 1, 1, ""));
    CHECK(last_param("telemetry", 6) == "9223372036854775807");
}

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
    auto& got = fake_pg::state().last_connect;
    CHECK(got["host"] == "db.example");
    CHECK(got["port"] == "5432");
    CHECK(got["user"] == "seahorse");
    CHECK(got["password"] == cfg.password);
    CHECK(got["dbname"] == cfg.dbname);
    CHECK(fake_pg::state().last_expand_dbname == 0);
    CHECK(got.count("connect_timeout") == 1);
}

static bool logged(const std::string& text) {
    for (const auto& l : db_log()) if (fake_pg::contains(l, text)) return true;
    return false;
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
        CHECK(fake_pg::state().last_connect["password"] == r.means);
        CHECK(!logged("further setting"));
    }
    reset();
    DbConfig cfg;
    cfg.password = "secret sslmode=verify-full";
    PgStore db(cfg, nullptr);
    CHECK(fake_pg::state().last_connect["password"] == cfg.password);
    CHECK(logged("db_pass has a further setting"));
    CHECK(!logged("secret"));
}

static void sleep_ms(int ms) { std::this_thread::sleep_for(std::chrono::milliseconds(ms)); }

// The tables used to be created only when the very first connect worked.
static void database_that_is_late() {
    std::printf(" database not up at start\n");
    reset();
    fake_pg::state().reachable = false;
    PgStore db(DbConfig{}, nullptr);
    CHECK(fake_pg::state().connect_attempts == 1);
    CHECK(!db.is_connected());

    // An agent report causes several inserts; they must not each wait for a
    // connect that has just failed.
    for (int i = 0; i < 50; ++i) CHECK(!store_event(db, "lost"));
    CHECK(fake_pg::state().connect_attempts == 1);
    CHECK(db.rows_lost() == 50);

    fake_pg::state().reachable = true;
    sleep_ms(2100);
    CHECK(db.is_connected());                       // without any agent traffic
    CHECK(fake_pg::statements("CREATE TABLE").size() == 6);
    CHECK(store_event(db, "stored"));
    CHECK(fake_pg::stored_count("INSERT INTO security_events") == 1);
    CHECK(db.rows_lost() == 50);
}

// Creating the tables and indexes has no time limit. When it happens while
// agents report, only the thread that connected may wait for it.
static void slow_schema_does_not_block_inserts() {
    std::printf(" schema step on a busy database\n");
    reset();
    fake_pg::state().reachable = false;
    PgStore db(DbConfig{}, nullptr);
    std::atomic<bool> running{false}, release{false};
    fake_pg::state().hook = [&](pg_conn*, const std::string& sql, pg_result&) {
        if (!fake_pg::contains(sql, "ON telemetry (received_at)")) return false;
        running = true;
        for (int i = 0; i < 100 && !release; ++i) sleep_ms(50);
        return false;
    };
    fake_pg::state().reachable = true;
    sleep_ms(2100);
    std::thread connecting([&] { db.is_connected(); });
    for (int i = 0; i < 1000 && !running; ++i) sleep_ms(5);
    CHECK(running);
    const auto t0 = std::chrono::steady_clock::now();
    CHECK(!store_event(db, "meanwhile"));
    CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds(2));
    CHECK(db.rows_lost() == 1);
    release = true;
    connecting.join();
    CHECK(store_event(db, "afterwards"));
    CHECK(db.is_connected());
    CHECK(logged("Rows not stored: 1 since the last report, 1 since"));
}

// A row used to be lost for each time the database had been restarted.
static void database_that_restarted() {
    std::printf(" database restarted\n");
    reset();
    PgStore db(DbConfig{}, nullptr);
    CHECK(store_event(db, "one"));
    CHECK(db.query_json("SELECT n FROM t").status == DbStatus::Ok);

    fake_pg::drop_connections();
    CHECK(store_event(db, "two"));
    CHECK(last_param("security_events", 6) == "two");
    CHECK(fake_pg::stored_count("INSERT INTO security_events") == 2);
    CHECK(db.rows_lost() == 0);

    const DbQueryResult q = db.query_json("SELECT n FROM t");
    CHECK(q.status == DbStatus::Ok);
    CHECK(q.json == "[{\"n\":7}]");
    int64_t n = 0;
    fake_pg::drop_connections();
    CHECK(db.count_table("fim_events", n) && n == 7);
    fake_pg::drop_connections();
    CHECK(db.set_alert_disposition("1", "benign", "alice"));

    // The tables are not checked again on every reconnect.
    CHECK(fake_pg::statements("CREATE TABLE").size() == 6);

    // A connection that breaks on every statement is left alone after one
    // repeat.
    fake_pg::state().hook = [](pg_conn* c, const std::string& sql, pg_result& res) {
        if (!fake_pg::contains(sql, "INSERT")) return false;
        c->status = CONNECTION_BAD;
        res.status = PGRES_FATAL_ERROR;
        return true;
    };
    fake_pg::state().connect_attempts = 0;
    for (int i = 0; i < 10; ++i) CHECK(!store_event(db, "x"));
    CHECK(fake_pg::state().connect_attempts <= 2);
    CHECK(db.rows_lost() == 10);
}

static void database_that_is_slow() {
    std::printf(" slow or locked database\n");
    reset();
    PgStore db(DbConfig{}, nullptr);
    CHECK(store_event(db, "one"));
    auto st = fake_pg::statements("INSERT INTO security_events");
    CHECK(st.size() == 1 && st[0].settings["statement_timeout"] == "5000");
    CHECK(st.size() == 1 && st[0].settings["lock_timeout"] == "2000");
    CHECK(db.query_json("SELECT n FROM t").status == DbStatus::Ok);
    st = fake_pg::statements("SELECT n FROM t");
    CHECK(st.size() == 1 && st[0].settings["statement_timeout"] == "30000");
    // Building an index on a large table takes as long as it takes.
    for (auto& ddl : fake_pg::statements("CREATE ")) CHECK(ddl.settings["statement_timeout"] == "0");
    CHECK(fake_pg::statements("ON telemetry (received_at)").size() == 1);
    const std::string keep[] = {"keepalives", "tcp_user_timeout", "connect_timeout"};
    for (const auto& k : keep) CHECK(!fake_pg::state().last_connect[k].empty());

    // One locked table: its rows are given up for a while, the others are stored.
    std::string code = "55P03";
    fake_pg::state().hook = [&](pg_conn*, const std::string& sql, pg_result& res) {
        if (!fake_pg::contains(sql, "INSERT INTO security_events")) return false;
        res.status = PGRES_FATAL_ERROR;
        res.sqlstate = code;
        res.error = "canceling statement\n";
        return true;
    };
    for (int i = 0; i < 10; ++i) CHECK(!store_event(db, "x"));
    CHECK(fake_pg::statements("INSERT INTO security_events").size() == 2);
    CHECK(db.insert_alert(1, 1, "i", "s", "c", "high", "m", "d"));
    CHECK(db.rows_lost() == 10);
    // The first loss is reported at once, the others are not one line each.
    CHECK(logged("Rows not stored: 1 since the last report, 1 since"));
    size_t lines = 0;
    for (const auto& l : db_log()) if (fake_pg::contains(l, "Rows not stored")) ++lines;
    CHECK(lines == 1);
    for (const auto& l : db_log()) CHECK(!fake_pg::contains(l, "\n"));

    // A statement that ran out of time: everything waits.
    sleep_ms(2100);
    code = "57014";
    CHECK(!store_event(db, "x"));
    CHECK(!db.insert_alert(1, 1, "i", "s", "c", "high", "m", "d"));
    CHECK(db.rows_lost() == 12);
    fake_pg::state().hook = nullptr;
    sleep_ms(2100);
    CHECK(store_event(db, "back"));
}

static void lost_rows_are_reported_at_the_end() {
    std::printf(" last report\n");
    reset();
    {
        PgStore db(DbConfig{}, nullptr);
        fake_pg::state().reachable = false;
        fake_pg::drop_connections();
        for (int i = 0; i < 5; ++i) CHECK(!store_event(db, "x"));
        CHECK(!logged("5 since the server started"));
    }
    CHECK(logged("Rows not stored: 4 since the last report, 5 since the server started"));
}

// A query that takes long must not hold up a detection.
static void slow_query_does_not_block_inserts() {
    std::printf(" slow query\n");
    reset();
    PgStore db(DbConfig{}, nullptr);
    std::atomic<bool> running{false}, release{false};
    fake_pg::state().hook = [&](pg_conn*, const std::string& sql, pg_result&) {
        if (!fake_pg::contains(sql, "pg_sleep")) return false;
        running = true;
        for (int i = 0; i < 100 && !release; ++i) sleep_ms(50);
        return false;
    };
    std::thread reader([&] { db.query_json("SELECT pg_sleep(60)"); });
    while (!running) sleep_ms(5);
    const auto t0 = std::chrono::steady_clock::now();
    CHECK(store_event(db, "meanwhile"));
    CHECK(db.is_connected());
    CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds(2));
    release = true;
    reader.join();
}

static void failed_queries_say_so() {
    std::printf(" failed queries\n");
    reset();
    PgStore db(DbConfig{}, nullptr);
    std::string code;
    fake_pg::state().hook = [&](pg_conn*, const std::string& sql, pg_result& res) {
        if (!fake_pg::contains(sql, "SELECT")) return false;
        res.status = PGRES_FATAL_ERROR;
        res.sqlstate = code;
        res.error = "operator does not exist: integer ~~* unknown";
        return true;
    };
    int64_t n = 5;
    for (const char* c : {"22P02", "22003", "42883"}) {
        code = c;
        CHECK(db.query_json("SELECT 1").status == DbStatus::Rejected);
    }
    // A hunt PostgreSQL refuses is the analyst's to correct. The answer names
    // no table or column; the log has the details.
    const HttpResponse refused = hunt_response(db.query_json("SELECT 1"));
    CHECK(refused.status_code == 400);
    CHECK(!fake_pg::contains(refused.body, "operator"));
    for (const char* c : {"42P01", "42501", "57014", "55P03", "53200", "XX000"}) {
        code = c;
        CHECK(db.query_json("SELECT 1").status == DbStatus::Unavailable);
        CHECK(!db.count_table("telemetry", n) && n == 0);
    }
    CHECK(logged("operator does not exist"));
    fake_pg::state().hook = nullptr;
    fake_pg::state().reachable = false;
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
    fake_pg::state().connect_attempts = 0;
    PgStore none(off, nullptr);
    CHECK(!store_event(none, "x"));
    CHECK(none.query_threats().status == DbStatus::Ok);
    CHECK(none.query_threats().json == "[]");
    CHECK(db_response(none.query_threats()).status_code == 200);
    CHECK(!none.enabled() && !none.is_connected() && none.rows_lost() == 0);
    CHECK(fake_pg::state().connect_attempts == 0);
}

int main() {
    std::printf("test_db_layer\n");
    ill_formed_text_is_stored();
    long_values_are_cut();
    settings_are_not_parsed();
    quoted_settings_keep_their_meaning();
    database_that_is_late();
    slow_schema_does_not_block_inserts();
    database_that_restarted();
    database_that_is_slow();
    lost_rows_are_reported_at_the_end();
    slow_query_does_not_block_inserts();
    failed_queries_say_so();
    TEST_MAIN_RETURN();
}
