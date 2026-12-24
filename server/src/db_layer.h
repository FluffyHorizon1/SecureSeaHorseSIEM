#ifndef DB_LAYER_H
#define DB_LAYER_H

// =============================================================================
// SecureSeaHorse SIEM -- Phase 2+4+5+6: PostgreSQL Persistence Layer
// =============================================================================
// Provides:
//   - Auto-schema creation (telemetry + security_events + threat_detections + ioc_matches + fim_events)
//   - INSERT through a queue in memory (db_queue.h) and one writer thread: the
//     caller, an agent handler, does not wait for the database, and a row that
//     cannot be stored now is stored when the database takes it again
//   - SELECT on a second connection with its own mutex
//   - Configurable via server.conf (db_host, db_port, db_name, db_user, db_pass,
//     db_queue_mb)
//   - A count of the rows that had to be given up
// =============================================================================

#include "db_link.h"      // first: it includes winsock2.h on Windows
#include "db_queue.h"
#include "json_util.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <deque>
#include <exception>
#include <initializer_list>
#include <limits>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

// Forward declaration -- logger must be defined externally (from server_protocol.h)
class AsyncLogger;

// A value to bind, and the width n of the VARCHAR(n) column it goes into.
// PostgreSQL refuses the whole row when one value is longer than its column.
struct DbValue {
    std::string text;
    size_t      width = std::string::npos;

    DbValue(const std::string& t) : text(t) {}
    DbValue(const std::string& t, size_t column_width) : text(t), width(column_width) {}
};

// What a SELECT came back with. `json` is "[]" unless status is Ok.
enum class DbStatus {
    Ok,
    Unavailable,   // no connection, a time limit, a missing table: not the caller's doing
    Rejected       // PostgreSQL refused the query itself, e.g. a word compared with a number
};

struct DbQueryResult {
    DbStatus    status = DbStatus::Ok;
    std::string json   = "[]";
};

// =============================================================================
// PostgreSQL STORE
// =============================================================================
class PgStore {
public:
    PgStore(const DbConfig& cfg, AsyncLogger* log)
        : config_(cfg), logger_(log), queue_(table_kinds(), cfg.queue_bytes)
    {
        if (!config_.enabled) {
            log_msg("DB persistence disabled by config.");
            return;
        }
        read_setting("db_host", config_.host);
        read_setting("db_port", config_.port);
        read_setting("db_name", config_.dbname);
        read_setting("db_user", config_.user);
        read_setting("db_pass", config_.password);
        // The writer connects, and makes the tables, on its own thread. This
        // waits until its first attempt to connect has an outcome, so that the
        // caller can say at start-up whether the database is there.
        writer_thread_ = std::thread([this] { writer_main(); });
        std::unique_lock<std::mutex> lock(queue_mutex_);
        state_cv_.wait(lock, [this] { return first_attempt_over_; });
    }

    // Stores what is still waiting, for shutdown_wait_ms at most and only as
    // long as the database takes it. What is left is counted and logged.
    ~PgStore() {
        {
            std::lock_guard<std::mutex> lock(queue_mutex_);
            stop_at_ = Clock::now() + Milliseconds(config_.shutdown_wait_ms);
            stopping_ = true;
        }
        work_cv_.notify_all();
        room_cv_.notify_all();
        if (writer_thread_.joinable()) writer_thread_.join();
        std::lock_guard<std::mutex> lock(reader_mutex_);
        reader_.link.close();
    }

    // Non-copyable
    PgStore(const PgStore&) = delete;
    PgStore& operator=(const PgStore&) = delete;

    // -------------------------------------------------------------------------
    // INSERT: Telemetry record
    // -------------------------------------------------------------------------
    // Every insert_*() puts its row in the queue and returns: true when the row
    // was taken, false when the database is switched off or the server is
    // stopping. Whether the row reaches the database shows in rows_lost().
    // received_at is the time the row was taken here, also when it is stored
    // later. The values are sent as parameters, never as part of the statement.
    //
    // machine_ip is the address the agent reported. peer_ip is the socket's
    // getpeername address (empty when the caller has none). Both are stored;
    // peer_ip is nullable on databases created before this column existed.
    bool insert_telemetry(int32_t device_id, int64_t timestamp_ms,
                          const char* machine_name, const char* machine_ip,
                          const char* os_user,
                          double cpu_usage_pct,
                          uint64_t ram_total, uint64_t ram_avail,
                          uint64_t disk_total, uint64_t disk_free,
                          uint64_t net_in, uint64_t net_out,
                          const char* peer_ip = "")
    {
        if (!config_.enabled) return false;
        if (!peer_ip) peer_ip = "";

        const char* columns =
            "device_id, timestamp_ms, machine_name, machine_ip, os_user, cpu_usage_pct, "
            "ram_total_bytes, ram_avail_bytes, disk_total_bytes, disk_free_bytes, "
            "net_bytes_in, net_bytes_out, peer_ip";

        std::string s_dev   = std::to_string(device_id);
        std::string s_ts    = std::to_string(timestamp_ms);
        std::string s_cpu   = std::to_string(cpu_usage_pct);
        std::string s_ramt  = bigint_text(ram_total);
        std::string s_rama  = bigint_text(ram_avail);
        std::string s_diskt = bigint_text(disk_total);
        std::string s_diskf = bigint_text(disk_free);
        std::string s_netin = bigint_text(net_in);
        std::string s_neto  = bigint_text(net_out);

        return enqueue(kTelemetry, device_id, columns, {
            s_dev, s_ts,
            {machine_name, 64}, {machine_ip, 32}, {os_user, 32},
            s_cpu,
            s_ramt, s_rama,
            s_diskt, s_diskf,
            s_netin, s_neto,
            {peer_ip, 64}
        });
    }

    // -------------------------------------------------------------------------
    // INSERT: Security event (from regex engine)
    // -------------------------------------------------------------------------
    bool insert_security_event(int32_t device_id, int64_t timestamp_ms,
                                const char* machine_ip,
                                const std::string& rule_name,
                                const std::string& severity,
                                const std::string& category,
                                const std::string& matched_text)
    {
        if (!config_.enabled) return false;

        const char* columns =
            "device_id, timestamp_ms, machine_ip, rule_name, severity, category, "
            "matched_text";

        std::string s_dev = std::to_string(device_id);
        std::string s_ts  = std::to_string(timestamp_ms);

        return enqueue(kSecurityEvents, device_id, columns, {
            s_dev, s_ts, {machine_ip, 32},
            {rule_name, 128}, {severity, 16},
            {category, 64}, {matched_text, 512}
        });
    }

    // -------------------------------------------------------------------------
    // INSERT: Threat detection (from traffic classifier, Phase 4)
    // -------------------------------------------------------------------------
    bool insert_threat_detection(int32_t device_id, int64_t timestamp_ms,
                                  const char* machine_ip,
                                  const std::string& category,
                                  const std::string& sub_type,
                                  const std::string& severity,
                                  double confidence,
                                  const std::string& mitre_id,
                                  const std::string& mitre_name,
                                  const std::string& mitre_tactic,
                                  const std::string& description,
                                  const std::string& evidence)
    {
        if (!config_.enabled) return false;

        const char* columns =
            "device_id, timestamp_ms, machine_ip, category, sub_type, severity, "
            "confidence, mitre_id, mitre_name, mitre_tactic, description, evidence";

        std::string s_dev  = std::to_string(device_id);
        std::string s_ts   = std::to_string(timestamp_ms);
        std::string s_conf = std::to_string(confidence);

        return enqueue(kThreatDetections, device_id, columns, {
            s_dev, s_ts, {machine_ip, 32},
            {category, 64}, {sub_type, 128}, {severity, 16},
            s_conf,
            {mitre_id, 32}, {mitre_name, 256}, {mitre_tactic, 64},
            {description, 512}, {evidence, 512}
        });
    }

    // -------------------------------------------------------------------------
    // INSERT: IoC match (from threat intel engine, Phase 5)
    // -------------------------------------------------------------------------
    bool insert_ioc_match(int32_t device_id, int64_t timestamp_ms,
                           const char* machine_ip,
                           const std::string& ioc_type,
                           const std::string& ioc_value,
                           const std::string& severity,
                           const std::string& feed_source,
                           const std::string& matched_in,
                           const std::string& mitre_id,
                           const std::string& description,
                           const std::string& tags)
    {
        if (!config_.enabled) return false;

        const char* columns =
            "device_id, timestamp_ms, machine_ip, ioc_type, ioc_value, severity, "
            "feed_source, matched_in, mitre_id, description, tags";

        std::string s_dev = std::to_string(device_id);
        std::string s_ts  = std::to_string(timestamp_ms);

        return enqueue(kIocMatches, device_id, columns, {
            s_dev, s_ts, {machine_ip, 32},
            {ioc_type, 32}, {ioc_value, 256}, {severity, 16},
            {feed_source, 128}, {matched_in, 64},
            {mitre_id, 32}, {description, 512}, {tags, 256}
        });
    }

    // -------------------------------------------------------------------------
    // INSERT: FIM change event (from FIM monitor, Phase 6)
    // -------------------------------------------------------------------------
    bool insert_fim_event(int32_t device_id, int64_t timestamp_ms,
                           const char* machine_ip,
                           const std::string& change_type,
                           const std::string& file_path,
                           const std::string& old_hash,
                           const std::string& new_hash,
                           uint64_t old_size, uint64_t new_size,
                           const std::string& severity,
                           const std::string& mitre_id,
                           const std::string& description)
    {
        if (!config_.enabled) return false;

        const char* columns =
            "device_id, timestamp_ms, machine_ip, change_type, file_path, old_hash, "
            "new_hash, old_size, new_size, severity, mitre_id, description";

        std::string s_dev   = std::to_string(device_id);
        std::string s_ts    = std::to_string(timestamp_ms);
        std::string s_oldz  = bigint_text(old_size);
        std::string s_newz  = bigint_text(new_size);

        return enqueue(kFimEvents, device_id, columns, {
            s_dev, s_ts, {machine_ip, 32},
            {change_type, 16}, {file_path, 512},
            {old_hash, 64}, {new_hash, 64},
            s_oldz, s_newz,
            {severity, 16}, {mitre_id, 32}, {description, 512}
        });
    }

    // =========================================================================
    // PHASE 7: QUERY METHODS (for REST API)
    // =========================================================================

    // Helper: Execute a SELECT and return results as a JSON array string
    DbQueryResult query_json(const char* sql, const std::vector<std::string>& params = {},
                             int limit = 50)
    {
        DbQueryResult out;
        if (!config_.enabled) return out;

        // Append LIMIT if not already in the query
        std::string full_sql = sql;
        if (full_sql.find("LIMIT") == std::string::npos) {
            full_sql += " LIMIT " + std::to_string(limit);
        }

        std::lock_guard<std::mutex> lock(reader_mutex_);
        const PgLink::Answer answer = ask(full_sql, {params.begin(), params.end()});
        const PGresult* res = answer.result.get();
        if (PQresultStatus(res) != PGRES_TUPLES_OK) {
            out.status = query_was_rejected(answer.state()) ? DbStatus::Rejected
                                                            : DbStatus::Unavailable;
            if (!answer.why.empty()) log_msg("DB query failed: " + answer.why, true);
            return out;
        }

        int rows = PQntuples(res);
        int cols = PQnfields(res);

        // Types come from the result OID, not from the column name. Numeric
        // scalars become JSON numbers; NULL becomes null; text (and any
        // numeric whose literal is not a JSON number, such as NaN) stays a
        // string. Encoding itself is json_encode_table, covered by
        // tests/test_query_json.cpp without a database.
        std::vector<std::vector<seahorse::JsonCell>> table;
        table.reserve(static_cast<size_t>(rows > 0 ? rows : 0));
        for (int r = 0; r < rows; r++) {
            std::vector<seahorse::JsonCell> rec;
            rec.reserve(static_cast<size_t>(cols > 0 ? cols : 0));
            for (int c = 0; c < cols; c++) {
                seahorse::JsonCell cell;
                const char* fname = PQfname(res, c);
                cell.name = fname ? fname : "";
                cell.is_null = PQgetisnull(res, r, c) != 0;
                if (!cell.is_null) {
                    const char* v = PQgetvalue(res, r, c);
                    if (v) cell.text.assign(v);
                }
                cell.as_number = seahorse::pg_type_is_json_number(
                    static_cast<uint32_t>(PQftype(res, c)));
                rec.push_back(std::move(cell));
            }
            table.push_back(std::move(rec));
        }
        out.json = seahorse::json_encode_table(table);
        return out;
    }

    // Convenience: Query recent threat detections
    DbQueryResult query_threats(int limit = 50, int device_id = -1) {
        if (device_id >= 0) {
            std::string s_dev = std::to_string(device_id);
            return query_json(
                "SELECT device_id, timestamp_ms, machine_ip, category, sub_type, "
                "severity, confidence, mitre_id, mitre_name, description "
                "FROM threat_detections WHERE device_id = $1 "
                "ORDER BY received_at DESC", {s_dev}, limit);
        }
        return query_json(
            "SELECT device_id, timestamp_ms, machine_ip, category, sub_type, "
            "severity, confidence, mitre_id, mitre_name, description "
            "FROM threat_detections ORDER BY received_at DESC", {}, limit);
    }

    // Convenience: Query recent IoC matches
    DbQueryResult query_ioc_matches(int limit = 50, int device_id = -1) {
        if (device_id >= 0) {
            std::string s_dev = std::to_string(device_id);
            return query_json(
                "SELECT device_id, timestamp_ms, machine_ip, ioc_type, ioc_value, "
                "severity, feed_source, matched_in, mitre_id, description, tags "
                "FROM ioc_matches WHERE device_id = $1 "
                "ORDER BY received_at DESC", {s_dev}, limit);
        }
        return query_json(
            "SELECT device_id, timestamp_ms, machine_ip, ioc_type, ioc_value, "
            "severity, feed_source, matched_in, mitre_id, description, tags "
            "FROM ioc_matches ORDER BY received_at DESC", {}, limit);
    }

    // Convenience: Query recent FIM events
    DbQueryResult query_fim_events(int limit = 50, int device_id = -1) {
        if (device_id >= 0) {
            std::string s_dev = std::to_string(device_id);
            return query_json(
                "SELECT device_id, timestamp_ms, machine_ip, change_type, file_path, "
                "old_hash, new_hash, old_size, new_size, severity, mitre_id, description "
                "FROM fim_events WHERE device_id = $1 "
                "ORDER BY received_at DESC", {s_dev}, limit);
        }
        return query_json(
            "SELECT device_id, timestamp_ms, machine_ip, change_type, file_path, "
            "old_hash, new_hash, old_size, new_size, severity, mitre_id, description "
            "FROM fim_events ORDER BY received_at DESC", {}, limit);
    }

    // Convenience: Query recent security events
    DbQueryResult query_security_events(int limit = 50, int device_id = -1) {
        if (device_id >= 0) {
            std::string s_dev = std::to_string(device_id);
            return query_json(
                "SELECT device_id, timestamp_ms, machine_ip, rule_name, category, "
                "severity, matched_text "
                "FROM security_events WHERE device_id = $1 "
                "ORDER BY received_at DESC", {s_dev}, limit);
        }
        return query_json(
            "SELECT device_id, timestamp_ms, machine_ip, rule_name, category, "
            "severity, matched_text "
            "FROM security_events ORDER BY received_at DESC", {}, limit);
    }

    // =========================================================================
    // PHASE 30: Alert history (labeled substrate for supervised ML)
    // =========================================================================

    // Record an alert for later analyst disposition. Queued like every other
    // row, so it never holds up detection.
    bool insert_alert(int32_t device_id, int64_t timestamp_ms,
                      const char* machine_ip,
                      const std::string& source,
                      const std::string& category,
                      const std::string& severity,
                      const std::string& mitre_id,
                      const std::string& description)
    {
        if (!config_.enabled) return false;
        const char* columns =
            "device_id, timestamp_ms, machine_ip, source, category, severity, mitre_id, "
            "description";
        std::string s_dev = std::to_string(device_id);
        std::string s_ts  = std::to_string(timestamp_ms);
        return enqueue(kAlertHistory, device_id, columns, {
            s_dev, s_ts, {machine_ip, 32},
            {source, 64}, {category, 64}, {severity, 16},
            {mitre_id, 32}, {description, 512}
        });
    }

    // Valid disposition labels. Kept here so both the DB layer and the API gate
    // on the same allowlist.
    static bool is_valid_disposition(const std::string& d) {
        return d == "unset" || d == "true_positive"
            || d == "false_positive" || d == "benign";
    }

    // Record an analyst's label on an alert. `id_text` is the alert id as a
    // string (bound as a parameter -- never concatenated). An unknown
    // disposition, and an id that is not a whole number, name no alert.
    //
    // On the query connection: the analyst waits for the answer, and it must not
    // come after the rows that are queued. The id was read from the database, so
    // the row it names is there.
    enum class LabelResult { Done, NoSuchAlert, Unavailable };
    LabelResult set_alert_disposition(const std::string& id_text,
                                      const std::string& disposition,
                                      const std::string& analyst_id)
    {
        if (!config_.enabled) return LabelResult::Unavailable;
        if (!is_valid_disposition(disposition)) return LabelResult::NoSuchAlert;
        if (id_text.empty() ||
            id_text.find_first_not_of("0123456789") != std::string::npos) return LabelResult::NoSuchAlert;

        std::lock_guard<std::mutex> lock(reader_mutex_);
        const PgLink::Answer a = ask(
            "UPDATE alert_history SET disposition = $2, analyst_id = $3, "
            "labeled_at = NOW() WHERE id = $1",
            {id_text, disposition, {analyst_id, 128}});
        if (PQresultStatus(a.result.get()) != PGRES_COMMAND_OK) {
            if (!a.why.empty()) log_msg("DB update failed: " + a.why, true);
            // Class 22: an id with more digits than a BIGINT has.
            return in_class(a.state(), "22") ? LabelResult::NoSuchAlert : LabelResult::Unavailable;
        }
        return std::strcmp(PQcmdTuples(a.result.get()), "1") == 0 ? LabelResult::Done
                                                                  : LabelResult::NoSuchAlert;
    }

    // List recent alerts, optionally filtered by disposition (for the labeling UI).
    DbQueryResult query_alerts(int limit = 50, const std::string& disposition = "") {
        if (!disposition.empty()) {
            if (!is_valid_disposition(disposition)) return {};
            return query_json(
                "SELECT id, device_id, timestamp_ms, machine_ip, source, category, "
                "severity, mitre_id, description, disposition, analyst_id "
                "FROM alert_history WHERE disposition = $1 "
                "ORDER BY received_at DESC", {disposition}, limit);
        }
        return query_json(
            "SELECT id, device_id, timestamp_ms, machine_ip, source, category, "
            "severity, mitre_id, description, disposition, analyst_id "
            "FROM alert_history ORDER BY received_at DESC", {}, limit);
    }

    // Convenience: Count rows in a table. False when the database could not say.
    bool count_table(const std::string& table, int64_t& count) {
        return query_count("SELECT COUNT(*) FROM " + table, count);
    }

    // Convenience: Count distinct devices in telemetry (last 5 minutes)
    bool count_online_devices(int64_t& count, int window_seconds = 300) {
        // Clamp to sane range to avoid pathological integer values in SQL
        if (window_seconds < 1) window_seconds = 1;
        if (window_seconds > 86400) window_seconds = 86400;  // Max 1 day
        return query_count(
            "SELECT COUNT(DISTINCT device_id) FROM telemetry "
            "WHERE received_at > NOW() - INTERVAL '" + std::to_string(window_seconds) + " seconds'",
            count);
    }

    // =========================================================================

    // -------------------------------------------------------------------------
    // STATUS
    // -------------------------------------------------------------------------
    bool enabled() const { return config_.enabled; }

    // Whether the database takes rows right now: there is a connection, and it
    // has not kept an INSERT waiting for silent_after_ms. Never waits and never
    // connects: the writer thread does that by itself, also without traffic.
    bool is_connected() const { return config_.enabled && writer_.link.up() && !silent_; }

    // Rows that will never be stored: given up for lack of room, or refused by
    // PostgreSQL. What still waits when the server stops is only in the log.
    uint64_t rows_lost() const { return no_room_ + refused_; }

    // What waits to be stored.
    struct Backlog {
        size_t  rows = 0;
        int     percent = 0;     // of the memory for waiting rows (db_queue_mb)
        int64_t oldest_s = 0;    // how long the oldest row has waited
    };
    Backlog backlog() const {
        Backlog b;
        std::lock_guard<std::mutex> lock(queue_mutex_);
        b.rows = queue_.rows();
        if (!b.rows) return b;
        b.percent = static_cast<int>(100.0 * static_cast<double>(queue_.bytes())
                                     / static_cast<double>(queue_.budget()) + 0.5);
        b.oldest_s = whole_seconds(Clock::now() - queue_.oldest());
        return b;
    }

    // The server is about to stop. Rows are still taken, but a device that floods
    // the queue is not made to wait any more: its report has to come to an end.
    void hurry() {
        hurried_ = true;
        room_cv_.notify_all();
    }

    // Waits until no row is waiting, for timeout_ms at most. True when that is
    // so. For tests and tools: the server itself never waits for the database.
    bool wait_until_stored(int timeout_ms) {
        std::unique_lock<std::mutex> lock(queue_mutex_);
        return state_cv_.wait_for(lock, Milliseconds(timeout_ms), [this] { return queue_.rows() == 0; });
    }

private:
    using Clock = PgLink::Clock;
    using Milliseconds = PgLink::Milliseconds;
    using QueuedRow = seahorse::QueuedRow;
    using Rows = seahorse::RowQueue::Rows;

    // Time limits on the server. Nobody but the writer thread waits for an
    // INSERT, and a lock on one table must not keep it from the others.
    static constexpr int kInsertTimeoutMs = 5000;
    static constexpr int kInsertLockMs    = 200;
    static constexpr int kQueryTimeoutMs  = 30000;
    static constexpr int kQueryLockMs     = 2000;
    static constexpr int kTablesLockMs    = 10000;
    // With nothing to store the writer looks at its connection this often.
    static constexpr int kIdleCheckMs     = 1000;

    // Rows of one table that are sent with one statement. One transaction for
    // each row is limited by how fast the disk can confirm it. Fewer after a batch
    // has run out of time, and more again after so many batches that have not.
    static constexpr size_t kMostRows     = 64;
    static constexpr int kGrowAfter       = 100;
    // A row is given up when the connection ended ten times while it was being
    // stored, or twice without a word, and when it failed this often while its
    // table took other rows.
    static constexpr int kMaxBreaks       = 10;
    static constexpr int kMaxDoubts       = 3;

    // In the order of the insert_*() functions.
    enum Table : size_t {
        kTelemetry, kSecurityEvents, kThreatDetections, kIocMatches, kFimEvents, kAlertHistory,
        kTableCount
    };

    static const char* table_name(size_t table) {
        static const char* const names[kTableCount] = {
            "telemetry", "security_events", "threat_detections", "ioc_matches", "fim_events",
            "alert_history"
        };
        return names[table];
    }

    // When a device has to make room, its telemetry goes first and its detections
    // last: see db_queue.h.
    static std::vector<seahorse::RowQueue::Table> table_kinds() {
        std::vector<seahorse::RowQueue::Table> kinds(kTableCount);
        for (size_t t = 0; t < kTableCount; ++t) {
            const bool detection = t == kThreatDetections || t == kIocMatches || t == kAlertHistory;
            kinds[t].weight = detection ? 1 : (t == kTelemetry ? 4 : 2);
            kinds[t].first = detection;
            kinds[t].steady = t == kTelemetry;
        }
        return kinds;
    }

    // What the writer needs to know about a table to store its rows. The first
    // two are set under queue_mutex_ when the first row for the table is
    // queued, and not changed after that. The rest is the writer thread's.
    struct TableState {
        const char*         columns = nullptr;
        std::vector<size_t> widths;               // VARCHAR(n) of each value, npos for the others
        std::map<size_t, std::string> statements; // by number of rows
        int64_t             last_received_us = 0;
        uint64_t            stored = 0;           // rows
        int                 failures = 0;         // one after the other
        size_t              most = kMostRows;     // in a batch
        int                 in_time = 0;          // batches of that size, one after the other
        // When the log had a line about it, by SQLSTATE: each reason gets its own.
        std::map<std::string, Clock::time_point> wait_logged, refusal_logged;
    };

    struct Connection {
        Connection(PgStore* store, const char* connection_name, int statement_ms, int lock_ms)
            : name(connection_name),
              link(statement_ms, lock_ms, [store](const std::string& m) { store->on_notice(m); }) {}

        const char*       name;
        PgLink            link;
        Clock::time_point retry_at{};         // nothing is tried before this
        Clock::time_point failure_logged{};
        bool              say_connected = true;   // the log says it is not
    };

    DbConfig     config_;
    AsyncLogger* logger_;

    // The rows that wait, and what the writer thread shares with the others.
    mutable std::mutex       queue_mutex_;
    seahorse::RowQueue       queue_;
    std::array<TableState, kTableCount> tables_;
    std::atomic<bool>        stopping_{false};    // set under queue_mutex_
    std::atomic<bool>        hurried_{false};
    Clock::time_point        stop_at_{};
    bool                     first_attempt_over_ = false;
    Clock::time_point        sent_at_{};            // when the writer last took rows
    std::condition_variable  work_cv_;     // the writer waits here for something to do
    std::condition_variable  state_cv_;    // the constructor and wait_until_stored() wait here
    std::condition_variable  room_cv_;     // a device that floods the queue waits here
    std::atomic<uint64_t>    no_room_{0};
    std::atomic<uint64_t>    refused_{0};
    std::atomic<bool>        silent_{false};
    std::atomic<bool>        sending_{false};      // connected, and the tables are made
    std::atomic<bool>        back_{false};         // it answers again: the queries can try too
    std::mutex               notice_mutex_;
    Clock::time_point        notice_logged_{};

    // The insert connection belongs to the writer thread alone, and so does
    // everything down to the thread itself.
    Connection               writer_{this, "inserts", kInsertTimeoutMs, kInsertLockMs};
    Clock::time_point        connected_at_{};
    bool                     stored_on_link_ = false;
    size_t                   suspect_ = kTableCount;   // table whose rows were sent when it ended
    Clock::time_point        suspect_until_{};
    bool                     schema_ready_ = false;
    bool                     schema_failed_ = false;   // and the reasons are in the log
    bool                     schema_told_ = false;     // so is what was made
    int                      schema_breaks_ = 0;       // connections that ended on the way, in a row
    Clock::time_point        schema_at_{};             // not before this
    Clock::time_point        schema_done_at_{};
    Clock::time_point        look_at_{};
    bool                     trying_another_ = false;  // see store()
    size_t                   abandoned_ = 0;       // rows that were left when the server stopped
    uint64_t                 no_room_reported_ = 0;
    uint64_t                 refused_reported_ = 0;
    Clock::time_point        lost_logged_{};
    Clock::time_point        backlog_logged_{};
    bool                     backlog_reported_ = false;
    uint64_t                 stored_ = 0;
    uint64_t                 stored_reported_ = 0;
    Clock::time_point        stored_reported_at_{};
    Clock::time_point        silence_logged_{};
    std::thread              writer_thread_;

    // The query connection: any thread, under reader_mutex_. It is a second
    // connection so that a slow API query cannot hold up an insert.
    std::mutex               reader_mutex_;
    Connection               reader_{this, "queries", kQueryTimeoutMs, kQueryLockMs};

    // Logging helper -- uses logger if available, otherwise stderr
    void log_msg(const std::string& msg, bool is_error = false);

    // Something the server said by itself: a trigger's warning, or why it ends
    // the connection. A trigger can do that for every row.
    void on_notice(const std::string& message) {
        std::lock_guard<std::mutex> lock(notice_mutex_);
        if (due(notice_logged_)) log_msg("PostgreSQL says: " + message, true);
    }

    static int64_t whole_seconds(Clock::duration d) {
        return std::chrono::duration_cast<std::chrono::seconds>(d).count();
    }

    // True at most once per report_ms.
    bool due(Clock::time_point& last) const {
        const auto now = Clock::now();
        if (last != Clock::time_point{} && now - last < Milliseconds(config_.report_ms)) return false;
        last = now;
        return true;
    }

    // How long to leave the database, or one table, alone after a failure that
    // cost `since`..now: 2 seconds at least, so that a refused connection (which
    // costs nothing) is not tried in a loop, and twice as long as the failure
    // took. With each further failure in a row the least is doubled. Never more
    // than 30 seconds.
    Clock::time_point pause_after(Clock::time_point since, int failures = 1) const {
        const auto now = Clock::now();
        const Clock::duration unit = Milliseconds(config_.pause_ms);
        const int times = failures < 1 ? 1 : (failures > 4 ? 15 : 1 << (failures - 1));
        return now + (std::min)((std::max)(unit * times, 2 * (now - since)), unit * 15);
    }

    // Up to 5.1.2 the settings were joined to one connection string for libpq. A
    // value with a space in it had to be written in single quotes, with a backslash
    // before a quote or a backslash inside. Such a value still means the same. A
    // TLS setting behind a value is not read any more, which must not go unnoticed.
    void read_setting(const char* key, std::string& value) {
        if (value.find(" ssl") != std::string::npos)
            log_msg(std::string(key) + " has a further setting behind its value. It is not "
                    "read: set PGSSLMODE, PGSSLROOTCERT, ... in the environment of the "
                    "server process instead.", true);
        if (value.empty() || value.front() != '\'') return;
        std::string inside;
        for (size_t i = 1; i < value.size(); ++i) {
            if (value[i] == '\'') {
                if (i + 1 == value.size()) value = inside;
                return;
            }
            if (value[i] == '\\' && i + 1 < value.size()) ++i;
            inside += value[i];
        }
    }

    // A counter for a BIGINT column. The agent reports 64 unsigned bits, and
    // PostgreSQL refuses the row for a value above the signed range.
    static std::string bigint_text(uint64_t v) {
        const uint64_t top = static_cast<uint64_t>((std::numeric_limits<int64_t>::max)());
        return std::to_string(v < top ? v : top);
    }

    static bool in_class(const std::string& state, const char* sql_class) {
        return state.compare(0, 2, sql_class) == 0;
    }

    // Class 22 is a value of the wrong kind, class 42 a statement that makes no
    // sense, apart from a missing table or column or a missing privilege.
    static bool query_was_rejected(const std::string& state) {
        return (in_class(state, "22") || in_class(state, "42")) && !something_is_missing(state);
    }

    static bool something_is_missing(const std::string& state) {
        return state == "42P01" || state == "42703" || state == "42501";
    }

    // The connection is gone (class 08), or the server is shutting down or
    // starting (57P01 to 57P05).
    static bool link_is_gone(const std::string& state) {
        return in_class(state, "08") || state.compare(0, 3, "57P") == 0;
    }

    // What it means for a row that PostgreSQL did not store it and the
    // connection is still there. A row must not be given up for what is wrong
    // with its table, and must not hold up the others for what is wrong with it.
    enum class Verdict {
        Refused,     // the row: it would be refused again
        Later,       // the database: a lock, a full disk
        Unclear      // the row or the table: another row will tell
    };
    static Verdict verdict(const PgLink::Answer& a) {
        const std::string state = a.state();
        const auto one_of = [&state](std::initializer_list<const char*> classes) {
            return std::any_of(classes.begin(), classes.end(),
                               [&state](const char* c) { return in_class(state, c); });
        };
        if (state == "55P03" || one_of({"40", "53", "58"})) return Verdict::Later;
        // A column without a default was added (no value sent here is NULL), or
        // there is no partition for the row, which is a check without a name.
        if (state == "23502" || (state == "23514" && a.constraint().empty())) return Verdict::Unclear;
        // A value, a constraint, a limit of PostgreSQL, a trigger that says no.
        if (one_of({"22", "23", "44", "54", "P0"})) return Verdict::Refused;
        // A table, a column or a right is missing, or a policy or a trigger does not
        // take this row; it ran out of time; an internal error; anything else.
        return Verdict::Unclear;
    }

    // =========================================================================
    // THE QUEUE: any thread
    // =========================================================================

    // Every insert_*() ends here, on its caller's thread. The values are made
    // fit for a text column and the row joins the queue. Nothing is sent and
    // nothing is logged. False only when the server is stopping.
    //
    // Every value passes through clean_utf8() here: PostgreSQL refuses the
    // whole statement for one ill-formed byte or one value longer than its
    // column, and log lines, file names and user names come from the monitored
    // hosts. The width is counted in characters; the writer cuts once more for
    // a database that counts bytes, which is only known once it is connected.
    bool enqueue(Table table, int32_t device, const char* columns, const std::vector<DbValue>& values) {
        size_t room = 0;
        for (const DbValue& v : values)
            room += 1 + (v.width == std::string::npos ? v.text.size()
                                                       : (std::min)(v.text.size(), 4 * v.width));
        std::string row;
        row.reserve(room);
        for (const DbValue& v : values) {
            row += seahorse::clean_utf8(v.text, v.width);
            row += '\0';
        }

        size_t given_up = 0;
        {
            std::unique_lock<std::mutex> lock(queue_mutex_);
            // A device, or the syslog listener, that sends faster than its rows are
            // stored has to wait for them, as everyone had to before there was a
            // queue. That keeps a flood from costing rows while the database is
            // well. Nobody waits for a database that stores nothing.
            const auto until = Clock::now() + Milliseconds(config_.pace_ms);
            while (!stopping_ && !hurried_ && storing() && queue_.crowded_by(device, table, Clock::now())
                   && Clock::now() < until)
                room_cv_.wait_for(lock, Milliseconds(50));
            if (stopping_) return false;
            TableState& t = tables_[table];
            if (!t.columns) {
                std::vector<size_t> widths;
                for (const DbValue& v : values) widths.push_back(v.width);
                t.widths = std::move(widths);
                t.columns = columns;
            }
            given_up = queue_.push(table, device, row, Clock::now());
        }
        if (given_up) no_room_ += given_up;
        work_cv_.notify_one();
        return true;
    }

    // Whether the database takes rows at the moment, as far as anyone can tell:
    // the writer is sending rows, and the answer it waits for is not late. Needs
    // queue_mutex_.
    bool storing() const {
        return sending_ && (queue_.taken().empty() || Clock::now() - sent_at_ < std::chrono::seconds(1));
    }

    // =========================================================================
    // THE WRITER THREAD
    // =========================================================================
    // It owns the insert connection and is the only thread that waits for the
    // database on behalf of a row. What happens to rows that could not be stored
    // is decided in store().

    enum class Step { Stop, Connect, MakeTables, Store, Look };

    void writer_main() {
        for (;;) {
            size_t table = kTableCount;
            try {
                switch (next_step(table)) {
                case Step::Stop:       leave(); return;
                case Step::Connect:    connect_writer(); break;
                case Step::MakeTables: make_tables(); break;
                case Step::Store:      store(table); break;
                case Step::Look:       look(); break;
                }
                // A stopping server says once what it could not store: in leave().
                if (!abandoned_) report();
            } catch (const std::exception& e) {
                // No memory, most likely. The thread must go on: without it no
                // row is stored again until the server is restarted.
                writer_failed(e.what());
            } catch (...) {
                writer_failed("unknown error");
            }
        }
    }

    // The rows it had in hand go back and are tried one by one. Nothing in here
    // needs memory before the line for the log.
    void writer_failed(const char* what) {
        {
            std::lock_guard<std::mutex> lock(queue_mutex_);
            const Rows& rows = queue_.taken();
            for (auto* row : rows) { ++row->breaks; row->alone = true; }
            if (rows.size() == 1 && rows.front()->breaks >= kMaxBreaks) {
                ++refused_;
                queue_.finished();
            } else {
                queue_.put_back();
            }
            first_attempt_over_ = true;
        }
        state_cv_.notify_all();
        trying_another_ = false;
        sending_ = false;
        silent_ = false;
        writer_.link.close();
        writer_.retry_at = Clock::now() + Milliseconds(config_.pause_ms);
        try { log_msg(std::string("The database writer met an error and goes on: ") + what, true); }
        catch (...) {}
    }

    // What to do next. The writer waits here while there is nothing to do.
    Step next_step(size_t& table) {
        std::unique_lock<std::mutex> lock(queue_mutex_);
        for (;;) {
            const auto now = Clock::now();
            const bool connected = writer_.link.up();
            if (connected && !schema_ready_ && !stopping_ && now >= schema_at_) return Step::MakeTables;
            if (connected && (!stopping_ || now < stop_at_)) {
                table = queue_.take(now, kMostRows, now < suspect_until_ ? suspect_ : kTableCount);
                sent_at_ = now;
                if (table != queue_.none()) return Step::Store;
            }
            // A stopping server goes on storing for as long as the database takes
            // the rows. It does not connect again and waits for no locked table.
            if (stopping_) return Step::Stop;
            if (!connected && now >= writer_.retry_at) return Step::Connect;
            if (now >= look_at_) return Step::Look;

            auto wake = (std::min)(look_at_, connected ? queue_.next_ready(now) : writer_.retry_at);
            if (connected && !schema_ready_) wake = (std::min)(wake, schema_at_);
            work_cv_.wait_until(lock, wake);
        }
    }

    // True when a stopping server has no time left to store rows.
    bool time_is_up() const {
        std::lock_guard<std::mutex> lock(queue_mutex_);
        return stopping_ && Clock::now() >= stop_at_;
    }

    // Whether to go on waiting for an answer that rows cannot be sent without.
    PgLink::KeepWaiting for_a_moment() {
        return [this](Clock::duration waited) { return waited < Milliseconds(config_.session_ms) && !time_is_up(); };
    }

    void connect_writer() {
        const auto started = Clock::now();
        std::string why;
        if (writer_.link.open(config_, true, for_a_moment(), why)) {
            connected_at_ = Clock::now();
            // What failed on the last connection is tried again now, but not when it is
            // what ended the last two: rows go first then.
            if (schema_breaks_ < 2) schema_at_ = Clock::time_point{};
            sending_ = schema_ready_;
            stored_on_link_ = false;
            back_ = true;
            say_up(writer_);
        } else {
            connect_failed(writer_, started, why);
        }
        if (first_attempt_over_) return;
        {
            std::lock_guard<std::mutex> lock(queue_mutex_);
            first_attempt_over_ = true;
        }
        state_cv_.notify_all();
    }

    void make_tables() {
        const auto started = Clock::now();
        sending_ = false;
        schema_ready_ = ensure_schema();
        // Again after a while when something could not be made. Rows go on meanwhile.
        schema_done_at_ = Clock::now();
        schema_at_ = schema_done_at_ + Milliseconds(config_.tables_again_ms);
        schema_breaks_ = writer_.link.up() ? 0 : schema_breaks_ + 1;
        if (schema_breaks_) return;
        bool read_only = false;
        std::string why;
        if (!writer_.link.prepare_session(for_a_moment(), read_only, why)) { lose_writer(why); return; }
        sending_ = true;
        if (Clock::now() - started >= Milliseconds(config_.silent_after_ms))
            log_msg("PostgreSQL has finished with the tables and indexes.");
        std::lock_guard<std::mutex> lock(queue_mutex_);
        queue_.resume_all();
    }

    // With nothing to store, find out whether the connection is still there. A
    // database that was shut down has closed it, and the dashboard should say
    // so before the next row arrives.
    void look() {
        look_at_ = Clock::now() + Milliseconds(kIdleCheckMs);
        std::string why;
        if (writer_.link.up() && !writer_.link.still_there(why)) lose_writer(why);
    }

    // The insert connection ended, or is of no use any more. The writer connects
    // again at once, because a restart of the database is over quickly, but not
    // more than four times a second when connections go on ending without a row
    // having been stored.
    void lose_writer(const std::string& why) {
        sending_ = false;
        writer_.link.close();
        writer_.retry_at = connected_at_ + (stored_on_link_ ? Milliseconds(0) : Milliseconds(config_.pause_ms) / 8);
        say_down(writer_, "lost", why);
    }

    // The server stops: what could not be stored in time is given up.
    void leave() {
        {
            std::lock_guard<std::mutex> lock(queue_mutex_);
            abandoned_ += queue_.drop_all();
        }
        lost_logged_ = Clock::time_point{};
        backlog_reported_ = false;      // they are not waiting any more, but not stored either
        report();
        if (abandoned_)
            log_msg(std::to_string(abandoned_) + " rows were still waiting for the database when the "
                    "server stopped. They are not stored.", true);
        writer_.link.close();
        state_cv_.notify_all();
    }

    // ---- storing rows -----------------------------------------------------------

    // Sends the rows that were taken from a table and acts on the answer.
    void store(size_t table) {
        TableState& t = tables_[table];
        const Rows& rows = queue_.taken();     // nothing else touches them until they are finished or put back
        if (!writer_.link.compare_clocks(Milliseconds(config_.compare_clocks_ms), for_a_moment())) {
            put_back();           // they were not sent
            lose_writer("no answer");
            return;
        }

        const auto started = Clock::now();
        int64_t last_received_us = t.last_received_us;
        std::vector<std::string> received_at;
        std::deque<std::string> cut;
        std::vector<const char*> params;
        bind(rows, t, last_received_us, received_at, cut, params);
        const PgLink::Answer a = writer_.link.exchange(insert_statement(table, rows.size()), &params,
            [this](Clock::duration waited) { return keep_waiting_for_rows(waited); });
        silence_logged_ = Clock::time_point{};
        if (silent_.exchange(false) && !a.lost && !a.given_up) {
            back_ = true;
            log_msg("PostgreSQL answers again.");
        }

        if (a.ok()) {
            t.failures = 0;
            t.stored += rows.size();
            stored_ += rows.size();
            // A row that was sent out of its turn does not change the time of others.
            if (!trying_another_) t.last_received_us = last_received_us;
            if (t.most < kMostRows && rows.size() == t.most && ++t.in_time >= kGrowAfter) resize(table, t.most * 2);
            stored_on_link_ = true;
            finish();
            if (a.lost) lose_writer(a.why);
            return;
        }
        if (a.given_up) {
            // The server is stopping and the answer did not come in time.
            // PostgreSQL may store the rows yet; they count as lost here.
            abandoned_ += rows.size();
            finish();
            return;
        }

        const std::string state = a.state();
        if (a.lost || link_is_gone(state)) {
            // It can be the row: a filter between the two machines that ends a
            // connection when it sees an attack in it, or a row PostgreSQL cannot
            // survive. The second time the row is given up. It gets more tries when
            // PostgreSQL said why, or had run the INSERT: then it is hardly the row.
            // The rows of all other tables go first for a moment, so that nobody can
            // hold those up by sending more such rows.
            lose_writer(a.why);
            suspect_ = table;
            suspect_until_ = Clock::now() + Milliseconds(config_.pause_ms) / 2;
            const int counts_for = state.empty() && !a.ran ? kMaxBreaks / 2 : 1;
            for (auto* row : rows) {
                row->breaks = static_cast<uint8_t>(row->breaks + counts_for);
                row->alone = true;
            }
            if (rows.size() == 1 && rows.front()->breaks >= kMaxBreaks)
                give_up(table, "the connection ended every time it was sent", "");
            else
                put_back();
            return;
        }
        if (state == "25006") {
            // It has become a standby. The one that takes rows now may be reached
            // under the same name.
            put_back();
            lose_writer(a.why);
            return;
        }

        const Verdict v = verdict(a);
        if (v != Verdict::Later && rows.size() > 1) {
            // One of them may be the cause. They go one by one.
            for (auto* row : rows) row->alone = true;
            if (state == "57014") resize(table, rows.size() / 2);
            put_back();
            return;
        }
        if (v == Verdict::Refused) {
            give_up(table, a.why, state);
            return;
        }
        if (v == Verdict::Unclear) {
            QueuedRow& row = *rows.front();
            if (row.failed_after && row.failed_after != t.stored + 1 && ++row.doubts >= kMaxDoubts) {
                give_up(table, a.why, state);
                return;
            }
            row.failed_after = t.stored + 1;
            const int32_t device = row.device;
            put_back();
            if (trying_another_) return;
            // Another row is tried. When the table takes that one, nobody has to wait,
            // and this one is tried again. When it does not, it is the table.
            if (try_another(table, device) || !writer_.link.up()) return;
        } else {
            put_back();
        }
        if (trying_another_) return;
        pause(table, started, a.why, state);
        if (something_is_missing(state)) {
            schema_ready_ = false;
            schema_at_ = schema_done_at_ + Milliseconds(config_.tables_again_ms);
        }
    }

    void resize(size_t table, size_t most) {
        tables_[table].most = most;
        tables_[table].in_time = 0;
        std::lock_guard<std::mutex> lock(queue_mutex_);
        queue_.limit(table, most);
    }

    // Sends another row of the table, of another device if there is one. True when
    // it was stored.
    bool try_another(size_t table, int32_t device) {
        {
            std::lock_guard<std::mutex> lock(queue_mutex_);
            if (!queue_.take_another(table, device)) return false;
        }
        const uint64_t before = tables_[table].stored;
        trying_another_ = true;
        store(table);
        trying_another_ = false;
        return tables_[table].stored != before;
    }

    bool keep_waiting_for_rows(Clock::duration waited) {
        if (time_is_up()) return false;
        // There is no other limit. A database that keeps the connection open and
        // does not answer is not helped by a new connection: that would wait in
        // the same place, leave one more session behind on the server each time,
        // and store the rows once more when the server goes on.
        if (waited >= Milliseconds(config_.silent_after_ms)) {
            silent_ = true;
            if (due(silence_logged_))
                log_msg("PostgreSQL has not answered an INSERT for " + std::to_string(whole_seconds(waited))
                        + " s (its process is " + std::to_string(writer_.link.backend_pid())
                        + "). Rows are kept and wait for it.", true);
        }
        report();
        return true;
    }

    // The values of the rows as libpq wants them. received_at is the time the
    // server took the row, on the clock of the database, and grows with every
    // row of a table: two rows taken in the same microsecond, or just before the
    // clocks were compared again, keep their order.
    void bind(const Rows& rows, const TableState& t, int64_t& last_received_us,
              std::vector<std::string>& received_at, std::deque<std::string>& cut,
              std::vector<const char*>& params) const {
        const bool bytes_count = !writer_.link.counts_characters();
        received_at.reserve(rows.size());          // so that no c_str() moves
        params.reserve(rows.size() * (t.widths.size() + 1));
        for (const auto* row : rows) {
            const char* at = row->values();
            for (const size_t width : t.widths) {
                const size_t length = std::strlen(at);
                if (bytes_count && length > width) {
                    cut.push_back(seahorse::clean_utf8(std::string(at, length), width, width));
                    params.push_back(cut.back().c_str());
                } else {
                    params.push_back(at);
                }
                at += length + 1;
            }
            int64_t us = writer_.link.server_time_us(row->taken);
            if (us <= last_received_us && last_received_us - us < 1000000) us = last_received_us + 1;
            last_received_us = us;
            received_at.push_back(std::to_string(us));
            params.push_back(received_at.back().c_str());
        }
    }

    // INSERT INTO t (a, b, received_at) VALUES ($1,$2,...), ($4,$5,...), ...
    const std::string& insert_statement(size_t table, size_t rows) {
        TableState& t = tables_[table];
        std::string& sql = t.statements[rows];
        if (!sql.empty()) return sql;
        std::string s = std::string("INSERT INTO ") + table_name(table) + " (" + t.columns
                      + ", received_at) VALUES ";
        size_t n = 0;
        for (size_t r = 0; r < rows; ++r) {
            s += r ? ", (" : "(";
            for (size_t c = 0; c < t.widths.size(); ++c) s += "$" + std::to_string(++n) + ",";
            s += "TIMESTAMPTZ 'epoch' + $" + std::to_string(++n) + "::bigint * INTERVAL '1 microsecond')";
        }
        sql = std::move(s);
        return sql;
    }

    void put_back() {
        std::lock_guard<std::mutex> lock(queue_mutex_);
        queue_.put_back();
    }

    void pause(size_t table, Clock::time_point since, const std::string& why, const std::string& state) {
        TableState& t = tables_[table];
        {
            std::lock_guard<std::mutex> lock(queue_mutex_);
            queue_.pause(table, pause_after(since, ++t.failures));
        }
        if (due(t.wait_logged[state]))
            log_msg(std::string("DB INSERT into ") + table_name(table) + " has to wait: " + why, true);
    }

    void give_up(size_t table, const std::string& why, const std::string& state) {
        refused_ += queue_.taken().size();
        finish();
        if (due(tables_[table].refusal_logged[state]))
            log_msg(std::string("DB INSERT into ") + table_name(table) + " failed, the row is given up: "
                    + why, true);
    }

    // The rows that were taken are stored, or given up for good.
    void finish() {
        bool empty = false;
        {
            std::lock_guard<std::mutex> lock(queue_mutex_);
            queue_.finished();
            empty = queue_.rows() == 0;
        }
        room_cv_.notify_all();
        if (empty) state_cv_.notify_all();
    }

    // One line each per report_ms at most: rows that were given up, and
    // rows that have been waiting for a while.
    void report() {
        const uint64_t no_room = no_room_, refused = refused_;
        const uint64_t total = no_room + refused;
        const uint64_t before = no_room_reported_ + refused_reported_;
        if (total != before && due(lost_logged_)) {
            log_msg("Rows not stored: " + std::to_string(total - before) + " since the last report ("
                    + std::to_string(no_room - no_room_reported_) + " for lack of room, "
                    + std::to_string(refused - refused_reported_) + " refused), " + std::to_string(total)
                    + " since the server started. They are missing from the database; detection "
                      "and alerting have seen them.", true);
            no_room_reported_ = no_room;
            refused_reported_ = refused;
        }

        const Backlog b = backlog();
        const bool worth_a_line = b.rows && b.oldest_s * 1000 >= config_.backlog_ms;
        if (worth_a_line && due(backlog_logged_)) {
            // A database that stores some rows and still falls behind is too slow.
            const uint64_t since = stored_ - stored_reported_;
            log_msg("Rows waiting for the database: " + std::to_string(b.rows) + " ("
                    + std::to_string(b.percent) + " % of db_queue_mb), the oldest for "
                    + std::to_string(b.oldest_s) + " s. "
                    + (since ? "It has stored " + std::to_string(since) + " in the last "
                               + std::to_string(whole_seconds(Clock::now() - stored_reported_at_)) + " s."
                             : std::string("They are stored when it takes them again.")), true);
            backlog_reported_ = true;
        } else if (!b.rows && backlog_reported_) {
            log_msg("No rows are waiting for the database any more.");
            backlog_reported_ = false;
            backlog_logged_ = Clock::time_point{};
        } else if (worth_a_line) {
            return;                 // the count goes on until the next line
        }
        stored_reported_ = stored_;
        stored_reported_at_ = Clock::now();
    }

    // =========================================================================
    // CONNECTIONS
    // =========================================================================
    // One line per report_ms at most when a connection fails or ends, and
    // one when it is back, unless nothing was said about its end.
    void say_down(Connection& c, const char* what, const std::string& why) {
        if (!due(c.failure_logged)) return;
        log_msg(std::string("PostgreSQL connection ") + what + " (" + c.name + ")"
                + (why.empty() ? "." : ": " + why), true);
        c.say_connected = true;
    }

    void say_up(Connection& c) {
        if (!c.say_connected) return;
        log_msg(std::string("PostgreSQL connected (") + c.name + "): "
                + config_.host + ":" + config_.port + "/" + config_.dbname);
        c.say_connected = false;
    }

    void connect_failed(Connection& c, Clock::time_point started, const std::string& why) {
        c.retry_at = pause_after(started);
        say_down(c, "failed", why);
    }

    // Runs a statement for the REST API, on the query connection, and runs it
    // again on a new one when the old one was gone: a restart of the database is
    // only noticed by the first statement after it. Not ok() when there is no
    // connection, or when no answer came in answer_within_ms; the next callers
    // are then turned away at once for a while. When an INSERT gets no answer
    // either, it is not worth waiting that long. Needs reader_mutex_.
    PgLink::Answer ask(const std::string& sql, const std::vector<DbValue>& values) {
        const PgLink::KeepWaiting rule = [this](Clock::duration waited) {
            return !stopping_ && waited < Milliseconds(config_.answer_within_ms) / (silent_ ? 10 : 1);
        };
        const auto started = Clock::now();
        if (back_.exchange(false)) reader_.retry_at = Clock::time_point{};
        PgLink::Answer a;
        for (int attempt = 0; attempt < 2; ++attempt) {
            if (stopping_ || Clock::now() < reader_.retry_at) return PgLink::Answer();
            if (!reader_.link.up()) {
                std::string why;
                if (!reader_.link.open(config_, false, rule, why)) {
                    connect_failed(reader_, started, why);
                    return PgLink::Answer();
                }
                say_up(reader_);
            }

            // The values pass through clean_utf8() as those of a row do.
            const bool characters = reader_.link.counts_characters();
            std::vector<std::string> clean;
            clean.reserve(values.size());
            for (const DbValue& v : values)
                clean.push_back(seahorse::clean_utf8(v.text, v.width,
                                                     characters ? std::string::npos : v.width));
            std::vector<const char*> bound;
            bound.reserve(clean.size());
            for (const std::string& v : clean) bound.push_back(v.c_str());

            a = reader_.link.exchange(sql, &bound, rule);
            if (a.given_up) break;
            const bool gone = a.lost || link_is_gone(a.state());
            if (gone) reader_.link.close();
            if (!gone || a.ok()) return a;
        }
        reader_.retry_at = pause_after(started);
        return a;
    }

    bool query_count(const std::string& sql, int64_t& count) {
        count = 0;
        if (!config_.enabled) return false;
        std::lock_guard<std::mutex> lock(reader_mutex_);
        const PgLink::Answer a = ask(sql, {});
        if (PQresultStatus(a.result.get()) != PGRES_TUPLES_OK || PQntuples(a.result.get()) < 1) {
            if (!a.why.empty()) log_msg("DB query failed: " + a.why, true);
            return false;
        }
        try { count = std::stoll(PQgetvalue(a.result.get(), 0, 0)); } catch (...) { return false; }
        return true;
    }

    // Create the tables and indexes that are missing. True when every step
    // worked. On the insert connection, by the writer thread; rows wait
    // meanwhile. Building an index on a large table takes as long as it takes, so
    // there is no time limit, only one on waiting for a lock.
    bool ensure_schema() {
        const PgLink::KeepWaiting rule = [this](Clock::duration waited) {
            if (waited >= Milliseconds(config_.silent_after_ms) && due(silence_logged_))
                log_msg("PostgreSQL has been busy with the tables and indexes for "
                        + std::to_string(whole_seconds(waited)) + " s. Rows are kept and wait for it.");
            report();
            return !stopping_;
        };
        bool ok = true;
        const auto exec_sql = [&](const std::string& sql) {
            if (!writer_.link.up()) return ok = false;     // it ended on the way
            const PgLink::Answer a = writer_.link.exchange(sql, nullptr, rule);
            // Somebody else has just made it: an index that was being built when the
            // server was stopped is finished by PostgreSQL all the same.
            const bool exists = a.state() == "42P07" || a.state() == "23505";
            if (a.lost) lose_writer(a.why);
            else if (!a.ok() && !exists && !a.given_up && !schema_failed_) log_msg("DB exec failed: " + a.why, true);
            ok = ok && (a.ok() || exists) && !a.lost;
            return a.ok();
        };
        // CREATE TABLE IF NOT EXISTS needs the right to make tables also when the
        // table is there, so that is asked for first here too.
        const auto table = [&](const std::string& name, const char* ddl) {
            if (exec_sql("DO $$ BEGIN IF to_regclass('" + name + "') IS NULL THEN " + ddl
                         + "; END IF; END $$") && !schema_told_)
                log_msg("Schema OK: " + name + " table ready.");
        };
        // CREATE INDEX IF NOT EXISTS waits for every open transaction that has
        // changed the table, also when the index is there. So it is asked for first.
        const auto index = [&](const std::string& name, const std::string& on) {
            exec_sql("DO $$ BEGIN IF to_regclass('" + name + "') IS NULL THEN "
                     "CREATE INDEX " + name + " ON " + on + "; END IF; END $$");
        };
        exec_sql("SET statement_timeout = 0");
        // The first time it is worth waiting for a lock.
        exec_sql("SET lock_timeout = " + std::to_string(schema_told_ ? kInsertLockMs : kTablesLockMs));

        const char* telemetry_ddl =
            "CREATE TABLE IF NOT EXISTS telemetry ("
            "  id             BIGSERIAL PRIMARY KEY,"
            "  device_id      INTEGER NOT NULL,"
            "  timestamp_ms   BIGINT NOT NULL,"
            "  machine_name   VARCHAR(64),"
            "  machine_ip     VARCHAR(32),"
            "  os_user        VARCHAR(32),"
            "  cpu_usage_pct  DOUBLE PRECISION,"
            "  ram_total_bytes BIGINT,"
            "  ram_avail_bytes BIGINT,"
            "  disk_total_bytes BIGINT,"
            "  disk_free_bytes  BIGINT,"
            "  net_bytes_in   BIGINT,"
            "  net_bytes_out  BIGINT,"
            "  peer_ip        VARCHAR(64),"
            "  received_at    TIMESTAMPTZ DEFAULT NOW()"
            ")";

        const char* events_ddl =
            "CREATE TABLE IF NOT EXISTS security_events ("
            "  id             BIGSERIAL PRIMARY KEY,"
            "  device_id      INTEGER NOT NULL,"
            "  timestamp_ms   BIGINT NOT NULL,"
            "  machine_ip     VARCHAR(32),"
            "  rule_name      VARCHAR(128) NOT NULL,"
            "  severity       VARCHAR(16) NOT NULL,"
            "  category       VARCHAR(64),"
            "  matched_text   VARCHAR(512),"
            "  received_at    TIMESTAMPTZ DEFAULT NOW()"
            ")";

        // Phase 4: Threat detections (from traffic classifier)
        const char* threats_ddl =
            "CREATE TABLE IF NOT EXISTS threat_detections ("
            "  id             BIGSERIAL PRIMARY KEY,"
            "  device_id      INTEGER NOT NULL,"
            "  timestamp_ms   BIGINT NOT NULL,"
            "  machine_ip     VARCHAR(32),"
            "  category       VARCHAR(64) NOT NULL,"
            "  sub_type       VARCHAR(128) NOT NULL,"
            "  severity       VARCHAR(16) NOT NULL,"
            "  confidence     DOUBLE PRECISION,"
            "  mitre_id       VARCHAR(32),"
            "  mitre_name     VARCHAR(256),"
            "  mitre_tactic   VARCHAR(64),"
            "  description    VARCHAR(512),"
            "  evidence       VARCHAR(512),"
            "  received_at    TIMESTAMPTZ DEFAULT NOW()"
            ")";

        // Phase 5: IoC matches (from threat intel engine)
        const char* ioc_ddl =
            "CREATE TABLE IF NOT EXISTS ioc_matches ("
            "  id             BIGSERIAL PRIMARY KEY,"
            "  device_id      INTEGER NOT NULL,"
            "  timestamp_ms   BIGINT NOT NULL,"
            "  machine_ip     VARCHAR(32),"
            "  ioc_type       VARCHAR(32) NOT NULL,"
            "  ioc_value      VARCHAR(256) NOT NULL,"
            "  severity       VARCHAR(16) NOT NULL,"
            "  feed_source    VARCHAR(128),"
            "  matched_in     VARCHAR(64),"
            "  mitre_id       VARCHAR(32),"
            "  description    VARCHAR(512),"
            "  tags           VARCHAR(256),"
            "  received_at    TIMESTAMPTZ DEFAULT NOW()"
            ")";

        // Phase 6: FIM events (from file integrity monitor)
        const char* fim_ddl =
            "CREATE TABLE IF NOT EXISTS fim_events ("
            "  id             BIGSERIAL PRIMARY KEY,"
            "  device_id      INTEGER NOT NULL,"
            "  timestamp_ms   BIGINT NOT NULL,"
            "  machine_ip     VARCHAR(32),"
            "  change_type    VARCHAR(16) NOT NULL,"
            "  file_path      VARCHAR(512) NOT NULL,"
            "  old_hash       VARCHAR(64),"
            "  new_hash       VARCHAR(64),"
            "  old_size       BIGINT,"
            "  new_size       BIGINT,"
            "  severity       VARCHAR(16) NOT NULL,"
            "  mitre_id       VARCHAR(32),"
            "  description    VARCHAR(512),"
            "  received_at    TIMESTAMPTZ DEFAULT NOW()"
            ")";

        // Phase 30: persisted, analyst-labeled alert history. This is the one
        // durable, labeled record the (future) supervised ML scorer will train
        // on -- the in-memory engines cannot provide it. disposition is the
        // label; it starts 'unset' and an analyst updates it via the REST API.
        const char* alert_history_ddl =
            "CREATE TABLE IF NOT EXISTS alert_history ("
            "  id             BIGSERIAL PRIMARY KEY,"
            "  device_id      INTEGER NOT NULL,"
            "  timestamp_ms   BIGINT NOT NULL,"
            "  machine_ip     VARCHAR(32),"
            "  source         VARCHAR(64) NOT NULL,"   // traffic_classifier|threat_intel|fim|correlation|...
            "  category       VARCHAR(64),"
            "  severity       VARCHAR(16) NOT NULL,"
            "  mitre_id       VARCHAR(32),"
            "  description    VARCHAR(512),"
            "  disposition    VARCHAR(24) NOT NULL DEFAULT 'unset',"  // unset|true_positive|false_positive|benign
            "  analyst_id     VARCHAR(128),"
            "  labeled_at     TIMESTAMPTZ,"
            "  received_at    TIMESTAMPTZ DEFAULT NOW()"
            ")";
        table("telemetry", telemetry_ddl);
        // Existing installs created telemetry without peer_ip. Add it without
        // rewriting machine_ip (that column stays the agent-reported address).
        // Asked first here too: ALTER TABLE waits for everyone who reads the table,
        // a running pg_dump for example, and everyone else then waits behind it.
        exec_sql(
            "DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_attribute "
            "WHERE attrelid = 'telemetry'::regclass AND attname = 'peer_ip' AND NOT attisdropped) "
            "THEN ALTER TABLE telemetry ADD COLUMN peer_ip VARCHAR(64); END IF; END $$");
        table("security_events", events_ddl);
        table("threat_detections", threats_ddl);
        table("ioc_matches", ioc_ddl);
        table("fim_events", fim_ddl);
        table("alert_history", alert_history_ddl);

        // Indexes for common query patterns. After all tables: rows can be stored
        // without them.
        index("idx_telemetry_device_ts", "telemetry (device_id, timestamp_ms DESC)");
        // /api/stats counts the devices of the last five minutes on every poll.
        index("idx_telemetry_received", "telemetry (received_at)");
        index("idx_events_device_ts", "security_events (device_id, timestamp_ms DESC)");
        index("idx_events_rule", "security_events (rule_name, received_at DESC)");

        // Phase 4: Threat detection indexes
        index("idx_threats_device_ts", "threat_detections (device_id, timestamp_ms DESC)");
        index("idx_threats_category", "threat_detections (category, received_at DESC)");
        index("idx_threats_mitre", "threat_detections (mitre_id, received_at DESC)");

        // Phase 5: IoC match indexes
        index("idx_ioc_device_ts", "ioc_matches (device_id, timestamp_ms DESC)");
        index("idx_ioc_type", "ioc_matches (ioc_type, received_at DESC)");
        index("idx_ioc_feed", "ioc_matches (feed_source, received_at DESC)");

        // Phase 6: FIM event indexes
        index("idx_fim_device_ts", "fim_events (device_id, timestamp_ms DESC)");
        index("idx_fim_change", "fim_events (change_type, received_at DESC)");
        index("idx_fim_path", "fim_events (file_path, received_at DESC)");

        index("idx_alert_disposition", "alert_history (disposition, received_at DESC)");
        index("idx_alert_device_ts", "alert_history (device_id, timestamp_ms DESC)");

        // While a right is missing this runs every minute. Once is enough to say so.
        if (!stopping_ && (!schema_told_ || ok == schema_failed_))
            log_msg(ok ? "Database schema verified with indexes."
                       : "Database schema is incomplete; see the errors above.", !ok);
        schema_told_ = true;
        schema_failed_ = !ok;
        return ok;
    }
};

// =============================================================================
// Deferred implementation of log_msg (depends on AsyncLogger being fully defined)
// This is implemented in server.cpp after all headers are included.
// For header-only use, provide inline stub:
// =============================================================================
// NOTE: The actual implementation is in server.cpp where AsyncLogger is available.
// The declaration here allows the header to compile independently.

#endif
