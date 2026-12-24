#ifndef DB_LAYER_H
#define DB_LAYER_H

// =============================================================================
// SecureSeaHorse SIEM -- Phase 2+4+5+6: PostgreSQL Persistence Layer
// =============================================================================
// Provides:
//   - Auto-schema creation (telemetry + security_events + threat_detections + ioc_matches + fim_events)
//   - Thread-safe INSERT and SELECT on two connections, each with its own mutex
//   - Configurable via server.conf (db_host, db_port, db_name, db_user, db_pass)
//   - Limits on how long a slow, locked or unreachable database can hold up the
//     agent handlers, and a count of the rows it cost
// =============================================================================

#include <algorithm>
#include <atomic>
#include <string>
#include <mutex>
#include <sstream>
#include <chrono>
#include <cstring>
#include <cstdint>
#include <functional>
#include <limits>
#include <map>
#include <memory>
#include <utility>
#include <vector>

#include <libpq-fe.h>

#include "json_util.h"

// Forward declaration -- logger must be defined externally (from server_protocol.h)
class AsyncLogger;

// =============================================================================
// DATABASE CONFIGURATION
// =============================================================================
struct DbConfig {
    std::string host     = "127.0.0.1";
    std::string port     = "5432";
    std::string dbname   = "seahorse";
    std::string user     = "seahorse";
    std::string password = "";
    bool        enabled  = true;      // Set false to disable DB entirely
};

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
        : config_(cfg), logger_(log)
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
        std::lock_guard<std::mutex> lock(writer_.mutex);
        connected(writer_);
    }

    ~PgStore() {
        {
            std::lock_guard<std::mutex> lock(writer_.mutex);
            report_lost_rows(true);
            disconnect(writer_);
        }
        std::lock_guard<std::mutex> lock(reader_.mutex);
        disconnect(reader_);
    }

    // Non-copyable
    PgStore(const PgStore&) = delete;
    PgStore& operator=(const PgStore&) = delete;

    // -------------------------------------------------------------------------
    // INSERT: Telemetry record
    // -------------------------------------------------------------------------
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

        // Use parameterized query to prevent SQL injection
        const char* sql =
            "INSERT INTO telemetry "
            "(device_id, timestamp_ms, machine_name, machine_ip, os_user, "
            " cpu_usage_pct, ram_total_bytes, ram_avail_bytes, "
            " disk_total_bytes, disk_free_bytes, net_bytes_in, net_bytes_out, "
            " peer_ip) "
            "VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)";

        std::string s_dev   = std::to_string(device_id);
        std::string s_ts    = std::to_string(timestamp_ms);
        std::string s_cpu   = std::to_string(cpu_usage_pct);
        std::string s_ramt  = bigint_text(ram_total);
        std::string s_rama  = bigint_text(ram_avail);
        std::string s_diskt = bigint_text(disk_total);
        std::string s_diskf = bigint_text(disk_free);
        std::string s_netin = bigint_text(net_in);
        std::string s_neto  = bigint_text(net_out);

        return insert_row(sql, {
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

        const char* sql =
            "INSERT INTO security_events "
            "(device_id, timestamp_ms, machine_ip, rule_name, severity, category, matched_text) "
            "VALUES ($1,$2,$3,$4,$5,$6,$7)";

        std::string s_dev = std::to_string(device_id);
        std::string s_ts  = std::to_string(timestamp_ms);

        return insert_row(sql, {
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

        const char* sql =
            "INSERT INTO threat_detections "
            "(device_id, timestamp_ms, machine_ip, category, sub_type, severity, "
            " confidence, mitre_id, mitre_name, mitre_tactic, description, evidence) "
            "VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)";

        std::string s_dev  = std::to_string(device_id);
        std::string s_ts   = std::to_string(timestamp_ms);
        std::string s_conf = std::to_string(confidence);

        return insert_row(sql, {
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

        const char* sql =
            "INSERT INTO ioc_matches "
            "(device_id, timestamp_ms, machine_ip, ioc_type, ioc_value, severity, "
            " feed_source, matched_in, mitre_id, description, tags) "
            "VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)";

        std::string s_dev = std::to_string(device_id);
        std::string s_ts  = std::to_string(timestamp_ms);

        return insert_row(sql, {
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

        const char* sql =
            "INSERT INTO fim_events "
            "(device_id, timestamp_ms, machine_ip, change_type, file_path, "
            " old_hash, new_hash, old_size, new_size, severity, "
            " mitre_id, description) "
            "VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)";

        std::string s_dev   = std::to_string(device_id);
        std::string s_ts    = std::to_string(timestamp_ms);
        std::string s_oldz  = bigint_text(old_size);
        std::string s_newz  = bigint_text(new_size);

        return insert_row(sql, {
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

        std::lock_guard<std::mutex> lock(reader_.mutex);
        const ResultPtr result = run(reader_, full_sql.c_str(), {params.begin(), params.end()});
        const PGresult* res = result.get();
        if (PQresultStatus(res) != PGRES_TUPLES_OK) {
            out.status = query_was_rejected(sqlstate(res)) ? DbStatus::Rejected
                                                           : DbStatus::Unavailable;
            if (res) log_msg("DB query failed: " + one_line(PQresultErrorMessage(res)), true);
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

    // Record an alert for later analyst disposition. Fire-and-forget: a failure
    // here must never disrupt detection, so it returns bool and is not awaited.
    bool insert_alert(int32_t device_id, int64_t timestamp_ms,
                      const char* machine_ip,
                      const std::string& source,
                      const std::string& category,
                      const std::string& severity,
                      const std::string& mitre_id,
                      const std::string& description)
    {
        if (!config_.enabled) return false;
        const char* sql =
            "INSERT INTO alert_history "
            "(device_id, timestamp_ms, machine_ip, source, category, severity, "
            " mitre_id, description) "
            "VALUES ($1,$2,$3,$4,$5,$6,$7,$8)";
        std::string s_dev = std::to_string(device_id);
        std::string s_ts  = std::to_string(timestamp_ms);
        return insert_row(sql, {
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
    // string (bound as a parameter -- never concatenated). Rejects an unknown
    // disposition. Returns true if exactly one row was updated.
    bool set_alert_disposition(const std::string& id_text,
                               const std::string& disposition,
                               const std::string& analyst_id)
    {
        if (!config_.enabled) return false;
        if (!is_valid_disposition(disposition)) return false;
        // id must be a plain integer; reject anything else defensively.
        if (id_text.empty() ||
            id_text.find_first_not_of("0123456789") != std::string::npos) return false;

        const char* sql =
            "UPDATE alert_history SET disposition = $2, analyst_id = $3, "
            "labeled_at = NOW() WHERE id = $1";
        std::lock_guard<std::mutex> lock(writer_.mutex);
        const ResultPtr res = run(writer_, sql, {id_text, disposition, {analyst_id, 128}});
        if (PQresultStatus(res.get()) != PGRES_COMMAND_OK) {
            if (res) log_msg("DB update failed: " + one_line(PQresultErrorMessage(res.get())), true);
            return false;
        }
        return std::string(PQcmdTuples(res.get())) == "1";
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

    // Whether rows can be stored. Tries to connect if a new attempt is due, so
    // that a server without agent traffic notices when the database is back.
    // Never waits for a statement that is running: it answers with the last
    // known state then.
    bool is_connected() {
        if (!config_.enabled) return false;
        std::unique_lock<std::mutex> lock(writer_.mutex, std::try_to_lock);
        if (lock.owns_lock()) {
            connected(writer_);
            report_lost_rows(false);
        }
        return writer_.up;
    }

    // Rows the database did not take since the server started.
    uint64_t rows_lost() const { return rows_lost_; }

private:
    using Clock = std::chrono::steady_clock;
    using Milliseconds = std::chrono::milliseconds;

    // A detection waits for its INSERT, so these bound how long the database can
    // hold up the agent handlers. Queries wait on their own connection and may
    // take longer.
    static constexpr int kInsertTimeoutMs = 5000;
    static constexpr int kQueryTimeoutMs  = 30000;
    static constexpr int kLockTimeoutMs   = 2000;
    static constexpr int kMinPauseMs      = 2000;
    static constexpr int kReportEveryMs   = 30000;

    struct Link {
        Link(const char* link_name, int timeout_ms)
            : name(link_name), statement_timeout_ms(timeout_ms) {}

        const char* name;
        int         statement_timeout_ms;
        std::mutex  mutex;               // guards everything below
        PGconn*     conn = nullptr;
        Clock::time_point retry_at{};    // nothing is sent before this
        Clock::time_point failure_logged{};
        std::atomic<bool> up{false};     // may be read without the mutex
    };

    struct ClearResult { void operator()(PGresult* r) const { PQclear(r); } };
    using ResultPtr = std::unique_ptr<PGresult, ClearResult>;

    DbConfig     config_;
    AsyncLogger* logger_;
    // Two connections, so that a slow API query cannot hold up an insert.
    Link         writer_{"inserts", kInsertTimeoutMs};
    Link         reader_{"queries", kQueryTimeoutMs};

    // Guarded by writer_.mutex, except that rows_lost_ may be read without it.
    bool                     schema_ready_ = false;
    std::atomic<bool>        preparing_{false};   // read without it: see insert_row()
    std::map<std::string, Clock::time_point> locked_until_;   // by INSERT statement
    std::atomic<uint64_t>    rows_lost_{0};
    uint64_t                 rows_lost_reported_ = 0;
    Clock::time_point        rows_lost_logged_{};

    // Logging helper -- uses logger if available, otherwise stderr
    void log_msg(const std::string& msg, bool is_error = false);

    // libpq ends its messages with a newline and may quote a value in them.
    static std::string one_line(const char* message) {
        std::string s = message ? message : "";
        for (char& c : s) if (static_cast<unsigned char>(c) < 0x20) c = ' ';
        const size_t end = s.find_last_not_of(' ');
        return end == std::string::npos ? std::string() : s.substr(0, end + 1);
    }

    static std::string sqlstate(const PGresult* res) {
        const char* code = res ? PQresultErrorField(res, PG_DIAG_SQLSTATE) : nullptr;
        return code ? code : "";
    }

    // Class 22 is a value of the wrong kind, class 42 a statement that makes no
    // sense, apart from a missing table or column or a missing privilege.
    static bool query_was_rejected(const std::string& state) {
        if (state == "42P01" || state == "42703" || state == "42501") return false;
        return state.compare(0, 2, "22") == 0 || state.compare(0, 2, "42") == 0;
    }

    // True at most once per kReportEveryMs.
    static bool due(Clock::time_point& last) {
        const auto now = Clock::now();
        if (last != Clock::time_point{} && now - last < Milliseconds(kReportEveryMs)) return false;
        last = now;
        return true;
    }

    // How long to leave the database alone after it cost `since`..now: twice as
    // long as it took, so that the agent handlers get at least two thirds of the
    // time, and a refused connection (which costs nothing) is retried soon.
    static Clock::time_point pause_after(Clock::time_point since) {
        const auto now = Clock::now();
        return now + (std::max)(std::chrono::duration_cast<Clock::duration>(Milliseconds(kMinPauseMs)),
                                2 * (now - since));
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

    // -------------------------------------------------------------------------
    // CONNECTION. Everything from here on assumes that the link's mutex is held.
    // -------------------------------------------------------------------------
    void disconnect(Link& link) {
        if (link.conn) PQfinish(link.conn);
        link.conn = nullptr;
        link.up = false;
    }

    // Connected, or connected now. False while the database is being left alone.
    bool connected(Link& link) {
        if (Clock::now() < link.retry_at) return false;
        if (link.conn && PQstatus(link.conn) == CONNECTION_OK) return true;
        disconnect(link);
        if (&link != &writer_ || schema_ready_) return connect(link);
        preparing_ = true;
        const bool ok = connect(link);
        preparing_ = false;
        return ok;
    }

    bool connect(Link& link) {
        // Handed over as separate values: libpq does not look for a space, a
        // quote, a backslash or another setting inside any of them, and with
        // expand_dbname = 0 not in db_name either. The last five notice a host
        // that has stopped answering on an open connection.
        const char* const keywords[] = {
            "host", "port", "dbname", "user", "password", "connect_timeout",
            "keepalives", "keepalives_idle", "keepalives_interval", "keepalives_count",
            "tcp_user_timeout", nullptr
        };
        const char* const values[] = {
            config_.host.c_str(), config_.port.c_str(), config_.dbname.c_str(),
            config_.user.c_str(), config_.password.c_str(), "5",
            "1", "30", "5", "3",
            "10000", nullptr
        };
        const auto started = Clock::now();
        link.conn = PQconnectdbParams(keywords, values, 0);

        // The schema step may build an index on a large table, so it runs before
        // the time limits are set. They are set by statement, not in the startup
        // packet, because PgBouncer refuses that.
        if (&link == &writer_ && !schema_ready_ && PQstatus(link.conn) == CONNECTION_OK)
            schema_ready_ = ensure_schema(link.conn);
        if (PQstatus(link.conn) == CONNECTION_OK) {
            exec_plain(link.conn, ("SET statement_timeout = "
                                 + std::to_string(link.statement_timeout_ms)).c_str());
            exec_plain(link.conn, ("SET lock_timeout = " + std::to_string(kLockTimeoutMs)).c_str());
        }

        if (PQstatus(link.conn) != CONNECTION_OK) {
            if (due(link.failure_logged))
                log_msg("PostgreSQL connection failed (" + std::string(link.name) + "): "
                        + one_line(PQerrorMessage(link.conn)), true);
            disconnect(link);
            link.retry_at = pause_after(started);
            return false;
        }

        link.up = true;
        link.failure_logged = Clock::time_point{};
        log_msg("PostgreSQL connected (" + std::string(link.name) + "): "
                + config_.host + ":" + config_.port + "/" + config_.dbname);
        return true;
    }

    // A counter for a BIGINT column. The agent reports 64 unsigned bits, and
    // PostgreSQL refuses the row for a value above the signed range.
    static std::string bigint_text(uint64_t v) {
        const uint64_t top = static_cast<uint64_t>((std::numeric_limits<int64_t>::max)());
        return std::to_string(v < top ? v : top);
    }

    // Bind and run one statement. Every value passes through clean_utf8() here
    // and nowhere else: PostgreSQL refuses the whole statement for one ill-formed
    // byte, and log lines, file names and user names come from the monitored
    // hosts.
    static ResultPtr send(PGconn* conn, const char* sql, const std::vector<DbValue>& values) {
        // VARCHAR(n) counts characters only in a UTF-8 database. In a
        // SQL_ASCII one (initdb under LANG=C) every byte is a character.
        const char* enc = PQparameterStatus(conn, "server_encoding");
        const bool utf8 = enc && std::strcmp(enc, "UTF8") == 0;

        std::vector<std::string> clean;
        clean.reserve(values.size());
        for (const auto& v : values)
            clean.push_back(seahorse::clean_utf8(v.text, v.width,
                                                 utf8 ? std::string::npos : v.width));
        std::vector<const char*> bound;
        bound.reserve(clean.size());
        for (const auto& v : clean) bound.push_back(v.c_str());
        return ResultPtr(PQexecParams(conn, sql, static_cast<int>(bound.size()), nullptr,
                                      bound.data(), nullptr, nullptr, 0));
    }

    // Run a statement, and run it again on a new connection when it failed
    // because the old one was gone. A restart of the database is only noticed
    // by the first statement after it. A row is stored twice if the server
    // committed it and then died before it could say so. Null when there is no
    // connection.
    ResultPtr run(Link& link, const char* sql, const std::vector<DbValue>& values) {
        const auto started = Clock::now();
        ResultPtr res;
        for (int attempt = 0; attempt < 2; ++attempt) {
            if (!connected(link)) return nullptr;
            res = send(link.conn, sql, values);
            const std::string state = sqlstate(res.get());
            const bool gone = PQstatus(link.conn) != CONNECTION_OK
                || state.compare(0, 2, "08") == 0 || state.compare(0, 3, "57P") == 0;
            if (!gone) return res;
            disconnect(link);
        }
        link.retry_at = pause_after(started);
        return res;
    }

    bool insert_row(const char* sql, const std::vector<DbValue>& values) {
        // The schema step has no time limit: it may wait for a lock or build an
        // index on a large table. Only the thread that connected waits for it.
        if (preparing_) { ++rows_lost_; return false; }

        std::lock_guard<std::mutex> lock(writer_.mutex);
        const auto started = Clock::now();

        const auto locked = locked_until_.find(sql);
        if (locked != locked_until_.end()) {
            if (started < locked->second) { lose_row(); return false; }
            locked_until_.erase(locked);
        }

        const ResultPtr res = run(writer_, sql, values);
        if (PQresultStatus(res.get()) == PGRES_COMMAND_OK) {
            report_lost_rows(false);
            return true;
        }

        if (res) log_msg("DB INSERT failed: " + one_line(PQresultErrorMessage(res.get())), true);
        // A lock concerns one table, so only its rows are given up for a while.
        // A statement that ran out of time says the whole database is slow.
        const std::string state = sqlstate(res.get());
        if (state == "55P03") locked_until_[sql] = pause_after(started);
        if (state == "57014") writer_.retry_at = pause_after(started);
        lose_row();
        return false;
    }

    void lose_row() {
        ++rows_lost_;
        report_lost_rows(false);
    }

    // One line per kReportEveryMs at most. is_connected() calls this as well, so
    // the last rows of an outage are reported when nothing else is stored.
    void report_lost_rows(bool now) {
        const uint64_t total = rows_lost_;
        if (total == rows_lost_reported_) return;
        if (!due(rows_lost_logged_) && !now) return;
        log_msg("Rows not stored: " + std::to_string(total - rows_lost_reported_)
                + " since the last report, " + std::to_string(total)
                + " since the server started. Detection and alerting go on; "
                  "these rows are missing from the database.", true);
        rows_lost_reported_ = total;
    }

    bool query_count(const std::string& sql, int64_t& count) {
        count = 0;
        if (!config_.enabled) return false;
        std::lock_guard<std::mutex> lock(reader_.mutex);
        const ResultPtr res = run(reader_, sql.c_str(), {});
        if (PQresultStatus(res.get()) != PGRES_TUPLES_OK || PQntuples(res.get()) < 1) {
            if (res) log_msg("DB query failed: " + one_line(PQresultErrorMessage(res.get())), true);
            return false;
        }
        try { count = std::stoll(PQgetvalue(res.get(), 0, 0)); } catch (...) { return false; }
        return true;
    }

    // Execute plain SQL (for schema creation)
    bool exec_plain(PGconn* conn, const char* sql) {
        const ResultPtr res(PQexec(conn, sql));
        const ExecStatusType status = PQresultStatus(res.get());
        if (status != PGRES_COMMAND_OK && status != PGRES_TUPLES_OK) {
            log_msg("DB exec failed: " + one_line(PQresultErrorMessage(res.get())), true);
            return false;
        }
        return true;
    }

    // Create tables if they don't exist. True when every step worked; otherwise
    // the next connect runs it again.
    bool ensure_schema(PGconn* conn) {
        bool ok = true;
        const auto exec_sql = [&](const char* sql) {
            const bool done = exec_plain(conn, sql);
            ok = ok && done;
            return done;
        };
        // A limit configured for the role or the server must not stop an index
        // from being built either.
        exec_sql("SET statement_timeout = 0");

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

        // Indexes for common query patterns
        const char* idx_telemetry_device =
            "CREATE INDEX IF NOT EXISTS idx_telemetry_device_ts "
            "ON telemetry (device_id, timestamp_ms DESC)";

        const char* idx_events_device =
            "CREATE INDEX IF NOT EXISTS idx_events_device_ts "
            "ON security_events (device_id, timestamp_ms DESC)";

        const char* idx_events_rule =
            "CREATE INDEX IF NOT EXISTS idx_events_rule "
            "ON security_events (rule_name, received_at DESC)";

        if (exec_sql(telemetry_ddl)) {
            log_msg("Schema OK: telemetry table ready.");
        }
        // Existing installs created telemetry without peer_ip. Add it without
        // rewriting machine_ip (that column stays the agent-reported address).
        exec_sql(
            "DO $$ BEGIN "
            "ALTER TABLE telemetry ADD COLUMN peer_ip VARCHAR(64); "
            "EXCEPTION WHEN duplicate_column THEN NULL; "
            "END $$;");
        if (exec_sql(events_ddl)) {
            log_msg("Schema OK: security_events table ready.");
        }
        if (exec_sql(threats_ddl)) {
            log_msg("Schema OK: threat_detections table ready.");
        }
        if (exec_sql(ioc_ddl)) {
            log_msg("Schema OK: ioc_matches table ready.");
        }
        if (exec_sql(fim_ddl)) {
            log_msg("Schema OK: fim_events table ready.");
        }

        exec_sql(idx_telemetry_device);
        // /api/stats counts the devices of the last five minutes on every poll.
        exec_sql("CREATE INDEX IF NOT EXISTS idx_telemetry_received "
                 "ON telemetry (received_at)");
        exec_sql(idx_events_device);
        exec_sql(idx_events_rule);

        // Phase 4: Threat detection indexes
        exec_sql("CREATE INDEX IF NOT EXISTS idx_threats_device_ts "
                 "ON threat_detections (device_id, timestamp_ms DESC)");
        exec_sql("CREATE INDEX IF NOT EXISTS idx_threats_category "
                 "ON threat_detections (category, received_at DESC)");
        exec_sql("CREATE INDEX IF NOT EXISTS idx_threats_mitre "
                 "ON threat_detections (mitre_id, received_at DESC)");

        // Phase 5: IoC match indexes
        exec_sql("CREATE INDEX IF NOT EXISTS idx_ioc_device_ts "
                 "ON ioc_matches (device_id, timestamp_ms DESC)");
        exec_sql("CREATE INDEX IF NOT EXISTS idx_ioc_type "
                 "ON ioc_matches (ioc_type, received_at DESC)");
        exec_sql("CREATE INDEX IF NOT EXISTS idx_ioc_feed "
                 "ON ioc_matches (feed_source, received_at DESC)");

        // Phase 6: FIM event indexes
        exec_sql("CREATE INDEX IF NOT EXISTS idx_fim_device_ts "
                 "ON fim_events (device_id, timestamp_ms DESC)");
        exec_sql("CREATE INDEX IF NOT EXISTS idx_fim_change "
                 "ON fim_events (change_type, received_at DESC)");
        exec_sql("CREATE INDEX IF NOT EXISTS idx_fim_path "
                 "ON fim_events (file_path, received_at DESC)");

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
        if (exec_sql(alert_history_ddl)) {
            log_msg("Schema OK: alert_history table ready.");
        }
        exec_sql("CREATE INDEX IF NOT EXISTS idx_alert_disposition "
                 "ON alert_history (disposition, received_at DESC)");
        exec_sql("CREATE INDEX IF NOT EXISTS idx_alert_device_ts "
                 "ON alert_history (device_id, timestamp_ms DESC)");

        log_msg(ok ? "Database schema verified with indexes."
                   : "Database schema is incomplete; see the errors above.", !ok);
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
