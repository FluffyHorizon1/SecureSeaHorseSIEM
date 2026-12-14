#ifndef DB_LAYER_H
#define DB_LAYER_H

// =============================================================================
// SecureSeaHorse SIEM -- Phase 2+4+5+6: PostgreSQL Persistence Layer
// =============================================================================
// Provides:
//   - Auto-schema creation (telemetry + security_events + threat_detections + ioc_matches + fim_events)
//   - Thread-safe INSERT via mutex-guarded connection
//   - Configurable via server.conf (db_host, db_port, db_name, db_user, db_pass)
//   - Graceful fallback logging on connection failure
// =============================================================================

#include <string>
#include <mutex>
#include <sstream>
#include <chrono>
#include <cstring>
#include <cstdint>
#include <functional>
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

// =============================================================================
// PostgreSQL STORE
// =============================================================================
class PgStore {
public:
    PgStore(const DbConfig& cfg, AsyncLogger* log)
        : config_(cfg), logger_(log), conn_(nullptr)
    {
        if (!config_.enabled) {
            log_msg("DB persistence disabled by config.");
            return;
        }
        connect();
        if (conn_ && PQstatus(conn_) == CONNECTION_OK) {
            ensure_schema();
        }
    }

    ~PgStore() {
        std::lock_guard<std::mutex> lock(conn_mutex_);
        if (conn_) {
            PQfinish(conn_);
            conn_ = nullptr;
        }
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
        std::string s_ramt  = std::to_string(ram_total);
        std::string s_rama  = std::to_string(ram_avail);
        std::string s_diskt = std::to_string(disk_total);
        std::string s_diskf = std::to_string(disk_free);
        std::string s_netin = std::to_string(net_in);
        std::string s_neto  = std::to_string(net_out);

        const char* params[13] = {
            s_dev.c_str(), s_ts.c_str(),
            machine_name, machine_ip, os_user,
            s_cpu.c_str(),
            s_ramt.c_str(), s_rama.c_str(),
            s_diskt.c_str(), s_diskf.c_str(),
            s_netin.c_str(), s_neto.c_str(),
            peer_ip
        };

        return exec_params(sql, 13, params);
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

        // Truncate matched_text to 512 chars to prevent oversized inserts
        std::string safe_match = matched_text.substr(0, 512);

        const char* params[7] = {
            s_dev.c_str(), s_ts.c_str(), machine_ip,
            rule_name.c_str(), severity.c_str(),
            category.c_str(), safe_match.c_str()
        };

        return exec_params(sql, 7, params);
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

        std::string safe_desc = description.substr(0, 512);
        std::string safe_ev   = evidence.substr(0, 512);

        const char* params[12] = {
            s_dev.c_str(), s_ts.c_str(), machine_ip,
            category.c_str(), sub_type.c_str(), severity.c_str(),
            s_conf.c_str(),
            mitre_id.c_str(), mitre_name.c_str(), mitre_tactic.c_str(),
            safe_desc.c_str(), safe_ev.c_str()
        };

        return exec_params(sql, 12, params);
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

        std::string safe_val  = ioc_value.substr(0, 256);
        std::string safe_desc = description.substr(0, 512);

        const char* params[11] = {
            s_dev.c_str(), s_ts.c_str(), machine_ip,
            ioc_type.c_str(), safe_val.c_str(), severity.c_str(),
            feed_source.c_str(), matched_in.c_str(),
            mitre_id.c_str(), safe_desc.c_str(), tags.c_str()
        };

        return exec_params(sql, 11, params);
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
        std::string s_oldz  = std::to_string(old_size);
        std::string s_newz  = std::to_string(new_size);
        std::string safe_path = file_path.substr(0, 512);
        std::string safe_desc = description.substr(0, 512);

        const char* params[12] = {
            s_dev.c_str(), s_ts.c_str(), machine_ip,
            change_type.c_str(), safe_path.c_str(),
            old_hash.c_str(), new_hash.c_str(),
            s_oldz.c_str(), s_newz.c_str(),
            severity.c_str(), mitre_id.c_str(), safe_desc.c_str()
        };

        return exec_params(sql, 12, params);
    }

    // =========================================================================
    // PHASE 7: QUERY METHODS (for REST API)
    // =========================================================================

    // Helper: Execute a SELECT and return results as a JSON array string
    std::string query_json(const char* sql, int n_params = 0,
                            const char* const* params = nullptr, int limit = 50)
    {
        if (!config_.enabled || !conn_) return "[]";
        std::lock_guard<std::mutex> lock(conn_mutex_);

        // Append LIMIT if not already in the query
        std::string full_sql = sql;
        if (full_sql.find("LIMIT") == std::string::npos) {
            full_sql += " LIMIT " + std::to_string(limit);
        }

        PGresult* res = (n_params > 0)
            ? PQexecParams(conn_, full_sql.c_str(), n_params, nullptr, params, nullptr, nullptr, 0)
            : PQexec(conn_, full_sql.c_str());

        if (!res || PQresultStatus(res) != PGRES_TUPLES_OK) {
            if (res) PQclear(res);
            return "[]";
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
        std::string json = seahorse::json_encode_table(table);

        PQclear(res);
        return json;
    }

    // Convenience: Query recent threat detections
    std::string query_threats(int limit = 50, int device_id = -1) {
        if (device_id >= 0) {
            std::string s_dev = std::to_string(device_id);
            const char* params[1] = { s_dev.c_str() };
            return query_json(
                "SELECT device_id, timestamp_ms, machine_ip, category, sub_type, "
                "severity, confidence, mitre_id, mitre_name, description "
                "FROM threat_detections WHERE device_id = $1 "
                "ORDER BY received_at DESC", 1, params, limit);
        }
        return query_json(
            "SELECT device_id, timestamp_ms, machine_ip, category, sub_type, "
            "severity, confidence, mitre_id, mitre_name, description "
            "FROM threat_detections ORDER BY received_at DESC", 0, nullptr, limit);
    }

    // Convenience: Query recent IoC matches
    std::string query_ioc_matches(int limit = 50, int device_id = -1) {
        if (device_id >= 0) {
            std::string s_dev = std::to_string(device_id);
            const char* params[1] = { s_dev.c_str() };
            return query_json(
                "SELECT device_id, timestamp_ms, machine_ip, ioc_type, ioc_value, "
                "severity, feed_source, matched_in, mitre_id, description, tags "
                "FROM ioc_matches WHERE device_id = $1 "
                "ORDER BY received_at DESC", 1, params, limit);
        }
        return query_json(
            "SELECT device_id, timestamp_ms, machine_ip, ioc_type, ioc_value, "
            "severity, feed_source, matched_in, mitre_id, description, tags "
            "FROM ioc_matches ORDER BY received_at DESC", 0, nullptr, limit);
    }

    // Convenience: Query recent FIM events
    std::string query_fim_events(int limit = 50, int device_id = -1) {
        if (device_id >= 0) {
            std::string s_dev = std::to_string(device_id);
            const char* params[1] = { s_dev.c_str() };
            return query_json(
                "SELECT device_id, timestamp_ms, machine_ip, change_type, file_path, "
                "old_hash, new_hash, old_size, new_size, severity, mitre_id, description "
                "FROM fim_events WHERE device_id = $1 "
                "ORDER BY received_at DESC", 1, params, limit);
        }
        return query_json(
            "SELECT device_id, timestamp_ms, machine_ip, change_type, file_path, "
            "old_hash, new_hash, old_size, new_size, severity, mitre_id, description "
            "FROM fim_events ORDER BY received_at DESC", 0, nullptr, limit);
    }

    // Convenience: Query recent security events
    std::string query_security_events(int limit = 50, int device_id = -1) {
        if (device_id >= 0) {
            std::string s_dev = std::to_string(device_id);
            const char* params[1] = { s_dev.c_str() };
            return query_json(
                "SELECT device_id, timestamp_ms, machine_ip, rule_name, category, "
                "severity, matched_text "
                "FROM security_events WHERE device_id = $1 "
                "ORDER BY received_at DESC", 1, params, limit);
        }
        return query_json(
            "SELECT device_id, timestamp_ms, machine_ip, rule_name, category, "
            "severity, matched_text "
            "FROM security_events ORDER BY received_at DESC", 0, nullptr, limit);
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
        std::string safe_desc = description.substr(0, 512);
        const char* params[8] = {
            s_dev.c_str(), s_ts.c_str(), machine_ip,
            source.c_str(), category.c_str(), severity.c_str(),
            mitre_id.c_str(), safe_desc.c_str()
        };
        return exec_params(sql, 8, params);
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
        if (!config_.enabled || !conn_) return false;
        if (!is_valid_disposition(disposition)) return false;
        // id must be a plain integer; reject anything else defensively.
        if (id_text.empty() ||
            id_text.find_first_not_of("0123456789") != std::string::npos) return false;

        std::lock_guard<std::mutex> lock(conn_mutex_);
        if (PQstatus(conn_) != CONNECTION_OK) return false;
        const char* sql =
            "UPDATE alert_history SET disposition = $2, analyst_id = $3, "
            "labeled_at = NOW() WHERE id = $1";
        std::string safe_analyst = analyst_id.substr(0, 128);
        const char* params[3] = { id_text.c_str(), disposition.c_str(), safe_analyst.c_str() };
        PGresult* res = PQexecParams(conn_, sql, 3, nullptr, params, nullptr, nullptr, 0);
        bool ok = res && PQresultStatus(res) == PGRES_COMMAND_OK
                  && std::string(PQcmdTuples(res)) == "1";
        if (res) PQclear(res);
        return ok;
    }

    // List recent alerts, optionally filtered by disposition (for the labeling UI).
    std::string query_alerts(int limit = 50, const std::string& disposition = "") {
        if (!disposition.empty()) {
            if (!is_valid_disposition(disposition)) return "[]";
            const char* params[1] = { disposition.c_str() };
            return query_json(
                "SELECT id, device_id, timestamp_ms, machine_ip, source, category, "
                "severity, mitre_id, description, disposition, analyst_id "
                "FROM alert_history WHERE disposition = $1 "
                "ORDER BY received_at DESC", 1, params, limit);
        }
        return query_json(
            "SELECT id, device_id, timestamp_ms, machine_ip, source, category, "
            "severity, mitre_id, description, disposition, analyst_id "
            "FROM alert_history ORDER BY received_at DESC", 0, nullptr, limit);
    }

    // Convenience: Count rows in a table
    int64_t count_table(const std::string& table) {
        if (!config_.enabled || !conn_) return 0;
        std::lock_guard<std::mutex> lock(conn_mutex_);
        std::string sql = "SELECT COUNT(*) FROM " + table;
        PGresult* res = PQexec(conn_, sql.c_str());
        if (!res || PQresultStatus(res) != PGRES_TUPLES_OK) {
            if (res) PQclear(res);
            return 0;
        }
        int64_t count = 0;
        if (PQntuples(res) > 0) {
            try { count = std::stoll(PQgetvalue(res, 0, 0)); } catch (...) {}
        }
        PQclear(res);
        return count;
    }

    // Convenience: Count distinct devices in telemetry (last 5 minutes)
    int64_t count_online_devices(int window_seconds = 300) {
        if (!config_.enabled || !conn_) return 0;
        // Clamp to sane range to avoid pathological integer values in SQL
        if (window_seconds < 1) window_seconds = 1;
        if (window_seconds > 86400) window_seconds = 86400;  // Max 1 day
        std::lock_guard<std::mutex> lock(conn_mutex_);
        std::string sql =
            "SELECT COUNT(DISTINCT device_id) FROM telemetry "
            "WHERE received_at > NOW() - INTERVAL '" + std::to_string(window_seconds) + " seconds'";
        PGresult* res = PQexec(conn_, sql.c_str());
        if (!res || PQresultStatus(res) != PGRES_TUPLES_OK) {
            if (res) PQclear(res);
            return 0;
        }
        int64_t count = 0;
        if (PQntuples(res) > 0) {
            try { count = std::stoll(PQgetvalue(res, 0, 0)); } catch (...) {}
        }
        PQclear(res);
        return count;
    }

    // =========================================================================

    // -------------------------------------------------------------------------
    // STATUS: Check if connected
    // -------------------------------------------------------------------------
    bool is_connected() {
        std::lock_guard<std::mutex> lock(conn_mutex_);
        return conn_ && PQstatus(conn_) == CONNECTION_OK;
    }

    // -------------------------------------------------------------------------
    // RECONNECT: Try to re-establish lost connection
    // -------------------------------------------------------------------------
    bool reconnect() {
        std::lock_guard<std::mutex> lock(conn_mutex_);
        if (conn_) {
            PQfinish(conn_);
            conn_ = nullptr;
        }
        return connect_internal();
    }

private:
    DbConfig     config_;
    AsyncLogger* logger_;
    PGconn*      conn_;
    std::mutex   conn_mutex_;

    // Logging helper -- uses logger if available, otherwise stderr
    void log_msg(const std::string& msg, bool is_error = false);

    // Connect (internal, assumes lock is NOT held by caller)
    void connect() {
        std::lock_guard<std::mutex> lock(conn_mutex_);
        connect_internal();
    }

    // Connect (internal, assumes lock IS held by caller)
    bool connect_internal() {
        std::string conninfo =
            "host=" + config_.host +
            " port=" + config_.port +
            " dbname=" + config_.dbname +
            " user=" + config_.user;

        if (!config_.password.empty()) {
            conninfo += " password=" + config_.password;
        }

        // Set a reasonable connection timeout
        conninfo += " connect_timeout=5";

        conn_ = PQconnectdb(conninfo.c_str());

        if (PQstatus(conn_) != CONNECTION_OK) {
            std::string err = PQerrorMessage(conn_);
            log_msg("PostgreSQL connection failed: " + err, true);
            PQfinish(conn_);
            conn_ = nullptr;
            return false;
        }

        log_msg("PostgreSQL connected: " + config_.host + ":" + config_.port + "/" + config_.dbname);
        return true;
    }

    // Execute parameterized query (thread-safe)
    bool exec_params(const char* sql, int n_params, const char* const* params) {
        std::lock_guard<std::mutex> lock(conn_mutex_);

        if (!conn_ || PQstatus(conn_) != CONNECTION_OK) {
            // Try one reconnect
            if (!connect_internal()) return false;
        }

        PGresult* res = PQexecParams(conn_, sql, n_params, nullptr,
                                      params, nullptr, nullptr, 0);

        if (PQresultStatus(res) != PGRES_COMMAND_OK) {
            std::string err = PQresultErrorMessage(res);
            log_msg("DB INSERT failed: " + err, true);
            PQclear(res);

            // Check if connection died -- reset for next attempt
            if (PQstatus(conn_) != CONNECTION_OK) {
                PQfinish(conn_);
                conn_ = nullptr;
            }
            return false;
        }

        PQclear(res);
        return true;
    }

    // Execute plain SQL (for schema creation)
    bool exec_sql(const char* sql) {
        // Assumes conn_mutex_ is already held
        PGresult* res = PQexec(conn_, sql);
        ExecStatusType status = PQresultStatus(res);

        if (status != PGRES_COMMAND_OK && status != PGRES_TUPLES_OK) {
            std::string err = PQresultErrorMessage(res);
            log_msg("DB exec failed: " + err, true);
            PQclear(res);
            return false;
        }

        PQclear(res);
        return true;
    }

    // Create tables if they don't exist
    void ensure_schema() {
        // Assumes conn_mutex_ is already held (called from constructor under lock via connect())
        // Actually, constructor calls connect() which locks, then calls ensure_schema() outside lock.
        // Let's re-acquire for safety:
        std::lock_guard<std::mutex> lock(conn_mutex_);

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

        log_msg("Database schema verified with indexes.");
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
