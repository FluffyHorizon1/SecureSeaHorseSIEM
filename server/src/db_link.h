#ifndef DB_LINK_H
#define DB_LINK_H

// =============================================================================
// SecureSeaHorse SIEM -- one connection to PostgreSQL
// =============================================================================
// libpq's PQexec() waits for as long as the server takes. A time limit set on
// the server does not help when the server process itself is stopped, when its
// storage hangs, or when a synchronous standby is not there: the connection
// stays open and nothing comes back. PgLink sends a statement and waits for the
// answer in short steps, and after each step its caller says whether to go on.
//
// One thread uses a link at a time. Any thread may ask up().
// =============================================================================

// Before anything that could bring in windows.h.
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#else
#include <poll.h>
#endif

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <functional>
#include <limits>
#include <memory>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <libpq-fe.h>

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
    // db_queue_mb: memory for the rows that wait for the database, all tables
    // together.
    size_t      queue_bytes = 64u * 1024u * 1024u;
    // Not read from server.conf; tests shorten them.
    int         pause_ms          = 2000;   // the least pause after a failure
    int         silent_after_ms   = 15000;  // an INSERT unanswered for this long: not connected
    int         answer_within_ms  = 35000;  // a query unanswered for this long: given up
    int         session_ms        = 10000;  // the same for what has to be asked before rows are sent
    int         compare_clocks_ms = 60000;  // how old the comparison of the clocks may be
    int         tables_again_ms   = 60000;  // before looking for a missing table again
    int         pace_ms           = 5000;   // one insert of a device that floods waits this long at most
    int         backlog_ms        = 5000;   // rows that have waited this long are worth a line in the log
    int         report_ms         = 30000;  // before the same line is written again
    int         shutdown_wait_ms  = 5000;   // how long a stopping server goes on storing
};

// db_queue_mb as it is written in server.conf: a whole number of megabytes from
// 1 to 4096. False when it is something else, with the default in `bytes`, or
// the limit it is beyond.
inline bool read_queue_mb(const std::string& text, size_t& bytes) {
    const bool digits = !text.empty() && text.find_first_not_of("0123456789") == std::string::npos;
    unsigned long long mb = 64;
    if (digits) {
        try { mb = std::stoull(text); } catch (...) { mb = 4097; }      // more digits than fit
    }
    const unsigned long long used = mb < 1 ? 1 : (mb > 4096 ? 4096 : mb);
    const unsigned long long top = (std::numeric_limits<size_t>::max)() / 2;
    bytes = static_cast<size_t>((std::min)(used * 1024 * 1024, top));
    return digits && used == mb;
}

class PgLink {
public:
    using Clock = std::chrono::steady_clock;
    using Milliseconds = std::chrono::milliseconds;

    // Asked after every step of a wait, with the time waited so far. False
    // ends the wait.
    using KeepWaiting = std::function<bool(Clock::duration)>;

    struct ClearResult { void operator()(PGresult* r) const { PQclear(r); } };
    using ResultPtr = std::unique_ptr<PGresult, ClearResult>;

    // What came back for one statement. The link is closed when it was lost or
    // the wait was given up; in the second case the server may still run the
    // statement to its end.
    struct Answer {
        ResultPtr   result;             // null when nothing came back
        std::string why;                // the message, on one line, unless ok()
        bool        ran = false;        // the server ran it; committed only if ok()
        bool        lost = false;       // the connection ended
        bool        given_up = false;   // KeepWaiting said so

        bool ok() const {
            const ExecStatusType status = PQresultStatus(result.get());
            return status == PGRES_COMMAND_OK || status == PGRES_TUPLES_OK;
        }
        std::string state() const { return field(PG_DIAG_SQLSTATE); }
        std::string constraint() const { return field(PG_DIAG_CONSTRAINT_NAME); }

    private:
        std::string field(int code) const {
            const char* text = result ? PQresultErrorField(result.get(), code) : nullptr;
            return text ? text : "";
        }
    };

    // `notice` gets what the server says without being asked, such as a warning
    // or that it is shutting down.
    PgLink(int statement_timeout_ms, int lock_timeout_ms,
           std::function<void(const std::string&)> notice)
        : statement_timeout_ms_(statement_timeout_ms), lock_timeout_ms_(lock_timeout_ms),
          notice_(std::move(notice)) {}
    ~PgLink() { close(); }
    PgLink(const PgLink&) = delete;
    PgLink& operator=(const PgLink&) = delete;

    bool up() const { return up_; }

    void close() {
        up_ = false;
        if (conn_) PQfinish(conn_);
        conn_ = nullptr;
    }

    // Connects and prepares the session. False with the reason in `why`. libpq
    // tries for 5 seconds with every address db_host stands for; what follows
    // waits for as long as `keep_waiting` allows. With `to_write`, a server that
    // takes no rows (a standby) counts as one that is not there.
    bool open(const DbConfig& cfg, bool to_write, const KeepWaiting& keep_waiting, std::string& why) {
        close();
        // Handed over as separate values: libpq does not look for a space, a
        // quote, a backslash or another setting inside any of them, and with
        // expand_dbname = 0 not in db_name either. Five of them notice a host that
        // has stopped answering on an open connection. The last one matters when
        // db_host stands for more than one server.
        const char* const keywords[] = {
            "host", "port", "dbname", "user", "password", "connect_timeout",
            "keepalives", "keepalives_idle", "keepalives_interval", "keepalives_count",
            "tcp_user_timeout", "target_session_attrs", nullptr
        };
        const char* const values[] = {
            cfg.host.c_str(), cfg.port.c_str(), cfg.dbname.c_str(),
            cfg.user.c_str(), cfg.password.c_str(), "5",
            "1", "30", "5", "3",
            "10000", to_write ? "read-write" : "any", nullptr
        };
        conn_ = PQconnectdbParams(keywords, values, 0);
        if (PQstatus(conn_) != CONNECTION_OK) {
            why = one_line(PQerrorMessage(conn_));
            close();
            return false;
        }
        PQsetNoticeProcessor(conn_, &PgLink::on_notice, this);
        (void)PQsetnonblocking(conn_, 1);
        bool read_only = false;
        if (!prepare_session(keep_waiting, read_only, why)) {
            close();
            return false;
        }
        if (to_write && read_only) {
            why = "the server takes no rows: it is a standby or set to read-only";
            close();
            return false;
        }
        clock_asked_ = Clock::time_point{};     // it can be another server now
        up_ = true;
        return true;
    }

    // Sets the time limits, by statement and not in the startup packet, because
    // PgBouncer refuses that. The same statement asks whether the server takes
    // rows, and shows that it answers at all.
    bool prepare_session(const KeepWaiting& keep_waiting, bool& read_only, std::string& why) {
        const std::string sql =
            "SELECT set_config('statement_timeout', '" + std::to_string(statement_timeout_ms_) + "', false),"
            " set_config('lock_timeout', '" + std::to_string(lock_timeout_ms_) + "', false),"
            " set_config('client_min_messages', 'warning', false),"
            " current_setting('transaction_read_only')";
        const Answer a = exchange(sql, nullptr, keep_waiting);
        if (!a.ok() || a.lost || PQntuples(a.result.get()) != 1 || PQnfields(a.result.get()) != 4) {
            why = a.why.empty() ? "no answer" : a.why;
            return false;
        }
        read_only = std::strcmp(PQgetvalue(a.result.get(), 0, 3), "on") == 0;
        return true;
    }

    // ---- the server's clock -----------------------------------------------------

    // A time on this machine as microseconds since 1970 on the server's clock.
    // Neither clock has to be right, and setting the clock here changes nothing.
    int64_t server_time_us(Clock::time_point t) const { return here_us(t) + clock_offset_us_; }

    // The two clocks drift apart by milliseconds in an hour, and the server's
    // can be set. True when they were compared on this connection within
    // `max_age`, or are now.
    //
    // The server's time is taken to be that of the middle between question and
    // answer. PgBouncer holds back the first question until PostgreSQL is there,
    // which can be seconds, so a slow answer is asked for again, twice, and the
    // quickest one counts.
    bool compare_clocks(Clock::duration max_age, const KeepWaiting& keep_waiting) {
        if (clock_asked_ != Clock::time_point{} && Clock::now() - clock_asked_ < max_age) return true;
        Clock::duration quickest = (Clock::duration::max)();
        for (int i = 0; i < 3 && quickest > Milliseconds(100); ++i) {
            const auto asked = Clock::now();
            const Answer a = exchange("SELECT (EXTRACT(EPOCH FROM clock_timestamp()) * 1000000)::bigint",
                                      nullptr, keep_waiting);
            const auto took = Clock::now() - asked;
            if (!a.ok() || a.lost || PQntuples(a.result.get()) != 1) return false;
            if (took >= quickest) continue;
            quickest = took;
            try { clock_offset_us_ = std::stoll(PQgetvalue(a.result.get(), 0, 0)) - here_us(asked + took / 2); }
            catch (...) { return false; }
        }
        clock_asked_ = Clock::now();
        return true;
    }

    // VARCHAR(n) counts characters only in a UTF-8 database. In a SQL_ASCII
    // one (initdb under LANG=C) every byte is a character.
    bool counts_characters() const {
        const char* enc = conn_ ? PQparameterStatus(conn_, "server_encoding") : nullptr;
        return enc && std::strcmp(enc, "UTF8") == 0;
    }

    // The server process behind this link, for the log; 0 without a link.
    int backend_pid() const { return conn_ ? PQbackendPID(conn_) : 0; }

    // ---- statements ---------------------------------------------------------------

    // Sends one statement and waits for its answer. `keep_waiting` is asked
    // about every kStepMs.
    Answer exchange(const std::string& sql, const std::vector<const char*>* params,
                    const KeepWaiting& keep_waiting) {
        Answer a;
        if (!conn_) { a.lost = true; a.why = "no connection"; return a; }
        const int sent = params
            ? PQsendQueryParams(conn_, sql.c_str(), static_cast<int>(params->size()), nullptr,
                                params->data(), nullptr, nullptr, 0)
            : PQsendQuery(conn_, sql.c_str());
        if (!sent) return end(a, true);

        const auto started = Clock::now();
        int hurried = 0;
        for (;;) {
            // Everything that can be done without waiting, whatever the wait below
            // reported: Windows reports the end of a connection without saying
            // that there is something to read, and libpq finds out by reading.
            const int unsent = PQflush(conn_);
            const bool readable = PQconsumeInput(conn_) != 0;
            bool complete = false;
            while (!complete && !PQisBusy(conn_)) {
                ResultPtr r(PQgetResult(conn_));
                if (r) collect(a, std::move(r)); else complete = true;
            }
            if (unsent < 0 || !readable || PQstatus(conn_) != CONNECTION_OK) return end(a, true);
            if (complete) {
                if (!a.ok()) a.why = one_line(PQresultErrorMessage(a.result.get()));
                return a;
            }

            const auto now = Clock::now();
            if (!keep_waiting(now - started)) return end(a, false);
            wait_for_socket(PQsocket(conn_), unsent > 0);
            // A wait that returns at once, again and again, without an answer
            // must not become a busy loop.
            if (Clock::now() - now >= Milliseconds(1)) hurried = 0;
            else if (++hurried > 50) std::this_thread::sleep_for(Milliseconds(10));
        }
    }

    // For a link nothing is waited for on: false, with the reason, when the
    // server has closed it. Reading once gets its last words, reading again
    // finds the end.
    bool still_there(std::string& why) {
        if (!conn_) return false;
        for (int i = 0; i < 2; ++i) {
            if (!PQconsumeInput(conn_) || PQstatus(conn_) != CONNECTION_OK) {
                why = one_line(PQerrorMessage(conn_));
                close();
                return false;
            }
            (void)PQisBusy(conn_);      // makes libpq hand on what it has read
        }
        return true;
    }

    // libpq's messages can have several lines, end with a newline, and quote a
    // value. One line, with one space where there was a line break.
    static std::string one_line(const char* message) {
        std::string s;
        for (const char* c = message ? message : ""; *c; ++c) {
            const bool space = static_cast<unsigned char>(*c) <= 0x20;
            if (!space) s += *c;
            else if (!s.empty() && s.back() != ' ') s += ' ';
        }
        if (!s.empty() && s.back() == ' ') s.pop_back();
        return s;
    }

private:
    // A wait never takes longer than this without asking whether to go on.
    static constexpr int kStepMs = 100;

    // More than one result can come back for a statement. PostgreSQL says what it
    // did before it commits, so an error behind that takes it back: the commit
    // was refused, or the connection ended before it was over. A server that is
    // stopped at once, or starts again because one of its processes has crashed,
    // still sends "INSERT 0 64" and stores nothing. An error of the server says
    // more than libpq's own, which has no SQLSTATE.
    static void collect(Answer& a, ResultPtr r) {
        if (a.result && !a.ok() && !PQresultErrorField(r.get(), PG_DIAG_SQLSTATE)) return;
        a.result = std::move(r);
        a.ran = a.ran || a.ok();
    }

    Answer end(Answer& a, bool lost) {
        a.lost = lost;
        a.given_up = !lost;
        a.why = lost ? one_line(PQerrorMessage(conn_)) : std::string("no answer");
        close();
        return std::move(a);
    }

    static int64_t here_us(Clock::time_point t) {
        return std::chrono::duration_cast<std::chrono::microseconds>(t.time_since_epoch()).count();
    }

    // Called by libpq, which is C: nothing may be thrown through it.
    static void on_notice(void* self, const char* message) noexcept {
        const PgLink* link = static_cast<const PgLink*>(self);
        try { if (link->notice_) link->notice_(one_line(message)); } catch (...) {}
    }

    // Waits until the server has sent something, or until there is room to
    // send again when `to_send` is set, for kStepMs at most.
    static void wait_for_socket(int fd, bool to_send) {
#ifdef _WIN32
        WSAPOLLFD p{};
        p.fd = static_cast<SOCKET>(fd);
        p.events = static_cast<SHORT>(to_send ? (POLLIN | POLLOUT) : POLLIN);
        (void)WSAPoll(&p, 1, kStepMs);
#else
        pollfd p{};
        p.fd = fd;
        p.events = static_cast<short>(to_send ? (POLLIN | POLLOUT) : POLLIN);
        (void)::poll(&p, 1, kStepMs);
#endif
    }

    const int                               statement_timeout_ms_;
    const int                               lock_timeout_ms_;
    std::function<void(const std::string&)> notice_;
    PGconn*                                 conn_ = nullptr;
    int64_t                                 clock_offset_us_ = 0;
    Clock::time_point                       clock_asked_{};
    std::atomic<bool>                       up_{false};
};

#endif
