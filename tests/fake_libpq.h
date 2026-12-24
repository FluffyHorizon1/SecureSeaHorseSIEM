#ifndef SEAHORSE_FAKE_LIBPQ_H
#define SEAHORSE_FAKE_LIBPQ_H
// Stand-in for the libpq calls db_link.h makes, so PgStore can be tested
// without a server. Include it in exactly one source file and do not link
// libpq to that test. PQexec() and the other calls that wait for an answer are
// not here on purpose: code that uses one does not link.
//
// It refuses what PostgreSQL refuses for the reasons these tests are about:
// text that is not UTF-8 (22021), and text longer than its VARCHAR column
// (22001), a number that is none or too large, and a column or a table that is
// not there. The columns are read from the CREATE TABLE statements PgStore
// sends, so none can be forgotten in a list kept here.
//
// A connection has a real socket to wait on. The stand-in can hold back the
// answer to a statement, as a database does that has stopped answering, and a
// call the real library would have waited in, or refused, is counted in
// misuse().
//
// The tests and PgStore's writer thread use it at the same time, so the tests
// go through the functions in fake_pg and do not touch State themselves.
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include <libpq-fe.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <iterator>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

namespace fake_pg {

// The two ends of a connection: PQsocket() returns one, and it can be read from
// when the "server" has written to the other or closed it.
#ifdef _WIN32
using Socket = SOCKET;
static const Socket kNoSocket = INVALID_SOCKET;
inline void close_socket(Socket s) { closesocket(s); }

inline void socket_pair(Socket& client, Socket& server) {
    static const bool started = [] { WSADATA d; return WSAStartup(MAKEWORD(2, 2), &d) == 0; }();
    (void)started;
    const Socket listener = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int len = static_cast<int>(sizeof(addr));
    if (listener == kNoSocket) return;
    if (::bind(listener, reinterpret_cast<sockaddr*>(&addr), len) == 0
        && ::listen(listener, 1) == 0
        && ::getsockname(listener, reinterpret_cast<sockaddr*>(&addr), &len) == 0) {
        client = ::socket(AF_INET, SOCK_STREAM, 0);
        if (client != kNoSocket && ::connect(client, reinterpret_cast<sockaddr*>(&addr), len) == 0)
            server = ::accept(listener, nullptr, nullptr);
    }
    close_socket(listener);
    u_long on = 1;
    if (client != kNoSocket) ioctlsocket(client, static_cast<long>(FIONBIO), &on);
}
#else
using Socket = int;
static const Socket kNoSocket = -1;
inline void close_socket(Socket s) { ::close(s); }

inline void socket_pair(Socket& client, Socket& server) {
    int fds[2];
    if (::socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0) return;
    client = fds[0];
    server = fds[1];
    (void)fcntl(client, F_SETFL, fcntl(client, F_GETFL, 0) | O_NONBLOCK);
}
#endif

} // namespace fake_pg

struct pg_result {
    ExecStatusType status = PGRES_COMMAND_OK;
    std::string    sqlstate;
    std::string    constraint;
    std::string    error;
    std::string    affected = "1";
    std::vector<std::string> names;
    std::vector<std::vector<std::string>> rows;
    // What else can come back for a statement: nothing but the end of the
    // connection; a second answer, an error; the end of the connection behind
    // this answer instead of the end of the statement, and then the answer does
    // not say whether it was committed; or behind the end of the statement.
    bool           lost = false;
    std::string    then_sqlstate;
    bool           then_lost = false;
    bool           committed = true;
    bool           then_ends = false;
};

struct pg_conn {
    int            id = 0;
    ConnStatusType status = CONNECTION_OK;
    std::string    error;
    std::map<std::string, std::string> settings;
    PQnoticeProcessor notice = nullptr;
    void*          notice_arg = nullptr;
    // The statement that was sent, and the answers that are ready.
    bool           busy = false;
    bool           ran = false;          // the server has run it
    bool           complete = false;     // its end has arrived
    int            unsent = 0;           // PQflush() calls until all of it is on its way
    std::string    sent_sql;
    std::vector<std::string> sent_params;
    std::vector<pg_result*> answers;
    bool           last_words = false;   // the server's parting message was read
    bool           to_hand_on = false;   // and not handed to the notice processor yet
    bool           nonblocking = false;
    fake_pg::Socket client = fake_pg::kNoSocket;
    // Under State::mu, because a test looks at them from another thread.
    fake_pg::Socket server = fake_pg::kNoSocket;
    bool           dropped = false;      // the server went away; the owner has not noticed
    bool           unanswered = false;
};

namespace fake_pg {

struct Statement {
    int conn_id = 0;
    std::string sql;
    std::vector<std::string> params;
    std::map<std::string, std::string> settings;   // in force when it ran
    bool stored = false;
    // For an INSERT, which may bring several rows.
    std::vector<std::string> columns;
    std::vector<std::vector<std::string>> rows;
};

using Hook = std::function<bool(pg_conn*, const std::string&, pg_result&)>;

struct State {
    std::mutex mu;
    bool reachable = true;
    bool read_only = false;
    std::string server_encoding = "UTF8";
    int64_t clock_ahead_us = 0;         // the server's clock, compared with this machine's
    int next_id = 1;
    int connect_attempts = 0;
    int flushes = 0;                    // PQflush() calls each statement needs
    std::map<std::string, std::string> last_connect;   // keyword -> value
    int last_expand_dbname = -1;
    std::vector<Statement> log;
    std::map<std::string, std::map<std::string, size_t>> widths;        // table -> column -> n
    std::map<std::string, std::map<std::string, std::string>> types;    // table -> column -> type
    std::vector<std::string> indexes;                                   // that were made
    std::vector<pg_conn*> open;
    // Called for every statement. Return true to answer it with `res`.
    Hook hook;
    // Statements that contain `held` get no answer while `holding`.
    bool holding = false;
    std::string held;
    int misuse = 0;
};

inline State& state() { static State s; return s; }

inline bool contains(const std::string& s, const std::string& what) {
    return s.find(what) != std::string::npos;
}

// ---- what a test may change or ask while PgStore is running -----------------

inline void set_reachable(bool on) {
    std::lock_guard<std::mutex> lock(state().mu);
    state().reachable = on;
}

inline void set_read_only(bool on) {
    std::lock_guard<std::mutex> lock(state().mu);
    state().read_only = on;
}

inline void set_encoding(const std::string& name) {
    std::lock_guard<std::mutex> lock(state().mu);
    state().server_encoding = name;
}

inline void set_clock_ahead_us(int64_t us) {
    std::lock_guard<std::mutex> lock(state().mu);
    state().clock_ahead_us = us;
}

inline void set_flushes(int n) {
    std::lock_guard<std::mutex> lock(state().mu);
    state().flushes = n;
}

inline void set_hook(Hook hook) {
    std::lock_guard<std::mutex> lock(state().mu);
    state().hook = std::move(hook);
}

inline int connect_attempts() {
    std::lock_guard<std::mutex> lock(state().mu);
    return state().connect_attempts;
}

inline std::map<std::string, std::string> last_connect() {
    std::lock_guard<std::mutex> lock(state().mu);
    return state().last_connect;
}

inline int last_expand_dbname() {
    std::lock_guard<std::mutex> lock(state().mu);
    return state().last_expand_dbname;
}

inline int misuse() {
    std::lock_guard<std::mutex> lock(state().mu);
    return state().misuse;
}

// The width of a VARCHAR column, 0 for any other.
inline size_t width_of(const std::string& table, const std::string& column) {
    std::lock_guard<std::mutex> lock(state().mu);
    const auto t = state().widths.find(table);
    if (t == state().widths.end()) return 0;
    const auto c = t->second.find(column);
    return c == t->second.end() ? 0 : c->second;
}

inline std::vector<std::string> indexes() {
    std::lock_guard<std::mutex> lock(state().mu);
    return state().indexes;
}

inline void drop(pg_conn* c);
inline void write_to(Socket s) { if (s != kNoSocket) (void)::send(s, "x", 1, 0); }

// The server went away and closed every connection.
inline void drop_connections() {
    std::lock_guard<std::mutex> lock(state().mu);
    for (pg_conn* c : state().open) drop(c);
}

// From now on a statement that contains `containing` is not answered: the
// connection stays open and nothing comes back, until release().
inline void hold(const std::string& containing) {
    std::lock_guard<std::mutex> lock(state().mu);
    state().holding = true;
    state().held = containing;
}

inline void release() {
    std::lock_guard<std::mutex> lock(state().mu);
    state().holding = false;
    for (pg_conn* c : state().open) write_to(c->server);
}

// How many statements are waiting for an answer that is being held back.
inline int held_statements() {
    std::lock_guard<std::mutex> lock(state().mu);
    int n = 0;
    for (const pg_conn* c : state().open)
        if (c->unanswered && state().holding && contains(c->sent_sql, state().held)) ++n;
    return n;
}

// Back to a database that is there and answers. Only while no PgStore exists.
inline void reset() {
    State& s = state();
    std::lock_guard<std::mutex> lock(s.mu);
    s.reachable = true;
    s.read_only = false;
    s.server_encoding = "UTF8";
    s.clock_ahead_us = 0;
    s.connect_attempts = 0;
    s.flushes = 0;
    s.last_connect.clear();
    s.last_expand_dbname = -1;
    s.log.clear();
    s.widths.clear();
    s.types.clear();
    s.indexes.clear();
    s.hook = nullptr;
    s.holding = false;
    s.held.clear();
}

inline std::vector<Statement> statements(const std::string& containing) {
    std::lock_guard<std::mutex> lock(state().mu);
    std::vector<Statement> out;
    for (const auto& s : state().log) if (contains(s.sql, containing)) out.push_back(s);
    return out;
}

// Every row that is in `table`, in the order it was stored.
inline std::vector<std::vector<std::string>> rows_in(const std::string& table) {
    std::vector<std::vector<std::string>> out;
    for (const auto& s : statements("INSERT INTO " + table + " "))
        if (s.stored) out.insert(out.end(), s.rows.begin(), s.rows.end());
    return out;
}

// ---- the database ------------------------------------------------------------

inline int64_t clock_us() {      // needs State::mu
    return std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count() + state().clock_ahead_us;
}

// The clock as the statement asks for it. Needs State::mu.
inline std::string server_clock(const std::string& sql) {
    return contains(sql, "(EXTRACT(EPOCH FROM clock_timestamp()) * 1000000)::bigint")
        ? std::to_string(clock_us()) : "0";
}

// Written separately from the decoder in json_util.h. Returns the number of
// characters, or -1 when the text is not well-formed UTF-8.
inline long utf8_length(const std::string& s) {
    long n = 0;
    for (size_t i = 0; i < s.size(); ++n) {
        const auto at = [&](size_t k) {
            return k < s.size() ? static_cast<unsigned int>(static_cast<unsigned char>(s[k])) : 0u;
        };
        const unsigned int a = at(i), b = at(i + 1);
        const auto cont = [&](size_t k) { return at(k) >= 0x80u && at(k) <= 0xBFu; };
        if (a < 0x80u) { i += 1; continue; }
        if (a >= 0xC2u && a <= 0xDFu && cont(i + 1)) { i += 2; continue; }
        if (a >= 0xE0u && a <= 0xEFu && cont(i + 1) && cont(i + 2)
            && !(a == 0xE0u && b < 0xA0u) && !(a == 0xEDu && b > 0x9Fu)) { i += 3; continue; }
        if (a >= 0xF0u && a <= 0xF4u && cont(i + 1) && cont(i + 2) && cont(i + 3)
            && !(a == 0xF0u && b < 0x90u) && !(a == 0xF4u && b > 0x8Fu)) { i += 4; continue; }
        return -1;
    }
    return n;
}

// "CREATE TABLE IF NOT EXISTS t (...)", also as the last thing in a "DO $$ ... $$".
inline void learn_widths(const std::string& statement) {
    const std::string head = "CREATE TABLE IF NOT EXISTS ";
    const size_t at = statement.find(head);
    if (at == std::string::npos) return;
    const std::string sql = statement.substr(at, statement.find("; END IF;", at) - at);
    const size_t open = sql.find('(');
    std::string table = sql.substr(head.size(), open - head.size());
    while (!table.empty() && table.back() == ' ') table.pop_back();
    size_t pos = open + 1;
    while (pos < sql.size()) {
        const size_t a = sql.find_first_not_of(" ,", pos);
        const size_t b = sql.find(' ', a);
        if (a == std::string::npos || b == std::string::npos) break;
        const size_t t = sql.find_first_not_of(' ', b);
        size_t comma = sql.find(',', t);
        if (comma == std::string::npos) comma = sql.size();
        state().types[table][sql.substr(a, b - a)] = sql.substr(t, sql.find_first_of(" ,)", t) - t);
        if (sql.compare(t, 8, "VARCHAR(") == 0)
            state().widths[table][sql.substr(a, b - a)] =
                static_cast<size_t>(std::stoul(sql.substr(t + 8)));
        pos = comma + 1;
    }
}

inline void refuse(pg_result& res, const char* sqlstate, const std::string& error) {
    res.status = PGRES_FATAL_ERROR;
    res.sqlstate = sqlstate;
    res.error = error;
}

// What a column refuses. The table was made. Needs State::mu, as all that follow.
inline void check_value(const std::string& table, const std::string& column, const std::string& value,
                        pg_result& res) {
    const auto& types = state().types[table];
    const auto type = types.find(column);
    if (type == types.end())
        return refuse(res, "42703", "column \"" + column + "\" of relation \"" + table + "\" does not exist");
    const long chars = utf8_length(value);
    const auto& widths = state().widths[table];
    const auto w = widths.find(column);
    const bool utf8 = state().server_encoding == "UTF8";
    if (chars < 0 && utf8)
        return refuse(res, "22021", "invalid byte sequence for encoding \"UTF8\"");
    if (w != widths.end() && (utf8 ? static_cast<size_t>(chars) : value.size()) > w->second)
        return refuse(res, "22001", "value too long for " + table + "." + column);
    // received_at is worked out from a number of microseconds.
    if (contains(type->second, "BIG") || type->second == "INTEGER" || column == "received_at") {
        const std::string digits = value.compare(0, 1, "-") == 0 ? value.substr(1) : value;
        const std::string top = type->second == "INTEGER" ? "2147483647" : "9223372036854775807";
        if (digits.empty() || digits.find_first_not_of("0123456789") != std::string::npos)
            return refuse(res, "22P02", "invalid input syntax for type bigint: \"" + value + "\"");
        if (digits.size() > top.size() || (digits.size() == top.size() && digits > top))
            return refuse(res, "22003", "value \"" + value + "\" is out of range");
    }
}

// "UPDATE t SET a = $2, b = $3 ... WHERE c = $1"
inline void check_update(const Statement& st, pg_result& res) {
    if (st.sql.compare(0, 7, "UPDATE ") != 0) return;
    const std::string table = st.sql.substr(7, st.sql.find(' ', 7) - 7);
    if (!state().types.count(table))
        return refuse(res, "42P01", "relation \"" + table + "\" does not exist");
    for (size_t at = st.sql.find(" = $"); at != std::string::npos; at = st.sql.find(" = $", at + 1)) {
        const size_t from = st.sql.find_last_of(" ,", at - 1) + 1;
        const size_t n = std::stoul(st.sql.substr(at + 4));
        if (n < 1 || n > st.params.size()) return refuse(res, "42P02", "there is no such parameter");
        check_value(table, st.sql.substr(from, at - from), st.params[n - 1], res);
        if (res.status != PGRES_COMMAND_OK) return;
    }
}

// "CREATE INDEX i ON t (a, b DESC)", also inside
// "DO $$ BEGIN IF ... IS NULL THEN CREATE INDEX ...; END IF; END $$".
inline void check_index(const std::string& sql, pg_result& res) {
    const bool block = sql.compare(0, 3, "DO ") == 0;
    if (block && (sql.compare(0, 6, "DO $$ ") != 0 || sql.size() < 9
                  || sql.compare(sql.size() - 6, 6, "END $$") != 0))
        return refuse(res, "42601", "syntax error");
    const size_t make = sql.find("CREATE INDEX ");
    if (make == std::string::npos) return;
    if (block && sql.compare(make - 14, 14, " IS NULL THEN ") != 0) return;    // not on a new database
    const size_t on = sql.find(" ON ", make) + 4, open = sql.find(" (", on), close = sql.find(')', open);
    const std::string table = sql.substr(on, open - on);
    const auto types = state().types.find(table);
    if (types == state().types.end())
        return refuse(res, "42P01", "relation \"" + table + "\" does not exist");
    for (size_t pos = open + 2; pos < close;) {
        const size_t end = (std::min)(sql.find(',', pos), close);
        const std::string column = sql.substr(pos, (std::min)(sql.find(' ', pos), end) - pos);
        if (!types->second.count(column))
            return refuse(res, "42703", "column \"" + column + "\" does not exist");
        pos = sql.find_first_not_of(" ,", end);
    }
    state().indexes.push_back(sql.substr(make + 13, sql.find(' ', make + 13) - make - 13));
}

// "INSERT INTO t (a, b) VALUES ($1,$2), ($3,$4)": the parameters as rows, and
// what the columns refuse.
inline void check_insert(Statement& st, pg_result& res) {
    const std::string head = "INSERT INTO ";
    if (st.sql.compare(0, head.size(), head) != 0) return;
    const size_t open = st.sql.find('(');
    const size_t close = st.sql.find(')');
    std::string table = st.sql.substr(head.size(), open - head.size());
    while (!table.empty() && table.back() == ' ') table.pop_back();
    std::vector<std::string> names;
    for (size_t pos = open + 1; pos < close;) {
        const size_t a = st.sql.find_first_not_of(" ,", pos);
        const size_t b = st.sql.find_first_of(",)", a);
        names.push_back(st.sql.substr(a, b - a));
        pos = b + 1;
    }
    st.columns = names;
    const size_t groups = [&] {
        size_t n = 0;
        for (size_t at = st.sql.find("($", close); at != std::string::npos; at = st.sql.find("($", at + 1)) ++n;
        return n;
    }();
    if (groups * names.size() != st.params.size()) {
        refuse(res, "08P01", "the statement has other parameters than it was sent with");
        return;
    }
    for (size_t p = 0; p < st.params.size(); ++p) {
        if (p % names.size() == 0) st.rows.emplace_back();
        st.rows.back().push_back(st.params[p]);
    }
    if (!state().types.count(table)) {
        refuse(res, "42P01", "relation \"" + table + "\" does not exist");
        return;
    }
    for (const auto& row : st.rows)
        for (size_t c = 0; c < names.size(); ++c) check_value(table, names[c], row[c], res);
}

// "set_config('name', 'value', false)", as often as it is there, and "SET name = value".
// With `true` it is in force for the one transaction only.
inline void learn_settings(pg_conn* c, const std::string& sql) {
    const std::string call = "set_config('";
    for (size_t at = sql.find(call); at != std::string::npos; at = sql.find(call, at + 1)) {
        const size_t name = at + call.size();
        const size_t name_end = sql.find('\'', name);
        const size_t value = sql.find('\'', name_end + 1) + 1;
        if (sql.compare(sql.find('\'', value), 9, "', false)") != 0) continue;
        c->settings[sql.substr(name, name_end - name)] = sql.substr(value, sql.find('\'', value) - value);
    }
    if (sql.compare(0, 4, "SET ") == 0) {
        const size_t eq = sql.find(" = ");
        if (eq != std::string::npos) c->settings[sql.substr(4, eq - 4)] = sql.substr(eq + 3);
    }
}

// Runs a statement and answers it. On the thread of the connection's owner.
inline pg_result* exec(pg_conn* c) {
    Statement st;
    st.conn_id = c->id;
    st.sql = c->sent_sql;
    st.settings = c->settings;
    st.params = c->sent_params;
    std::unique_ptr<pg_result> res(new pg_result);       // a hook may throw

    Hook hook;
    {
        std::lock_guard<std::mutex> lock(state().mu);
        hook = state().hook;
    }
    const bool answered = hook && hook(c, st.sql, *res);

    std::lock_guard<std::mutex> lock(state().mu);
    pg_result checked;
    check_insert(st, checked);                // also finds the rows
    if (!answered) {
        learn_widths(st.sql);
        learn_settings(c, st.sql);
        if (checked.status == PGRES_COMMAND_OK) check_update(st, checked);
        if (checked.status == PGRES_COMMAND_OK) check_index(st.sql, checked);
        if (checked.status != PGRES_COMMAND_OK) *res = checked;
        if (st.sql.compare(0, 7, "SELECT ") == 0) {
            res->status = PGRES_TUPLES_OK;
            if (contains(st.sql, "set_config(")) {
                // The default for new transactions does not say that it is a standby.
                const bool asked = contains(st.sql, "current_setting('transaction_read_only')");
                res->names = {"a", "b", "c", "read_only"};
                res->rows = {{"", "", "", state().read_only && asked ? "on" : "off"}};
            } else if (contains(st.sql, "clock_timestamp()")) {
                res->names = {"clock"};
                res->rows = {{server_clock(st.sql)}};
            } else {
                res->names = {"n"};
                res->rows = {{"7"}};
            }
        }
        if (state().read_only && !contains(st.sql, "SELECT ") && !contains(st.sql, "SET "))
            refuse(*res, "25006", "cannot write in a read-only transaction");
    }
    st.stored = res->status == PGRES_COMMAND_OK && !res->lost && res->then_sqlstate.empty()
        && res->committed;
    state().log.push_back(st);
    return res.release();
}

// The owner finds out that the connection has ended. libpq then adds an error of
// its own, without an SQLSTATE, to the answers of the statement that was
// running, and ends it.
inline void fail(pg_conn* c) {
    c->status = CONNECTION_BAD;
    c->error = "server closed the connection unexpectedly\n\tThis probably means trouble\n";
    if (!c->busy) return;
    pg_result* own = new pg_result;
    own->status = PGRES_FATAL_ERROR;
    own->error = c->error;
    c->answers.push_back(own);
    c->complete = true;
}

inline void drop(pg_conn* c) {      // needs State::mu
    c->dropped = true;
    if (c->server != kNoSocket) close_socket(c->server);
    c->server = kNoSocket;
}

inline int send_statement(pg_conn* c, const char* sql, int n, const char* const* params) {
    if (c->status != CONNECTION_OK) {
        c->error = "no connection to the server";
        return 0;
    }
    std::lock_guard<std::mutex> lock(state().mu);
    if (c->busy) {
        ++state().misuse;
        c->error = "another command is already in progress";
        return 0;
    }
    c->busy = true;
    c->ran = false;
    c->complete = false;
    c->unanswered = true;
    c->unsent = state().flushes;
    if (c->unsent && !c->nonblocking) ++state().misuse;     // the real one would wait here
    c->sent_sql = sql;
    c->sent_params.clear();
    for (int i = 0; i < n; ++i) c->sent_params.push_back(params[i] ? params[i] : "<null>");
    if (!c->unsent && !(state().holding && contains(c->sent_sql, state().held))) write_to(c->server);
    return 1;
}

} // namespace fake_pg

extern "C" {

PGconn* PQconnectdbParams(const char* const* keywords, const char* const* values, int expand_dbname) {
    pg_conn* c = new pg_conn;
    fake_pg::socket_pair(c->client, c->server);
    fake_pg::State& s = fake_pg::state();
    std::lock_guard<std::mutex> lock(s.mu);
    s.last_connect.clear();
    for (size_t i = 0; keywords[i]; ++i) s.last_connect[keywords[i]] = values[i] ? values[i] : "";
    s.last_expand_dbname = expand_dbname;
    static const char* const known[] = {
        "host", "port", "dbname", "user", "password", "connect_timeout", "keepalives",
        "keepalives_idle", "keepalives_interval", "keepalives_count", "tcp_user_timeout",
        "target_session_attrs"
    };
    for (const auto& k : s.last_connect)
        if (std::find(std::begin(known), std::end(known), k.first) == std::end(known)) {
            c->status = CONNECTION_BAD;
            c->error = "invalid connection option \"" + k.first + "\"\n";
        }
    ++s.connect_attempts;
    c->id = s.next_id++;
    if (!s.reachable) { c->status = CONNECTION_BAD; c->error = "connection refused\n\tIs it running?\n"; }
    s.open.push_back(c);
    return c;
}

void PQfinish(PGconn* conn) {
    {
        std::lock_guard<std::mutex> lock(fake_pg::state().mu);
        auto& open = fake_pg::state().open;
        for (size_t i = 0; i < open.size(); ++i)
            if (open[i] == conn) { open.erase(open.begin() + static_cast<std::ptrdiff_t>(i)); break; }
    }
    if (conn->client != fake_pg::kNoSocket) fake_pg::close_socket(conn->client);
    if (conn->server != fake_pg::kNoSocket) fake_pg::close_socket(conn->server);
    for (pg_result* r : conn->answers) delete r;
    delete conn;
}

ConnStatusType PQstatus(const PGconn* conn) { return conn ? conn->status : CONNECTION_BAD; }
char* PQerrorMessage(const PGconn* conn) {
    static char empty[1] = {0};
    return conn ? const_cast<char*>(conn->error.c_str()) : empty;
}
int PQbackendPID(const PGconn* conn) { return conn ? 1000 + conn->id : 0; }

const char* PQparameterStatus(const PGconn*, const char* name) {
    static thread_local std::string encoding;
    if (std::string(name) != "server_encoding") return nullptr;
    std::lock_guard<std::mutex> lock(fake_pg::state().mu);
    encoding = fake_pg::state().server_encoding;
    return encoding.c_str();
}

PQnoticeProcessor PQsetNoticeProcessor(PGconn* conn, PQnoticeProcessor proc, void* arg) {
    const PQnoticeProcessor before = conn->notice;
    conn->notice = proc;
    conn->notice_arg = arg;
    return before;
}

int PQsetnonblocking(PGconn* conn, int on) { conn->nonblocking = on != 0; return 0; }

int PQsendQuery(PGconn* conn, const char* query) { return fake_pg::send_statement(conn, query, 0, nullptr); }

int PQsendQueryParams(PGconn* conn, const char* command, int nParams, const Oid*,
                      const char* const* paramValues, const int*, const int*, int) {
    return fake_pg::send_statement(conn, command, nParams, paramValues);
}

// 1 while a part of the statement still waits to be sent.
int PQflush(PGconn* conn) {
    if (conn->status != CONNECTION_OK) return -1;
    if (conn->unsent > 0) { --conn->unsent; return 1; }
    return 0;
}

int PQsocket(const PGconn* conn) {
    return conn && conn->status == CONNECTION_OK && conn->client != fake_pg::kNoSocket
        ? static_cast<int>(conn->client) : -1;
}

// Reads what has arrived. When the server has gone, the first call still reads
// its last words, and the second one finds the end.
int PQconsumeInput(PGconn* conn) {
    if (conn->status != CONNECTION_OK) return 0;
    char buf[64];
    while (::recv(conn->client, buf, sizeof(buf), 0) > 0) {}
    bool dropped = false, held = false;
    {
        std::lock_guard<std::mutex> lock(fake_pg::state().mu);
        dropped = conn->dropped;
        held = fake_pg::state().holding && fake_pg::contains(conn->sent_sql, fake_pg::state().held);
    }
    if (dropped) {
        if (!conn->last_words) {
            conn->last_words = conn->to_hand_on = true;
            return 1;
        }
        fake_pg::fail(conn);
        return 0;
    }
    if (conn->busy && !conn->ran && !held && conn->unsent == 0) {
        pg_result* res = fake_pg::exec(conn);
        const bool lost = res->lost, cut_short = res->lost || res->then_lost;
        const bool ends = cut_short || res->then_ends;
        const std::string second = res->then_sqlstate;
        conn->ran = true;
        if (lost) delete res; else conn->answers.push_back(res);
        if (!second.empty()) {
            conn->answers.push_back(new pg_result);
            fake_pg::refuse(*conn->answers.back(), second.c_str(), "refused at commit");
        }
        std::lock_guard<std::mutex> lock(fake_pg::state().mu);
        conn->unanswered = false;
        // Then the end of the statement, or of the connection, or both.
        conn->complete = !cut_short;
        if (ends) { conn->last_words = true; fake_pg::drop(conn); }
    }
    return 1;
}

// This is also where the real library looks at what it has read. What the server
// says to an idle connection goes to the notice processor; to a statement that is
// running it is an answer.
int PQisBusy(PGconn* conn) {
    if (conn->to_hand_on) {
        conn->to_hand_on = false;
        const char* const words = "FATAL:  terminating connection due to administrator command\n";
        if (conn->busy) {
            conn->answers.push_back(new pg_result);
            fake_pg::refuse(*conn->answers.back(), "57P01", words);
        } else if (conn->notice) {
            conn->notice(conn->notice_arg, words);
        }
    }
    return conn->busy && conn->answers.empty() && !conn->complete ? 1 : 0;
}

// The answers one by one, then a null pointer that ends the statement.
PGresult* PQgetResult(PGconn* conn) {
    if (!conn->busy) return nullptr;
    if (!conn->answers.empty()) {
        PGresult* res = conn->answers.front();
        conn->answers.erase(conn->answers.begin());
        return res;
    }
    if (!conn->complete) {
        std::lock_guard<std::mutex> lock(fake_pg::state().mu);
        ++fake_pg::state().misuse;   // the real one would wait here
    }
    conn->busy = false;
    return nullptr;
}

ExecStatusType PQresultStatus(const PGresult* res) { return res ? res->status : PGRES_FATAL_ERROR; }
char* PQresultErrorMessage(const PGresult* res) {
    static char empty[1] = {0};
    return res ? const_cast<char*>(res->error.c_str()) : empty;
}
char* PQresultErrorField(const PGresult* res, int fieldcode) {
    if (!res) return nullptr;
    const std::string& text = fieldcode == PG_DIAG_SQLSTATE ? res->sqlstate : res->constraint;
    if (text.empty() || (fieldcode != PG_DIAG_SQLSTATE && fieldcode != PG_DIAG_CONSTRAINT_NAME)) return nullptr;
    return const_cast<char*>(text.c_str());
}
char* PQcmdTuples(PGresult* res) {
    static char empty[1] = {0};
    return res ? const_cast<char*>(res->affected.c_str()) : empty;
}
void  PQclear(PGresult* res) { delete res; }

int   PQntuples(const PGresult* res) { return res ? static_cast<int>(res->rows.size()) : 0; }
int   PQnfields(const PGresult* res) { return res ? static_cast<int>(res->names.size()) : 0; }
char* PQfname(const PGresult* res, int field) {
    return const_cast<char*>(res->names[static_cast<size_t>(field)].c_str());
}
Oid   PQftype(const PGresult*, int) { return 20; }   // int8
int   PQgetisnull(const PGresult*, int, int) { return 0; }
char* PQgetvalue(const PGresult* res, int row, int field) {
    return const_cast<char*>(
        res->rows[static_cast<size_t>(row)][static_cast<size_t>(field)].c_str());
}

} // extern "C"

#endif
