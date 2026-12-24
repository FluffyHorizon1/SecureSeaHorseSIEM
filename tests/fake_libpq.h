#ifndef SEAHORSE_FAKE_LIBPQ_H
#define SEAHORSE_FAKE_LIBPQ_H
// Stand-in for the libpq calls db_layer.h makes, so PgStore can be tested
// without a server. Include it in exactly one source file and do not link
// libpq to that test.
//
// It refuses what PostgreSQL refuses for the reasons these tests are about:
// text that is not UTF-8 (22021), and text longer than its VARCHAR column
// (22001). The widths are read from the CREATE TABLE statements PgStore sends,
// so a column cannot be forgotten in a list kept here.
#include <libpq-fe.h>

#include <cstddef>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <vector>

struct pg_conn {
    int            id = 0;
    ConnStatusType status = CONNECTION_OK;
    std::string    error;
    std::map<std::string, std::string> settings;   // SET name = value
};

struct pg_result {
    ExecStatusType status = PGRES_COMMAND_OK;
    std::string    sqlstate;
    std::string    error;
    std::string    affected = "1";
    std::vector<std::string> names;
    std::vector<std::vector<std::string>> rows;
};

namespace fake_pg {

struct Statement {
    int conn_id = 0;
    std::string sql;
    std::vector<std::string> params;
    std::map<std::string, std::string> settings;   // in force when it ran
    bool stored = false;
};

struct State {
    std::mutex mu;
    bool reachable = true;
    std::string server_encoding = "UTF8";
    int next_id = 1;
    int connect_attempts = 0;
    std::map<std::string, std::string> last_connect;   // keyword -> value
    int last_expand_dbname = -1;
    std::vector<Statement> log;
    std::map<std::string, std::map<std::string, size_t>> widths;   // table -> column -> n
    std::vector<pg_conn*> open;
    // Called for every statement. Return true to answer it with `res`.
    std::function<bool(pg_conn*, const std::string&, pg_result&)> hook;
};

inline State& state() { static State s; return s; }

inline bool contains(const std::string& s, const std::string& what) {
    return s.find(what) != std::string::npos;
}

// The server went away: every open connection is dead, but its owner only
// finds out when the next statement fails.
inline void drop_connections() {
    std::lock_guard<std::mutex> lock(state().mu);
    for (pg_conn* c : state().open) c->error = "dropped";
}

inline std::vector<Statement> statements(const std::string& containing) {
    std::lock_guard<std::mutex> lock(state().mu);
    std::vector<Statement> out;
    for (const auto& s : state().log) if (contains(s.sql, containing)) out.push_back(s);
    return out;
}

inline size_t stored_count(const std::string& containing) {
    size_t n = 0;
    for (const auto& s : statements(containing)) if (s.stored) ++n;
    return n;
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

inline void learn_widths(const std::string& sql) {
    const std::string head = "CREATE TABLE IF NOT EXISTS ";
    if (sql.compare(0, head.size(), head) != 0) return;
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
        if (sql.compare(t, 8, "VARCHAR(") == 0)
            state().widths[table][sql.substr(a, b - a)] =
                static_cast<size_t>(std::stoul(sql.substr(t + 8)));
        pos = comma + 1;
    }
}

// "INSERT INTO t (a, b) VALUES ($1,$2)": refuse what the columns refuse.
inline void check_insert(const Statement& st, pg_result& res) {
    const std::string head = "INSERT INTO ";
    if (st.sql.compare(0, head.size(), head) != 0) return;
    const size_t open = st.sql.find('(');
    const size_t close = st.sql.find(')');
    std::string table = st.sql.substr(head.size(), open - head.size());
    while (!table.empty() && table.back() == ' ') table.pop_back();
    const auto cols = state().widths.find(table);
    if (cols == state().widths.end()) {
        res.status = PGRES_FATAL_ERROR;
        res.sqlstate = "42P01";
        res.error = "relation \"" + table + "\" does not exist";
        return;
    }
    size_t pos = open + 1;
    for (const std::string& value : st.params) {
        const size_t a = st.sql.find_first_not_of(" ,", pos);
        const size_t b = st.sql.find_first_of(",)", a);
        const std::string col = st.sql.substr(a, b - a);
        pos = b < close ? b + 1 : close;
        const long chars = utf8_length(value);
        const auto w = cols->second.find(col);
        if (chars < 0 && state().server_encoding == "UTF8") {
            res.status = PGRES_FATAL_ERROR;
            res.sqlstate = "22021";
            res.error = "invalid byte sequence for encoding \"UTF8\"";
        } else if (w != cols->second.end()) {
            const size_t n = state().server_encoding == "UTF8"
                ? static_cast<size_t>(chars) : value.size();
            if (n > w->second) {
                res.status = PGRES_FATAL_ERROR;
                res.sqlstate = "22001";
                res.error = "value too long for " + table + "." + col;
            }
        }
    }
}

inline pg_conn* connect() {
    std::lock_guard<std::mutex> lock(state().mu);
    ++state().connect_attempts;
    pg_conn* c = new pg_conn;
    c->id = state().next_id++;
    if (!state().reachable) { c->status = CONNECTION_BAD; c->error = "connection refused"; }
    state().open.push_back(c);
    return c;
}

inline pg_result* exec(pg_conn* c, const char* sql, int n, const char* const* params) {
    Statement st;
    st.conn_id = c->id;
    st.sql = sql;
    st.settings = c->settings;
    for (int i = 0; i < n; ++i) st.params.push_back(params[i] ? params[i] : "<null>");
    pg_result* res = new pg_result;

    std::function<bool(pg_conn*, const std::string&, pg_result&)> hook;
    {
        std::lock_guard<std::mutex> lock(state().mu);
        hook = state().hook;
    }
    bool answered = false;
    if (!c->error.empty()) {
        c->status = CONNECTION_BAD;
        res->status = PGRES_FATAL_ERROR;
        res->error = "server closed the connection unexpectedly";
        answered = true;
    } else if (hook) {
        answered = hook(c, st.sql, *res);
    }

    std::lock_guard<std::mutex> lock(state().mu);
    if (!answered) {
        learn_widths(st.sql);
        check_insert(st, *res);
        if (st.sql.compare(0, 7, "SELECT ") == 0) {
            res->status = PGRES_TUPLES_OK;
            res->names = {"n"};
            res->rows = {{"7"}};
        }
        if (st.sql.compare(0, 4, "SET ") == 0) {
            const size_t eq = st.sql.find(" = ");
            if (eq != std::string::npos)
                c->settings[st.sql.substr(4, eq - 4)] = st.sql.substr(eq + 3);
        }
    }
    st.stored = res->status == PGRES_COMMAND_OK;
    state().log.push_back(st);
    return res;
}

} // namespace fake_pg

extern "C" {

PGconn* PQconnectdb(const char* conninfo) {
    fake_pg::state().last_connect = {{"conninfo", conninfo}};
    return fake_pg::connect();
}

PGconn* PQconnectdbParams(const char* const* keywords, const char* const* values, int expand_dbname) {
    fake_pg::state().last_connect.clear();
    for (size_t i = 0; keywords[i]; ++i)
        fake_pg::state().last_connect[keywords[i]] = values[i] ? values[i] : "";
    fake_pg::state().last_expand_dbname = expand_dbname;
    return fake_pg::connect();
}

ConnStatusType PQstatus(const PGconn* conn) { return conn ? conn->status : CONNECTION_BAD; }
char* PQerrorMessage(const PGconn* conn) { return const_cast<char*>(conn->error.c_str()); }

const char* PQparameterStatus(const PGconn*, const char* name) {
    return std::string(name) == "server_encoding"
        ? fake_pg::state().server_encoding.c_str() : nullptr;
}

void PQfinish(PGconn* conn) {
    std::lock_guard<std::mutex> lock(fake_pg::state().mu);
    auto& open = fake_pg::state().open;
    for (size_t i = 0; i < open.size(); ++i)
        if (open[i] == conn) { open.erase(open.begin() + static_cast<std::ptrdiff_t>(i)); break; }
    delete conn;
}

PGresult* PQexec(PGconn* conn, const char* query) { return fake_pg::exec(conn, query, 0, nullptr); }

PGresult* PQexecParams(PGconn* conn, const char* command, int nParams, const Oid*,
                       const char* const* paramValues, const int*, const int*, int) {
    return fake_pg::exec(conn, command, nParams, paramValues);
}

ExecStatusType PQresultStatus(const PGresult* res) { return res ? res->status : PGRES_FATAL_ERROR; }
char* PQresultErrorMessage(const PGresult* res) {
    static char empty[1] = {0};
    return res ? const_cast<char*>(res->error.c_str()) : empty;
}
char* PQresultErrorField(const PGresult* res, int fieldcode) {
    return res && fieldcode == PG_DIAG_SQLSTATE && !res->sqlstate.empty()
        ? const_cast<char*>(res->sqlstate.c_str()) : nullptr;
}
char* PQcmdTuples(PGresult* res) { return const_cast<char*>(res->affected.c_str()); }
void  PQclear(PGresult* res) { delete res; }

int   PQntuples(const PGresult* res) { return static_cast<int>(res->rows.size()); }
int   PQnfields(const PGresult* res) { return static_cast<int>(res->names.size()); }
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
