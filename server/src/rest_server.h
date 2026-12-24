#ifndef REST_SERVER_H
#define REST_SERVER_H

#ifndef NOMINMAX
#define NOMINMAX
#endif

// =============================================================================
// SecureSeaHorse SIEM -- Phase 7: Embedded REST API Server
// =============================================================================
// Provides:
//   - Lightweight HTTP/1.1 server on a configurable port
//   - Bearer token authentication
//   - JSON response builder (no external dependency)
//   - Route registration with method + path matching
//   - Static file serving for embedded dashboard
//   - One thread per request, up to a fixed number at a time
// =============================================================================

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")
typedef int socklen_t;
#else
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#define SOCKET int
// server.cpp defines the same sentinel before including this header.
// Guard so the two definitions do not fight (-1 vs (-1) is a redefinition).
#ifndef INVALID_SOCKET
#define INVALID_SOCKET (-1)
#endif
#ifndef closesocket
#define closesocket close
#endif
#endif
#include "socket_io.h"

#include <string>
#include <vector>
#include <map>
#include <functional>
#include <sstream>
#include <iomanip>   // std::setprecision (header must be self-contained)
#include <algorithm>
#include <thread>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <mutex>
#include <cstring>
#include <cstdint>

#include "json_util.h"

// =============================================================================
// HTTP REQUEST
// =============================================================================
struct HttpRequest {
    std::string method;          // GET, POST, PUT, DELETE
    std::string path;            // /api/devices
    std::string query_string;    // device_id=1001&limit=50
    std::string body;            // POST body
    std::map<std::string, std::string> headers;
    std::map<std::string, std::string> query_params;
    std::string remote_addr;     // peer IPv4 address as seen by the socket ("" if unknown).
                                 // Behind a reverse proxy this is the PROXY's address.
    std::string client_ip;       // remote_addr, or the right-most untrusted X-Forwarded-For
                                 // hop when the peer is in RestConfig::trusted_proxies.

    std::string get_param(const std::string& key, const std::string& def = "") const {
        auto it = query_params.find(key);
        return (it != query_params.end()) ? it->second : def;
    }

    int get_param_int(const std::string& key, int def = 0) const {
        auto it = query_params.find(key);
        if (it == query_params.end()) return def;
        try { return std::stoi(it->second); } catch (...) { return def; }
    }

    std::string get_header(const std::string& key) const {
        auto it = headers.find(key);
        return (it != headers.end()) ? it->second : "";
    }

    std::string bearer_token() const {
        std::string auth = get_header("authorization");
        if (auth.size() > 7 && auth.substr(0, 7) == "Bearer ") {
            return auth.substr(7);
        }
        return "";
    }
};

// =============================================================================
// HTTP RESPONSE
// =============================================================================
struct HttpResponse {
    int status_code = 200;
    std::string status_text = "OK";
    std::string content_type = "application/json";
    std::string body;
    std::map<std::string, std::string> headers;

    // Convenience builders
    static HttpResponse json(const std::string& json_body, int code = 200) {
        HttpResponse r;
        r.status_code = code;
        r.status_text = status_for(code);
        r.content_type = "application/json";
        r.body = json_body;
        return r;
    }

    static HttpResponse html(const std::string& html_body, int code = 200) {
        HttpResponse r;
        r.status_code = code;
        r.status_text = status_for(code);
        r.content_type = "text/html; charset=utf-8";
        r.body = html_body;
        return r;
    }

    static HttpResponse error(int code, const std::string& message) {
        return json("{\"error\":\"" + json_escape(message) + "\"}", code);
    }

    std::string serialize() const {
        std::ostringstream oss;
        oss << "HTTP/1.1 " << status_code << " " << status_text << "\r\n";
        oss << "Content-Type: " << content_type << "\r\n";
        oss << "Content-Length: " << body.size() << "\r\n";
        // CORS headers are NOT hard-coded here. When configured, RestServer
        // injects a specific Access-Control-Allow-Origin into `headers` below
        // (Phase 28). Default is same-origin only -- the dashboard is served
        // from this same origin, so it needs no CORS at all.
        oss << "Connection: close\r\n";
        for (const auto& [k, v] : headers) {
            oss << k << ": " << v << "\r\n";
        }
        oss << "\r\n";
        oss << body;
        return oss.str();
    }

    static std::string json_escape(const std::string& s) {
        return seahorse::json_escape(s);
    }

    static std::string status_for(int code) {
        switch (code) {
            case 200: return "OK";
            case 201: return "Created";
            case 400: return "Bad Request";
            case 401: return "Unauthorized";
            case 403: return "Forbidden";
            case 404: return "Not Found";
            case 405: return "Method Not Allowed";
            case 429: return "Too Many Requests";
            case 500: return "Internal Server Error";
            case 503: return "Service Unavailable";
            default:  return "Unknown";
        }
    }
};

// =============================================================================
// JSON BUILDER -- Simple helper for constructing JSON without a library
// =============================================================================
class JsonBuilder {
public:
    JsonBuilder& begin_object() { buf_ += "{"; first_ = true; return *this; }
    JsonBuilder& end_object()   { buf_ += "}"; return *this; }
    JsonBuilder& begin_array()  { buf_ += "["; first_ = true; return *this; }
    JsonBuilder& end_array()    { buf_ += "]"; return *this; }

    JsonBuilder& key(const std::string& k) {
        comma();
        buf_ += "\"" + HttpResponse::json_escape(k) + "\":";
        return *this;
    }

    JsonBuilder& val_str(const std::string& v) {
        buf_ += "\"" + HttpResponse::json_escape(v) + "\"";
        return *this;
    }

    JsonBuilder& val_int(int64_t v) {
        buf_ += std::to_string(v);
        return *this;
    }

    JsonBuilder& val_double(double v) {
        std::ostringstream oss;
        oss << std::fixed << std::setprecision(2) << v;
        buf_ += oss.str();
        return *this;
    }

    JsonBuilder& val_bool(bool v) {
        buf_ += v ? "true" : "false";
        return *this;
    }

    JsonBuilder& val_null() {
        buf_ += "null";
        return *this;
    }

    // key-value shortcuts
    JsonBuilder& kv_str(const std::string& k, const std::string& v) { return key(k).val_str(v); }
    JsonBuilder& kv_int(const std::string& k, int64_t v) { return key(k).val_int(v); }
    JsonBuilder& kv_double(const std::string& k, double v) { return key(k).val_double(v); }
    JsonBuilder& kv_bool(const std::string& k, bool v) { return key(k).val_bool(v); }

    // Insert raw JSON (for nested objects/arrays)
    JsonBuilder& raw(const std::string& json) { buf_ += json; return *this; }

    // Array element separator
    JsonBuilder& next() { comma(); return *this; }

    std::string str() const { return buf_; }
    void clear() { buf_.clear(); first_ = true; }

private:
    std::string buf_;
    bool first_ = true;

    void comma() {
        if (!first_) buf_ += ",";
        first_ = false;
    }
};

// =============================================================================
// ROUTE HANDLER TYPE
// =============================================================================
using RouteHandler = std::function<HttpResponse(const HttpRequest&)>;

struct Route {
    std::string method;   // "GET", "POST", "*"
    std::string path;     // "/api/devices"
    RouteHandler handler;
    bool auth_required = true;   // Require bearer token?
};

// =============================================================================
// REST SERVER CONFIG
// =============================================================================
struct RestConfig {
    bool        enabled       = true;
    int         port          = 8080;
    std::string bind_address  = "127.0.0.1"; // Fail-safe default: loopback only
    std::string api_token     = "";        // Static bearer token. Empty = NO static credential (see rest_authorize)
    std::string cors_origin   = "";        // Access-Control-Allow-Origin; empty = no CORS header (same-origin only)
    int         max_body_size = 1024 * 64; // 64KB max request body
    int         read_timeout  = 5;         // Seconds without a byte from the client
    // Limits for clients that are slow or do not mean well. Not in server.conf.
    int         max_connections  = 64;     // Handled at the same time; further ones are closed
    int         request_deadline = 10;     // Seconds to receive a whole request
    int         send_timeout     = 10;     // Seconds without the client taking a byte
    // Direct-peer IPv4 addresses (no CIDR) of reverse proxies whose
    // X-Forwarded-For header may be honoured. Empty (the default) = XFF is
    // always ignored. See effective_client_ip().
    std::vector<std::string> trusted_proxies;
    // Fail-closed auth: with no api_token and no alt_auth, authenticated routes
    // are DENIED unless this is explicitly set (dev only; main() additionally
    // restricts it to a loopback bind).
    bool        allow_unauthenticated = false;
    // Optional second credential check (e.g. an RBAC JWT verifier). Called only
    // when a bearer token was presented. Must be thread-safe.
    std::function<bool(const HttpRequest&)> alt_auth;
};


// =============================================================================
// TRUSTED-PROXY / X-FORWARDED-FOR (pure functions -- tests/test_rate_limiter.cpp)
// =============================================================================

inline std::string trim_ws(std::string s) {
    size_t a = 0;
    while (a < s.size() && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r' || s[a] == '\n')) ++a;
    size_t b = s.size();
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r' || s[b - 1] == '\n')) --b;
    return s.substr(a, b - a);
}

// Strip optional quotes and a trailing :port on IPv4 tokens. Not a validator.
inline std::string normalize_ip_token(std::string t) {
    t = trim_ws(std::move(t));
    if (t.size() >= 2 && t.front() == '"' && t.back() == '"')
        t = trim_ws(t.substr(1, t.size() - 2));
    const auto first = t.find(':');
    const auto last  = t.rfind(':');
    // A single colon and at least one dot => IPv4:port, not IPv6.
    if (first != std::string::npos && first == last && t.find('.') != std::string::npos)
        t = trim_ws(t.substr(0, first));
    return t;
}

inline bool is_ipv4_literal(const std::string& s) {
    int dots = 0, octet = 0, digits = 0;
    if (s.empty()) return false;
    for (size_t i = 0; i <= s.size(); ++i) {
        if (i == s.size() || s[i] == '.') {
            if (digits == 0 || octet > 255) return false;
            if (i == s.size()) return dots == 3;
            ++dots; octet = 0; digits = 0;
        } else if (s[i] >= '0' && s[i] <= '9') {
            if (digits == 3) return false;
            octet = octet * 10 + (s[i] - '0');
            ++digits;
        } else {
            return false;
        }
    }
    return false;
}

// Comma-separated IPv4 list from config (`rest_trusted_proxies`). Hostnames
// and CIDR ranges are rejected -- add exact addresses only.
inline std::vector<std::string> parse_trusted_proxies(const std::string& csv) {
    std::vector<std::string> out;
    std::string cur;
    for (size_t i = 0; i <= csv.size(); ++i) {
        if (i == csv.size() || csv[i] == ',') {
            const std::string t = normalize_ip_token(cur);
            if (is_ipv4_literal(t)) out.push_back(t);
            cur.clear();
        } else {
            cur.push_back(csv[i]);
        }
    }
    return out;
}

inline bool is_trusted_proxy(const std::string& ip,
                             const std::vector<std::string>& trusted) {
    for (const auto& t : trusted) if (ip == t) return true;
    return false;
}

inline std::vector<std::string> parse_forwarded_for(const std::string& header) {
    std::vector<std::string> hops;
    std::string cur;
    for (size_t i = 0; i <= header.size(); ++i) {
        if (i == header.size() || header[i] == ',') {
            const std::string t = normalize_ip_token(cur);
            if (!t.empty()) hops.push_back(t);
            cur.clear();
        } else {
            cur.push_back(header[i]);
        }
    }
    return hops;
}

// Honour X-Forwarded-For only when the direct peer is in `trusted`.
// Walk the chain from the right and return the right-most address that is
// NOT trusted. If every hop is trusted, return the left-most hop (the
// claimed original client). Otherwise (untrusted or unknown peer, empty
// list, empty header) return the peer -- never a header-supplied address
// from an untrusted sender.
inline std::string effective_client_ip(const std::string& peer,
                                       const std::string& xff_header,
                                       const std::vector<std::string>& trusted) {
    if (peer.empty() || trusted.empty() || !is_trusted_proxy(peer, trusted))
        return peer;
    const auto hops = parse_forwarded_for(xff_header);
    if (hops.empty()) return peer;
    for (size_t i = hops.size(); i-- > 0; ) {
        if (!is_trusted_proxy(hops[i], trusted)) return hops[i];
    }
    return hops.front();
}

// =============================================================================
// AUTH DECISIONS (pure functions -- unit tested in tests/test_rest_auth.cpp)
// =============================================================================

// Compare two secrets without an early exit on the first differing byte.
inline bool constant_time_equals(const std::string& a, const std::string& b) {
    const size_t n = (std::max)(a.size(), b.size());
    unsigned char diff = (a.size() != b.size()) ? 1 : 0;
    for (size_t i = 0; i < n; ++i) {
        const unsigned char ca = i < a.size() ? static_cast<unsigned char>(a[i]) : 0;
        const unsigned char cb = i < b.size() ? static_cast<unsigned char>(b[i]) : 0;
        diff = static_cast<unsigned char>(diff | (ca ^ cb));
    }
    return diff == 0;
}

enum class AuthDecision {
    ALLOWED,
    DENIED,                      // credential missing or wrong
    DENIED_NO_AUTH_CONFIGURED    // server has no credential configured at all (fail closed)
};

// Decide whether `req` may call an auth-required route.
//   * if alt_auth is set (RBAC on): ONLY a request accepted by alt_auth is
//     allowed. The static api_token is ignored -- it has no tenant and would
//     bypass tenant scoping.
//   * otherwise a matching static api_token is sufficient
//   * if neither mechanism is configured: deny unless allow_unauthenticated
//   * if any mechanism is configured, allow_unauthenticated is ignored
inline AuthDecision rest_authorize(const RestConfig& cfg, const HttpRequest& req) {
    const std::string presented = req.bearer_token();
    if (!presented.empty()) {
        if (cfg.alt_auth)
            return cfg.alt_auth(req) ? AuthDecision::ALLOWED : AuthDecision::DENIED;
        if (!cfg.api_token.empty() && constant_time_equals(presented, cfg.api_token))
            return AuthDecision::ALLOWED;
    }
    if (cfg.api_token.empty() && !cfg.alt_auth)
        return cfg.allow_unauthenticated ? AuthDecision::ALLOWED
                                         : AuthDecision::DENIED_NO_AUTH_CONFIGURED;
    return AuthDecision::DENIED;
}

// rest_bind -> the IPv4 address RestServer::start() binds. Accepted: a
// dotted-quad address that inet_pton() parses, or the literal "localhost",
// which means 127.0.0.1 (no name lookup). Everything else is refused -- host
// names, IPv6 ("::1"), short forms ("127.1"), an address with a port, an
// empty value -- and start() then does not listen at all.
inline bool rest_bind_ipv4(const std::string& bind, in_addr* out) {
    const std::string text = (bind == "localhost") ? std::string("127.0.0.1") : bind;
    in_addr a{};
    if (inet_pton(AF_INET, text.c_str(), &a) != 1) return false;
    if (out) *out = a;
    return true;
}

// True only for a rest_bind that start() binds inside 127.0.0.0/8, so the
// startup policy and the listener agree on what "loopback" means.
inline bool is_loopback_bind(const std::string& b) {
    in_addr a{};
    return rest_bind_ipv4(b, &a) && (ntohl(a.s_addr) >> 24) == 127u;
}

struct RestExposure {
    bool        enable = false;   // may the REST server start?
    bool        warn   = false;   // started, but log `message` at WARN
    std::string message;          // human-readable reason (never contains secrets)
};

// Startup policy (Phase 28, tightened): decide whether the REST API may start.
//   * A bind that rest_bind_ipv4() rejects is refused (start() would too).
//   * A shipped default token (contains "changeme") is refused on ANY bind
//     (even with RBAC -- clear it).
//   * No token and no RBAC: refused unless allow_noauth AND loopback bind.
//   * RBAC on: allowed on any bind. A configured rest_api_token is ignored
//     (it would bypass tenant scoping) and a warning is returned so main()
//     can log it and clear the token.
//   * Otherwise (strong token, RBAC off): allowed on any bind.
inline RestExposure rest_exposure_decision(bool rest_enabled,
                                           const std::string& bind,
                                           const std::string& token,
                                           bool rbac_enabled,
                                           bool allow_noauth) {
    RestExposure d;
    if (!rest_enabled) { d.message = "REST API disabled by config"; return d; }
    if (!rest_bind_ipv4(bind, nullptr)) {
        d.message = "rest_bind '" + bind + "' is not an IPv4 address. Use 127.0.0.1 (or "
                    "localhost) for loopback only, 0.0.0.0 for every interface, or one "
                    "local IPv4 address. REST API stays DOWN.";
        return d;
    }
    if (token.find("changeme") != std::string::npos) {
        d.message = "rest_api_token is a shipped default placeholder; set a strong random "
                    "token (or clear it and enable RBAC). REST API stays DOWN.";
        return d;
    }
    if (rbac_enabled) {
        d.enable = true;
        if (!token.empty()) {
            d.warn = true;
            d.message = "rbac_enabled: rest_api_token is ignored so it cannot bypass "
                        "tenant scoping. Tenant JWTs (POST /api/auth/login) are the only "
                        "REST credentials. Clear rest_api_token from the config.";
        }
        return d;
    }
    if (token.empty()) {
        if (!allow_noauth) {
            d.message = "no rest_api_token and RBAC disabled: REST API refuses to start. "
                        "Set rest_api_token, enable rbac_enabled, or (local development "
                        "only) set rest_allow_noauth = true on a loopback bind.";
            return d;
        }
        if (!is_loopback_bind(bind)) {
            d.message = "rest_allow_noauth is only honoured on a loopback bind; '" + bind +
                        "' is not loopback. REST API stays DOWN.";
            return d;
        }
        d.enable = true; d.warn = true;
        d.message = "rest_allow_noauth = true: REST API is UNAUTHENTICATED (loopback only). "
                    "Development use only.";
        return d;
    }
    d.enable = true;
    return d;
}

// =============================================================================
// REST SERVER
// =============================================================================
class RestServer {
public:
    explicit RestServer(const RestConfig& cfg = {})
        : config_(cfg) {}

    ~RestServer() { stop(); }

    // -------------------------------------------------------------------------
    // ROUTE REGISTRATION
    // -------------------------------------------------------------------------
    void get(const std::string& path, RouteHandler handler, bool auth = true) {
        routes_.push_back({"GET", path, std::move(handler), auth});
    }

    void post(const std::string& path, RouteHandler handler, bool auth = true) {
        routes_.push_back({"POST", path, std::move(handler), auth});
    }

    void any(const std::string& path, RouteHandler handler, bool auth = false) {
        routes_.push_back({"*", path, std::move(handler), auth});
    }

    // -------------------------------------------------------------------------
    // START: Launch listener thread
    // -------------------------------------------------------------------------
    bool start() {
        if (!config_.enabled) return false;

        // Resolve rest_bind before opening anything. inet_pton() used to fail
        // silently here and leave the zeroed address, so a value it rejects
        // ("localhost", "::1", "127.1", "") listened on every interface.
        in_addr bind_ip{};
        if (!rest_bind_ipv4(config_.bind_address, &bind_ip)) return false;

        listen_sock_ = socket(AF_INET, SOCK_STREAM, 0);
        if (listen_sock_ == INVALID_SOCKET) return false;

        int optval = 1;
        setsockopt(listen_sock_, SOL_SOCKET, SO_REUSEADDR, (const char*)&optval, sizeof(optval));

        // Set socket timeout for accept
#ifdef _WIN32
        DWORD timeout = 1000;
        setsockopt(listen_sock_, SOL_SOCKET, SO_RCVTIMEO, (char*)&timeout, sizeof(timeout));
#else
        struct timeval tv;
        tv.tv_sec = 1; tv.tv_usec = 0;
        setsockopt(listen_sock_, SOL_SOCKET, SO_RCVTIMEO, (const char*)&tv, sizeof(tv));
#endif

        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(static_cast<uint16_t>(config_.port));
        addr.sin_addr = bind_ip;

        if (bind(listen_sock_, (sockaddr*)&addr, sizeof(addr)) < 0) {
            closesocket(listen_sock_);
            return false;
        }

        if (listen(listen_sock_, 16) < 0) {
            closesocket(listen_sock_);
            return false;
        }

        running_ = true;
        listener_thread_ = std::thread([this]() { accept_loop(); });
        return true;
    }

    // -------------------------------------------------------------------------
    // STOP: Shutdown gracefully
    // -------------------------------------------------------------------------
    void stop() {
        running_ = false;
        if (listen_sock_ != INVALID_SOCKET) {
            closesocket(listen_sock_);
            listen_sock_ = INVALID_SOCKET;
        }
        if (listener_thread_.joinable()) {
            listener_thread_.join();
        }
        // The request threads are detached and use this object and whatever the
        // handlers refer to. The longest a handler takes is one database query
        // that runs into its time limit.
        const auto give_up = Clock::now() + std::chrono::seconds(40);
        while (active_ > 0 && Clock::now() < give_up)
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }

    bool is_running() const { return running_; }
    size_t total_requests() const { return total_requests_.load(); }

    const RestConfig& config() const { return config_; }

private:
    using Clock = std::chrono::steady_clock;

    RestConfig config_;
    std::vector<Route> routes_;
    SOCKET listen_sock_ = INVALID_SOCKET;
    std::thread listener_thread_;
    std::atomic<bool> running_{false};
    std::atomic<size_t> total_requests_{0};
    std::atomic<int> active_{0};

    // =========================================================================
    // ACCEPT LOOP
    // =========================================================================
    void accept_loop() {
        while (running_) {
            sockaddr_in client_addr{};
            socklen_t client_len = sizeof(client_addr);
            SOCKET client = accept(listen_sock_, (sockaddr*)&client_addr, &client_len);
            if (client == INVALID_SOCKET) {
                // The connection stays pending, so accept() would fail again at
                // once and this loop would take a whole core.
                if (out_of_descriptors())
                    std::this_thread::sleep_for(std::chrono::milliseconds(100));
                continue;
            }
            // Nobody has authenticated yet. Without a cap anyone who can reach
            // the port could use up the threads and descriptors the agents need.
            if (active_ >= config_.max_connections) {
                closesocket(client);
                continue;
            }

            char ipbuf[INET_ADDRSTRLEN] = {0};
            std::string peer;
            if (inet_ntop(AF_INET, &client_addr.sin_addr, ipbuf, sizeof(ipbuf))) peer = ipbuf;

            // Handle in detached thread (simple model -- sufficient for dashboard)
            ++active_;
            try {
                std::thread([this, client, peer]() {
                    // An exception that leaves a thread ends the whole process.
                    try { handle_request(client, peer); }
                    catch (...) { closesocket(client); }
                    --active_;
                }).detach();
            } catch (const std::exception&) {   // no thread to be had
                closesocket(client);
                --active_;
            }
        }
    }

    // About the accept() that has just failed.
    static bool out_of_descriptors() {
#ifdef _WIN32
        const int e = WSAGetLastError();
        return e == WSAEMFILE || e == WSAENOBUFS;
#else
        return errno == EMFILE || errno == ENFILE || errno == ENOBUFS || errno == ENOMEM;
#endif
    }

    // `option` is SO_RCVTIMEO or SO_SNDTIMEO.
    static void set_timeout(SOCKET sock, int option, int ms) {
#ifdef _WIN32
        DWORD timeout = static_cast<DWORD>(ms);
        setsockopt(sock, SOL_SOCKET, option, (const char*)&timeout, sizeof(timeout));
#else
        struct timeval tv;
        tv.tv_sec = ms / 1000; tv.tv_usec = (ms % 1000) * 1000;
        setsockopt(sock, SOL_SOCKET, option, (const char*)&tv, sizeof(tv));
#endif
    }

    // In pieces, so that send_timeout limits a stall and not the transfer of a
    // large answer. A client that takes a little now and then is cut off after
    // a minute.
    void send_response(SOCKET sock, const std::string& wire) const {
        set_timeout(sock, SO_SNDTIMEO, config_.send_timeout * 1000);
        const auto give_up = Clock::now() + std::chrono::seconds(60);
        size_t sent = 0;
        while (sent < wire.size() && Clock::now() < give_up) {
            const size_t piece = (std::min)(wire.size() - sent, static_cast<size_t>(65536));
            const int n = seahorse_send(sock, wire.data() + sent, static_cast<int>(piece));
            if (n <= 0) return;
            sent += static_cast<size_t>(n);
        }
    }

    // =========================================================================
    // HANDLE REQUEST
    // =========================================================================
    void handle_request(SOCKET sock, const std::string& peer = "") {
        total_requests_++;

        // Read request (up to max body size + headers)
        // Defense in depth:
        //  - read_timeout limits individual recv() stalls
        //  - request_deadline limits the whole request, so sending one byte at a
        //    time does not keep the connection
        //  - Content-Length is parsed defensively with bounds + exception handling
        std::string raw;
        raw.reserve(4096);
        char buf[4096];
        int total_read = 0;
        const int max_total = config_.max_body_size + 16384;  // headers budget
        const auto deadline = Clock::now() + std::chrono::seconds(config_.request_deadline);

        bool header_complete = false;
        int declared_content_len = -1;
        size_t headers_end_offset = 0;

        while (total_read < max_total) {
            const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
                deadline - Clock::now()).count();
            if (left <= 0 || !running_) {
                closesocket(sock);
                return;
            }
            set_timeout(sock, SO_RCVTIMEO, static_cast<int>(
                (std::min)(static_cast<int64_t>(left),
                           static_cast<int64_t>(config_.read_timeout) * 1000)));
            int n = recv(sock, buf, sizeof(buf), 0);
            if (n <= 0) break;
            raw.append(buf, n);
            total_read += n;

            if (!header_complete) {
                size_t header_end = raw.find("\r\n\r\n");
                if (header_end == std::string::npos) continue;

                header_complete = true;
                headers_end_offset = header_end + 4;

                // Case-insensitive header search -- build a lowercase copy of headers only
                std::string hdrs_lower = raw.substr(0, header_end);
                for (char& c : hdrs_lower) {
                    if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + 32);
                }

                size_t cl_pos = hdrs_lower.find("content-length:");
                if (cl_pos != std::string::npos) {
                    size_t val_start = cl_pos + 15;
                    size_t cl_end = hdrs_lower.find("\r\n", val_start);
                    if (cl_end == std::string::npos) cl_end = hdrs_lower.size();
                    // Guard: cl_end must be >= val_start
                    if (cl_end > val_start) {
                        std::string cl_str = hdrs_lower.substr(val_start, cl_end - val_start);
                        // Trim whitespace
                        while (!cl_str.empty() && (cl_str.front() == ' ' || cl_str.front() == '\t')) cl_str.erase(cl_str.begin());
                        while (!cl_str.empty() && (cl_str.back() == ' ' || cl_str.back() == '\t' || cl_str.back() == '\r')) cl_str.pop_back();
                        try {
                            long cl_parsed = std::stol(cl_str);
                            // Reject negative or oversized Content-Length
                            if (cl_parsed < 0 || cl_parsed > config_.max_body_size) {
                                closesocket(sock);
                                return;
                            }
                            declared_content_len = static_cast<int>(cl_parsed);
                        } catch (...) {
                            closesocket(sock);
                            return;  // Malformed Content-Length -- drop
                        }
                    }
                }
            }

            // Header complete; check if body is fully received
            if (declared_content_len < 0) break;  // No body expected
            if (static_cast<int>(raw.size() - headers_end_offset) >= declared_content_len) break;
        }

        if (raw.empty()) {
            closesocket(sock);
            return;
        }

        // Parse request
        HttpRequest req = parse_request(raw);
        req.remote_addr = peer;   // socket peer; never taken from headers
        req.client_ip = effective_client_ip(peer,
                                            req.get_header("x-forwarded-for"),
                                            config_.trusted_proxies);

        // Handle CORS preflight
        if (req.method == "OPTIONS") {
            HttpResponse resp;
            resp.status_code = 204;
            resp.status_text = "No Content";
            resp.body = "";
            apply_cors(resp);
            send_response(sock, resp.serialize());
            closesocket(sock);
            return;
        }

        // Find matching route
        HttpResponse resp = HttpResponse::error(404, "Not Found");

        for (const auto& route : routes_) {
            if ((route.method == "*" || route.method == req.method) &&
                match_path(route.path, req.path))
            {
                // Auth check
                if (route.auth_required) {
                    const AuthDecision ad = rest_authorize(config_, req);
                    if (ad == AuthDecision::DENIED_NO_AUTH_CONFIGURED) {
                        resp = HttpResponse::error(401, "No API authentication configured (fail closed)");
                        break;
                    }
                    if (ad == AuthDecision::DENIED) {
                        resp = HttpResponse::error(401, "Invalid or missing API token");
                        break;
                    }
                }

                try {
                    resp = route.handler(req);
                } catch (const std::exception& e) {
                    resp = HttpResponse::error(500, std::string("Internal error: ") + e.what());
                } catch (...) {
                    resp = HttpResponse::error(500, "Unknown internal error");
                }
                break;
            }
        }

        // Send response
        apply_cors(resp);
        send_response(sock, resp.serialize());
        closesocket(sock);
    }

    // Inject the configured CORS headers, if any. Empty cors_origin => no CORS
    // header at all (same-origin only), which is the safe default for a
    // security product. Set rest_cors_origin in server.conf to allow a specific
    // dashboard origin.
    void apply_cors(HttpResponse& resp) const {
        if (config_.cors_origin.empty()) return;
        resp.headers["Access-Control-Allow-Origin"]  = config_.cors_origin;
        resp.headers["Access-Control-Allow-Headers"] = "Authorization, Content-Type";
        resp.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS";
        resp.headers["Vary"] = "Origin";
    }

    // =========================================================================
    // PARSE HTTP REQUEST
    // =========================================================================
    static HttpRequest parse_request(const std::string& raw) {
        HttpRequest req;
        std::istringstream iss(raw);
        std::string line;

        // Helper lambda: trim leading/trailing whitespace and CR
        auto trim = [](std::string& s) {
            while (!s.empty() && (s.back() == '\r' || s.back() == '\n' || s.back() == ' ' || s.back() == '\t'))
                s.pop_back();
            size_t start = 0;
            while (start < s.size() && (s[start] == ' ' || s[start] == '\t'))
                start++;
            if (start > 0) s.erase(0, start);
        };

        // Request line: GET /api/devices?limit=10 HTTP/1.1
        if (std::getline(iss, line)) {
            trim(line);
            // Reject absurdly long request lines (prevent header attacks)
            if (line.size() > 8192) return req;
            size_t sp1 = line.find(' ');
            size_t sp2 = (sp1 != std::string::npos) ? line.find(' ', sp1 + 1) : std::string::npos;
            if (sp1 != std::string::npos && sp2 != std::string::npos && sp2 > sp1 + 1) {
                req.method = line.substr(0, sp1);
                std::string uri = line.substr(sp1 + 1, sp2 - sp1 - 1);

                size_t q = uri.find('?');
                if (q != std::string::npos) {
                    req.path = uri.substr(0, q);
                    req.query_string = uri.substr(q + 1);
                    req.query_params = parse_query(req.query_string);
                } else {
                    req.path = uri;
                }
            }
        }

        // Headers -- cap count to prevent memory exhaustion
        int header_count = 0;
        const int max_headers = 100;
        while (std::getline(iss, line)) {
            trim(line);
            if (line.empty()) break;
            if (++header_count > max_headers) break;
            // Reject oversized individual headers
            if (line.size() > 8192) continue;
            size_t colon = line.find(':');
            if (colon != std::string::npos && colon > 0) {
                std::string key = line.substr(0, colon);
                std::string val = line.substr(colon + 1);
                trim(key);
                trim(val);
                // Store lowercase key for case-insensitive lookup
                std::transform(key.begin(), key.end(), key.begin(),
                    [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
                req.headers[key] = val;
            }
        }

        // Body
        size_t body_start = raw.find("\r\n\r\n");
        if (body_start != std::string::npos) {
            req.body = raw.substr(body_start + 4);
        }

        return req;
    }

    static std::map<std::string, std::string> parse_query(const std::string& qs) {
        std::map<std::string, std::string> params;
        std::istringstream iss(qs);
        std::string pair;
        while (std::getline(iss, pair, '&')) {
            size_t eq = pair.find('=');
            if (eq != std::string::npos) {
                params[pair.substr(0, eq)] = url_decode(pair.substr(eq + 1));
            } else {
                params[pair] = "";
            }
        }
        return params;
    }

    static std::string url_decode(const std::string& s) {
        std::string out;
        for (size_t i = 0; i < s.size(); i++) {
            if (s[i] == '%' && i + 2 < s.size()) {
                int hex = 0;
                if (sscanf(s.substr(i + 1, 2).c_str(), "%x", &hex) == 1) {
                    out += static_cast<char>(hex);
                    i += 2;
                }
            } else if (s[i] == '+') {
                out += ' ';
            } else {
                out += s[i];
            }
        }
        return out;
    }

    static bool match_path(const std::string& pattern, const std::string& path) {
        // Exact match or prefix match for wildcard routes
        if (pattern == path) return true;
        if (pattern.back() == '*' && path.find(pattern.substr(0, pattern.size() - 1)) == 0) return true;
        return false;
    }
};

#endif
