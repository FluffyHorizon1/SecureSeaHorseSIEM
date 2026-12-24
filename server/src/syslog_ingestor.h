// =============================================================================
// syslog_ingestor.h -- Phase 22 (v4.5.0)
// -----------------------------------------------------------------------------
// Passive RFC 5424 / RFC 3164 syslog receiver + CEF/LEEF forwarder.
// Lets SeaHorse ingest telemetry from appliances that can't run the C++
// agent (firewalls, switches, AV suites) and forward its own events to an
// upstream SIEM (Splunk, QRadar, Sentinel) using the same wire format those
// products already understand.
//
// TCP 6514 with mTLS is implemented (off unless syslog_listener_enabled).
// UDP 514 and plain TCP are not. Parsed events are handed to the sink the
// server wires to the regex engine; hits go to security_events, the correlator,
// the alert engine and the server log (syslog_hits.h).
// =============================================================================
#pragma once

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
#include <cerrno>
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#ifdef _WIN32
using SyslogSocket = SOCKET;
constexpr SyslogSocket kInvalidSyslogSocket = INVALID_SOCKET;
#else
using SyslogSocket = int;
constexpr SyslogSocket kInvalidSyslogSocket = -1;
#endif

inline void syslog_close_socket(SyslogSocket fd) {
#ifdef _WIN32
    closesocket(fd);
#else
    ::close(fd);
#endif
}

#include <openssl/err.h>
#include <openssl/ssl.h>

#include "crypto_utils.h"
#include "mtls_identity.h"
#include "mtls_peer.h"

#include <atomic>
#include <csignal>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace seahorse::syslog {

enum class Transport { Udp, Tcp, TcpTls };
enum class OutputFormat { Cef, Leef, Rfc5424 };

struct SyslogEvent {
    int         facility = 0;
    int         severity = 0;          // 0=emerg .. 7=debug
    std::string timestamp;             // ISO-8601
    std::string hostname;
    std::string appname;
    std::string procid;
    std::string msgid;
    std::string message;               // the free-text payload
    std::string raw;                   // untouched, for audit
    // Filled by the TLS listener. parse() leaves both at their defaults.
    // device_id comes from the client certificate, or syslog_device_id.
    // peer_ip is the TCP peer. hostname above is not an identity.
    int32_t     device_id = 0;
    std::string peer_ip;
};

struct SyslogCounters {
    uint64_t accepted = 0;
    uint64_t rejected_handshake = 0;
    uint64_t frame_too_large = 0;
    uint64_t frames_malformed = 0;
    uint64_t rate_limited = 0;
    uint64_t parse_failures = 0;
    uint64_t refused_connections = 0;
    uint64_t idle_closed = 0;
};

enum class FrameKind { NeedMore, Ok, TooLarge, Bad };

struct FrameTake {
    FrameKind kind = FrameKind::NeedMore;
    size_t consumed = 0;
    std::string message;
};

// RFC 6587: a leading digit is octet counting (`<len> <msg>`). Anything else
// is non-transparent framing ended by LF. A frame over max_message is
// TooLarge and the caller drops the connection.
inline FrameTake take_syslog_frame(const std::string& buf, size_t max_message);

using SyslogSink = std::function<void(const SyslogEvent&)>;

class SyslogIngestor {
public:
    struct ListenerConfig {
        Transport   transport = Transport::Udp;
        int         port = 514;
        std::string bind = "0.0.0.0";
        std::string tls_cert_path;      // TcpTls only
        std::string tls_key_path;
        std::string tls_ca_path;
        int         max_message_bytes = 64 * 1024;
        bool        allow_remote = false;
        int         max_connections = 16;
        int         max_events_per_sec = 500;
        int         device_id = 9000;
        int         handshake_timeout_s = 10;
        int         idle_timeout_s = 120;     // since the last complete message
        SSL_CTX*    tls_ctx = nullptr;   // not owned; required for TcpTls
    };

    // Connections that have not finished the TLS handshake are limited by
    // this, not by max_connections, so clients without a certificate cannot
    // use up the collector slots.
    static constexpr int kMaxHandshakes = 32;

    using Runner = std::function<void(std::function<void()>)>;
    using LogFn = std::function<void(const std::string&)>;

    explicit SyslogIngestor(SyslogSink sink) : sink_(std::move(sink)) {}

    bool add_listener(const ListenerConfig& cfg);
    // Runs TcpTls listeners. Udp and plain Tcp are ignored.
    // False when a listener was refused (non-loopback without
    // allow_remote, or no TLS context).
    bool start();
    void stop();

    void set_runner(Runner runner) { runner_ = std::move(runner); }
    void set_logger(LogFn logger) { logger_ = std::move(logger); }
    SyslogCounters counters() const;
    int bound_port() const;
    // Entries still in conn_threads_: running connections plus any finished
    // thread the accept loop has not joined yet. Finished threads are reaped
    // while the listener is up, so this stays bounded across reconnects.
    size_t connection_thread_count() const;

    // Parser — exposed for unit tests and for replay from the DB.
    static SyslogEvent parse(const std::string& raw);

private:
    struct LiveListener {
        ListenerConfig cfg;
        SyslogSocket fd = kInvalidSyslogSocket;
        int port = 0;
        std::thread accept_thread;
    };

    void accept_loop(LiveListener* live);
    void serve_connection(SyslogSocket fd, const ListenerConfig& cfg);
    // Handshake and certificate check. Returns nullptr (counted and logged)
    // unless the peer is an accepted collector; device_id is then its id.
    // The caller closes fd either way.
    SSL* accept_collector(SyslogSocket fd, const ListenerConfig& cfg,
                          const std::string& peer, int32_t& device_id);
    void read_messages(SSL* ssl, const ListenerConfig& cfg,
                       const std::string& peer, int32_t device_id);
    void log_line(const std::string& line);
    void count(uint64_t SyslogCounters::*field);
    bool take_slot(int& used, int limit);
    void release_slot(int& used);
    // Join connection threads whose work has finished and drop them from
    // conn_threads_. Safe to call from the accept loop; stop() joins the rest.
    void reap_finished_connections();

    // One owned connection thread. finished is set after serve_connection
    // returns, and only then may another thread join it.
    struct ConnThread {
        std::thread thread;
        std::atomic<bool> finished{false};
    };

    SyslogSink                  sink_;
    Runner                      runner_;
    LogFn                       logger_;
    std::vector<ListenerConfig> listeners_;
    std::vector<LiveListener>   live_;
    std::atomic<bool>           running_{false};
    mutable std::mutex          listeners_mu_;
    std::mutex                  admit_mu_;      // active_ and handshaking_
    int                         active_ = 0;    // collectors past the handshake
    int                         handshaking_ = 0;
    mutable std::mutex          conn_mu_;
    std::vector<std::unique_ptr<ConnThread>> conn_threads_;
    mutable std::mutex          counter_mu_;
    SyslogCounters              counters_{};
};

class SyslogForwarder {
public:
    struct UpstreamConfig {
        std::string host;
        int         port = 6514;
        Transport   transport = Transport::TcpTls;
        OutputFormat format = OutputFormat::Cef;
        std::string tls_ca_path;
        std::string vendor_tag = "SecureSeaHorse";
        std::string product_tag = "SIEM";
        std::string product_version = "5.0.0";
    };

    void configure(const UpstreamConfig& cfg);
    void send(const SyslogEvent& e);
    void start();
    void stop();

    // Serialize a SyslogEvent to the configured format. Pure function so it
    // can be unit-tested without opening a socket.
    static std::string to_cef(const SyslogEvent& e,
                              const UpstreamConfig& cfg);
    static std::string to_leef(const SyslogEvent& e,
                               const UpstreamConfig& cfg);

private:
    UpstreamConfig cfg_{};
};


// -----------------------------------------------------------------------------
// RFC 5424 / RFC 3164 parser, CEF/LEEF serializers, and the TLS listener.
// parse() is unchanged. UDP and plain TCP are not opened. The forwarder
// send() stays a no-op.
// -----------------------------------------------------------------------------

namespace detail_syslog {

inline constexpr size_t kMaxMessage = 64 * 1024;
inline constexpr size_t kMaxHost    = 255;
inline constexpr size_t kMaxApp     = 48;
inline constexpr size_t kMaxProc    = 128;
inline constexpr size_t kMaxMsgid   = 32;
inline constexpr size_t kMaxTs      = 64;

inline void cap(std::string& s, size_t n) {
    if (s.size() > n) s.resize(n);
}

inline bool is_digit(char c) {
    return std::isdigit(static_cast<unsigned char>(c));
}

inline bool parse_pri(const std::string& raw, size_t& i, int& fac, int& sev) {
    if (i >= raw.size() || raw[i] != '<') return false;
    size_t j = i + 1;
    int pri = 0;
    int digits = 0;
    while (j < raw.size() && is_digit(raw[j])) {
        pri = pri * 10 + (raw[j] - '0');
        ++digits;
        ++j;
        if (digits > 3) return false;
    }
    if (digits == 0 || j >= raw.size() || raw[j] != '>') return false;
    if (pri > 191) return false;
    fac = pri / 8;
    sev = pri % 8;
    i = j + 1;
    return true;
}

inline bool looks_rfc5424(const std::string& raw, size_t i) {
    if (i >= raw.size() || !is_digit(raw[i])) return false;
    size_t j = i;
    while (j < raw.size() && is_digit(raw[j])) ++j;
    return j < raw.size() && raw[j] == ' ';
}

inline bool starts_rfc3164_ts(const std::string& raw, size_t i) {
    static const char* months[] = {
        "Jan","Feb","Mar","Apr","May","Jun",
        "Jul","Aug","Sep","Oct","Nov","Dec"
    };
    if (i + 15 > raw.size()) return false;
    std::string mon = raw.substr(i, 3);
    bool ok = false;
    for (auto* m : months) if (mon == m) { ok = true; break; }
    if (!ok) return false;
    return raw[i + 3] == ' ';
}

inline bool next_token(const std::string& raw, size_t& i, std::string& out, size_t maxn) {
    if (i >= raw.size()) return false;
    size_t j = i;
    while (j < raw.size() && raw[j] != ' ') ++j;
    out = raw.substr(i, j - i);
    cap(out, maxn);
    i = j;
    if (i < raw.size() && raw[i] == ' ') ++i;
    if (out == "-") out.clear();
    return true;
}

inline std::string escape_cef(const std::string& s) {
    std::string o;
    o.reserve(s.size());
    for (char c : s) {
        if (c == '\n' || c == '\r') { o.push_back(' '); continue; }
        if (c == '\\' || c == '|' || c == '=') o.push_back('\\');
        o.push_back(c);
    }
    return o;
}

inline std::string escape_leef(const std::string& s, char delim) {
    std::string o;
    o.reserve(s.size());
    for (char c : s) {
        if (c == '\n' || c == '\r') { o.push_back(' '); continue; }
        if (c == '\\' || c == delim) o.push_back('\\');
        o.push_back(c);
    }
    return o;
}

inline int cef_severity(int syslog_sev) {
    static const int map[8] = {10, 8, 6, 5, 4, 3, 1, 0}; // emerg .. debug
    if (syslog_sev < 0 || syslog_sev > 7) return 0;
    return map[syslog_sev];
}

} // namespace detail_syslog

inline SyslogEvent SyslogIngestor::parse(const std::string& raw_in) {
    SyslogEvent ev;
    std::string raw = raw_in;
    if (raw.size() > detail_syslog::kMaxMessage)
        raw.resize(detail_syslog::kMaxMessage);
    ev.raw = raw;
    if (raw.empty()) return ev;

    size_t i = 0;
    int fac = 0, sev = 0;
    if (detail_syslog::parse_pri(raw, i, fac, sev)) {
        ev.facility = fac;
        ev.severity = sev;
    }

    while (i < raw.size() && raw[i] == ' ') ++i;
    if (i >= raw.size()) return ev;

    if (detail_syslog::looks_rfc5424(raw, i)) {
        std::string ver;
        detail_syslog::next_token(raw, i, ver, 8);
        detail_syslog::next_token(raw, i, ev.timestamp, detail_syslog::kMaxTs);
        detail_syslog::next_token(raw, i, ev.hostname, detail_syslog::kMaxHost);
        detail_syslog::next_token(raw, i, ev.appname, detail_syslog::kMaxApp);
        detail_syslog::next_token(raw, i, ev.procid, detail_syslog::kMaxProc);
        detail_syslog::next_token(raw, i, ev.msgid, detail_syslog::kMaxMsgid);
        if (i < raw.size() && raw[i] == '-') {
            ++i;
            if (i < raw.size() && raw[i] == ' ') ++i;
        } else if (i < raw.size() && raw[i] == '[') {
            while (i < raw.size() && raw[i] == '[') {
                bool in_quote = false;
                bool closed = false;
                ++i;
                while (i < raw.size()) {
                    char c = raw[i++];
                    if (c == '\\' && i < raw.size()) { ++i; continue; }
                    if (c == '"') { in_quote = !in_quote; continue; }
                    if (c == ']' && !in_quote) { closed = true; break; }
                }
                if (!closed) break;
                while (i < raw.size() && raw[i] == ' ') ++i;
            }
            if (i < raw.size() && raw[i] == ' ') ++i;
        }
        if (i < raw.size()) ev.message = raw.substr(i);
        return ev;
    }

    if (detail_syslog::starts_rfc3164_ts(raw, i)) {
        ev.timestamp = raw.substr(i, 15);
        detail_syslog::cap(ev.timestamp, detail_syslog::kMaxTs);
        i += 15;
        if (i < raw.size() && raw[i] == ' ') ++i;
        detail_syslog::next_token(raw, i, ev.hostname, detail_syslog::kMaxHost);
        if (i < raw.size()) {
            size_t colon = raw.find(':', i);
            if (colon != std::string::npos) {
                std::string tag = raw.substr(i, colon - i);
                auto br = tag.find('[');
                if (br != std::string::npos && !tag.empty() && tag.back() == ']') {
                    ev.appname = tag.substr(0, br);
                    ev.procid  = tag.substr(br + 1, tag.size() - br - 2);
                } else {
                    ev.appname = tag;
                }
                detail_syslog::cap(ev.appname, detail_syslog::kMaxApp);
                detail_syslog::cap(ev.procid, detail_syslog::kMaxProc);
                i = colon + 1;
                if (i < raw.size() && raw[i] == ' ') ++i;
                if (i < raw.size()) ev.message = raw.substr(i);
            } else {
                ev.message = raw.substr(i);
            }
        }
        return ev;
    }

    ev.message = raw.substr(i);
    return ev;
}

inline FrameTake take_syslog_frame(const std::string& buf, size_t max_message) {
    FrameTake out;
    if (buf.empty()) return out;
    const size_t cap = max_message == 0 ? detail_syslog::kMaxMessage : max_message;
    auto too_big = [&]() {
        out.kind = FrameKind::TooLarge;
        return out;
    };
    auto bad = [&]() {
        out.kind = FrameKind::Bad;
        return out;
    };
    if (detail_syslog::is_digit(buf[0])) {
        size_t i = 0;
        unsigned long long len = 0;
        while (i < buf.size() && detail_syslog::is_digit(buf[i])) {
            if (i >= 10) return too_big();
            len = len * 10ull + static_cast<unsigned>(buf[i] - '0');
            if (len > cap) return too_big();
            ++i;
        }
        if (i == buf.size()) return out;
        if (buf[i] != ' ') return bad();
        if (len == 0) return bad();
        const size_t need = i + 1 + static_cast<size_t>(len);
        if (buf.size() < need) return out;
        out.kind = FrameKind::Ok;
        out.consumed = need;
        out.message.assign(buf, i + 1, static_cast<size_t>(len));
        return out;
    }
    const size_t nl = buf.find('\n');
    if (nl == std::string::npos) {
        if (buf.size() > cap) return too_big();
        return out;
    }
    size_t msg_len = nl;
    if (msg_len > 0 && buf[msg_len - 1] == '\r') --msg_len;
    if (msg_len > cap) return too_big();
    out.kind = FrameKind::Ok;
    out.consumed = nl + 1;
    out.message.assign(buf, 0, msg_len);
    return out;
}

inline bool syslog_bind_is_loopback(const std::string& bind_addr) {
    return bind_addr == "127.0.0.1" || bind_addr == "localhost";
}

// crl_path is the server-wide key: empty skips the check; otherwise the file
// has to load, and is read again on each handshake as on the agent port.
// Returns nullptr when anything that was configured cannot be used.
inline SSL_CTX* create_syslog_tls_context(const std::string& cert_path,
                                          const std::string& key_path,
                                          const std::string& ca_path,
                                          const std::string& crl_path = "") {
    SSL_CTX* ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) return nullptr;
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_options(ctx, SSL_OP_NO_SSLv2 | SSL_OP_NO_SSLv3
                          | SSL_OP_NO_TLSv1 | SSL_OP_NO_TLSv1_1
                          | SSL_OP_NO_COMPRESSION
                          | SSL_OP_CIPHER_SERVER_PREFERENCE
                          | SSL_OP_NO_RENEGOTIATION
                          | SSL_OP_NO_TICKET);
    // No session resumption. A resumed handshake does not verify the client
    // certificate again, so a certificate revoked since the first connection
    // would still be let in. With resumption off, a collector that offers an
    // old session simply gets a full handshake.
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_num_tickets(ctx, 0);
    SSL_CTX_set_cipher_list(ctx,
        "ECDHE-ECDSA-AES256-GCM-SHA384:"
        "ECDHE-RSA-AES256-GCM-SHA384:"
        "ECDHE-ECDSA-CHACHA20-POLY1305:"
        "ECDHE-RSA-CHACHA20-POLY1305:"
        "ECDHE-ECDSA-AES128-GCM-SHA256:"
        "ECDHE-RSA-AES128-GCM-SHA256");
    if (SSL_CTX_use_certificate_file(ctx, cert_path.c_str(), SSL_FILETYPE_PEM) <= 0
        || SSL_CTX_use_PrivateKey_file(ctx, key_path.c_str(), SSL_FILETYPE_PEM) <= 0
        || SSL_CTX_check_private_key(ctx) != 1
        || SSL_CTX_load_verify_locations(ctx, ca_path.c_str(), nullptr) <= 0
        || (!crl_path.empty() && !load_crl(ctx, crl_path))) {
        SSL_CTX_free(ctx);
        return nullptr;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
    return ctx;
}

inline void syslog_set_timeouts(SyslogSocket fd, int seconds) {
    if (seconds < 1) seconds = 1;
#ifdef _WIN32
    DWORD ms = static_cast<DWORD>(seconds) * 1000u;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&ms), sizeof(ms));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&ms), sizeof(ms));
#else
    timeval tv;
    tv.tv_sec = seconds;
    tv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#endif
}

inline bool syslog_set_nonblocking(SyslogSocket fd, bool on) {
#ifdef _WIN32
    u_long mode = on ? 1ul : 0ul;
    return ioctlsocket(fd, static_cast<long>(FIONBIO), &mode) == 0;
#else
    const int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return false;
    return fcntl(fd, F_SETFL, on ? (flags | O_NONBLOCK) : (flags & ~O_NONBLOCK)) == 0;
#endif
}

// Waits until fd is readable (or writable) or timeout_ms has passed.
inline void syslog_wait_ready(SyslogSocket fd, bool for_write, int timeout_ms) {
#ifdef _WIN32
    WSAPOLLFD p{};
    p.fd = fd;
    p.events = static_cast<SHORT>(for_write ? POLLOUT : POLLIN);
    (void)WSAPoll(&p, 1, timeout_ms);
#else
    pollfd p{};
    p.fd = fd;
    p.events = static_cast<short>(for_write ? POLLOUT : POLLIN);
    (void)::poll(&p, 1, timeout_ms);
#endif
}

inline std::string syslog_peer_ip(SyslogSocket fd) {
    sockaddr_in peer{};
    socklen_t len = sizeof(peer);
    if (getpeername(fd, reinterpret_cast<sockaddr*>(&peer), &len) != 0) return "unknown";
    char buf[INET_ADDRSTRLEN];
    if (!inet_ntop(AF_INET, &peer.sin_addr, buf, sizeof(buf))) return "unknown";
    return std::string(buf);
}

inline void SyslogIngestor::log_line(const std::string& line) {
    if (logger_) logger_(line);
}

inline void SyslogIngestor::count(uint64_t SyslogCounters::*field) {
    std::lock_guard<std::mutex> lock(counter_mu_);
    counters_.*field += 1;
}

inline bool SyslogIngestor::take_slot(int& used, int limit) {
    if (limit < 1) limit = 1;
    std::lock_guard<std::mutex> lock(admit_mu_);
    if (used >= limit) return false;
    ++used;
    return true;
}

inline void SyslogIngestor::release_slot(int& used) {
    std::lock_guard<std::mutex> lock(admit_mu_);
    if (used > 0) --used;
}

inline SyslogCounters SyslogIngestor::counters() const {
    std::lock_guard<std::mutex> lock(counter_mu_);
    return counters_;
}

inline int SyslogIngestor::bound_port() const {
    std::lock_guard<std::mutex> lock(listeners_mu_);
    for (const auto& live : live_) {
        if (live.port > 0) return live.port;
    }
    return 0;
}

inline size_t SyslogIngestor::connection_thread_count() const {
    std::lock_guard<std::mutex> lock(conn_mu_);
    return conn_threads_.size();
}

inline void SyslogIngestor::reap_finished_connections() {
    std::vector<std::unique_ptr<ConnThread>> finished;
    {
        std::lock_guard<std::mutex> lock(conn_mu_);
        std::vector<std::unique_ptr<ConnThread>> still;
        still.reserve(conn_threads_.size());
        for (auto& slot : conn_threads_) {
            if (slot && slot->finished.load(std::memory_order_acquire))
                finished.push_back(std::move(slot));
            else if (slot)
                still.push_back(std::move(slot));
        }
        conn_threads_.swap(still);
    }
    for (auto& slot : finished) {
        if (slot && slot->thread.joinable()) slot->thread.join();
    }
}

inline bool SyslogIngestor::add_listener(const ListenerConfig& cfg) {
    std::lock_guard<std::mutex> lock(listeners_mu_);
    if (running_) return false;
    listeners_.push_back(cfg);
    return true;
}

inline bool SyslogIngestor::start() {
#ifndef _WIN32
    // A collector that vanishes mid-write must not kill the process.
    std::signal(SIGPIPE, SIG_IGN);
#endif
    std::lock_guard<std::mutex> lock(listeners_mu_);
    if (running_) return true;
    bool any = false;
    bool refused = false;
    for (const auto& cfg : listeners_) {
        if (cfg.transport != Transport::TcpTls) continue;
        if (!syslog_bind_is_loopback(cfg.bind) && !cfg.allow_remote) {
            log_line("syslog: refusing non-loopback bind " + cfg.bind
                     + " (set syslog_allow_remote=true to allow it)");
            refused = true;
            continue;
        }
        if (!cfg.tls_ctx) {
            log_line("syslog: TLS context missing; listener not started");
            refused = true;
            continue;
        }
        SyslogSocket fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd == kInvalidSyslogSocket) {
            log_line("syslog: socket() failed");
            refused = true;
            continue;
        }
        int yes = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&yes), sizeof(yes));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(static_cast<uint16_t>(cfg.port < 0 ? 0 : cfg.port));
        const std::string host = (cfg.bind == "localhost") ? "127.0.0.1" : cfg.bind;
        if (inet_pton(AF_INET, host.c_str(), &addr.sin_addr) != 1) {
            log_line("syslog: bind address is not IPv4: " + cfg.bind);
            syslog_close_socket(fd);
            refused = true;
            continue;
        }
        if (bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0
            || listen(fd, 16) != 0) {
            log_line("syslog: bind/listen failed on " + host);
            syslog_close_socket(fd);
            refused = true;
            continue;
        }
        sockaddr_in bound{};
        socklen_t blen = sizeof(bound);
        int port = cfg.port;
        if (getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &blen) == 0)
            port = ntohs(bound.sin_port);
        live_.push_back(LiveListener{});
        LiveListener& live = live_.back();
        live.cfg = cfg;
        live.fd = fd;
        live.port = port;
        any = true;
    }
    if (!any) return !refused;
    running_ = true;
    for (auto& live : live_) {
        if (live.fd == kInvalidSyslogSocket) continue;
        LiveListener* raw = &live;
        live.accept_thread = std::thread([this, raw]() { accept_loop(raw); });
    }
    return true;
}

inline void SyslogIngestor::accept_loop(LiveListener* live) {
    while (running_) {
        // Join collectors that already disconnected so reconnects do not
        // accumulate thread stacks until stop().
        reap_finished_connections();
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(live->fd, &rfds);
        timeval tv;
        tv.tv_sec = 0;
        tv.tv_usec = 200000;
#ifdef _WIN32
        int rc = select(0, &rfds, nullptr, nullptr, &tv);
#else
        int rc = select(static_cast<int>(live->fd) + 1, &rfds, nullptr, nullptr, &tv);
#endif
        if (!running_) break;
        if (rc <= 0) continue;
        sockaddr_in peer{};
        socklen_t plen = sizeof(peer);
        SyslogSocket client = accept(live->fd, reinterpret_cast<sockaddr*>(&peer), &plen);
        if (client == kInvalidSyslogSocket) continue;
        if (!take_slot(handshaking_, kMaxHandshakes)) {
            count(&SyslogCounters::refused_connections);
            log_line("syslog: refused connection from " + syslog_peer_ip(client)
                     + " (" + std::to_string(kMaxHandshakes)
                     + " unfinished handshakes)");
            syslog_close_socket(client);
            continue;
        }
        if (!running_) {
            syslog_close_socket(client);
            release_slot(handshaking_);
            break;
        }
        ListenerConfig cfg = live->cfg;
        auto task = [this, client, cfg]() {
            serve_connection(client, cfg);
        };
        // Own threads, capped by max_connections plus kMaxHandshakes. The
        // agent pool is not used, so a handshake cannot take an agent worker.
        // The slot is marked finished when the task returns; the accept loop
        // joins it.
        if (runner_) {
            runner_(std::move(task));
        } else {
            auto slot = std::make_unique<ConnThread>();
            ConnThread* raw = slot.get();
            slot->thread = std::thread([task = std::move(task), raw]() {
                task();
                raw->finished.store(true, std::memory_order_release);
            });
            std::lock_guard<std::mutex> lock(conn_mu_);
            conn_threads_.push_back(std::move(slot));
        }
    }
}

inline void SyslogIngestor::serve_connection(SyslogSocket fd, const ListenerConfig& cfg) {
    const std::string peer = syslog_peer_ip(fd);
    int32_t device_id = cfg.device_id;
    SSL* ssl = accept_collector(fd, cfg, peer, device_id);
    // Only a peer with an accepted certificate may use up max_connections.
    const bool admitted = ssl && take_slot(active_, cfg.max_connections);
    if (admitted) {
        release_slot(handshaking_);
        count(&SyslogCounters::accepted);
        read_messages(ssl, cfg, peer, device_id);
    } else if (ssl) {
        count(&SyslogCounters::refused_connections);
        log_line("syslog: refused collector from " + peer + " (device "
                 + std::to_string(device_id) + "): connection limit");
    }
    if (ssl) {
        SSL_shutdown(ssl);
        SSL_free(ssl);
    }
    syslog_close_socket(fd);
    // Last, because stop() waits for the slots and the object may be gone after
    // it. A refused connection keeps its handshake slot until here.
    release_slot(admitted ? active_ : handshaking_);
}

inline SSL* SyslogIngestor::accept_collector(SyslogSocket fd, const ListenerConfig& cfg,
                                             const std::string& peer, int32_t& device_id) {
    auto reject = [&]() {
        count(&SyslogCounters::rejected_handshake);
        log_line("syslog: rejected handshake from " + peer);
    };
    SSL* ssl = cfg.tls_ctx ? SSL_new(cfg.tls_ctx) : nullptr;
    if (!ssl) {
        reject();
        return nullptr;
    }
    SSL_set_fd(ssl, static_cast<int>(fd));
    SSL_set_verify(ssl, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
    // Non-blocking, so the deadline covers the whole handshake. A receive
    // timeout on a blocking socket starts again with every byte, and a client
    // that sends one byte at a time would never run into it.
    const auto deadline = std::chrono::steady_clock::now()
        + std::chrono::seconds(cfg.handshake_timeout_s > 0 ? cfg.handshake_timeout_s : 10);
    int acc = -1;
    if (syslog_set_nonblocking(fd, true)) {
        while (running_) {
            const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
                deadline - std::chrono::steady_clock::now()).count();
            if (left <= 0) break;
            acc = SSL_accept(ssl);
            if (acc == 1) break;
            const int err = SSL_get_error(ssl, acc);
            if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) break;
            // At most 200 ms at a time, so stop() does not wait for a peer.
            syslog_wait_ready(fd, err == SSL_ERROR_WANT_WRITE,
                              left < 200 ? static_cast<int>(left) : 200);
        }
    }
    X509* peer_cert = (acc == 1) ? seahorse_get_peer_cert(ssl) : nullptr;
    const bool peer_ok = acc == 1 && peer_cert != nullptr
        && SSL_get_verify_result(ssl) == X509_V_OK
        && syslog_set_nonblocking(fd, false);
    if (peer_cert) X509_free(peer_cert);
    if (!peer_ok) {
        reject();
        SSL_free(ssl);
        return nullptr;
    }
    // Slice the read so stop() returns without waiting out the idle timeout.
    syslog_set_timeouts(fd, 1);

    CertNames names = cert_names_from_ssl(ssl);
    CertIdentity ident = derive_device_identity(names);
    switch (ident.status) {
        case CertIdentityStatus::Bound:
            device_id = ident.device_id;
            break;
        case CertIdentityStatus::Absent:
            device_id = cfg.device_id;
            break;
        case CertIdentityStatus::Ambiguous:
        case CertIdentityStatus::Invalid:
            count(&SyslogCounters::rejected_handshake);
            log_line("syslog: rejected certificate status="
                     + std::string(cert_identity_status_str(ident.status))
                     + " from " + peer);
            SSL_free(ssl);
            return nullptr;
    }
    return ssl;
}

inline void SyslogIngestor::read_messages(SSL* ssl, const ListenerConfig& cfg,
                                          const std::string& peer, int32_t device_id) {
    const int idle_s = cfg.idle_timeout_s > 0 ? cfg.idle_timeout_s : 120;
    auto idle_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(idle_s);
    const size_t max_msg = cfg.max_message_bytes > 0
        ? static_cast<size_t>(cfg.max_message_bytes)
        : detail_syslog::kMaxMessage;
    const size_t buf_cap = max_msg + 16;
    std::string buf;
    buf.reserve(buf_cap);
    int in_window = 0;
    auto window_start = std::chrono::steady_clock::now();
    const int eps = cfg.max_events_per_sec > 0 ? cfg.max_events_per_sec : 500;
    bool drop = false;
    while (running_ && !drop) {
        if (std::chrono::steady_clock::now() >= idle_deadline) {
            uint64_t idle_closes = 0;
            {
                std::lock_guard<std::mutex> lock(counter_mu_);
                idle_closes = ++counters_.idle_closed;
            }
            log_line("syslog: closed idle connection from " + peer + " (device "
                     + std::to_string(device_id) + "): no complete message for "
                     + std::to_string(idle_s) + " s; "
                     + std::to_string(idle_closes) + " idle close(s) since start");
            break;
        }
        FrameTake frame = take_syslog_frame(buf, max_msg);
        if (frame.kind == FrameKind::NeedMore) {
            if (buf.size() >= buf_cap) {
                count(&SyslogCounters::frame_too_large);
                log_line("syslog: frame too large from " + peer);
                drop = true;
                break;
            }
            // Read no more than there is room for. What follows the message that
            // is being received stays in the TLS layer until this one is taken.
            char tmp[4096];
            const size_t room = buf_cap - buf.size();
            const int n = SSL_read(ssl, tmp, static_cast<int>(room < sizeof(tmp) ? room : sizeof(tmp)));
            if (n <= 0) {
                if (!running_) break;
                const int err = SSL_get_error(ssl, n);
                if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) continue;
#ifdef _WIN32
                if (err == SSL_ERROR_SYSCALL && WSAGetLastError() == WSAETIMEDOUT) continue;
#else
                if (err == SSL_ERROR_SYSCALL && (errno == EAGAIN || errno == EWOULDBLOCK)) continue;
#endif
                break;
            }
            buf.append(tmp, static_cast<size_t>(n));
            continue;
        }
        if (frame.kind == FrameKind::Bad) {
            count(&SyslogCounters::frames_malformed);
            log_line("syslog: malformed frame from " + peer);
            drop = true;
            break;
        }
        if (frame.kind == FrameKind::TooLarge) {
            count(&SyslogCounters::frame_too_large);
            log_line("syslog: frame too large from " + peer);
            drop = true;
            break;
        }
        if (frame.consumed > buf.size()) break;
        buf.erase(0, frame.consumed);
        // Only a complete message counts as activity: a peer that trickles
        // bytes without ever finishing one is still closed.
        idle_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(idle_s);
        if (frame.message.empty() || frame.message[0] != '<') {
            count(&SyslogCounters::parse_failures);
            continue;
        }
        const auto now = std::chrono::steady_clock::now();
        if (now - window_start >= std::chrono::seconds(1)) {
            window_start = now;
            in_window = 0;
        }
        if (in_window >= eps) {
            count(&SyslogCounters::rate_limited);
            continue;
        }
        ++in_window;
        SyslogEvent ev = parse(frame.message);
        ev.device_id = device_id;
        ev.peer_ip = peer;
        if (sink_) sink_(ev);
        // The time the sink took, for example on a slow database, is not the
        // peer's: messages that arrived meanwhile must still be read.
        idle_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(idle_s);
    }
}

inline void SyslogIngestor::stop() {
    running_ = false;
    std::vector<std::thread> accept_threads;
    {
        std::lock_guard<std::mutex> lock(listeners_mu_);
        for (auto& live : live_) {
            if (live.accept_thread.joinable())
                accept_threads.push_back(std::move(live.accept_thread));
        }
    }
    for (auto& t : accept_threads) t.join();
    {
        std::lock_guard<std::mutex> lock(listeners_mu_);
        for (auto& live : live_) {
            if (live.fd != kInvalidSyslogSocket) {
                syslog_close_socket(live.fd);
                live.fd = kInvalidSyslogSocket;
            }
        }
        live_.clear();
    }
    std::vector<std::unique_ptr<ConnThread>> conns;
    {
        std::lock_guard<std::mutex> lock(conn_mu_);
        conns.swap(conn_threads_);
    }
    for (auto& slot : conns) {
        if (slot && slot->thread.joinable()) slot->thread.join();
    }
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (std::chrono::steady_clock::now() < deadline) {
        int active = 0;
        {
            std::lock_guard<std::mutex> lock(admit_mu_);
            active = active_ + handshaking_;
        }
        if (active == 0) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
}

inline bool start_syslog_listener(SyslogIngestor& in, bool enabled) {
    if (!enabled) return false;
    return in.start();
}

inline void SyslogForwarder::configure(const UpstreamConfig& cfg) { cfg_ = cfg; }

inline void SyslogForwarder::send(const SyslogEvent&) {}
inline void SyslogForwarder::start() {}
inline void SyslogForwarder::stop() {}

inline std::string SyslogForwarder::to_cef(const SyslogEvent& e,
                                           const UpstreamConfig& cfg) {
    std::string event_id = e.msgid.empty() ? "0" : e.msgid;
    std::string name = !e.msgid.empty() ? e.msgid
                     : (!e.appname.empty() ? e.appname : "syslog");
    std::ostringstream oss;
    oss << "CEF:0|"
        << detail_syslog::escape_cef(cfg.vendor_tag) << "|"
        << detail_syslog::escape_cef(cfg.product_tag) << "|"
        << detail_syslog::escape_cef(cfg.product_version) << "|"
        << detail_syslog::escape_cef(event_id) << "|"
        << detail_syslog::escape_cef(name) << "|"
        << detail_syslog::cef_severity(e.severity) << "|";
    bool first = true;
    auto ext = [&](const char* k, const std::string& v) {
        if (v.empty()) return;
        if (!first) oss << " ";
        first = false;
        oss << k << "=" << detail_syslog::escape_cef(v);
    };
    ext("msg", e.message);
    ext("dhost", e.hostname);
    ext("dproc", e.appname);
    ext("rt", e.timestamp);
    if (!first) oss << " ";
    oss << "syslogFacility=" << e.facility
        << " syslogSeverity=" << e.severity;
    return oss.str();
}

inline std::string SyslogForwarder::to_leef(const SyslogEvent& e,
                                            const UpstreamConfig& cfg) {
    const char delim = '\t';
    std::string event_id = e.msgid.empty() ? "0" : e.msgid;
    std::ostringstream oss;
    oss << "LEEF:2.0|"
        << cfg.vendor_tag << "|"
        << cfg.product_tag << "|"
        << cfg.product_version << "|"
        << event_id << "|";
    bool first = true;
    auto ext = [&](const char* k, const std::string& v) {
        if (v.empty()) return;
        if (!first) oss << delim;
        first = false;
        oss << k << "=" << detail_syslog::escape_leef(v, delim);
    };
    ext("msg", e.message);
    ext("dhost", e.hostname);
    ext("dproc", e.appname);
    ext("devTime", e.timestamp);
    if (!first) oss << delim;
    oss << "syslogFacility=" << e.facility
        << delim << "syslogSeverity=" << e.severity;
    return oss.str();
}

} // namespace seahorse::syslog
