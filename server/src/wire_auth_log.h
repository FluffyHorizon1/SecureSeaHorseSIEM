#ifndef WIRE_AUTH_LOG_H
#define WIRE_AUTH_LOG_H

// =============================================================================
// SecureSeaHorse SIEM -- operator context on wire-auth failure lines
// =============================================================================
// Pure formatting and a per-address log limit. No OpenSSL and no sockets, so
// the rules can be tested without a handshake.
//
//   * The suffix is
//     peer=<ip>:<port> cert=<sha256|none> cn=<escaped|none> device_id=<id|unknown>
//   * Before the handshake the peer is the only socket fact. cert, cn, and
//     device_id are reported as none / unknown and any values stored on the
//     context are ignored.
//   * After the handshake, cert is a SHA-256 fingerprint in the same
//     colon-separated uppercase hex form as verify_cert_pin. cn is the
//     subject CN, escaped and capped. device_id stays unknown until the
//     caller records one from an authenticated message this connection
//     already accepted.
//   * The CN is appended as data. It is never passed to printf as a format.
//   * The limiter keys on the peer address (no port, no CN). The first
//     failure is logged immediately. Later failures from that address are
//     held for 60s, and the next logged line carries the suppressed count.
// =============================================================================

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <mutex>
#include <string>
#include <unordered_map>

// Input bytes kept from a subject CN before escaping.
constexpr size_t kWireAuthCnMaxBytes = 256;

// Minimum gap between logged wire-auth failures for one peer address.
constexpr int64_t kWireAuthFailLogIntervalMs = 60000;

enum class WireAuthLogPhase : uint8_t {
    PreHandshake,
    PostHandshake
};

struct WireAuthLogContext {
    WireAuthLogPhase phase = WireAuthLogPhase::PreHandshake;
    std::string peer = "unknown";          // "ip:port", "[ipv6]:port", or "unknown"
    std::string peer_address = "unknown";  // address only; rate-limit key
    std::string cert_sha256;               // pin-form fingerprint, or empty
    std::string cn;                        // raw subject CN, or empty
    bool has_device_id = false;
    int32_t device_id = 0;

    // Record a device id taken from an authenticated message this connection
    // accepted. Later failure lines reuse it. A packet that failed the MAC,
    // or a v1 body that was rejected, must not call this.
    void remember_device(int32_t id) {
        has_device_id = true;
        device_id = id;
    }
};

struct WireAuthLogDecision {
    bool emit = false;
    uint64_t suppressed = 0;
};

// CR/LF/TAB become \r \n \t. Other bytes below 0x20, and DEL, become \xNN.
// A backslash is doubled. At most max_bytes of input are read. The result
// contains none of those raw control bytes.
inline std::string escape_wire_log_field(const std::string& in,
                                         size_t max_bytes = kWireAuthCnMaxBytes) {
    const size_t n = in.size() < max_bytes ? in.size() : max_bytes;
    std::string out;
    out.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        const unsigned char c = static_cast<unsigned char>(in[i]);
        if (c == '\\') {
            out += "\\\\";
        } else if (c == '\r') {
            out += "\\r";
        } else if (c == '\n') {
            out += "\\n";
        } else if (c == '\t') {
            out += "\\t";
        } else if (c < 0x20 || c == 0x7F) {
            char buf[5];
            std::snprintf(buf, sizeof(buf), "\\x%02X", static_cast<unsigned>(c));
            out += buf;
        } else {
            out.push_back(static_cast<char>(c));
        }
    }
    return out;
}

// Colon-separated uppercase hex, matching verify_cert_pin ("AA:BB:CC").
// Empty when there is no digest.
inline std::string format_sha256_fingerprint(const unsigned char* md, size_t md_len) {
    if (!md || md_len == 0) return {};
    std::string hex;
    hex.reserve(md_len * 3);
    for (size_t i = 0; i < md_len; ++i) {
        char buf[4];
        std::snprintf(buf, sizeof(buf), "%02X", static_cast<unsigned>(md[i]));
        if (i > 0) hex += ':';
        hex += buf;
    }
    return hex;
}

// "ip:port", or "[ipv6]:port" when ipv6 is set. Failed lookup is "unknown"
// and does not include a port. An empty address is also "unknown".
inline std::string format_peer_endpoint(bool lookup_ok, bool ipv6,
                                        const std::string& address, uint16_t port) {
    if (!lookup_ok || address.empty()) return "unknown";
    if (ipv6) return "[" + address + "]:" + std::to_string(port);
    return address + ":" + std::to_string(port);
}

inline WireAuthLogContext wire_auth_log_pre_handshake(const std::string& endpoint,
                                                     const std::string& address) {
    WireAuthLogContext ctx;
    ctx.phase = WireAuthLogPhase::PreHandshake;
    ctx.peer = endpoint.empty() ? std::string("unknown") : endpoint;
    ctx.peer_address = address.empty() ? std::string("unknown") : address;
    return ctx;
}

inline WireAuthLogContext wire_auth_log_post_handshake(const std::string& endpoint,
                                                      const std::string& address,
                                                      const std::string& cert_sha256,
                                                      const std::string& cn) {
    WireAuthLogContext ctx;
    ctx.phase = WireAuthLogPhase::PostHandshake;
    ctx.peer = endpoint.empty() ? std::string("unknown") : endpoint;
    ctx.peer_address = address.empty() ? std::string("unknown") : address;
    ctx.cert_sha256 = cert_sha256;
    ctx.cn = cn;
    return ctx;
}

inline bool wire_auth_peer_token_ok(const std::string& s) {
    if (s == "unknown") return true;
    if (s.empty() || s.size() > 128) return false;
    for (char ch : s) {
        const unsigned char c = static_cast<unsigned char>(ch);
        const bool ok = (c >= '0' && c <= '9') ||
                        (c >= 'a' && c <= 'f') ||
                        (c >= 'A' && c <= 'F') ||
                        c == '.' || c == ':' || c == '[' || c == ']';
        if (!ok) return false;
    }
    return true;
}

inline bool wire_auth_fingerprint_ok(const std::string& s) {
    if (s.empty() || s.size() > 128) return false;
    for (char ch : s) {
        const unsigned char c = static_cast<unsigned char>(ch);
        const bool ok = (c >= '0' && c <= '9') ||
                        (c >= 'a' && c <= 'f') ||
                        (c >= 'A' && c <= 'F') ||
                        c == ':';
        if (!ok) return false;
    }
    return true;
}

// Leading space, so the suffix can be appended to a sentence.
// Pre-handshake always claims cert=none cn=none device_id=unknown.
inline std::string wire_auth_failure_suffix(const WireAuthLogContext& ctx) {
    const std::string peer = wire_auth_peer_token_ok(ctx.peer) ? ctx.peer
                                                               : std::string("unknown");
    std::string suffix = " peer=" + peer;

    switch (ctx.phase) {
    case WireAuthLogPhase::PreHandshake:
        suffix += " cert=none cn=none device_id=unknown";
        return suffix;
    case WireAuthLogPhase::PostHandshake:
        suffix += " cert=";
        suffix += wire_auth_fingerprint_ok(ctx.cert_sha256) ? ctx.cert_sha256
                                                            : std::string("none");
        suffix += " cn=";
        if (ctx.cn.empty()) {
            suffix += "none";
        } else {
            suffix += escape_wire_log_field(ctx.cn, kWireAuthCnMaxBytes);
        }
        suffix += " device_id=";
        if (!ctx.has_device_id) {
            suffix += "unknown";
        } else {
            suffix += std::to_string(ctx.device_id);
        }
        return suffix;
    }

    suffix += " cert=none cn=none device_id=unknown";
    return suffix;
}

// message is copied as data, not used as a printf format.
// A suppressed count is appended only when this line stands in for earlier
// failures that were not written.
inline std::string wire_auth_failure_line(const char* message,
                                          const WireAuthLogContext& ctx,
                                          const WireAuthLogDecision& decision) {
    std::string line = message ? std::string(message) : std::string();
    line += wire_auth_failure_suffix(ctx);
    if (decision.suppressed > 0) {
        line += " suppressed=";
        line += std::to_string(decision.suppressed);
    }
    return line;
}

// One logged line per peer address per interval. The key is the address the
// caller passes (the server passes the getpeername address, without the port
// and without the CN). max_peers bounds memory; a newly seen address that
// displaces an old one is logged as a first failure.
class WireAuthFailureLogLimit {
public:
    explicit WireAuthFailureLogLimit(size_t max_peers = 16384)
        : max_peers_(max_peers) {}

    WireAuthLogDecision observe(const std::string& peer_address, int64_t now_ms) {
        std::lock_guard<std::mutex> lock(mu_);
        const std::string key = peer_address.empty() ? std::string("unknown")
                                                      : peer_address;
        auto it = entries_.find(key);
        if (it == entries_.end()) {
            if (max_peers_ > 0 && entries_.size() >= max_peers_)
                evict_oldest_locked();
            Entry created;
            created.last_emit_ms = now_ms;
            entries_.emplace(key, created);
            return WireAuthLogDecision{true, 0};
        }

        Entry& entry = it->second;
        const bool due = now_ms >= entry.last_emit_ms &&
                         (now_ms - entry.last_emit_ms) >= kWireAuthFailLogIntervalMs;
        if (!due) {
            if (entry.suppressed < UINT64_MAX) ++entry.suppressed;
            return WireAuthLogDecision{false, entry.suppressed};
        }

        const uint64_t held = entry.suppressed;
        entry.suppressed = 0;
        entry.last_emit_ms = now_ms;
        return WireAuthLogDecision{true, held};
    }

    size_t tracked_peers() const {
        std::lock_guard<std::mutex> lock(mu_);
        return entries_.size();
    }

private:
    struct Entry {
        int64_t last_emit_ms = 0;
        uint64_t suppressed = 0;
    };

    void evict_oldest_locked() {
        if (entries_.empty()) return;
        auto oldest = entries_.begin();
        for (auto it = entries_.begin(); it != entries_.end(); ++it) {
            if (it->second.last_emit_ms < oldest->second.last_emit_ms)
                oldest = it;
        }
        entries_.erase(oldest);
    }

    size_t max_peers_;
    mutable std::mutex mu_;
    std::unordered_map<std::string, Entry> entries_;
};

#endif
