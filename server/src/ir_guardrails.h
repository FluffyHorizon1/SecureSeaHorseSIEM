#ifndef IR_GUARDRAILS_H
#define IR_GUARDRAILS_H

#ifndef NOMINMAX
#define NOMINMAX
#endif

// =============================================================================
// SecureSeaHorse SIEM -- Phase 36: Incident response guardrails
// =============================================================================
// Decides whether an automatic response action may take effect. It never acts.
//   - Allowlist: listed addresses and devices are never blocked or quarantined
//   - Built-in protected ranges (loopback, link-local, multicast, ...)
//   - A device is never blocked on the strength of its own report
//   - Blast-radius cap: at most N new actions per window
//   - Every block expires; the longest lifetime is capped
//   - Dry run: evaluate and audit, change nothing (the default)
//
// Fail-safe rule: anything that cannot be parsed or is missing leads to "do not
// act", never to "act anyway".
//
// Not thread-safe. IncidentResponseEngine calls it with its own mutex held.
// =============================================================================

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#endif

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <deque>
#include <set>
#include <string>
#include <vector>

namespace seahorse {

// IPv4 is held as ::ffff:a.b.c.d so one comparison covers both families, and
// an IPv4-mapped IPv6 spelling cannot slip past an IPv4 allowlist entry.
struct IpAddr {
    std::array<uint8_t, 16> bytes{};

    bool is_v4() const {
        for (size_t i = 0; i < 10; ++i) if (bytes[i] != 0) return false;
        return bytes[10] == 0xff && bytes[11] == 0xff;
    }
    bool operator==(const IpAddr& o) const { return bytes == o.bytes; }

    std::string str() const {
        char buf[INET6_ADDRSTRLEN] = {0};
        const char* p = is_v4()
            ? inet_ntop(AF_INET, bytes.data() + 12, buf, sizeof(buf))
            : inet_ntop(AF_INET6, bytes.data(), buf, sizeof(buf));
        return p ? std::string(p) : std::string();
    }
};

inline std::string ir_trim(const std::string& s) {
    const char* ws = " \t\r\n";
    const size_t a = s.find_first_not_of(ws);
    if (a == std::string::npos) return "";
    return s.substr(a, s.find_last_not_of(ws) - a + 1);
}

// Literal addresses only. Hostnames, ports, zone ids and ranges are rejected.
inline bool parse_ip(const std::string& text, IpAddr& out) {
    if (text.empty() || text.size() >= INET6_ADDRSTRLEN) return false;
    if (text.find('\0') != std::string::npos) return false;
    IpAddr a;
    if (text.find(':') == std::string::npos) {
        a.bytes[10] = a.bytes[11] = 0xff;
        if (inet_pton(AF_INET, text.c_str(), a.bytes.data() + 12) != 1) return false;
    } else {
        if (inet_pton(AF_INET6, text.c_str(), a.bytes.data()) != 1) return false;
    }
    out = a;
    return true;
}

struct IpRange {
    IpAddr base;
    int    prefix = 128;  // over the 128-bit form

    bool contains(const IpAddr& a) const {
        const size_t full = static_cast<size_t>(prefix / 8);
        const int    rest = prefix % 8;
        if (std::memcmp(base.bytes.data(), a.bytes.data(), full) != 0) return false;
        if (rest == 0) return true;
        const uint8_t mask = static_cast<uint8_t>(0xff << (8 - rest));
        return (base.bytes[full] & mask) == (a.bytes[full] & mask);
    }
};

// "10.0.0.1", "10.0.0.0/8", "fe80::/10"
inline bool parse_ip_range(const std::string& text, IpRange& out) {
    const size_t slash = text.find('/');
    IpRange r;
    if (!parse_ip(text.substr(0, slash), r.base)) return false;
    if (slash != std::string::npos) {
        const std::string p = text.substr(slash + 1);
        if (p.empty() || p.size() > 3 ||
            p.find_first_not_of("0123456789") != std::string::npos) return false;
        const int bits = std::stoi(p);
        const bool v4_text = text.find(':') == std::string::npos;
        if (bits > (v4_text ? 32 : 128)) return false;
        r.prefix = v4_text ? bits + 96 : bits;
    }
    out = r;
    return true;
}

struct IrGuardrailConfig {
    bool        dry_run          = true;
    std::string allowlist;                 // comma-separated IPs and CIDRs
    std::string protected_devices;         // comma-separated device ids
    int         max_actions      = 20;     // new blocks + quarantines per window
    int         window_s         = 600;
    int         max_block_s      = 86400;
    std::string kill_switch_file;          // empty = in-memory only
};

struct IrDecision {
    bool        allowed = false;
    std::string target;           // canonical address
    std::string reason;           // set when refused
};

class IrGuardrails {
public:
    explicit IrGuardrails(const IrGuardrailConfig& cfg = {}) : cfg_(cfg) {
        cfg_.max_actions = std::max(0, cfg_.max_actions);
        cfg_.window_s    = std::max(1, cfg_.window_s);
        cfg_.max_block_s = std::max(1, cfg_.max_block_s);

        for (const std::string& e : split(cfg_.allowlist)) {
            IpRange r;
            if (parse_ip_range(e, r)) allow_.push_back(r);
            else problems_.push_back("ir_allowlist entry is not an IP or CIDR: " + e);
        }
        for (const std::string& e : split(cfg_.protected_devices)) {
            if (e.size() <= 9 && e.find_first_not_of("0123456789") == std::string::npos)
                devices_.insert(static_cast<int32_t>(std::stol(e)));
            else
                problems_.push_back("ir_protected_devices entry is not a device id: " + e);
        }
        if (!cfg_.dry_run && allow_.empty())
            problems_.push_back("ir_allowlist is empty; list the gateway, DNS, this server "
                                "and management addresses before turning ir_dry_run off");
    }

    // A config problem means an address the operator meant to protect may not
    // be protected, so nothing takes effect until it is fixed.
    bool dry_run() const { return cfg_.dry_run || !problems_.empty(); }
    const std::vector<std::string>& problems() const { return problems_; }
    void add_problem(const std::string& p) { problems_.push_back(p); }
    const IrGuardrailConfig& config() const { return cfg_; }
    size_t allowlist_size() const { return allow_.size(); }

    IrDecision check_block(const std::string& target, const std::string& reporter_ip) const {
        IrDecision d;
        const std::string t = ir_trim(target);
        if (t.empty()) { d.reason = "no remote address in the incident"; return d; }
        IpAddr a;
        if (!parse_ip(t, a)) { d.reason = "target is not a single IP address"; return d; }
        d.target = a.str();

        IpAddr self;
        if (parse_ip(ir_trim(reporter_ip), self) && self == a) {
            d.reason = "target is the reporting device's own address"; return d;
        }
        for (const IpRange& r : reserved_ranges()) {
            if (r.contains(a)) { d.reason = "target is in a protected system range"; return d; }
        }
        for (const IpRange& r : allow_) {
            if (r.contains(a)) { d.reason = "target is on ir_allowlist"; return d; }
        }
        d.allowed = true;
        return d;
    }

    IrDecision check_quarantine(int32_t device_id) const {
        IrDecision d;
        d.target = std::to_string(device_id);
        if (device_id <= 0) { d.reason = "no device in the incident"; return d; }
        if (devices_.count(device_id)) { d.reason = "device is in ir_protected_devices"; return d; }
        d.allowed = true;
        return d;
    }

    // Reserve one slot in the sliding window. False = cap reached.
    bool take_slot(int64_t now_ms) {
        prune(now_ms);
        if (recent_.size() >= static_cast<size_t>(cfg_.max_actions)) return false;
        recent_.push_back(now_ms);
        return true;
    }

    size_t slots_used(int64_t now_ms) { prune(now_ms); return recent_.size(); }

    int64_t block_lifetime_ms(int requested_s) const {
        const int s = (requested_s <= 0 || requested_s > cfg_.max_block_s)
                    ? cfg_.max_block_s : requested_s;
        return s * 1000LL;
    }

private:
    IrGuardrailConfig        cfg_;
    std::vector<IpRange>     allow_;
    std::set<int32_t>        devices_;
    std::vector<std::string> problems_;
    std::deque<int64_t>      recent_;

    void prune(int64_t now_ms) {
        // If the wall clock was set back, count old entries from now instead
        // of leaving them in the future, where they would never expire.
        for (int64_t& t : recent_) t = std::min(t, now_ms);
        while (!recent_.empty() && now_ms - recent_.front() >= cfg_.window_s * 1000LL)
            recent_.pop_front();
    }

    static std::vector<std::string> split(const std::string& s) {
        std::vector<std::string> out;
        size_t pos = 0;
        while (pos <= s.size()) {
            const size_t c = std::min(s.find(',', pos), s.size());
            const std::string e = ir_trim(s.substr(pos, c - pos));
            if (!e.empty()) out.push_back(e);
            pos = c + 1;
        }
        return out;
    }

    static const std::vector<IpRange>& reserved_ranges() {
        static const std::vector<IpRange> ranges = [] {
            std::vector<IpRange> v;
            for (const char* s : {"0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16",
                                  "224.0.0.0/4", "240.0.0.0/4",
                                  "::/128", "::1/128", "fe80::/10", "ff00::/8"}) {
                IpRange r;
                if (parse_ip_range(s, r)) v.push_back(r);
            }
            return v;
        }();
        return ranges;
    }
};

} // namespace seahorse

#endif
