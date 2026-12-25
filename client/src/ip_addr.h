#ifndef SEAHORSE_IP_ADDR_H
#define SEAHORSE_IP_ADDR_H

#ifndef NOMINMAX
#define NOMINMAX
#endif

// =============================================================================
// SecureSeaHorse SIEM -- IP literals and ranges for block decisions
// =============================================================================
// Kept identical in server/src and client/src; test_blocklist_enforcer checks.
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
#include <initializer_list>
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
    bool overlaps(const IpRange& o) const {
        return prefix <= o.prefix ? contains(o.base) : o.contains(base);
    }
    bool is_v4() const { return prefix >= 96 && base.is_v4(); }
    bool single() const { return prefix == 128; }

    // Host bits cleared, so equal ranges compare and print the same.
    IpRange canonical() const {
        IpRange r = *this;
        for (int bit = prefix; bit < 128; ++bit)
            r.base.bytes[static_cast<size_t>(bit / 8)] &= static_cast<uint8_t>(~(0x80 >> (bit % 8)));
        return r;
    }
    // "10.0.0.0/8", or just the address for a single host.
    std::string str() const {
        if (single()) return base.str();
        return base.str() + "/" + std::to_string(is_v4() ? prefix - 96 : prefix);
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

// Comma-separated, trimmed, empties dropped.
inline std::vector<std::string> ir_split(const std::string& s) {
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

inline std::vector<IpRange> ir_ranges(std::initializer_list<const char*> texts) {
    std::vector<IpRange> v;
    for (const char* s : texts) {
        IpRange r;
        if (parse_ip_range(s, r)) v.push_back(r);
    }
    return v;
}

// Never a valid block target, whatever any list says.
inline const std::vector<IpRange>& reserved_ranges() {
    static const std::vector<IpRange> ranges = ir_ranges(
        {"0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
         "::/128", "::1/128", "fe80::/10", "ff00::/8"});
    return ranges;
}

// Internal networks. One internal host may be blocked, a range of them may not.
inline const std::vector<IpRange>& private_ranges() {
    static const std::vector<IpRange> ranges = ir_ranges(
        {"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7"});
    return ranges;
}

inline bool overlaps_any(const IpRange& r, const std::vector<IpRange>& list) {
    return std::any_of(list.begin(), list.end(), [&](const IpRange& o) { return o.overlaps(r); });
}

// Why a range must never be blocked, or "" if nothing speaks against it.
inline std::string range_refusal(const IpRange& r) {
    if (overlaps_any(r, reserved_ranges())) return "protected system range";
    if (r.single()) return "";
    if (r.prefix < (r.is_v4() ? 96 + 10 : 19)) return "range is too wide";
    if (overlaps_any(r, private_ranges())) return "range covers internal addresses";
    return "";
}

} // namespace seahorse

#endif
