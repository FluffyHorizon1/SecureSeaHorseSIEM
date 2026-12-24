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

// Never a valid block target, whatever any list says.
inline const std::vector<IpRange>& reserved_ranges() {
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

} // namespace seahorse

#endif
