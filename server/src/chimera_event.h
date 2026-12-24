#pragma once

// =============================================================================
// chimera_event.h -- strict chimera.event/1 check, strip, CorrEvent map
// =============================================================================
// Unknown object members fail, except two field-rev-1 allowances:
//   * session.end data.events_dropped_oversized (integer 1..2^32-1; absent = 0;
//     an explicit 0, float, string, or out-of-range value fails)
//   * kind sensor.health, whose data must contain at least one of the five
//     rev-1 counters. Extra data members are ignored (not stored).
// src/dst for sensor.health must be 0.0.0.0:0 and decoy/profile must be "sensor".
// Strip runs only after signature verification (see chimera_ingest.h).
// A single mapped event is low or medium. Repeat rules, tenant on CorrEvent,
// response playbooks, and mTLS device binding are TODO(v5.2 item 3).
// =============================================================================

#include "chimera_crypto.h"
#include "correlation_engine.h"

#include <climits>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace seahorse::chimera {

inline constexpr int64_t kClockSkewMs = 300000; // mapping names an allowance, not a number
inline constexpr size_t kDetailMax = 1024;
inline constexpr size_t kUserMax = 128;
inline constexpr size_t kMethodMax = 128;
inline constexpr size_t kTargetPathMax = 256;
inline constexpr uint64_t kU32Max = 4294967295ULL;

struct EventView {
    std::string event_id;
    std::string session_id;
    std::string tenant;
    std::string sensor_id;
    std::string environment; // "lab" or "production"
    std::string decoy;
    std::string profile;
    std::string kind;
    int64_t ts_ms = 0;
    uint32_t seq = 0;
    std::string src_ip;
    std::string dst_ip;
    int src_port = 0;
    int dst_port = 0;
    bool has_sig = false;

    std::string transport;
    std::string reason;
    std::string method;
    std::string username;
    std::string target; // redacted full target; detail uses the path only
    std::string password_mode;
    std::string password_key_id;
    std::string password_hmac;
    uint64_t password_length = 0;
    bool has_password = false;
    int64_t duration_ms = 0;
    int64_t bytes_in = 0;
    int64_t auth_attempts = 0;
    uint64_t suppressed = 0;
    uint64_t events_dropped = 0;
    bool has_suppressed = false;
    bool has_events_dropped = false;
    uint64_t events_dropped_oversized = 0;
    bool has_edo = false;
    int http_status = 0;
    bool has_http = false;

    uint64_t hq = 0, hd = 0, he = 0, ho = 0, hb = 0;
    bool has_hq = false, has_hd = false, has_he = false, has_ho = false, has_hb = false;
    std::vector<std::string> health_unknown;

    std::string command_context;
    uint64_t command_n = 0;
    bool command_truncated = false;
    bool urls_truncated = false;

    std::string ssh_stage;
    std::string hassh;
    bool client_version_truncated = false;
    bool hassh_algorithms_truncated = false;
    bool server_host_key_algorithms_truncated = false;

    bool has_kexinit = false;
    uint64_t kexinit_bytes = 0;
    bool has_publickey_offers = false;
    uint64_t publickey_offers = 0;
    std::string publickey_sha256_joined;
    bool publickey_sha256_truncated = false;

    uint32_t interval_secs = 0;
};

struct ValidateResult {
    bool ok = false;
    std::string error;
    EventView view;
};

struct MappedEvent {
    CorrEvent event;
    bool health_only = false;
    bool mapped = true;
};

namespace event_detail {

inline bool ipv4_ok(const std::string& s) {
    size_t i = 0;
    for (int part = 0; part < 4; ++part) {
        if (i >= s.size() || s[i] < '0' || s[i] > '9') return false;
        if (s[i] == '0' && i + 1 < s.size() && s[i + 1] >= '0' && s[i + 1] <= '9')
            return false;
        int val = 0;
        int digits = 0;
        while (i < s.size() && s[i] >= '0' && s[i] <= '9') {
            val = val * 10 + (s[i] - '0');
            ++digits;
            if (val > 255 || digits > 3) return false;
            ++i;
        }
        if (digits == 0) return false;
        if (part < 3) {
            if (i >= s.size() || s[i] != '.') return false;
            ++i;
        }
    }
    return i == s.size();
}

inline int hex_nib(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

inline bool ipv6_ok(const std::string& s) {
    if (s.empty() || s.size() > 64) return false;
    int n = 0;
    int compress = -1;
    size_t i = 0;
    if (s[0] == ':' && (s.size() < 2 || s[1] != ':')) return false;
    while (i < s.size()) {
        if (s[i] == ':') {
            if (!(i + 1 < s.size() && s[i + 1] == ':') || compress >= 0) return false;
            compress = n;
            i += 2;
            continue;
        }
        if (n >= 8) return false;
        size_t j = i;
        bool v4 = false;
        while (j < s.size() && s[j] != ':') {
            if (s[j] == '.') v4 = true;
            ++j;
        }
        if (v4) {
            if (n > 6) return false;
            const std::string tail = s.substr(i);
            if (!ipv4_ok(tail)) return false;
            n += 2;
            i = s.size();
            break;
        }
        int digits = 0;
        while (i < s.size() && hex_nib(s[i]) >= 0 && digits < 4) {
            ++i;
            ++digits;
        }
        if (digits == 0) return false;
        ++n;
        if (i == s.size()) break;
        if (s[i] != ':') return false;
        if (i + 1 < s.size() && s[i + 1] == ':') continue;
        ++i;
        if (i >= s.size()) return false;
    }
    if (compress < 0) return n == 8;
    return n < 8;
}

// "::ffff:203.0.113.7" and "::ffff:cb00:7107" are IPv4 addresses that a listener
// on an IPv6 socket reports in IPv6 form. Returns the plain IPv4 address, or "" for
// any other text. `s` has passed ipv6_ok().
inline std::string mapped_ipv4(const std::string& s) {
    unsigned groups[8] = {};
    int count = 0, gap = -1;
    for (size_t i = 0; i < s.size() && count < 8;) {
        if (s[i] == ':') {
            if (i + 1 < s.size() && s[i + 1] == ':') { gap = count; i += 2; }
            else ++i;
            continue;
        }
        size_t end = s.find(':', i);
        if (end == std::string::npos) end = s.size();
        const std::string part = s.substr(i, end - i);
        if (part.find('.') != std::string::npos) {   // a dotted tail fills the last two groups
            unsigned octet[4] = {};
            int k = 0;
            for (char c : part) {
                if (c == '.') ++k;
                else if (k < 4) octet[k] = octet[k] * 10 + static_cast<unsigned>(c - '0');
            }
            if (count > 6) return "";
            groups[count++] = (octet[0] << 8) | octet[1];
            groups[count++] = (octet[2] << 8) | octet[3];
        } else {
            unsigned value = 0;
            for (char c : part) value = (value << 4) | static_cast<unsigned>(hex_nib(c) & 0xF);
            groups[count++] = value;
        }
        i = end;
    }
    unsigned full[8] = {};
    const int head = gap < 0 ? count : gap;
    for (int k = 0; k < head; ++k) full[k] = groups[k];
    for (int k = head; k < count; ++k) full[8 - count + k] = groups[k];
    for (int k = 0; k < 5; ++k)
        if (full[k] != 0) return "";
    if (full[5] != 0xFFFF) return "";
    return std::to_string(full[6] >> 8) + "." + std::to_string(full[6] & 0xFF) + "." +
           std::to_string(full[7] >> 8) + "." + std::to_string(full[7] & 0xFF);
}

inline bool ip_ok(const std::string& s) {
    if (s.find(':') != std::string::npos) return ipv6_ok(s);
    return ipv4_ok(s);
}

inline bool is_leap(int y) {
    return (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);
}

inline int64_t days_from_civil(int y, unsigned m, unsigned d) {
    y -= m <= 2;
    const int era = (y >= 0 ? y : y - 399) / 400;
    const unsigned yoe = static_cast<unsigned>(y - era * 400);
    const int month_shift = m > 2 ? -3 : 9;
    const unsigned doy = static_cast<unsigned>((153 * (static_cast<int>(m) + month_shift) + 2) / 5 +
                                               static_cast<int>(d) - 1);
    const unsigned doe = yoe * 365u + yoe / 4u - yoe / 100u + doy;
    return static_cast<int64_t>(era) * 146097 + static_cast<int64_t>(doe) - 719468;
}

inline bool parse_ts(const std::string& s, int64_t& ms) {
    // YYYY-MM-DDTHH:MM:SS[.fraction]Z  fraction 1..9 digits
    if (s.size() < 20 || s.back() != 'Z') return false;
    auto dig2 = [&](size_t i, int& o) {
        if (i + 1 >= s.size() || s[i] < '0' || s[i] > '9' || s[i + 1] < '0' || s[i + 1] > '9')
            return false;
        o = (s[i] - '0') * 10 + (s[i + 1] - '0');
        return true;
    };
    int Y = 0, M = 0, D = 0, h = 0, mi = 0, sec = 0;
    for (int k = 0; k < 4; ++k) {
        if (s[static_cast<size_t>(k)] < '0' || s[static_cast<size_t>(k)] > '9') return false;
        Y = Y * 10 + (s[static_cast<size_t>(k)] - '0');
    }
    if (s[4] != '-' || s[7] != '-' || s[10] != 'T' || s[13] != ':' || s[16] != ':') return false;
    if (!dig2(5, M) || !dig2(8, D) || !dig2(11, h) || !dig2(14, mi) || !dig2(17, sec)) return false;
    if (Y < 1 || M < 1 || M > 12 || D < 1 || h > 23 || mi > 59 || sec > 59) return false;
    const int mdays[] = {0, 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    int dim = mdays[M];
    if (M == 2 && is_leap(Y)) dim = 29;
    if (D > dim) return false;
    int frac = 0;
    size_t i = 19;
    if (s[i] == '.') {
        ++i;
        int digits = 0;
        int raw = 0;
        while (i < s.size() && s[i] >= '0' && s[i] <= '9') {
            if (digits < 3) raw = raw * 10 + (s[i] - '0');
            ++digits;
            ++i;
        }
        if (digits < 1 || digits > 9 || i != s.size() - 1) return false;
        while (digits < 3) { raw *= 10; ++digits; }
        frac = raw;
    } else if (i != s.size() - 1) {
        return false;
    }
    const int64_t days = days_from_civil(Y, static_cast<unsigned>(M), static_cast<unsigned>(D));
    ms = days * 86400000LL + static_cast<int64_t>(h) * 3600000LL +
         static_cast<int64_t>(mi) * 60000LL + static_cast<int64_t>(sec) * 1000LL + frac;
    return true;
}

inline bool token_id(const std::string& s, size_t lo, size_t hi) {
    if (s.size() < lo || s.size() > hi) return false;
    for (unsigned char c : s) {
        const bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                        (c >= '0' && c <= '9') || c == '.' || c == '_' || c == ':' || c == '-';
        if (!ok) return false;
    }
    return true;
}

inline bool tenant_ok(const std::string& s) {
    if (s.empty() || s.size() > 63) return false;
    auto al = [](unsigned char c) {
        return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
    };
    if (!al(static_cast<unsigned char>(s.front())) || !al(static_cast<unsigned char>(s.back())))
        return false;
    for (unsigned char c : s)
        if (!(al(c) || c == '-')) return false;
    return true;
}

inline bool b64_ok(const std::string& s) {
    size_t i = 0;
    while (i < s.size() && s[i] != '=') {
        const unsigned char c = static_cast<unsigned char>(s[i]);
        const bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                        (c >= '0' && c <= '9') || c == '+' || c == '/';
        if (!ok) return false;
        ++i;
    }
    const size_t pad = s.size() - i;
    if (pad > 2) return false;
    for (size_t k = i; k < s.size(); ++k)
        if (s[k] != '=') return false;
    return true;
}

inline bool hex64_ok(const std::string& s) {
    if (s.size() != 64) return false;
    for (unsigned char c : s)
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    return true;
}

inline bool profile_token(const std::string& s) {
    if (s.empty() || s.size() > 64) return false;
    for (unsigned char c : s) {
        const bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                        (c >= '0' && c <= '9') || c == '.' || c == '_' || c == ':' || c == '-';
        if (!ok) return false;
    }
    return true;
}

inline std::string check_captured(const JVal& v) {
    if (v.type != JType::Object) return "type";
    if (!j_keys_allowed(v, {"text", "raw_b64", "truncated"})) return "unknown_field";
    const JVal* text = j_get(v, "text");
    if (!text || text->type != JType::String) return "type";
    if (const JVal* raw = j_get(v, "raw_b64")) {
        if (raw->type != JType::String || !b64_ok(raw->str)) return "raw_b64";
    }
    if (const JVal* tr = j_get(v, "truncated")) {
        if (tr->type != JType::Bool) return "type";
    }
    return {};
}

inline bool one_of(const std::string& s, std::initializer_list<const char*> opts) {
    for (const char* o : opts)
        if (o && s == o) return true;
    return false;
}

inline std::string check_u64_field(const JVal* v, uint64_t maxv, uint64_t& out, bool required) {
    if (!v) return required ? "missing" : "";
    if (!j_u64(*v, maxv, out)) return "number";
    return {};
}

inline std::string ascii_lower(std::string s) {
    for (char& c : s) {
        const auto u = static_cast<unsigned char>(c);
        if (u >= 'A' && u <= 'Z') c = static_cast<char>(u - 'A' + 'a');
    }
    return s;
}

inline std::string percent_decode_repeat(std::string s) {
    for (int round = 0; round < 3; ++round) {
        std::string o;
        o.reserve(s.size());
        bool changed = false;
        for (size_t i = 0; i < s.size();) {
            if (s[i] == '%' && i + 2 < s.size() && hex_nib(s[i + 1]) >= 0 && hex_nib(s[i + 2]) >= 0) {
                const int v = (hex_nib(s[i + 1]) << 4) | hex_nib(s[i + 2]);
                o.push_back(static_cast<char>(v));
                i += 3;
                changed = true;
            } else {
                o.push_back(s[i]);
                ++i;
            }
        }
        s.swap(o);
        if (!changed) break;
    }
    return s;
}

inline bool mentions_password(const std::string& raw) {
    const std::string d = ascii_lower(percent_decode_repeat(raw));
    if (d == "pw") return true;
    if (d.find("pass") != std::string::npos) return true;
    if (d.find("pwd") != std::string::npos) return true;
    if (d.find("psw") != std::string::npos) return true;
    return false;
}

inline bool secret_name(const std::string& raw) {
    const std::string low = ascii_lower(percent_decode_repeat(raw));
    static const char* words[] = {
        "token", "secret", "apikey", "api_key", "api-key", "key", "auth", "authorization",
        "credential", "credentials", "session", "sessionid", "session_id", "sid",
        "jsessionid", "phpsessid", "sig", "signature", "otp", "code"
    };
    static const char seps[] = {'_', '-', '.', '['};
    for (const char* w : words) {
        if (low == w) return true;
        const std::string word(w);
        for (char sep : seps) {
            const std::string suf = std::string(1, sep) + word;
            if (low.size() >= suf.size() &&
                low.compare(low.size() - suf.size(), suf.size(), suf) == 0)
                return true;
        }
    }
    return false;
}

inline std::string redact_params(const std::string& in) {
    std::string s = in;
    auto replace_userinfo = [&](size_t auth_start) {
        size_t auth_end = auth_start;
        while (auth_end < s.size() && s[auth_end] != '/' && s[auth_end] != '?' && s[auth_end] != '#')
            ++auth_end;
        size_t host = auth_end;   // starts behind the last @
        while (host > auth_start && s[host - 1] != '@') --host;
        if (host > auth_start + 1) s.replace(auth_start, host - 1 - auth_start, "REDACTED");
    };
    // Every URL in it: a target can hold another one ("http://a/x;http://b/y").
    if (s.size() >= 2 && s[0] == '/' && s[1] == '/') replace_userinfo(2);
    for (size_t p = s.find("://"); p != std::string::npos; p = s.find("://", p + 3))
        replace_userinfo(p + 3);

    size_t start = std::string::npos;
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '?' || s[i] == '#' || s[i] == ';') { start = i; break; }
    }
    if (start == std::string::npos) return s;
    std::string out = s.substr(0, start);
    size_t i = start;
    while (i < s.size()) {
        if (s[i] == '&' || s[i] == ';' || s[i] == '#' || s[i] == '?') {
            out.push_back(s[i]);
            ++i;
            continue;
        }
        const size_t begin = i;
        while (i < s.size() && s[i] != '&' && s[i] != ';' && s[i] != '#' && s[i] != '?') ++i;
        const std::string part = s.substr(begin, i - begin);
        const auto eq = part.find('=');
        if (eq == std::string::npos) {
            if (mentions_password(part) || secret_name(part)) out += "REDACTED";
            else out += part;
        } else {
            const std::string name = part.substr(0, eq);
            const std::string value = part.substr(eq + 1);
            out += name;
            out.push_back('=');
            if (secret_name(name) || mentions_password(name) || mentions_password(value))
                out += "REDACTED";
            else
                out += value;
        }
    }
    return out;
}

inline std::string detail_path(const std::string& target) {
    if (target == "*") return "*";
    std::string s = target;
    const auto scheme = s.find("://");
    if (scheme != std::string::npos) {
        const size_t auth = scheme + 3;
        const size_t slash = s.find('/', auth);
        const size_t q = s.find_first_of("?#", auth);
        if (slash == std::string::npos || (q != std::string::npos && q < slash)) return {};
        s = s.substr(slash);
    } else if (s.empty() || s[0] != '/') {
        return {};
    }
    const auto cut = s.find_first_of("?#");
    if (cut != std::string::npos) s = s.substr(0, cut);
    std::string path;
    size_t i = 0;
    while (i < s.size()) {
        if (s[i] == '/') { path.push_back('/'); ++i; continue; }
        while (i < s.size() && s[i] != '/' && s[i] != ';') {
            path.push_back(s[i]);
            ++i;
        }
        if (i < s.size() && s[i] == ';') {
            while (i < s.size() && s[i] != '/') ++i;
        }
    }
    return path;
}

inline std::string utf8_prefix(const std::string& s, size_t max_bytes) {
    if (s.size() <= max_bytes) return s;
    size_t i = 0;
    size_t end = 0;
    while (i < s.size() && i < max_bytes) {
        const auto c = static_cast<unsigned char>(s[i]);
        size_t need = 1;
        if (c >= 0x80u) {
            if ((c & 0xE0u) == 0xC0u) need = 2;
            else if ((c & 0xF0u) == 0xE0u) need = 3;
            else if ((c & 0xF8u) == 0xF0u) need = 4;
            else break;
        }
        if (i + need > s.size() || i + need > max_bytes) break;
        i += need;
        end = i;
    }
    return s.substr(0, end);
}

inline bool hex_n(const std::string& s, size_t n) {
    if (s.size() != n) return false;
    for (unsigned char c : s) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

inline bool ascii_token(const std::string& s, size_t max_bytes) {
    if (s.empty() || s.size() > max_bytes) return false;
    for (unsigned char c : s) {
        if (c < 0x21u || c > 0x7Eu) return false;
    }
    return true;
}

inline bool flag_true_only(const JVal* v) {
    return v && v->type == JType::Bool && v->b;
}

// Decoy records spell schemes in lower case; a command line a client typed can
// spell them any way it likes, hence any_case.
inline size_t scheme_len_at(const std::string& s, size_t i, bool any_case = false) {
    static const char* prefs[] = {"https://", "http://", "tftp://", "ftp://"};
    for (const char* p : prefs) {
        const size_t n = std::char_traits<char>::length(p);
        if (i + n > s.size()) continue;
        size_t k = 0;
        for (; k < n; ++k) {
            char c = s[i + k];
            if (any_case && c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
            if (c != p[k]) break;
        }
        if (k == n) return n;
    }
    return 0;
}

inline std::string restrip_one_url(const std::string& url) {
    const auto scheme = url.find("://");
    if (scheme == std::string::npos) return url;
    const size_t auth = scheme + 3;
    size_t cut = url.size();
    for (size_t i = auth; i < url.size(); ++i) {
        if (url[i] == '?' || url[i] == '#') { cut = i; break; }
    }
    std::string head = url.substr(0, cut);
    const auto slash = head.find('/', auth);
    const size_t host_end = slash == std::string::npos ? head.size() : slash;
    // Up to the last one: "user@example.com:password@host" has two.
    const auto at = head.substr(0, host_end).rfind('@');
    if (at != std::string::npos && at >= auth) head.erase(auth, at + 1 - auth);
    return head;
}

inline std::string restrip_urls_in_text(const std::string& line) {
    std::string out;
    for (size_t i = 0; i < line.size();) {
        size_t hit = std::string::npos;
        for (size_t j = i; j < line.size(); ++j) {
            if (scheme_len_at(line, j, true) != 0) { hit = j; break; }
        }
        if (hit == std::string::npos) {
            out.append(line, i, std::string::npos);
            break;
        }
        out.append(line, i, hit - i);
        size_t end = hit + scheme_len_at(line, hit, true);
        bool in_query = false;
        while (end < line.size()) {
            const unsigned char c = static_cast<unsigned char>(line[end]);
            if (c <= 0x20u || c == '"' || c == '\'' || c == '<' || c == '>') break;
            // Another URL follows directly ("http://a/x;http://b/y"). One inside a
            // query is removed with it.
            if (c == '?' || c == '#') in_query = true;
            if (!in_query && scheme_len_at(line, end, true) != 0) break;
            ++end;
        }
        out += restrip_one_url(line.substr(hit, end - hit));
        i = end;
    }
    return out;
}

inline bool absolute_decoy_url(const std::string& url) {
    if (url.empty() || url.size() > 256) return false;
    if (scheme_len_at(url, 0) == 0) return false;
    if (url.find('?') != std::string::npos || url.find('#') != std::string::npos) return false;
    const auto scheme = url.find("://");
    if (scheme == std::string::npos) return false;
    const size_t auth = scheme + 3;
    if (auth >= url.size()) return false;
    const auto slash = url.find('/', auth);
    const size_t host_end = slash == std::string::npos ? url.size() : slash;
    if (host_end == auth) return false;
    if (url.find('@', auth) < host_end) return false;
    return restrip_one_url(url) == url;
}

inline std::string sanitise_client_version(const std::string& in) {
    std::string out;
    size_t i = 0;
    while (i < in.size()) {
        uint32_t cp = 0;
        const size_t before = i;
        if (!json_detail::decode_utf8(in, i, cp)) {
            json_detail::append_utf8(out, 0xFFFDu);
            if (i == before) ++i;
            continue;
        }
        const bool ctrl = cp < 0x20u || cp == 0x7Fu || (cp >= 0x80u && cp <= 0x9Fu);
        const bool bidi = cp == 0x61Cu || cp == 0x200Eu || cp == 0x200Fu ||
                          (cp >= 0x202Au && cp <= 0x202Eu) || (cp >= 0x2066u && cp <= 0x2069u);
        json_detail::append_utf8(out, (ctrl || bidi) ? 0xFFFDu : cp);
    }
    return out;
}

inline std::string note_key(const std::string& k) {
    std::string o;
    for (unsigned char c : k) {
        if (o.size() >= 64) break;
        const bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                        (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-';
        o.push_back(ok ? static_cast<char>(c) : '?');
    }
    if (o.empty()) o = "?";
    return o;
}

inline bool header_is_secret(const std::string& name) {
    const std::string n = ascii_lower(name);
    return n == "authorization" || n == "proxy-authorization" || n == "cookie";
}

inline void set_bool_member(JVal& obj, const char* key, bool v) {
    if (JVal* cur = j_get_mut(obj, key)) {
        *cur = JVal{};
        cur->type = JType::Bool;
        cur->b = v;
        return;
    }
    JVal b;
    b.type = JType::Bool;
    b.b = v;
    obj.obj.emplace_back(key, std::move(b));
}

} // namespace event_detail

inline ValidateResult validate_event(const JVal& root) {
    using namespace event_detail;
    ValidateResult r;
    if (root.type != JType::Object) { r.error = "type"; return r; }
    if (!j_keys_allowed(root, {"schema", "event_id", "ts", "tenant", "sensor", "session_id",
                               "seq", "src", "dst", "kind", "data", "sig"})) {
        r.error = "unknown_field";
        return r;
    }
    const JVal* schema = j_get(root, "schema");
    const JVal* event_id = j_get(root, "event_id");
    const JVal* ts = j_get(root, "ts");
    const JVal* tenant = j_get(root, "tenant");
    const JVal* sensor = j_get(root, "sensor");
    const JVal* session_id = j_get(root, "session_id");
    const JVal* seq = j_get(root, "seq");
    const JVal* src = j_get(root, "src");
    const JVal* dst = j_get(root, "dst");
    const JVal* kind = j_get(root, "kind");
    const JVal* data = j_get(root, "data");
    if (!schema || !event_id || !ts || !tenant || !sensor || !session_id || !seq || !src || !dst ||
        !kind || !data) {
        r.error = "missing";
        return r;
    }
    if (schema->type != JType::String || schema->str != "chimera.event/1") {
        r.error = "schema";
        return r;
    }
    if (event_id->type != JType::String || !uuid_any_case(event_id->str)) {
        r.error = "event_id";
        return r;
    }
    if (session_id->type != JType::String || !uuid_any_case(session_id->str)) {
        r.error = "session_id";
        return r;
    }
    if (tenant->type != JType::String || !tenant_ok(tenant->str)) { r.error = "tenant"; return r; }
    if (ts->type != JType::String || !parse_ts(ts->str, r.view.ts_ms)) { r.error = "ts"; return r; }
    uint64_t seq_u = 0;
    if (!j_u64(*seq, kU32Max, seq_u)) { r.error = "seq"; return r; }
    r.view.seq = static_cast<uint32_t>(seq_u);
    if (kind->type != JType::String) { r.error = "kind"; return r; }
    r.view.kind = kind->str;

    auto endpoint = [&](const JVal& ep, std::string& ip, int& port, const char* token) -> bool {
        if (ep.type != JType::Object || !j_keys_allowed(ep, {"ip", "port"})) {
            r.error = token;
            return false;
        }
        const JVal* i = j_get(ep, "ip");
        const JVal* p = j_get(ep, "port");
        uint64_t pv = 0;
        if (!i || i->type != JType::String || !ip_ok(i->str) || !p || !j_u64(*p, 65535, pv)) {
            r.error = token;
            return false;
        }
        ip = i->str;
        port = static_cast<int>(pv);
        return true;
    };
    if (!endpoint(*src, r.view.src_ip, r.view.src_port, "src")) return r;
    if (!endpoint(*dst, r.view.dst_ip, r.view.dst_port, "dst")) return r;

    if (sensor->type != JType::Object ||
        !j_keys_allowed(*sensor, {"sensor_id", "display_name", "deployment_id", "environment",
                                  "decoy", "profile", "software"})) {
        r.error = "sensor";
        return r;
    }
    const JVal* sid = j_get(*sensor, "sensor_id");
    const JVal* dep = j_get(*sensor, "deployment_id");
    const JVal* env = j_get(*sensor, "environment");
    const JVal* decoy = j_get(*sensor, "decoy");
    const JVal* profile = j_get(*sensor, "profile");
    const JVal* software = j_get(*sensor, "software");
    uint8_t raw_id[16];
    if (!sid || sid->type != JType::String || !uuid_bytes(sid->str, raw_id, true)) {
        r.error = "sensor_id";
        return r;
    }
    if (!dep || dep->type != JType::String || !token_id(dep->str, 1, 128)) {
        r.error = "deployment_id";
        return r;
    }
    if (!env || env->type != JType::String || (env->str != "lab" && env->str != "production")) {
        r.error = "environment";
        return r;
    }
    if (!decoy || decoy->type != JType::String || !profile || profile->type != JType::String ||
        !software || software->type != JType::String) {
        r.error = "sensor";
        return r;
    }
    if (const JVal* dn = j_get(*sensor, "display_name")) {
        if (dn->type != JType::String || dn->str.empty() || dn->str.size() > 128) {
            r.error = "display_name";
            return r;
        }
    }
    r.view.sensor_id = sid->str;
    r.view.environment = env->str;
    r.view.decoy = decoy->str;
    r.view.profile = profile->str;
    r.view.event_id = event_id->str;
    r.view.session_id = session_id->str;
    r.view.tenant = tenant->str;

    const bool sensor_wide = r.view.kind == "sensor.health" || r.view.kind == "sensor.heartbeat";
    if (sensor_wide) {
        if (r.view.decoy != "sensor" || r.view.profile != "sensor" ||
            r.view.src_ip != "0.0.0.0" || r.view.src_port != 0 ||
            r.view.dst_ip != "0.0.0.0" || r.view.dst_port != 0) {
            r.error = "sensor_health_envelope";
            return r;
        }
    } else {
        if (r.view.decoy == "sensor" || r.view.profile == "sensor" ||
            !profile_token(r.view.decoy) || !profile_token(r.view.profile)) {
            r.error = "sensor";
            return r;
        }
    }

    if (const JVal* sig = j_get(root, "sig")) {
        r.view.has_sig = true;
        if (sig->type != JType::Object || !j_keys_allowed(*sig, {"alg", "key_id", "value"})) {
            r.error = "sig";
            return r;
        }
        const JVal* alg = j_get(*sig, "alg");
        const JVal* kid = j_get(*sig, "key_id");
        const JVal* val = j_get(*sig, "value");
        if (!alg || !kid || !val || alg->type != JType::String || kid->type != JType::String ||
            val->type != JType::String || alg->str != "ed25519" || !key_id_syntax(kid->str)) {
            r.error = "sig";
            return r;
        }
        uint8_t dummy[64];
        if (!b64url_decode_sig(val->str, dummy)) { r.error = "sig"; return r; }
    } else if (r.view.environment == "production") {
        // Shape is accepted; the ingest path quarantines a missing signature.
        r.view.has_sig = false;
    }

    if (data->type != JType::Object) { r.error = "data"; return r; }

    auto need_u = [&](const JVal& obj, const char* key, uint64_t maxv, uint64_t& dest,
                      bool required) -> bool {
        const JVal* f = j_get(obj, key);
        if (!f && !required) return true;
        if (!f || !j_u64(*f, maxv, dest)) { r.error = key; return false; }
        return true;
    };

    if (r.view.kind == "session.start") {
        if (!j_keys_allowed(*data, {"transport"})) { r.error = "unknown_field"; return r; }
        const JVal* tr = j_get(*data, "transport");
        if (!tr || tr->type != JType::String || tr->str != "tcp") { r.error = "transport"; return r; }
        r.view.transport = tr->str;
    } else if (r.view.kind == "session.rejected") {
        if (!j_keys_allowed(*data, {"reason", "suppressed", "events_dropped"})) {
            r.error = "unknown_field";
            return r;
        }
        const JVal* reason = j_get(*data, "reason");
        if (!reason || reason->type != JType::String ||
            !one_of(reason->str, {"global_limit", "per_source_limit", "rate_limit", "event_budget"})) {
            r.error = "reason";
            return r;
        }
        r.view.reason = reason->str;
        if (const JVal* s = j_get(*data, "suppressed")) {
            if (!j_u64(*s, kJsonSafeInt, r.view.suppressed)) { r.error = "suppressed"; return r; }
            r.view.has_suppressed = true;
        }
        if (const JVal* s = j_get(*data, "events_dropped")) {
            if (!j_u64(*s, kJsonSafeInt, r.view.events_dropped)) { r.error = "events_dropped"; return r; }
            r.view.has_events_dropped = true;
        }
    } else if (r.view.kind == "auth.attempt") {
        if (!j_keys_allowed(*data, {"attempt", "method", "username", "password", "success"})) {
            r.error = "unknown_field";
            return r;
        }
        uint64_t attempt = 0;
        if (!need_u(*data, "attempt", kU32Max, attempt, true) || attempt < 1) {
            r.error = "attempt";
            return r;
        }
        const JVal* method = j_get(*data, "method");
        const JVal* user = j_get(*data, "username");
        const JVal* pw = j_get(*data, "password");
        const JVal* success = j_get(*data, "success");
        if (!method || method->type != JType::String || method->str.empty() || method->str.size() > 128) {
            r.error = "method";
            return r;
        }
        if (!user) { r.error = "username"; return r; }
        const std::string ce = check_captured(*user);
        if (!ce.empty()) { r.error = ce == "type" ? "username" : ce; return r; }
        if (!success || success->type != JType::Bool || success->b) { r.error = "success"; return r; }
        if (!pw || pw->type != JType::Object ||
            !j_keys_allowed(*pw, {"mode", "length", "hmac_sha256", "key_id", "value", "sha256"})) {
            r.error = "password";
            return r;
        }
        const JVal* mode = j_get(*pw, "mode");
        if (!mode || mode->type != JType::String ||
            !one_of(mode->str, {"hmac_sha256", "none", "plain", "sha256"})) {
            r.error = "password_mode";
            return r;
        }
        if (!need_u(*pw, "length", kJsonSafeInt, r.view.password_length, true)) {
            r.error = "password_length";
            return r;
        }
        const bool has_hmac = j_get(*pw, "hmac_sha256") != nullptr;
        const bool has_kid = j_get(*pw, "key_id") != nullptr;
        const bool has_val = j_get(*pw, "value") != nullptr;
        const bool has_sha = j_get(*pw, "sha256") != nullptr;
        if (mode->str == "hmac_sha256") {
            if (!has_hmac || !has_kid || has_val || has_sha) { r.error = "password"; return r; }
            const JVal* h = j_get(*pw, "hmac_sha256");
            const JVal* k = j_get(*pw, "key_id");
            if (!h || h->type != JType::String || !hex64_ok(h->str) || !k ||
                k->type != JType::String || !token_id(k->str, 1, 128)) {
                r.error = "password";
                return r;
            }
            r.view.password_hmac = h->str;
            r.view.password_key_id = k->str;
        } else if (mode->str == "none") {
            if (has_hmac || has_kid || has_val || has_sha) { r.error = "password"; return r; }
        } else if (mode->str == "plain") {
            if (!has_val || has_hmac || has_kid || has_sha) { r.error = "password"; return r; }
            const std::string pe = check_captured(*j_get(*pw, "value"));
            if (!pe.empty()) { r.error = "password"; return r; }
        } else {
            if (!has_sha || has_hmac || has_kid || has_val) { r.error = "password"; return r; }
            const JVal* h = j_get(*pw, "sha256");
            if (!h || h->type != JType::String || !hex64_ok(h->str)) { r.error = "password"; return r; }
        }
        r.view.method = method->str;
        r.view.username = j_get(*user, "text")->str;
        r.view.password_mode = mode->str;
        r.view.has_password = true;
    } else if (r.view.kind == "session.end") {
        if (!j_keys_allowed(*data, {"reason", "duration_ms", "bytes_in", "bytes_out", "auth_attempts",
                                    "raw_input", "telnet", "http", "ssh", "events_dropped_oversized"})) {
            r.error = "fields_outside_supported_revs";
            return r;
        }
        const JVal* reason = j_get(*data, "reason");
        // rate_limited is the additive chimera.event/1 value for a session ended
        // by a per-source or per-prefix SSH key-exchange start rate limit
        // (FluffyHorizon1/chimera#273). max_attempts stays the per-session
        // authentication attempt cap. Any other string still fails closed.
        if (!reason || reason->type != JType::String ||
            !one_of(reason->str, {"client_closed", "idle_timeout", "session_timeout", "max_attempts",
                                  "byte_limit", "sensor_shutdown", "io_error", "protocol_error",
                                  "max_requests", "rate_limited"})) {
            r.error = "reason";
            return r;
        }
        r.view.reason = reason->str;
        uint64_t dur = 0, bin = 0, bout = 0, authn = 0;
        if (!need_u(*data, "duration_ms", kJsonSafeInt, dur, true) ||
            !need_u(*data, "bytes_in", kJsonSafeInt, bin, true) ||
            !need_u(*data, "bytes_out", kJsonSafeInt, bout, true) ||
            !need_u(*data, "auth_attempts", kU32Max, authn, true)) {
            return r;
        }
        (void)bout;
        r.view.duration_ms = static_cast<int64_t>(dur);
        r.view.bytes_in = static_cast<int64_t>(bin);
        r.view.auth_attempts = static_cast<int64_t>(authn);
        if (const JVal* edo = j_get(*data, "events_dropped_oversized")) {
            // Absent means 0. Explicit 0 is a failure, not a coercion.
            if (edo->type != JType::Number || edo->negative || edo->uval < 1 || edo->uval > kU32Max) {
                r.error = "events_dropped_oversized";
                return r;
            }
            r.view.events_dropped_oversized = edo->uval;
            r.view.has_edo = true;
        }
        const JVal* raw = j_get(*data, "raw_input");
        if (!raw || raw->type != JType::Object ||
            !j_keys_allowed(*raw, {"b64", "captured_bytes", "total_bytes", "sha256", "hmac_sha256",
                                   "key_id"})) {
            r.error = "raw_input";
            return r;
        }
        const JVal* b64 = j_get(*raw, "b64");
        const JVal* sha = j_get(*raw, "sha256");
        uint64_t capb = 0, totalb = 0;
        if (!b64 || b64->type != JType::String || !b64_ok(b64->str) ||
            !need_u(*raw, "captured_bytes", kJsonSafeInt, capb, true) ||
            !need_u(*raw, "total_bytes", kJsonSafeInt, totalb, true) ||
            !sha || sha->type != JType::String || !(sha->str.empty() || hex64_ok(sha->str))) {
            r.error = "raw_input";
            return r;
        }
        const bool rh = j_get(*raw, "hmac_sha256") != nullptr;
        const bool rk = j_get(*raw, "key_id") != nullptr;
        if (rh != rk) { r.error = "raw_input"; return r; }
        if (rh) {
            const JVal* h = j_get(*raw, "hmac_sha256");
            const JVal* k = j_get(*raw, "key_id");
            if (!h || h->type != JType::String || !hex64_ok(h->str) || !k ||
                k->type != JType::String || !token_id(k->str, 1, 128)) {
                r.error = "raw_input";
                return r;
            }
        }
        if (r.view.decoy == "ssh") {
            if (!b64->str.empty() || capb != 0 || !sha->str.empty() || rh) {
                r.error = "raw_input";
                return r;
            }
        }
        if (const JVal* ssh = j_get(*data, "ssh")) {
            if (r.view.decoy != "ssh" || ssh->type != JType::Object ||
                !j_keys_allowed(*ssh, {"kexinit_bytes", "publickey_offers", "publickey_sha256",
                                       "publickey_sha256_truncated"})) {
                r.error = "fields_outside_supported_revs";
                return r;
            }
            if (const JVal* bytes = j_get(*ssh, "kexinit_bytes")) {
                uint64_t kex = 0;
                if (!j_u64(*bytes, kU32Max, kex) || kex < 1) { r.error = "kexinit_bytes"; return r; }
                r.view.has_kexinit = true;
                r.view.kexinit_bytes = kex;
            }
            if (const JVal* offers = j_get(*ssh, "publickey_offers")) {
                uint64_t n = 0;
                if (!j_u64(*offers, kU32Max, n) || n < 1) { r.error = "publickey_offers"; return r; }
                r.view.has_publickey_offers = true;
                r.view.publickey_offers = n;
            }
            if (const JVal* keys = j_get(*ssh, "publickey_sha256")) {
                if (!r.view.has_publickey_offers || keys->type != JType::Array || keys->arr.empty() ||
                    keys->arr.size() > 8) {
                    r.error = "publickey_sha256";
                    return r;
                }
                std::string prev;
                std::string joined;
                for (const JVal& item : keys->arr) {
                    if (item.type != JType::String || !hex_n(item.str, 64) ||
                        (!prev.empty() && item.str <= prev)) {
                        r.error = "publickey_sha256";
                        return r;
                    }
                    if (!joined.empty()) joined.push_back(',');
                    joined += item.str;
                    prev = item.str;
                }
                r.view.publickey_sha256_joined = std::move(joined);
            }
            if (const JVal* tr = j_get(*ssh, "publickey_sha256_truncated")) {
                if (!flag_true_only(tr) || !r.view.has_publickey_offers) {
                    r.error = "publickey_sha256_truncated";
                    return r;
                }
                const JVal* keys = j_get(*ssh, "publickey_sha256");
                if (!keys || keys->type != JType::Array || keys->arr.size() != 8) {
                    r.error = "publickey_sha256_truncated";
                    return r;
                }
                r.view.publickey_sha256_truncated = true;
            }
        }
        if (const JVal* tel = j_get(*data, "telnet")) {
            if (tel->type != JType::Object || !j_keys_allowed(*tel, {"options", "options_truncated"})) {
                r.error = "telnet";
                return r;
            }
            const JVal* opts = j_get(*tel, "options");
            if (!opts || opts->type != JType::Array || opts->arr.size() > 64) {
                r.error = "telnet";
                return r;
            }
            for (const JVal& op : opts->arr) {
                if (op.type != JType::Object || !j_keys_allowed(op, {"command", "option"})) {
                    r.error = "telnet";
                    return r;
                }
                const JVal* cmd = j_get(op, "command");
                const JVal* opt = j_get(op, "option");
                uint64_t code = 0;
                if (!cmd || cmd->type != JType::String ||
                    !one_of(cmd->str, {"will", "wont", "do", "dont", "sb"}) ||
                    !opt || !j_u64(*opt, 255, code)) {
                    r.error = "telnet";
                    return r;
                }
            }
            if (const JVal* ot = j_get(*tel, "options_truncated")) {
                if (ot->type != JType::Bool) { r.error = "telnet"; return r; }
            }
        }
        if (const JVal* http = j_get(*data, "http")) {
            if (http->type != JType::Object || !j_keys_allowed(*http, {"requests"})) {
                r.error = "http";
                return r;
            }
            uint64_t reqs = 0;
            if (!need_u(*http, "requests", kU32Max, reqs, true)) { r.error = "http"; return r; }
        }
    } else if (r.view.kind == "http.request") {
        if (!j_keys_allowed(*data, {"request", "method", "target", "version", "headers", "status",
                                    "body", "headers_truncated"})) {
            r.error = "unknown_field";
            return r;
        }
        uint64_t reqn = 0, status = 0;
        if (!need_u(*data, "request", kU32Max, reqn, true) || reqn < 1) { r.error = "request"; return r; }
        if (!need_u(*data, "status", 599, status, true) || status < 100) { r.error = "status"; return r; }
        r.view.http_status = static_cast<int>(status);
        r.view.has_http = true;
        const JVal* method = j_get(*data, "method");
        const JVal* target = j_get(*data, "target");
        const JVal* version = j_get(*data, "version");
        const JVal* headers = j_get(*data, "headers");
        if (!method || check_captured(*method).size() || !target || check_captured(*target).size() ||
            !version || check_captured(*version).size() || !headers || headers->type != JType::Array) {
            r.error = "http";
            return r;
        }
        // Shortened, not refused: what a client sent as its method is evidence.
        // The signed record keeps all of it.
        r.view.method = utf8_prefix(j_get(*method, "text")->str, kMethodMax);
        r.view.target = j_get(*target, "text")->str;
        if (headers->arr.size() > 256) { r.error = "headers"; return r; }
        for (const JVal& h : headers->arr) {
            if (h.type != JType::Object || !j_keys_allowed(h, {"name", "value", "redacted"})) {
                r.error = "headers";
                return r;
            }
            const JVal* hn = j_get(h, "name");
            const JVal* hv = j_get(h, "value");
            if (!hn || check_captured(*hn).size() || !hv || check_captured(*hv).size()) {
                r.error = "headers";
                return r;
            }
            if (const JVal* red = j_get(h, "redacted")) {
                if (red->type != JType::Bool) { r.error = "headers"; return r; }
            }
        }
        if (const JVal* body = j_get(*data, "body")) {
            if (body->type != JType::Object ||
                !j_keys_allowed(*body, {"b64", "captured_bytes", "sha256", "declared_length",
                                        "redacted", "truncated"})) {
                r.error = "body";
                return r;
            }
            const JVal* b64 = j_get(*body, "b64");
            const JVal* sha = j_get(*body, "sha256");
            uint64_t capb = 0, decl = 0;
            if (!b64 || b64->type != JType::String || !b64_ok(b64->str) ||
                !sha || sha->type != JType::String || !(sha->str.empty() || hex64_ok(sha->str)) ||
                !need_u(*body, "captured_bytes", kJsonSafeInt, capb, true)) {
                r.error = "body";
                return r;
            }
            if (const JVal* dl = j_get(*body, "declared_length")) {
                if (!j_u64(*dl, kJsonSafeInt, decl)) { r.error = "body"; return r; }
            }
            if (const JVal* red = j_get(*body, "redacted")) {
                if (red->type != JType::Bool) { r.error = "body"; return r; }
            }
            if (const JVal* tr = j_get(*body, "truncated")) {
                if (tr->type != JType::Bool) { r.error = "body"; return r; }
            }
        }
        if (const JVal* ht = j_get(*data, "headers_truncated")) {
            if (ht->type != JType::Bool) { r.error = "headers"; return r; }
        }
    } else if (r.view.kind == "sensor.health") {
        static const char* counters[] = {
            "events_dropped_queue_full", "events_dropped_daily_cap", "events_dropped_error",
            "events_dropped_oversized_unreported", "events_dropped_budget"
        };
        int known = 0;
        for (const auto& kv : data->obj) {
            bool is_known = false;
            for (const char* c : counters)
                if (kv.first == c) is_known = true;
            if (!is_known) {
                r.view.health_unknown.push_back(note_key(kv.first));
                continue;
            }
            if (kv.second.type != JType::Number || kv.second.negative || kv.second.uval < 1 ||
                kv.second.uval > kU32Max) {
                r.error = "sensor_health_counter";
                return r;
            }
            ++known;
            if (kv.first == "events_dropped_queue_full") { r.view.hq = kv.second.uval; r.view.has_hq = true; }
            else if (kv.first == "events_dropped_daily_cap") { r.view.hd = kv.second.uval; r.view.has_hd = true; }
            else if (kv.first == "events_dropped_error") { r.view.he = kv.second.uval; r.view.has_he = true; }
            else if (kv.first == "events_dropped_oversized_unreported") { r.view.ho = kv.second.uval; r.view.has_ho = true; }
            else { r.view.hb = kv.second.uval; r.view.has_hb = true; }
        }
        if (known < 1) { r.error = "sensor_health_empty"; return r; }
    } else if (r.view.kind == "sensor.heartbeat") {
        if (data->obj.size() != 1 || !j_keys_allowed(*data, {"interval_secs"})) {
            r.error = "fields_outside_supported_revs";
            return r;
        }
        uint64_t interval = 0;
        if (!need_u(*data, "interval_secs", 86400, interval, true) || interval < 300) {
            r.error = "interval_secs";
            return r;
        }
        r.view.interval_secs = static_cast<uint32_t>(interval);
    } else if (r.view.kind == "command.attempt") {
        if (r.view.decoy != "telnet" ||
            !j_keys_allowed(*data, {"context", "command", "line", "truncated", "urls", "urls_truncated"})) {
            r.error = "fields_outside_supported_revs";
            return r;
        }
        const JVal* context = j_get(*data, "context");
        const JVal* line = j_get(*data, "line");
        uint64_t cmdn = 0;
        if (!context || context->type != JType::String || context->str != "telnet_login") {
            r.error = "context";
            return r;
        }
        if (!need_u(*data, "command", kU32Max, cmdn, true) || cmdn < 1) { r.error = "command"; return r; }
        if (!line || line->type != JType::String || line->str.size() > 1024) { r.error = "line"; return r; }
        if (const JVal* tr = j_get(*data, "truncated")) {
            if (!flag_true_only(tr)) { r.error = "truncated"; return r; }
            r.view.command_truncated = true;
        }
        if (const JVal* urls = j_get(*data, "urls")) {
            if (urls->type != JType::Array || urls->arr.empty() || urls->arr.size() > 8) {
                r.error = "urls";
                return r;
            }
            for (const JVal& u : urls->arr) {
                if (u.type != JType::String || !absolute_decoy_url(u.str)) { r.error = "urls"; return r; }
            }
        }
        if (const JVal* tr = j_get(*data, "urls_truncated")) {
            if (!flag_true_only(tr)) { r.error = "urls_truncated"; return r; }
            r.view.urls_truncated = true;
        }
        r.view.command_context = context->str;
        r.view.command_n = cmdn;
    } else if (r.view.kind == "ssh.handshake") {
        if (r.view.decoy != "ssh" ||
            !j_keys_allowed(*data, {"stage", "client_version", "client_version_truncated", "hassh",
                                    "hassh_algorithms", "hassh_algorithms_truncated",
                                    "server_host_key_algorithms", "server_host_key_algorithms_truncated"})) {
            r.error = "fields_outside_supported_revs";
            return r;
        }
        const JVal* stage = j_get(*data, "stage");
        const JVal* ver = j_get(*data, "client_version");
        if (!stage || stage->type != JType::String || (stage->str != "version" && stage->str != "kexinit")) {
            r.error = "stage";
            return r;
        }
        if (!ver || ver->type != JType::String) { r.error = "client_version"; return r; }
        const std::string clean = sanitise_client_version(ver->str);
        if (clean.size() > 255 || clean.rfind("SSH-", 0) != 0) { r.error = "client_version"; return r; }
        r.view.ssh_stage = stage->str;
        if (const JVal* tr = j_get(*data, "client_version_truncated")) {
            if (!flag_true_only(tr)) { r.error = "client_version_truncated"; return r; }
            r.view.client_version_truncated = true;
        }
        const bool kex = stage->str == "kexinit";
        const JVal* hassh = j_get(*data, "hassh");
        const JVal* algs = j_get(*data, "hassh_algorithms");
        if (kex) {
            if (!hassh || hassh->type != JType::String || !hex_n(hassh->str, 32) ||
                !algs || algs->type != JType::String || !ascii_token(algs->str, 2048)) {
                r.error = "hassh";
                return r;
            }
            r.view.hassh = hassh->str;
        } else if (hassh || algs || j_get(*data, "hassh_algorithms_truncated") ||
                   j_get(*data, "server_host_key_algorithms") ||
                   j_get(*data, "server_host_key_algorithms_truncated")) {
            r.error = "fields_outside_supported_revs";
            return r;
        }
        if (const JVal* tr = j_get(*data, "hassh_algorithms_truncated")) {
            if (!kex || !algs || !flag_true_only(tr)) { r.error = "hassh_algorithms_truncated"; return r; }
            r.view.hassh_algorithms_truncated = true;
        }
        if (const JVal* host = j_get(*data, "server_host_key_algorithms")) {
            if (!kex || host->type != JType::String || !ascii_token(host->str, 1024)) {
                r.error = "server_host_key_algorithms";
                return r;
            }
        }
        if (const JVal* tr = j_get(*data, "server_host_key_algorithms_truncated")) {
            if (!j_get(*data, "server_host_key_algorithms") || !flag_true_only(tr)) {
                r.error = "server_host_key_algorithms_truncated";
                return r;
            }
            r.view.server_host_key_algorithms_truncated = true;
        }
    } else {
        r.error = "unknown_kind";
        return r;
    }

    r.ok = true;
    r.error.clear();
    return r;
}

inline void strip_event(JVal& root) {
    using namespace event_detail;
    if (root.type != JType::Object) return;
    JVal* data = j_get_mut(root, "data");
    if (!data || data->type != JType::Object) return;
    const JVal* kind = j_get(root, "kind");
    const std::string k = (kind && kind->type == JType::String) ? kind->str : "";
    if (JVal* pw = j_get_mut(*data, "password")) {
        j_erase(*pw, "value");
        j_erase(*pw, "sha256");
    }
    if (JVal* raw = j_get_mut(*data, "raw_input")) {
        j_erase(*raw, "b64");
        j_erase(*raw, "sha256");
    }
    if (JVal* body = j_get_mut(*data, "body")) {
        j_erase(*body, "b64");
        j_erase(*body, "sha256");
    }
    if (JVal* target = j_get_mut(*data, "target")) {
        if (JVal* text = j_get_mut(*target, "text")) {
            if (text->type == JType::String) text->str = redact_params(text->str);
        }
        j_erase(*target, "raw_b64");
    }
    if (JVal* headers = j_get_mut(*data, "headers")) {
        if (headers->type == JType::Array) {
            for (JVal& h : headers->arr) {
                const JVal* name = j_get(h, "name");
                const JVal* ntext = name ? j_get(*name, "text") : nullptr;
                if (!ntext || ntext->type != JType::String || !header_is_secret(ntext->str)) continue;
                if (JVal* value = j_get_mut(h, "value")) {
                    if (JVal* vt = j_get_mut(*value, "text")) {
                        vt->type = JType::String;
                        vt->str.clear();
                    }
                    j_erase(*value, "raw_b64");
                }
                set_bool_member(h, "redacted", true);
            }
        }
    }
    if (k == "command.attempt") {
        if (JVal* line = j_get_mut(*data, "line")) {
            if (line->type == JType::String) line->str = restrip_urls_in_text(line->str);
        }
        if (JVal* urls = j_get_mut(*data, "urls")) {
            if (urls->type == JType::Array) {
                for (JVal& u : urls->arr) {
                    if (u.type == JType::String) u.str = restrip_one_url(u.str);
                }
            }
        }
    }
    if (k == "ssh.handshake") {
        if (JVal* ver = j_get_mut(*data, "client_version")) {
            if (ver->type == JType::String) ver->str = sanitise_client_version(ver->str);
        }
    }
    if (k == "sensor.health") {
        std::vector<std::pair<std::string, JVal>> keep;
        for (auto& kv : data->obj) {
            if (kv.first == "events_dropped_queue_full" || kv.first == "events_dropped_daily_cap" ||
                kv.first == "events_dropped_error" ||
                kv.first == "events_dropped_oversized_unreported" ||
                kv.first == "events_dropped_budget") {
                keep.push_back(std::move(kv));
            }
        }
        data->obj.swap(keep);
    }
}

inline MappedEvent map_event(const EventView& v, int32_t device_id, int64_t receive_ms) {
    using namespace event_detail;
    MappedEvent m;
    m.event.device_id = device_id;
    m.event.source = "chimera";
    m.event.timestamp_ms = v.ts_ms;
    if (receive_ms > 0 && v.ts_ms > receive_ms) {
        const int64_t limit = (receive_ms > INT64_MAX - kClockSkewMs)
                                  ? INT64_MAX
                                  : receive_ms + kClockSkewMs;
        if (v.ts_ms > limit) m.event.timestamp_ms = receive_ms;
    }
    m.health_only = v.kind == "sensor.health";
    if (v.kind == "sensor.heartbeat") {
        m.mapped = false;
        return m;
    }
    if (m.health_only) {
        m.event.category = "deception.sensor.health";
        m.event.severity = "low";
    } else if (v.kind == "session.start") {
        m.event.category = "deception.session.start";
        m.event.severity = "low";
    } else if (v.kind == "session.rejected") {
        m.event.category = "deception.session.rejected";
        m.event.severity = "low";
    } else if (v.kind == "auth.attempt") {
        if (v.method == "ssh_password" || v.method == "ssh_keyboard_interactive") {
            m.event.category = "deception.auth.attempt";
        } else {
            m.event.category = v.password_length > 0 ? "deception.auth.credential"
                                                     : "deception.auth.attempt";
        }
        m.event.severity = "medium";
        m.event.target_user = utf8_prefix(v.username, kUserMax);
    } else if (v.kind == "session.end") {
        m.event.category = "deception.session.end";
        m.event.severity = "low";
    } else if (v.kind == "command.attempt") {
        m.event.category = "deception.command.attempt";
        m.event.severity = "medium";
    } else if (v.kind == "ssh.handshake") {
        m.event.category = "deception.ssh.handshake";
        m.event.severity = "low";
    } else if (v.kind == "http.request") {
        m.event.category = "deception.http.request";
        m.event.severity = "low";
    } else {
        m.mapped = false;
        return m;
    }
    if (!m.health_only) {
        m.event.machine_ip = v.dst_ip;
        m.event.indicator = v.src_ip;
    }

    struct Field {
        std::string key;
        bool str = false;
        bool shrink = false;
        std::string s;
        int64_t n = 0;
    };
    std::vector<Field> fields;
    auto add_s = [&](const char* k, const std::string& s, bool shrink) {
        Field f;
        f.key = k;
        f.str = true;
        f.shrink = shrink;
        f.s = s;
        fields.push_back(std::move(f));
    };
    auto add_n = [&](const char* k, int64_t n) {
        Field f;
        f.key = k;
        f.n = n;
        fields.push_back(std::move(f));
    };
    add_s("event_id", v.event_id, false);
    add_s("tenant", v.tenant, false);
    add_s("sensor_id", v.sensor_id, false);
    add_s("session_id", v.session_id, false);
    add_s("decoy", v.decoy, true);
    add_s("profile", v.profile, true);
    add_s("kind", v.kind, false);
    add_n("src_port", m.health_only ? 0 : v.src_port);
    add_n("dst_port", m.health_only ? 0 : v.dst_port);
    if (v.kind == "session.start") add_s("transport", v.transport, true);
    if (v.kind == "session.rejected") {
        add_s("reason", v.reason, true);
        if (v.has_suppressed && v.suppressed > 0) add_n("suppressed", static_cast<int64_t>(v.suppressed));
        if (v.has_events_dropped && v.events_dropped > 0)
            add_n("events_dropped", static_cast<int64_t>(v.events_dropped));
    }
    if (v.kind == "auth.attempt") {
        add_s("method", v.method, true);
        add_s("password_mode", v.password_mode, false);
        add_n("password_length", static_cast<int64_t>(v.password_length));
        if (!v.password_hmac.empty()) add_s("password_hmac_sha256", v.password_hmac, false);
        if (!v.password_key_id.empty()) add_s("password_key_id", v.password_key_id, false);
    }
    if (v.kind == "session.end") {
        add_s("reason", v.reason, true);
        add_n("duration_ms", v.duration_ms);
        add_n("bytes_in", v.bytes_in);
        add_n("auth_attempts", v.auth_attempts);
        if (v.has_edo && v.events_dropped_oversized > 0)
            add_n("events_dropped_oversized", static_cast<int64_t>(v.events_dropped_oversized));
        if (v.has_kexinit) add_n("kexinit_bytes", static_cast<int64_t>(v.kexinit_bytes));
        if (v.has_publickey_offers)
            add_n("publickey_offers", static_cast<int64_t>(v.publickey_offers));
        if (!v.publickey_sha256_joined.empty())
            add_s("publickey_sha256", v.publickey_sha256_joined, true);
        if (v.publickey_sha256_truncated) add_s("publickey_sha256_truncated", "true", false);
    }
    if (v.kind == "command.attempt") {
        add_s("context", v.command_context, false);
        add_n("command", static_cast<int64_t>(v.command_n));
        if (v.command_truncated) add_s("truncated", "true", false);
        if (v.urls_truncated) add_s("urls_truncated", "true", false);
    }
    if (v.kind == "ssh.handshake") {
        add_s("stage", v.ssh_stage, false);
        if (!v.hassh.empty()) add_s("hassh", v.hassh, false);
        if (v.client_version_truncated) add_s("client_version_truncated", "true", false);
        if (v.hassh_algorithms_truncated) add_s("hassh_algorithms_truncated", "true", false);
        if (v.server_host_key_algorithms_truncated)
            add_s("server_host_key_algorithms_truncated", "true", false);
    }
    if (v.kind == "http.request") {
        add_s("method", v.method, true);
        add_s("target", utf8_prefix(detail_path(redact_params(v.target)), kTargetPathMax), true);
        add_n("status", v.http_status);
    }
    auto add_counter = [&](const char* key, bool has, uint64_t val) {
        if (!has) return;
        if (val == kU32Max) add_s(key, ">=4294967295", false);
        else add_n(key, static_cast<int64_t>(val));
    };
    if (m.health_only) {
        add_counter("events_dropped_queue_full", v.has_hq, v.hq);
        add_counter("events_dropped_daily_cap", v.has_hd, v.hd);
        add_counter("events_dropped_error", v.has_he, v.he);
        add_counter("events_dropped_oversized_unreported", v.has_ho, v.ho);
        add_counter("events_dropped_budget", v.has_hb, v.hb);
    }

    auto render = [&]() {
        std::sort(fields.begin(), fields.end(),
                  [](const Field& a, const Field& b) { return a.key < b.key; });
        std::string out = "{";
        for (size_t i = 0; i < fields.size(); ++i) {
            if (i) out.push_back(',');
            out.push_back('"');
            out += fields[i].key;
            out += "\":";
            if (fields[i].str) {
                out.push_back('"');
                out += seahorse::json_escape(fields[i].s);
                out.push_back('"');
            } else {
                out += std::to_string(fields[i].n);
            }
        }
        out.push_back('}');
        return out;
    };
    std::string detail = render();
    for (int guard = 0; detail.size() > kDetailMax && guard < 4096; ++guard) {
        Field* longest = nullptr;
        for (Field& f : fields) {
            if (!f.shrink || f.s.empty()) continue;
            if (!longest || f.s.size() > longest->s.size()) longest = &f;
        }
        if (!longest) break;
        longest->s = utf8_prefix(longest->s, longest->s.size() - 1);
        detail = render();
    }
    m.event.detail = std::move(detail);
    if (m.event.severity != "low" && m.event.severity != "medium") m.event.severity = "low";
    return m;
}

// Reads sensor.sensor_id when it is a lowercase v4 UUID. Used to reject a
// record before the rest of the schema when it does not belong to the batch.
inline bool sensor_id_of(const JVal& root, std::string& sensor_id) {
    if (root.type != JType::Object) return false;
    const JVal* sensor = j_get(root, "sensor");
    if (!sensor) return false;
    const JVal* sid = j_get(*sensor, "sensor_id");
    if (!sid || sid->type != JType::String) return false;
    uint8_t raw[16];
    if (!uuid_bytes(sid->str, raw, true)) return false;
    sensor_id = sid->str;
    return true;
}

} // namespace seahorse::chimera
