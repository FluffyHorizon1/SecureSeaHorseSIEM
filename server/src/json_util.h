#ifndef JSON_UTIL_H
#define JSON_UTIL_H

// =============================================================================
// SecureSeaHorse SIEM -- JSON text for the hand-built REST API
// =============================================================================
// PgStore::query_json and HttpResponse::json_escape both emit JSON without a
// library. Text that reaches those paths includes attacker-influenced log
// lines and descriptions. A strict parser (Python json.loads, Go encoding/json)
// rejects a document that contains a raw byte < 0x20 inside a string, so one
// unescaped control used to fail the entire /api/alerts payload.
//
// json_escape:
//   - " and \ are escaped
//   - every byte < 0x20 is \u00XX (including newline, CR, and tab)
//   - well-formed UTF-8 is copied through
//   - ill-formed UTF-8 is replaced with U+FFFD (\ufffd) so the document is
//     valid UTF-8. An overlong, surrogate, or out-of-range sequence that has
//     the right shape is one replacement; a bad lead or a truncated sequence
//     consumes only the lead byte and scanning resumes.
//
// json_encode_table is what query_json returns. Numeric SQL columns whose text
// is a JSON number (RFC 8259) are emitted bare. SQL NULL is null. Everything
// else, including non-finite floats (NaN, Infinity) and timestamp text, stays
// a JSON string. Empty string and NULL are distinct.
// =============================================================================

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace seahorse {

inline void append_json_u_escape(std::string& out, unsigned int cp) {
    static const char hex[] = "0123456789abcdef";
    out.push_back('\\');
    out.push_back('u');
    out.push_back(hex[(cp >> 12) & 0xF]);
    out.push_back(hex[(cp >> 8) & 0xF]);
    out.push_back(hex[(cp >> 4) & 0xF]);
    out.push_back(hex[cp & 0xF]);
}

// The sequence that starts at s[i]: its length in bytes, and whether it is
// well-formed UTF-8. An ill-formed one stands for a single U+FFFD.
struct Utf8Sequence {
    size_t length = 1;
    bool   well_formed = true;
};

inline Utf8Sequence utf8_sequence_at(const std::string& s, size_t i) {
    const unsigned char c = static_cast<unsigned char>(s[i]);
    if (c < 0x80) return {1, true};

    size_t need = 0;
    uint32_t cp = 0;
    uint32_t min_cp = 0;
    if ((c & 0xE0) == 0xC0) {
        need = 2; cp = c & 0x1Fu; min_cp = 0x80u;
    } else if ((c & 0xF0) == 0xE0) {
        need = 3; cp = c & 0x0Fu; min_cp = 0x800u;
    } else if ((c & 0xF8) == 0xF0) {
        need = 4; cp = c & 0x07u; min_cp = 0x10000u;
    } else {
        return {1, false};
    }
    if (i + need > s.size()) return {1, false};

    for (size_t k = 1; k < need; ++k) {
        const unsigned char cc = static_cast<unsigned char>(s[i + k]);
        if ((cc & 0xC0) != 0x80) return {1, false};
        cp = (cp << 6) | (cc & 0x3Fu);
    }
    const bool scalar = cp >= min_cp && cp <= 0x10FFFFu &&
                        !(cp >= 0xD800u && cp <= 0xDFFFu);
    return {need, scalar};
}

inline std::string json_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    size_t i = 0;
    while (i < s.size()) {
        const unsigned char c = static_cast<unsigned char>(s[i]);
        if (c == '"') { out += "\\\""; ++i; continue; }
        if (c == '\\') { out += "\\\\"; ++i; continue; }
        if (c < 0x20) { append_json_u_escape(out, c); ++i; continue; }

        const Utf8Sequence seq = utf8_sequence_at(s, i);
        if (seq.well_formed) out.append(s, i, seq.length);
        else append_json_u_escape(out, 0xFFFDu);
        i += seq.length;
    }
    return out;
}

// `s` as text PostgreSQL accepts: ill-formed UTF-8 becomes U+FFFD, exactly
// where json_escape would put one, and NUL, which no text column can hold, is
// dropped. The result is cut after a whole character to at most `max_chars`
// characters and `max_bytes` bytes.
inline std::string clean_utf8(const std::string& s,
                              size_t max_chars = std::string::npos,
                              size_t max_bytes = std::string::npos) {
    static const std::string replacement = "\xEF\xBF\xBD";
    std::string out;
    size_t chars = 0;
    size_t i = 0;
    while (i < s.size() && chars < max_chars) {
        const Utf8Sequence seq = utf8_sequence_at(s, i);
        const size_t at = i;
        i += seq.length;
        if (s[at] == '\0') continue;
        const size_t add = seq.well_formed ? seq.length : replacement.size();
        if (add > max_bytes - out.size()) break;
        if (seq.well_formed) out.append(s, at, seq.length);
        else out += replacement;
        ++chars;
    }
    return out;
}

// True when `s` is exactly one JSON number (RFC 8259). Rejects NaN, Infinity,
// leading zeros, leading plus, and surrounding whitespace so a caller can
// splice the text into a document without producing invalid JSON.
inline bool is_json_number(const std::string& s) {
    const size_t n = s.size();
    size_t i = 0;
    if (n == 0) return false;
    if (s[i] == '-') {
        ++i;
        if (i >= n) return false;
    }
    if (s[i] == '0') {
        ++i;
    } else if (s[i] >= '1' && s[i] <= '9') {
        while (i < n && s[i] >= '0' && s[i] <= '9') ++i;
    } else {
        return false;
    }
    if (i < n && s[i] == '.') {
        ++i;
        if (i >= n || s[i] < '0' || s[i] > '9') return false;
        while (i < n && s[i] >= '0' && s[i] <= '9') ++i;
    }
    if (i < n && (s[i] == 'e' || s[i] == 'E')) {
        ++i;
        if (i < n && (s[i] == '+' || s[i] == '-')) ++i;
        if (i >= n || s[i] < '0' || s[i] > '9') return false;
        while (i < n && s[i] >= '0' && s[i] <= '9') ++i;
    }
    return i == n;
}

// Stable PostgreSQL type OIDs (pg_type). Scalar integers and floats only;
// arrays, bool, text, and timestamp/timestamptz stay JSON strings.
inline bool pg_type_is_json_number(uint32_t oid) {
    switch (oid) {
        case 20:    // int8
        case 21:    // int2
        case 23:    // int4
        case 26:    // oid
        case 700:   // float4
        case 701:   // float8
        case 1700:  // numeric
            return true;
        default:
            return false;
    }
}

struct JsonCell {
    std::string name;
    std::string text;
    bool is_null = false;
    bool as_number = false;
};

inline void append_json_value(std::string& out, const JsonCell& cell) {
    if (cell.is_null) {
        out += "null";
        return;
    }
    if (cell.as_number && is_json_number(cell.text)) {
        out += cell.text;
        return;
    }
    out.push_back('"');
    out += json_escape(cell.text);
    out.push_back('"');
}

// Array of objects, the shape query_json has always returned.
inline std::string json_encode_table(const std::vector<std::vector<JsonCell>>& rows) {
    std::string json;
    json.push_back('[');
    for (size_t r = 0; r < rows.size(); ++r) {
        if (r) json.push_back(',');
        json.push_back('{');
        const std::vector<JsonCell>& row = rows[r];
        for (size_t c = 0; c < row.size(); ++c) {
            if (c) json.push_back(',');
            json.push_back('"');
            json += json_escape(row[c].name);
            json += "\":";
            append_json_value(json, row[c]);
        }
        json.push_back('}');
    }
    json.push_back(']');
    return json;
}

inline void append_utf8(std::string& out, uint32_t cp) {
    if (cp < 0x80u) {
        out.push_back(static_cast<char>(cp));
        return;
    }
    if (cp < 0x800u) {
        out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
    } else {
        if (cp < 0x10000u) {
            out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
        } else {
            out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
        }
        out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
    }
    out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
}

// True when s[i] starts "\uXXXX"; `unit` is then its UTF-16 code unit.
inline bool json_u_escape_at(const std::string& s, size_t i, uint32_t& unit) {
    if (s.size() < 6 || i > s.size() - 6 || s[i] != '\\' || s[i + 1] != 'u') return false;
    unit = 0;
    for (size_t k = i + 2; k < i + 6; ++k) {
        const char c = s[k];
        uint32_t digit = 0;
        if (c >= '0' && c <= '9') digit = static_cast<uint32_t>(c - '0');
        else if (c >= 'a' && c <= 'f') digit = static_cast<uint32_t>(c - 'a') + 10u;
        else if (c >= 'A' && c <= 'F') digit = static_cast<uint32_t>(c - 'A') + 10u;
        else return false;
        unit = (unit << 4) | digit;
    }
    return true;
}

// Phase 30: minimal JSON string-field extractor for REST bodies (no JSON dep).
// Decodes every JSON escape; half of a surrogate pair becomes U+FFFD. Returns
// "" if the field is absent, or if it contains a NUL: the value would end there
// wherever it is used as a C string.
inline std::string json_field(const std::string& body, const std::string& key) {
    std::string needle = "\"" + key + "\"";
    size_t k = body.find(needle);
    if (k == std::string::npos) return "";
    size_t colon = body.find(':', k + needle.size());
    if (colon == std::string::npos) return "";
    size_t i = colon + 1;
    while (i < body.size() && (body[i]==' '||body[i]=='\t'||body[i]=='\n'||body[i]=='\r')) i++;
    if (i >= body.size() || body[i] != '"') return "";
    i++;
    std::string out;
    while (i < body.size() && body[i] != '"') {
        uint32_t unit = 0;
        if (json_u_escape_at(body, i, unit)) {
            i += 6;
            uint32_t cp = unit;
            uint32_t low = 0;
            if (unit >= 0xD800u && unit <= 0xDBFFu && json_u_escape_at(body, i, low)
                && low >= 0xDC00u && low <= 0xDFFFu) {
                cp = 0x10000u + ((unit - 0xD800u) << 10) + (low - 0xDC00u);
                i += 6;
            } else if (unit >= 0xD800u && unit <= 0xDFFFu) {
                cp = 0xFFFDu;
            }
            append_utf8(out, cp);
        } else if (body[i] == '\\' && i + 1 < body.size()) {
            char n = body[i+1];
            if      (n=='"')  out += '"';
            else if (n=='\\') out += '\\';
            else if (n=='/')  out += '/';
            else if (n=='b')  out += '\b';
            else if (n=='f')  out += '\f';
            else if (n=='n')  out += '\n';
            else if (n=='t')  out += '\t';
            else if (n=='r')  out += '\r';
            else              out += n;
            i += 2;
        } else { out += body[i++]; }
    }
    return out.find('\0') == std::string::npos ? out : std::string();
}

// Raw JSON number after "key", or empty if that value is not a JSON number.
// Used so POST /api/alerts/disposition accepts the numeric id GET now emits.
inline std::string json_number_field(const std::string& body, const std::string& key) {
    const std::string needle = "\"" + key + "\"";
    size_t pos = 0;
    while (pos < body.size()) {
        const size_t k = body.find(needle, pos);
        if (k == std::string::npos) return "";
        const size_t after = k + needle.size();
        size_t colon = after;
        while (colon < body.size()) {
            const char c = body[colon];
            if (c != ' ' && c != '\t' && c != '\n' && c != '\r') break;
            ++colon;
        }
        if (colon >= body.size() || body[colon] != ':') {
            pos = after;
            continue;
        }
        size_t i = colon + 1;
        while (i < body.size()) {
            const char c = body[i];
            if (c != ' ' && c != '\t' && c != '\n' && c != '\r') break;
            ++i;
        }
        size_t end = i;
        while (end < body.size()) {
            const unsigned char c = static_cast<unsigned char>(body[end]);
            if (c == ',' || c == '}' || c == ']' ||
                c == ' ' || c == '\t' || c == '\n' || c == '\r') break;
            ++end;
        }
        const std::string lit = body.substr(i, end - i);
        if (is_json_number(lit)) return lit;
        pos = after;
    }
    return "";
}

} // namespace seahorse

#endif
