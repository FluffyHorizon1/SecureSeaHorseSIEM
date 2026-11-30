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

inline std::string json_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    const size_t n = s.size();
    size_t i = 0;
    while (i < n) {
        const unsigned char c = static_cast<unsigned char>(s[i]);
        if (c == '"') { out += "\\\""; ++i; continue; }
        if (c == '\\') { out += "\\\\"; ++i; continue; }
        if (c < 0x20) { append_json_u_escape(out, c); ++i; continue; }
        if (c < 0x80) { out.push_back(static_cast<char>(c)); ++i; continue; }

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
            append_json_u_escape(out, 0xFFFDu);
            ++i;
            continue;
        }

        if (i + need > n) {
            append_json_u_escape(out, 0xFFFDu);
            ++i;
            continue;
        }

        bool cont_ok = true;
        for (size_t k = 1; k < need; ++k) {
            const unsigned char cc = static_cast<unsigned char>(s[i + k]);
            if ((cc & 0xC0) != 0x80) { cont_ok = false; break; }
            cp = (cp << 6) | (cc & 0x3Fu);
        }
        if (!cont_ok || cp < min_cp || cp > 0x10FFFFu ||
            (cp >= 0xD800u && cp <= 0xDFFFu)) {
            append_json_u_escape(out, 0xFFFDu);
            i += cont_ok ? need : 1;
            continue;
        }
        out.append(s.data() + static_cast<std::ptrdiff_t>(i), need);
        i += need;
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
