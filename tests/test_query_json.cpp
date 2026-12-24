// query_json (PgStore) builds the JSON for /api/alerts, /api/threats, /api/ioc,
// /api/fim, /api/events, /api/anomalies, and executed /api/hunt. It has no
// socket or libpq dependency of its own: the encoder lives in json_util.h and
// query_json only fills JsonCell rows from the result set.
//
// This test round-trips those rows through a strict, dependency-free parser
// that rejects raw control characters inside strings (the same class of
// failure as Python's json.loads) and checks JSON types.
#include <cstdint>
#include <cstdio>
#include <string>
#include <utility>
#include <vector>

#include "json_util.h"
#include "test_util.h"

namespace {

enum class Kind { Null, String, Number, Bool, Object, Array };

struct Val {
    Kind kind = Kind::Null;
    std::string text;
    bool b = false;
    std::vector<std::pair<std::string, Val>> obj;
    std::vector<Val> arr;
};

int hex_nibble(unsigned char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

void append_utf8(std::string& out, uint32_t cp) {
    if (cp < 0x80) {
        out.push_back(static_cast<char>(cp));
    } else if (cp < 0x800) {
        out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp < 0x10000) {
        out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else {
        out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
}

struct Parser {
    explicit Parser(const std::string& s) : in(s) {}
    const std::string& in;
    size_t i = 0;
    std::string error;

    bool fail(const char* m) {
        if (error.empty()) error = std::string(m) + " at " + std::to_string(i);
        return false;
    }

    void skip() {
        while (i < in.size()) {
            unsigned char c = static_cast<unsigned char>(in[i]);
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') i++;
            else break;
        }
    }

    bool parse_string(std::string& out) {
        if (i >= in.size() || in[i] != '"') return fail("expected string");
        i++;
        out.clear();
        while (i < in.size()) {
            unsigned char c = static_cast<unsigned char>(in[i]);
            if (c < 0x20) return fail("raw control in string");
            if (c == '"') { i++; return true; }
            if (c != '\\') {
                out.push_back(static_cast<char>(c));
                i++;
                continue;
            }
            i++;
            if (i >= in.size()) return fail("truncated escape");
            char e = in[i++];
            switch (e) {
                case '"': case '\\': case '/': out.push_back(e); break;
                case 'b': out.push_back('\b'); break;
                case 'f': out.push_back('\f'); break;
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                case 'u': {
                    if (i + 4 > in.size()) return fail("short \\u");
                    int cp = 0;
                    for (int k = 0; k < 4; k++) {
                        int h = hex_nibble(static_cast<unsigned char>(in[i++]));
                        if (h < 0) return fail("bad \\u hex");
                        cp = (cp << 4) | h;
                    }
                    if (cp >= 0xD800 && cp <= 0xDBFF) {
                        if (!(i + 6 <= in.size() && in[i] == '\\' && in[i + 1] == 'u'))
                            return fail("lone high surrogate");
                        i += 2;
                        int lo = 0;
                        for (int k = 0; k < 4; k++) {
                            int h = hex_nibble(static_cast<unsigned char>(in[i++]));
                            if (h < 0) return fail("bad low surrogate");
                            lo = (lo << 4) | h;
                        }
                        if (lo < 0xDC00 || lo > 0xDFFF) return fail("bad low surrogate");
                        cp = 0x10000 + (((cp - 0xD800) << 10) | (lo - 0xDC00));
                    } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
                        return fail("lone low surrogate");
                    }
                    append_utf8(out, static_cast<uint32_t>(cp));
                    break;
                }
                default: return fail("bad escape");
            }
        }
        return fail("unterminated string");
    }

    bool parse_number(std::string& lit) {
        size_t start = i;
        if (i < in.size() && in[i] == '-') i++;
        if (i >= in.size() || in[i] < '0' || in[i] > '9') return fail("bad number");
        if (in[i] == '0') {
            i++;
        } else {
            while (i < in.size() && in[i] >= '0' && in[i] <= '9') i++;
        }
        if (i < in.size() && in[i] == '.') {
            i++;
            if (i >= in.size() || in[i] < '0' || in[i] > '9') return fail("bad fraction");
            while (i < in.size() && in[i] >= '0' && in[i] <= '9') i++;
        }
        if (i < in.size() && (in[i] == 'e' || in[i] == 'E')) {
            i++;
            if (i < in.size() && (in[i] == '+' || in[i] == '-')) i++;
            if (i >= in.size() || in[i] < '0' || in[i] > '9') return fail("bad exponent");
            while (i < in.size() && in[i] >= '0' && in[i] <= '9') i++;
        }
        lit = in.substr(start, i - start);
        return true;
    }

    bool parse_value(Val& out) {
        skip();
        if (i >= in.size()) return fail("unexpected end");
        unsigned char c = static_cast<unsigned char>(in[i]);
        if (c == '"') { out.kind = Kind::String; return parse_string(out.text); }
        if (c == '-' || (c >= '0' && c <= '9')) {
            out.kind = Kind::Number;
            return parse_number(out.text);
        }
        if (c == '{') return parse_object(out);
        if (c == '[') return parse_array(out);
        if (in.compare(i, 4, "null") == 0) { i += 4; out.kind = Kind::Null; return true; }
        if (in.compare(i, 4, "true") == 0) { i += 4; out.kind = Kind::Bool; out.b = true; return true; }
        if (in.compare(i, 5, "false") == 0) { i += 5; out.kind = Kind::Bool; out.b = false; return true; }
        return fail("bad value");
    }

    bool parse_object(Val& out) {
        if (i >= in.size() || in[i] != '{') return fail("expected object");
        i++;
        out.kind = Kind::Object;
        out.obj.clear();
        skip();
        if (i < in.size() && in[i] == '}') { i++; return true; }
        while (true) {
            skip();
            std::string key;
            if (!parse_string(key)) return false;
            skip();
            if (i >= in.size() || in[i] != ':') return fail("expected colon");
            i++;
            Val v;
            if (!parse_value(v)) return false;
            out.obj.push_back({std::move(key), std::move(v)});
            skip();
            if (i < in.size() && in[i] == ',') { i++; continue; }
            if (i < in.size() && in[i] == '}') { i++; return true; }
            return fail("expected comma or }");
        }
    }

    bool parse_array(Val& out) {
        if (i >= in.size() || in[i] != '[') return fail("expected array");
        i++;
        out.kind = Kind::Array;
        out.arr.clear();
        skip();
        if (i < in.size() && in[i] == ']') { i++; return true; }
        while (true) {
            Val v;
            if (!parse_value(v)) return false;
            out.arr.push_back(std::move(v));
            skip();
            if (i < in.size() && in[i] == ',') { i++; continue; }
            if (i < in.size() && in[i] == ']') { i++; return true; }
            return fail("expected comma or ]");
        }
    }
};

bool utf8_well_formed(const std::string& s) {
    const auto* p = reinterpret_cast<const unsigned char*>(s.data());
    size_t n = s.size();
    size_t i = 0;
    while (i < n) {
        unsigned char c = p[i];
        size_t need = 1;
        uint32_t cp = c;
        uint32_t min_cp = 0;
        if (c < 0x80) {
            i++;
            continue;
        } else if ((c & 0xE0) == 0xC0) {
            need = 2; cp = c & 0x1F; min_cp = 0x80;
        } else if ((c & 0xF0) == 0xE0) {
            need = 3; cp = c & 0x0F; min_cp = 0x800;
        } else if ((c & 0xF8) == 0xF0) {
            need = 4; cp = c & 0x07; min_cp = 0x10000;
        } else {
            return false;
        }
        if (i + need > n) return false;
        for (size_t k = 1; k < need; k++) {
            if ((p[i + k] & 0xC0) != 0x80) return false;
            cp = (cp << 6) | (p[i + k] & 0x3F);
        }
        if (cp < min_cp || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) return false;
        i += need;
    }
    return true;
}

bool has_raw_control(const std::string& s) {
    for (unsigned char c : s) if (c < 0x20) return true;
    return false;
}

const Val* field(const Val& obj, const std::string& name) {
    for (const auto& kv : obj.obj) if (kv.first == name) return &kv.second;
    return nullptr;
}

void show(const std::string& label, const std::string& s) {
    std::printf("    %s (%zu): ", label.c_str(), s.size());
    for (unsigned char c : s) {
        if (c >= 32 && c < 127) std::putchar(c);
        else std::printf("\\x%02x", c);
    }
    std::printf("\n");
}

void expect_eq(const std::string& got, const std::string& want, const char* what) {
    if (got == want) {
        seahorse_test::check(true, what, __FILE__, __LINE__);
        return;
    }
    std::printf("  [FAIL] %s\n", what);
    show("got ", got);
    show("want", want);
    seahorse_test::check(false, what, __FILE__, __LINE__);
}

seahorse::JsonCell cell(const char* name, const std::string& text, bool is_null, bool as_number) {
    seahorse::JsonCell c;
    c.name = name;
    c.text = text;
    c.is_null = is_null;
    c.as_number = as_number;
    return c;
}

bool parse_doc(const std::string& json, Val& out) {
    Parser p(json);
    if (!p.parse_value(out)) {
        std::printf("    parse error: %s\n", p.error.c_str());
        show("json", json);
        return false;
    }
    p.skip();
    if (p.i != json.size()) {
        std::printf("    trailing junk at %zu\n", p.i);
        return false;
    }
    return true;
}

std::string replacement() { return "\xEF\xBF\xBD"; }

} // namespace

int main() {
    std::printf("test_query_json\n");

    // Every C0 control is a \\u00XX escape, including NUL, newline, CR, and tab.
    for (int c = 0; c < 0x20; c++) {
        std::string raw(1, static_cast<char>(c));
        char want[8];
        std::snprintf(want, sizeof(want), "\\u%04x", c);
        std::string got = seahorse::json_escape(raw);
        if (got != want) {
            std::printf("  control U+%04X\n", c);
            show("got ", got);
            show("want", want);
        }
        CHECK(got == want);
    }

    CHECK(seahorse::json_escape("plain") == "plain");
    CHECK(seahorse::json_escape("a\"b") == "a\\\"b");
    CHECK(seahorse::json_escape("a\\b") == "a\\\\b");
    // A backslash immediately before a quote must not leave a raw quote.
    CHECK(seahorse::json_escape("\\") == "\\\\");
    CHECK(seahorse::json_escape("\\\"") == "\\\\\\\"");

    // Valid UTF-8 is preserved. Invalid sequences become U+FFFD so the JSON
    // document itself stays well-formed UTF-8 (one replacement per bad byte
    // when the byte is not part of an otherwise well-sized illegal sequence;
    // an overlong or surrogate sequence is one replacement).
    expect_eq(seahorse::json_escape("caf\xC3\xA9"), "caf\xC3\xA9", "utf8 cafe");
    expect_eq(seahorse::json_escape("\xF0\x9F\x94\x92"), "\xF0\x9F\x94\x92", "utf8 emoji");
    expect_eq(seahorse::json_escape("\xFF"), "\\ufffd", "lone 0xFF");
    expect_eq(seahorse::json_escape("\xFF\xFF"), "\\ufffd\\ufffd", "two lone 0xFF");
    expect_eq(seahorse::json_escape("\xC0\x80"), "\\ufffd", "overlong NUL");
    expect_eq(seahorse::json_escape("\xC2"), "\\ufffd", "truncated lead");
    expect_eq(seahorse::json_escape(std::string("ok\xFF!")), "ok\\ufffd!", "bad byte between ascii");
    expect_eq(seahorse::json_escape("\xED\xA0\x80"), "\\ufffd", "utf8 surrogate");
    expect_eq(seahorse::json_escape("\xC2 "), "\\ufffd ", "lead then non-continuation");
    CHECK(seahorse::json_escape(std::string(1, '\x7f')) == std::string(1, '\x7f'));

    // clean_utf8 is the same decoder for text bound to a statement: U+FFFD in
    // the same places, NUL gone, everything else (quotes, controls) as it was.
    expect_eq(seahorse::clean_utf8("caf\xC3\xA9 \xF0\x9F\x94\x92"), "caf\xC3\xA9 \xF0\x9F\x94\x92", "clean: valid text");
    expect_eq(seahorse::clean_utf8("a\"b\\\t\n"), "a\"b\\\t\n", "clean: ascii untouched");
    expect_eq(seahorse::clean_utf8("ok\xFF!"), "ok" + replacement() + "!", "clean: bad byte");
    expect_eq(seahorse::clean_utf8("\xC0\x80\xED\xA0\x80"), replacement() + replacement(), "clean: overlong, surrogate");
    expect_eq(seahorse::clean_utf8("\xE2\x82"), replacement() + replacement(), "clean: cut character");
    expect_eq(seahorse::clean_utf8(std::string("a\0b", 3)), "ab", "clean: NUL dropped");
    for (int c = 0x80; c < 0x100; c++)
        CHECK(utf8_well_formed(seahorse::clean_utf8(std::string(3, static_cast<char>(c)))));

    // Round-trip a hostile log line: quote breakout, backslash, every control,
    // a NUL, and non-ASCII text. The encoded document must be strict-JSON.
    std::string tricky = "x\",\"admin\":true\\";
    for (int c = 0; c < 0x20; c++) tricky.push_back(static_cast<char>(c));
    tricky += "caf\xC3\xA9 \xF0\x9F\x94\x92";

    std::vector<seahorse::JsonCell> row;
    row.push_back(cell("id", "42", false, true));
    row.push_back(cell("device_id", "1001", false, true));
    row.push_back(cell("timestamp_ms", "1732960000123", false, true));
    row.push_back(cell("confidence", "0.85", false, true));
    row.push_back(cell("old_size", "9223372036854775807", false, true));
    row.push_back(cell("score", "1.5e+2", false, true));
    row.push_back(cell("description", tricky, false, false));
    row.push_back(cell("analyst_id", "", true, false));
    row.push_back(cell("mitre_id", "", false, false));
    row.push_back(cell("severity", "high", false, false));
    row.push_back(cell("nan_score", "NaN", false, true));
    row.push_back(cell("inf_score", "Infinity", false, true));
    row.push_back(cell("bad_num", "01", false, true));
    row.push_back(cell("a\"b", "k", false, false));

    std::vector<seahorse::JsonCell> row2;
    row2.push_back(cell("id", "43", false, true));
    row2.push_back(cell("description", "second", false, false));

    std::string json = seahorse::json_encode_table({row, row2});
    CHECK(!has_raw_control(json));
    CHECK(utf8_well_formed(json));

    // Wire shape: numbers are bare, NULL is null, text stays quoted.
    CHECK(json.find("\"id\":42") != std::string::npos);
    CHECK(json.find("\"id\":\"42\"") == std::string::npos);
    CHECK(json.find("\"device_id\":1001") != std::string::npos);
    CHECK(json.find("\"timestamp_ms\":1732960000123") != std::string::npos);
    CHECK(json.find("\"confidence\":0.85") != std::string::npos);
    CHECK(json.find("\"old_size\":9223372036854775807") != std::string::npos);
    CHECK(json.find("\"score\":1.5e+2") != std::string::npos);
    CHECK(json.find("\"analyst_id\":null") != std::string::npos);
    CHECK(json.find("\"analyst_id\":\"\"") == std::string::npos);
    CHECK(json.find("\"severity\":\"high\"") != std::string::npos);
    CHECK(json.find("\"nan_score\":\"NaN\"") != std::string::npos);
    CHECK(json.find("\"inf_score\":\"Infinity\"") != std::string::npos);
    CHECK(json.find("\"bad_num\":\"01\"") != std::string::npos);
    CHECK(json.find("\"mitre_id\":\"\"") != std::string::npos);

    Val doc;
    CHECK(parse_doc(json, doc));
    CHECK(doc.arr.size() == 2);
    if (doc.arr.size() == 2) {
        const Val& a = doc.arr[0];
        CHECK(a.obj.size() == row.size());
        const Val* id = field(a, "id");
        const Val* dev = field(a, "device_id");
        const Val* ts = field(a, "timestamp_ms");
        const Val* conf = field(a, "confidence");
        const Val* olds = field(a, "old_size");
        const Val* score = field(a, "score");
        const Val* desc = field(a, "description");
        const Val* analyst = field(a, "analyst_id");
        const Val* mitre = field(a, "mitre_id");
        const Val* sev = field(a, "severity");
        const Val* nan = field(a, "nan_score");
        const Val* inf = field(a, "inf_score");
        const Val* bad = field(a, "bad_num");
        const Val* qname = field(a, "a\"b");
        CHECK(id && id->kind == Kind::Number && id->text == "42");
        CHECK(dev && dev->kind == Kind::Number && dev->text == "1001");
        CHECK(ts && ts->kind == Kind::Number && ts->text == "1732960000123");
        CHECK(conf && conf->kind == Kind::Number && conf->text == "0.85");
        CHECK(olds && olds->kind == Kind::Number && olds->text == "9223372036854775807");
        CHECK(score && score->kind == Kind::Number && score->text == "1.5e+2");
        CHECK(desc && desc->kind == Kind::String);
        if (desc) expect_eq(desc->text, tricky, "description round-trip");
        CHECK(analyst && analyst->kind == Kind::Null);
        CHECK(mitre && mitre->kind == Kind::String && mitre->text.empty());
        CHECK(sev && sev->kind == Kind::String && sev->text == "high");
        CHECK(nan && nan->kind == Kind::String && nan->text == "NaN");
        CHECK(inf && inf->kind == Kind::String && inf->text == "Infinity");
        CHECK(bad && bad->kind == Kind::String && bad->text == "01");
        CHECK(qname && qname->kind == Kind::String && qname->text == "k");
        // The quote-breakout attempt did not create an extra key.
        CHECK(field(a, "admin") == nullptr);

        const Val& b = doc.arr[1];
        const Val* id2 = field(b, "id");
        const Val* d2 = field(b, "description");
        CHECK(id2 && id2->kind == Kind::Number && id2->text == "43");
        CHECK(d2 && d2->kind == Kind::String && d2->text == "second");
    }

    CHECK(seahorse::json_encode_table({}) == "[]");

    // Invalid UTF-8 in a text cell survives as U+FFFD and still parses.
    {
        std::string bad_row = seahorse::json_encode_table(
            {{cell("description", "\xFF\xC0\x80", false, false)}});
        CHECK(!has_raw_control(bad_row));
        CHECK(utf8_well_formed(bad_row));
        CHECK(bad_row.find("\xFF") == std::string::npos);
        Val parsed;
        CHECK(parse_doc(bad_row, parsed));
        const Val* d = parsed.arr.size() == 1 ? field(parsed.arr[0], "description") : nullptr;
        CHECK(d && d->kind == Kind::String);
        if (d) expect_eq(d->text, replacement() + replacement(), "invalid utf8 -> U+FFFD");
    }

    // JSON number grammar used before a numeric column is emitted bare.
    CHECK(seahorse::is_json_number("0"));
    CHECK(seahorse::is_json_number("-0"));
    CHECK(seahorse::is_json_number("42"));
    CHECK(seahorse::is_json_number("-7"));
    CHECK(seahorse::is_json_number("0.5"));
    CHECK(seahorse::is_json_number("-0.5"));
    CHECK(seahorse::is_json_number("1e10"));
    CHECK(seahorse::is_json_number("1E-2"));
    CHECK(seahorse::is_json_number("1.5e+10"));
    CHECK(!seahorse::is_json_number(""));
    CHECK(!seahorse::is_json_number("01"));
    CHECK(!seahorse::is_json_number("+1"));
    CHECK(!seahorse::is_json_number("1."));
    CHECK(!seahorse::is_json_number(".5"));
    CHECK(!seahorse::is_json_number("NaN"));
    CHECK(!seahorse::is_json_number("Infinity"));
    CHECK(!seahorse::is_json_number("-Infinity"));
    CHECK(!seahorse::is_json_number("1e"));
    CHECK(!seahorse::is_json_number("1e+"));
    CHECK(!seahorse::is_json_number("--1"));
    CHECK(!seahorse::is_json_number("0x1"));
    CHECK(!seahorse::is_json_number(" 1"));
    CHECK(!seahorse::is_json_number("1 "));

    // Stable PostgreSQL type OIDs that query_json treats as JSON numbers.
    CHECK(seahorse::pg_type_is_json_number(20));    // int8  (id, timestamp_ms, sizes)
    CHECK(seahorse::pg_type_is_json_number(21));    // int2
    CHECK(seahorse::pg_type_is_json_number(23));    // int4  (device_id)
    CHECK(seahorse::pg_type_is_json_number(26));    // oid
    CHECK(seahorse::pg_type_is_json_number(700));   // float4
    CHECK(seahorse::pg_type_is_json_number(701));   // float8 (confidence)
    CHECK(seahorse::pg_type_is_json_number(1700));  // numeric
    CHECK(!seahorse::pg_type_is_json_number(16));   // bool
    CHECK(!seahorse::pg_type_is_json_number(25));   // text
    CHECK(!seahorse::pg_type_is_json_number(17));   // bytea
    CHECK(!seahorse::pg_type_is_json_number(1043)); // varchar
    CHECK(!seahorse::pg_type_is_json_number(1114)); // timestamp
    CHECK(!seahorse::pg_type_is_json_number(1184)); // timestamptz
    CHECK(!seahorse::pg_type_is_json_number(1007)); // int4[]

    // POST /api/alerts/disposition echoes the id. A numeric id from GET must
    // still be readable; a quoted id stays the job of the string extractor.
    CHECK(seahorse::json_number_field("{\"id\":42,\"disposition\":\"true_positive\"}", "id") == "42");
    CHECK(seahorse::json_number_field("{\"id\": 1732960000123 }", "id") == "1732960000123");
    CHECK(seahorse::json_number_field("{\"id\":-7}", "id") == "-7");
    CHECK(seahorse::json_number_field("{\"id\":\"42\"}", "id") == "");
    CHECK(seahorse::json_number_field("{\"id\":true}", "id") == "");
    CHECK(seahorse::json_number_field("{\"id\":42abc}", "id") == "");
    CHECK(seahorse::json_number_field("{}", "id") == "");

    // json_field reads the request bodies. Go escapes < > & and Python
    // everything outside ASCII, so both must arrive as the characters meant.
    const auto get = [](const std::string& value) {
        return seahorse::json_field("{\"query\": \"" + value + "\", \"x\":1}", "query");
    };
    expect_eq(get("confidence\\u003e0.7"), "confidence>0.7", "field: \\u003e");
    expect_eq(get("Verify\\u0026Pass\\u003C9\\u003E"), "Verify&Pass<9>", "field: mixed case hex");
    expect_eq(get("M\\u00fcller \\u20ac"), "M\xC3\xBCller \xE2\x82\xAC", "field: two and three bytes");
    expect_eq(get("\\ud83d\\udd12!"), "\xF0\x9F\x94\x92!", "field: surrogate pair");
    expect_eq(get("a\\ud83d"), "a" + replacement(), "field: lone high surrogate");
    expect_eq(get("\\udd12b"), replacement() + "b", "field: lone low surrogate");
    expect_eq(get("\\ud83d\\u0041"), replacement() + "A", "field: high surrogate, then a letter");
    expect_eq(get("\\ud83d\\ud83d\\udd12"), replacement() + "\xF0\x9F\x94\x92", "field: high, then a pair");
    expect_eq(get("\\\"\\\\\\/\\b\\f\\n\\r\\t"), "\"\\/\b\f\n\r\t", "field: short escapes");
    expect_eq(get("caf\xC3\xA9"), "caf\xC3\xA9", "field: raw UTF-8");
    expect_eq(get("\\\\u003e"), "\\u003e", "field: escaped backslash before u");
    // A NUL would cut the value short wherever it is used as a C string.
    expect_eq(get("root\\u0000x"), "", "field: escaped NUL refused");
    expect_eq(get(std::string("root\0x", 6)), "", "field: raw NUL refused");
    // Not JSON: read as before.
    expect_eq(get("\\u00g1"), "u00g1", "field: not four hex digits");
    expect_eq(seahorse::json_field("{\"query\":\"\\u00", "query"), "u00", "field: body cut off");
    expect_eq(seahorse::json_field("{\"query\":5}", "query"), "", "field: not a string");

    TEST_MAIN_RETURN();
}
