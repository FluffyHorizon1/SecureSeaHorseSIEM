#pragma once

// =============================================================================
// chimera_json.h -- strict JSON for chimera.event/1 and RFC 8785 (JCS)
// =============================================================================
// One value, no duplicate object members (I-JSON), no non-integer numbers.
// Integers must fit in ±(2^53−1) so a signature input is unambiguous.
// JCS sorts object members by UTF-16 code units and escapes only the RFC 8785
// set. Callers that need the signing input remove the top-level "sig" member
// from the parsed value; they do not re-serialise a typed struct.
// Public entry points do not throw.
// =============================================================================

#include <algorithm>
#include <cstdint>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace seahorse::chimera {

inline constexpr uint64_t kJsonSafeInt = 9007199254740991ULL; // 2^53 - 1
inline constexpr size_t kJsonMaxBytes = 65536;
inline constexpr int kJsonMaxDepth = 32;

enum class JType { Null, Bool, Number, String, Array, Object };

struct JVal {
    JType type = JType::Null;
    bool b = false;
    bool negative = false;
    uint64_t uval = 0;     // magnitude when type == Number
    std::string digits;    // canonical decimal magnitude, no leading zeros
    std::string str;
    std::vector<JVal> arr;
    std::vector<std::pair<std::string, JVal>> obj;
};

struct JsonParse {
    bool ok = false;
    std::string error; // stable token
    JVal value;
};

inline const JVal* j_get(const JVal& o, const char* key) {
    if (o.type != JType::Object || !key) return nullptr;
    for (const auto& kv : o.obj)
        if (kv.first == key) return &kv.second;
    return nullptr;
}

inline JVal* j_get_mut(JVal& o, const char* key) {
    if (o.type != JType::Object || !key) return nullptr;
    for (auto& kv : o.obj)
        if (kv.first == key) return &kv.second;
    return nullptr;
}

inline bool j_erase(JVal& o, const char* key) {
    if (o.type != JType::Object || !key) return false;
    for (auto it = o.obj.begin(); it != o.obj.end(); ++it) {
        if (it->first == key) {
            o.obj.erase(it);
            return true;
        }
    }
    return false;
}

// True when every member name is in `allow`. On failure `bad` is set only for
// the caller's own diagnostics; do not write it to a log.
inline bool j_keys_allowed(const JVal& o, std::initializer_list<const char*> allow,
                           std::string* bad = nullptr) {
    if (o.type != JType::Object) return false;
    for (const auto& kv : o.obj) {
        bool found = false;
        for (const char* a : allow) {
            if (a && kv.first == a) { found = true; break; }
        }
        if (!found) {
            if (bad) *bad = kv.first;
            return false;
        }
    }
    return true;
}

inline bool j_u64(const JVal& v, uint64_t maxv, uint64_t& out) {
    if (v.type != JType::Number || v.negative) return false;
    if (v.uval > maxv) return false;
    out = v.uval;
    return true;
}

inline bool j_str(const JVal& v, std::string& out) {
    if (v.type != JType::String) return false;
    out = v.str;
    return true;
}

inline bool j_bool(const JVal& v, bool& out) {
    if (v.type != JType::Bool) return false;
    out = v.b;
    return true;
}

namespace json_detail {

inline void append_utf8(std::string& out, uint32_t cp) {
    if (cp <= 0x7Fu) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FFu) {
        out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0xFFFFu) {
        out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else {
        out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    }
}

// Decode one UTF-8 sequence. Rejects overlong forms, surrogates, and
// code points above U+10FFFF. `i` advances by the sequence length.
inline bool decode_utf8(const std::string& s, size_t& i, uint32_t& cp) {
    if (i >= s.size()) return false;
    const auto c = static_cast<unsigned char>(s[i]);
    size_t need = 0;
    uint32_t min_cp = 0;
    if (c < 0x80u) {
        cp = c;
        ++i;
        return true;
    }
    if ((c & 0xE0u) == 0xC0u) { need = 2; cp = c & 0x1Fu; min_cp = 0x80u; }
    else if ((c & 0xF0u) == 0xE0u) { need = 3; cp = c & 0x0Fu; min_cp = 0x800u; }
    else if ((c & 0xF8u) == 0xF0u) { need = 4; cp = c & 0x07u; min_cp = 0x10000u; }
    else return false;
    if (i + need > s.size()) return false;
    for (size_t k = 1; k < need; ++k) {
        const auto cc = static_cast<unsigned char>(s[i + k]);
        if ((cc & 0xC0u) != 0x80u) return false;
        cp = (cp << 6) | (cc & 0x3Fu);
    }
    if (cp < min_cp || cp > 0x10FFFFu || (cp >= 0xD800u && cp <= 0xDFFFu)) return false;
    i += need;
    return true;
}

inline bool utf8_ok(const std::string& s) {
    size_t i = 0;
    uint32_t cp = 0;
    while (i < s.size()) {
        if (!decode_utf8(s, i, cp)) return false;
    }
    return true;
}

inline void append_u00(std::string& out, unsigned cp) {
    static const char* hex = "0123456789abcdef";
    out += "\\u00";
    out.push_back(hex[(cp >> 4) & 0xF]);
    out.push_back(hex[cp & 0xF]);
}

inline void append_jcs_string(std::string& out, const std::string& s) {
    out.push_back('"');
    size_t i = 0;
    while (i < s.size()) {
        const auto c = static_cast<unsigned char>(s[i]);
        if (c == '"') { out += "\\\""; ++i; continue; }
        if (c == '\\') { out += "\\\\"; ++i; continue; }
        if (c == '\b') { out += "\\b"; ++i; continue; }
        if (c == '\t') { out += "\\t"; ++i; continue; }
        if (c == '\n') { out += "\\n"; ++i; continue; }
        if (c == '\f') { out += "\\f"; ++i; continue; }
        if (c == '\r') { out += "\\r"; ++i; continue; }
        if (c < 0x20u) { append_u00(out, c); ++i; continue; }
        uint32_t cp = 0;
        size_t j = i;
        if (!decode_utf8(s, j, cp)) {
            // Parser rejects ill-formed UTF-8. A hand-built value still emits
            // a replacement so JCS does not copy a partial sequence.
            append_u00(out, 0); // unreachable for parsed values; keep output valid
            out.resize(out.size() - 6);
            out += "\\ufffd";
            ++i;
            continue;
        }
        out.append(s, i, j - i);
        i = j;
    }
    out.push_back('"');
}

inline bool utf16_less(const std::string& a, const std::string& b) {
    std::u16string ua;
    std::u16string ub;
    auto fill = [](const std::string& s, std::u16string& u) {
        size_t i = 0;
        uint32_t cp = 0;
        while (i < s.size()) {
            if (!decode_utf8(s, i, cp)) { u.push_back(0xFFFD); return; }
            if (cp <= 0xFFFFu) {
                u.push_back(static_cast<char16_t>(cp));
            } else {
                cp -= 0x10000u;
                u.push_back(static_cast<char16_t>(0xD800u + (cp >> 10)));
                u.push_back(static_cast<char16_t>(0xDC00u + (cp & 0x3FFu)));
            }
        }
    };
    fill(a, ua);
    fill(b, ub);
    return ua < ub;
}

inline void jcs_into(const JVal& v, std::string& out);

inline void jcs_into(const JVal& v, std::string& out) {
    switch (v.type) {
    case JType::Null: out += "null"; break;
    case JType::Bool: out += v.b ? "true" : "false"; break;
    case JType::Number:
        if (v.negative) out.push_back('-');
        out += v.digits;
        break;
    case JType::String: append_jcs_string(out, v.str); break;
    case JType::Array: {
        out.push_back('[');
        for (size_t i = 0; i < v.arr.size(); ++i) {
            if (i) out.push_back(',');
            jcs_into(v.arr[i], out);
        }
        out.push_back(']');
        break;
    }
    case JType::Object: {
        std::vector<size_t> idx(v.obj.size());
        for (size_t i = 0; i < idx.size(); ++i) idx[i] = i;
        std::sort(idx.begin(), idx.end(), [&](size_t a, size_t b) {
            return utf16_less(v.obj[a].first, v.obj[b].first);
        });
        out.push_back('{');
        for (size_t n = 0; n < idx.size(); ++n) {
            if (n) out.push_back(',');
            append_jcs_string(out, v.obj[idx[n]].first);
            out.push_back(':');
            jcs_into(v.obj[idx[n]].second, out);
        }
        out.push_back('}');
        break;
    }
    }
}

class Parser {
public:
    explicit Parser(const std::string& in) : s_(in) {}

    bool parse(JVal& out, std::string& err) {
        skip_ws();
        if (!value(out)) { err = err_; return false; }
        skip_ws();
        if (i_ != s_.size()) { err = "trailing"; return false; }
        return true;
    }

private:
    const std::string& s_;
    size_t i_ = 0;
    int depth_ = 0;
    std::string err_ = "syntax";

    bool fail(const char* e) { err_ = e; return false; }

    void skip_ws() {
        while (i_ < s_.size()) {
            const char c = s_[i_];
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') ++i_;
            else break;
        }
    }

    bool value(JVal& out) {
        if (i_ >= s_.size()) return fail("eof");
        const char c = s_[i_];
        if (c == '{') return object(out);
        if (c == '[') return array(out);
        if (c == '"') return string_val(out);
        if (c == 't') return literal(out, "true", JType::Bool, true);
        if (c == 'f') return literal(out, "false", JType::Bool, false);
        if (c == 'n') return literal(out, "null", JType::Null, false);
        if (c == '-' || (c >= '0' && c <= '9')) return number(out);
        return fail("syntax");
    }

    bool literal(JVal& out, const char* lit, JType ty, bool b) {
        const size_t n = std::char_traits<char>::length(lit);
        if (i_ + n > s_.size() || s_.compare(i_, n, lit) != 0) return fail("syntax");
        i_ += n;
        out = JVal{};
        out.type = ty;
        out.b = b;
        return true;
    }

    bool number(JVal& out) {
        const size_t start = i_;
        bool neg = false;
        if (s_[i_] == '-') {
            neg = true;
            ++i_;
            if (i_ >= s_.size()) return fail("number");
        }
        if (s_[i_] == '0') {
            ++i_;
            if (i_ < s_.size() && s_[i_] >= '0' && s_[i_] <= '9') return fail("number");
        } else if (s_[i_] >= '1' && s_[i_] <= '9') {
            while (i_ < s_.size() && s_[i_] >= '0' && s_[i_] <= '9') ++i_;
        } else {
            return fail("number");
        }
        if (i_ < s_.size() && (s_[i_] == '.' || s_[i_] == 'e' || s_[i_] == 'E'))
            return fail("number");
        std::string digits = s_.substr(start + (neg ? 1 : 0), i_ - start - (neg ? 1 : 0));
        if (neg && digits == "0") return fail("number"); // minus zero
        uint64_t mag = 0;
        for (char ch : digits) {
            const uint64_t d = static_cast<unsigned>(ch - '0');
            if (mag > (kJsonSafeInt - d) / 10ull) return fail("number");
            mag = mag * 10ull + d;
        }
        if (mag > kJsonSafeInt) return fail("number");
        out = JVal{};
        out.type = JType::Number;
        out.negative = neg;
        out.uval = mag;
        out.digits = std::move(digits);
        return true;
    }

    bool hex4(uint32_t& cp) {
        if (i_ + 4 > s_.size()) return false;
        cp = 0;
        for (int k = 0; k < 4; ++k) {
            const unsigned char c = static_cast<unsigned char>(s_[i_ + static_cast<size_t>(k)]);
            uint32_t d = 0;
            if (c >= '0' && c <= '9') d = c - '0';
            else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
            else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
            else return false;
            cp = (cp << 4) | d;
        }
        i_ += 4;
        return true;
    }

    bool string_into(std::string& dest) {
        if (i_ >= s_.size() || s_[i_] != '"') return fail("syntax");
        ++i_;
        dest.clear();
        while (i_ < s_.size()) {
            const auto c = static_cast<unsigned char>(s_[i_]);
            if (c == '"') { ++i_; return utf8_ok(dest) ? true : fail("utf8"); }
            if (c == '\\') {
                ++i_;
                if (i_ >= s_.size()) return fail("escape");
                const char e = s_[i_++];
                switch (e) {
                case '"': case '\\': case '/': dest.push_back(e); break;
                case 'b': dest.push_back('\b'); break;
                case 'f': dest.push_back('\f'); break;
                case 'n': dest.push_back('\n'); break;
                case 'r': dest.push_back('\r'); break;
                case 't': dest.push_back('\t'); break;
                case 'u': {
                    uint32_t cp = 0;
                    if (!hex4(cp)) return fail("escape");
                    if (cp >= 0xDC00u && cp <= 0xDFFFu) return fail("escape");
                    if (cp >= 0xD800u && cp <= 0xDBFFu) {
                        if (i_ + 2 > s_.size() || s_[i_] != '\\' || s_[i_ + 1] != 'u')
                            return fail("escape");
                        i_ += 2;
                        uint32_t lo = 0;
                        if (!hex4(lo) || lo < 0xDC00u || lo > 0xDFFFu) return fail("escape");
                        cp = 0x10000u + (((cp - 0xD800u) << 10) | (lo - 0xDC00u));
                    }
                    append_utf8(dest, cp);
                    break;
                }
                default: return fail("escape");
                }
                continue;
            }
            if (c < 0x20u) return fail("control");
            uint32_t cp = 0;
            if (!decode_utf8(s_, i_, cp)) return fail("utf8");
            append_utf8(dest, cp);
        }
        return fail("eof");
    }

    bool string_val(JVal& out) {
        out = JVal{};
        out.type = JType::String;
        return string_into(out.str);
    }

    bool object(JVal& out) {
        if (++depth_ > kJsonMaxDepth) return fail("depth");
        ++i_; // '{'
        out = JVal{};
        out.type = JType::Object;
        skip_ws();
        if (i_ < s_.size() && s_[i_] == '}') { ++i_; --depth_; return true; }
        std::set<std::string> seen;
        while (i_ < s_.size()) {
            skip_ws();
            std::string key;
            if (!string_into(key)) return false;
            if (!seen.insert(key).second) return fail("duplicate");
            skip_ws();
            if (i_ >= s_.size() || s_[i_] != ':') return fail("syntax");
            ++i_;
            skip_ws();
            JVal child;
            if (!value(child)) return false;
            out.obj.emplace_back(std::move(key), std::move(child));
            skip_ws();
            if (i_ >= s_.size()) return fail("eof");
            if (s_[i_] == ',') { ++i_; continue; }
            if (s_[i_] == '}') { ++i_; --depth_; return true; }
            return fail("syntax");
        }
        return fail("eof");
    }

    bool array(JVal& out) {
        if (++depth_ > kJsonMaxDepth) return fail("depth");
        ++i_;
        out = JVal{};
        out.type = JType::Array;
        skip_ws();
        if (i_ < s_.size() && s_[i_] == ']') { ++i_; --depth_; return true; }
        while (i_ < s_.size()) {
            skip_ws();
            JVal child;
            if (!value(child)) return false;
            out.arr.push_back(std::move(child));
            skip_ws();
            if (i_ >= s_.size()) return fail("eof");
            if (s_[i_] == ',') { ++i_; continue; }
            if (s_[i_] == ']') { ++i_; --depth_; return true; }
            return fail("syntax");
        }
        return fail("eof");
    }
};

inline JsonParse parse_json_inner(const std::string& in) {
    JsonParse r;
    if (in.size() > kJsonMaxBytes) { r.error = "size"; return r; }
    Parser p(in);
    if (!p.parse(r.value, r.error)) return r;
    r.ok = true;
    r.error.clear();
    return r;
}

} // namespace json_detail

inline JsonParse parse_json(const std::string& in) {
    try {
        return json_detail::parse_json_inner(in);
    } catch (...) {
        JsonParse r;
        r.error = "internal";
        return r;
    }
}

inline std::string jcs(const JVal& v) {
    std::string out;
    out.reserve(256);
    json_detail::jcs_into(v, out);
    return out;
}

// RFC 8785 of `root` with a top-level "sig" member removed. Empty when `root`
// is not an object.
inline std::string signing_input(const JVal& root) {
    if (root.type != JType::Object) return {};
    JVal copy;
    copy.type = JType::Object;
    copy.obj.reserve(root.obj.size());
    for (const auto& kv : root.obj) {
        if (kv.first == "sig") continue;
        copy.obj.push_back(kv);
    }
    return jcs(copy);
}

inline bool payload_utf8(const std::string& s) {
    return json_detail::utf8_ok(s);
}

} // namespace seahorse::chimera
