#ifndef SCS_TLS_HANDSHAKE_H
#define SCS_TLS_HANDSHAKE_H

// =============================================================================
// SCS SIEM -- passive TLS handshake metadata (HAN-189)
// =============================================================================
// Reads the parts of a TLS handshake that travel in the clear:
//   ClientHello : SNI, offered version, cipher suites, extensions -> JA3, JA4
//   ServerHello : chosen version, cipher, extensions            -> JA3S, JA4S
//   Certificate : TLS 1.2 and older only (TLS 1.3 encrypts it)  -> subject,
//                 issuer, validity, self-signed
// Nothing here decrypts anything, and nothing is ever sent on the network.
// Every length is checked: handshake bytes come from the network and are hostile.
// =============================================================================

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#include <algorithm>
#include <ctime>

#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

namespace tlsmeta {

constexpr size_t kMaxHandshake = 65536;   // a hello or certificate chain larger than this is dropped
constexpr size_t kMaxRecordsBytes = 131072;

inline bool is_grease(uint16_t v) {
    return (v & 0x0f0f) == 0x0a0a && ((v >> 8) & 0xff) == (v & 0xff);
}

inline std::string hex_lower(const unsigned char* d, size_t n) {
    static const char* h = "0123456789abcdef";
    std::string s;
    s.reserve(n * 2);
    for (size_t i = 0; i < n; ++i) { s.push_back(h[d[i] >> 4]); s.push_back(h[d[i] & 15]); }
    return s;
}

inline std::string md5_hex(const std::string& s) {
    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned int n = 0;
    EVP_Digest(s.data(), s.size(), out, &n, EVP_md5(), nullptr);
    return hex_lower(out, n);
}

inline std::string sha256_12(const std::string& s) {
    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned int n = 0;
    EVP_Digest(s.data(), s.size(), out, &n, EVP_sha256(), nullptr);
    return hex_lower(out, 6);
}

inline std::string hex4(uint16_t v) {
    unsigned char b[2] = { static_cast<unsigned char>(v >> 8), static_cast<unsigned char>(v & 0xff) };
    return hex_lower(b, 2);
}

// Cursor over a byte range. ok() turns false on the first short read.
struct Cur {
    const uint8_t* p;
    size_t n;
    size_t i = 0;
    bool bad = false;
    Cur(const uint8_t* p_, size_t n_) : p(p_), n(n_) {}
    size_t left() const { return bad ? 0 : n - i; }
    uint8_t u8() { if (bad || n - i < 1) { bad = true; return 0; } return p[i++]; }
    uint16_t u16() { uint16_t a = u8(); uint16_t b = u8(); return static_cast<uint16_t>((a << 8) | b); }
    uint32_t u24() { uint32_t a = u8(); uint32_t b = u8(); uint32_t c = u8(); return (a << 16) | (b << 8) | c; }
    const uint8_t* take(size_t k) {
        if (bad || n - i < k) { bad = true; return nullptr; }
        const uint8_t* r = p + i; i += k; return r;
    }
};

struct Extension {
    uint16_t type;
    std::vector<uint8_t> data;  // owned: the message buffer may be reused
    size_t len = 0;
};

struct ClientHelloInfo {
    bool ok = false;
    uint16_t legacy_version = 0;
    std::vector<uint16_t> ciphers;
    std::vector<Extension> exts;
    std::string sni;
    bool has_sni_ext = false;
};

struct ServerHelloInfo {
    bool ok = false;
    bool hello_retry = false;
    uint16_t legacy_version = 0;
    uint16_t cipher = 0;
    std::vector<Extension> exts;
};

inline bool parse_extensions(Cur& c, std::vector<Extension>& out) {
    if (c.left() == 0) return true;  // no extensions at all (old servers)
    uint16_t total = c.u16();
    if (c.bad || c.left() < total) return false;
    Cur e(c.p + c.i, total);
    c.i += total;
    while (e.left() > 0) {
        uint16_t t = e.u16();
        uint16_t l = e.u16();
        const uint8_t* d = e.take(l);
        if (e.bad) return false;
        out.push_back({t, d ? std::vector<uint8_t>(d, d + l) : std::vector<uint8_t>(), l});
        if (out.size() > 256) return false;
    }
    return true;
}

// msg points at a handshake message (type byte included).
inline ClientHelloInfo parse_client_hello(const uint8_t* msg, size_t n) {
    ClientHelloInfo h;
    Cur c(msg, n);
    if (c.u8() != 1) return h;
    uint32_t len = c.u24();
    if (c.bad || c.left() < len) return h;
    Cur b(msg + 4, len);
    h.legacy_version = b.u16();
    if (!b.take(32)) return h;
    uint8_t sid = b.u8();
    if (!b.take(sid)) return h;
    uint16_t cl = b.u16();
    if (b.bad || cl % 2 || b.left() < cl) return h;
    for (uint16_t k = 0; k < cl; k += 2) h.ciphers.push_back(b.u16());
    uint8_t comp = b.u8();
    if (!b.take(comp)) return h;
    if (!parse_extensions(b, h.exts)) return h;
    for (const auto& e : h.exts) {
        if (e.type != 0) continue;
        h.has_sni_ext = true;
        Cur s(e.data.data(), e.len);
        uint16_t list = s.u16();
        if (s.bad || list > s.left()) break;
        Cur l(e.data.data() + 2, list);
        while (l.left() > 0) {
            uint8_t kind = l.u8();
            uint16_t nl = l.u16();
            const uint8_t* nm = l.take(nl);
            if (l.bad) break;
            if (kind == 0 && nl > 0 && nl <= 255) {
                bool printable = true;
                for (uint16_t k = 0; k < nl; ++k)
                    if (nm[k] <= 0x20 || nm[k] >= 0x7f || nm[k] == '"' || nm[k] == '\\') printable = false;
                if (printable) h.sni.assign(reinterpret_cast<const char*>(nm), nl);
                break;
            }
        }
        break;
    }
    h.ok = !b.bad;
    return h;
}

inline ServerHelloInfo parse_server_hello(const uint8_t* msg, size_t n) {
    ServerHelloInfo h;
    Cur c(msg, n);
    if (c.u8() != 2) return h;
    uint32_t len = c.u24();
    if (c.bad || c.left() < len) return h;
    Cur b(msg + 4, len);
    h.legacy_version = b.u16();
    const uint8_t* rnd = b.take(32);
    if (!rnd) return h;
    static const uint8_t hrr[32] = {
        0xCF,0x21,0xAD,0x74,0xE5,0x9A,0x61,0x11,0xBE,0x1D,0x8C,0x02,0x1E,0x65,0xB8,0x91,
        0xC2,0xA2,0x11,0x16,0x7A,0xBB,0x8C,0x5E,0x07,0x9E,0x09,0xE2,0xC8,0xA8,0x33,0x9C};
    h.hello_retry = std::memcmp(rnd, hrr, 32) == 0;
    uint8_t sid = b.u8();
    if (!b.take(sid)) return h;
    h.cipher = b.u16();
    b.u8();  // compression
    if (b.bad) return h;
    if (!parse_extensions(b, h.exts)) return h;
    h.ok = true;
    return h;
}

inline std::string join_dec(const std::vector<uint16_t>& v) {
    std::string s;
    for (size_t i = 0; i < v.size(); ++i) { if (i) s.push_back('-'); s += std::to_string(v[i]); }
    return s;
}

// JA3 = MD5(SSLVersion,Ciphers,Extensions,EllipticCurves,EllipticCurvePointFormats)
inline std::string ja3(const ClientHelloInfo& h) {
    std::vector<uint16_t> ciphers, exts, curves, formats;
    for (auto c : h.ciphers) if (!is_grease(c)) ciphers.push_back(c);
    for (const auto& e : h.exts) {
        if (!is_grease(e.type)) exts.push_back(e.type);
        if (e.type == 10) {
            Cur c(e.data.data(), e.len);
            uint16_t l = c.u16();
            if (!c.bad && l <= c.left() && l % 2 == 0)
                for (uint16_t k = 0; k < l; k += 2) { uint16_t g = c.u16(); if (!is_grease(g)) curves.push_back(g); }
        } else if (e.type == 11) {
            Cur c(e.data.data(), e.len);
            uint8_t l = c.u8();
            if (!c.bad && l <= c.left())
                for (uint8_t k = 0; k < l; ++k) formats.push_back(c.u8());
        }
    }
    std::string s = std::to_string(h.legacy_version) + "," + join_dec(ciphers) + "," + join_dec(exts) + "," +
                    join_dec(curves) + "," + join_dec(formats);
    return md5_hex(s);
}


// JA3S = MD5(SSLVersion,Cipher,Extensions)
inline std::string ja3s(const ServerHelloInfo& h) {
    std::vector<uint16_t> exts;
    for (const auto& e : h.exts) if (!is_grease(e.type)) exts.push_back(e.type);
    return md5_hex(std::to_string(h.legacy_version) + "," + std::to_string(h.cipher) + "," + join_dec(exts));
}

inline std::string version_code(uint16_t v) {
    switch (v) {
        case 0x0304: return "13";
        case 0x0303: return "12";
        case 0x0302: return "11";
        case 0x0301: return "10";
        case 0x0300: return "s3";
        case 0x0002: return "s2";
        default: return "00";
    }
}

inline uint16_t negotiated_version_client(const ClientHelloInfo& h) {
    uint16_t best = 0;
    for (const auto& e : h.exts) {
        if (e.type != 43) continue;
        Cur c(e.data.data(), e.len);
        uint8_t l = c.u8();
        if (c.bad || l > c.left()) break;
        for (uint8_t k = 0; k + 1 < l + 1 && k + 1 < l; k += 2) {
            uint16_t v = c.u16();
            if (!is_grease(v) && v > best && v <= 0x0304) best = v;
        }
    }
    return best ? best : h.legacy_version;
}

inline uint16_t negotiated_version_server(const ServerHelloInfo& h) {
    for (const auto& e : h.exts) {
        if (e.type != 43 || e.len < 2) continue;
        return static_cast<uint16_t>((e.data[0] << 8) | e.data[1]);
    }
    return h.legacy_version;
}

inline bool alpn_char_ok(uint8_t c) {
    return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

// First and last characters of the first ALPN value, "00" when there is none.
inline std::string alpn_code(const std::vector<Extension>& exts) {
    for (const auto& e : exts) {
        if (e.type != 16) continue;
        Cur c(e.data.data(), e.len);
        c.u16();
        uint8_t l = c.u8();
        const uint8_t* v = c.take(l);
        if (c.bad || l == 0) return "00";
        uint8_t f = v[0], la = v[l - 1];
        if (alpn_char_ok(f) && alpn_char_ok(la)) return std::string(1, static_cast<char>(f)) + static_cast<char>(la);
        std::string fh = hex_lower(&f, 1), lh = hex_lower(&la, 1);
        return std::string(1, fh[0]) + lh[1];
    }
    return "00";
}

inline std::string two_digits(size_t n) {
    if (n > 99) n = 99;
    char b[4];
    std::snprintf(b, sizeof b, "%02zu", n);
    return b;
}

// JA4 (FoxIO), TCP: t<ver><d|i><ciphers><exts><alpn>_<cipher hash>_<ext hash>
inline std::string ja4(const ClientHelloInfo& h) {
    std::vector<std::string> ciphers, exts, sigs;
    for (auto c : h.ciphers) if (!is_grease(c)) ciphers.push_back(hex4(c));
    size_t ext_count = 0;
    for (const auto& e : h.exts) {
        if (is_grease(e.type)) continue;
        ++ext_count;
        if (e.type == 13) {
            Cur c(e.data.data(), e.len);
            uint16_t l = c.u16();
            if (!c.bad && l <= c.left() && l % 2 == 0)
                for (uint16_t k = 0; k < l; k += 2) sigs.push_back(hex4(c.u16()));
        }
        if (e.type != 0 && e.type != 16) exts.push_back(hex4(e.type));
    }
    std::string a = "t" + version_code(negotiated_version_client(h)) + (h.has_sni_ext ? "d" : "i") +
                    two_digits(ciphers.size()) + two_digits(ext_count) + alpn_code(h.exts);
    std::string b = "000000000000";
    if (!ciphers.empty()) {
        std::sort(ciphers.begin(), ciphers.end());
        std::string s;
        for (size_t i = 0; i < ciphers.size(); ++i) { if (i) s.push_back(','); s += ciphers[i]; }
        b = sha256_12(s);
    }
    std::string c = "000000000000";
    if (!exts.empty()) {
        std::sort(exts.begin(), exts.end());
        std::string s;
        for (size_t i = 0; i < exts.size(); ++i) { if (i) s.push_back(','); s += exts[i]; }
        if (!sigs.empty()) {
            s.push_back('_');
            for (size_t i = 0; i < sigs.size(); ++i) { if (i) s.push_back(','); s += sigs[i]; }
        }
        c = sha256_12(s);
    }
    return a + "_" + b + "_" + c;
}

// JA4S: t<ver><exts><alpn>_<cipher>_<ext hash of extensions in order>
inline std::string ja4s(const ServerHelloInfo& h) {
    size_t ext_count = 0;
    std::string s;
    for (const auto& e : h.exts) {
        if (is_grease(e.type)) continue;
        ++ext_count;
        if (!s.empty()) s.push_back(',');
        s += hex4(e.type);
    }
    std::string a = "t" + version_code(negotiated_version_server(h)) + two_digits(ext_count) + alpn_code(h.exts);
    std::string c = s.empty() ? "000000000000" : sha256_12(s);
    return a + "_" + hex4(h.cipher) + "_" + c;
}

struct CertInfo {
    bool seen = false;
    std::string subject;
    std::string issuer;
    std::string not_before;  // ISO 8601 UTC
    std::string not_after;
    bool self_signed = false;
    bool expired = false;
    bool not_yet_valid = false;
    std::string sha256;
};

inline std::string asn1_time_iso(const ASN1_TIME* t) {
    struct tm tmv {};
    if (!t || ASN1_TIME_to_tm(t, &tmv) != 1) return "";
    char b[80];
    std::snprintf(b, sizeof b, "%04d-%02d-%02dT%02d:%02d:%02dZ", tmv.tm_year + 1900, tmv.tm_mon + 1,
                  tmv.tm_mday, tmv.tm_hour, tmv.tm_min, tmv.tm_sec);
    return b;
}

inline std::string x509_name(X509_NAME* n) {
    if (!n) return "";
    char buf[512];
    X509_NAME_oneline(n, buf, sizeof buf);
    std::string s(buf);
    if (!s.empty() && s[0] == '/') s.erase(0, 1);
    for (auto& ch : s) if (static_cast<unsigned char>(ch) < 0x20 || ch == '"' || ch == '\\') ch = '?';
    if (s.size() > 200) s.resize(200);
    return s;
}

// Certificate handshake message (type 11), TLS 1.2 format.
inline CertInfo parse_certificate(const uint8_t* msg, size_t n, time_t now) {
    CertInfo ci;
    Cur c(msg, n);
    if (c.u8() != 11) return ci;
    uint32_t len = c.u24();
    if (c.bad || c.left() < len) return ci;
    Cur b(msg + 4, len);
    uint32_t list = b.u24();
    if (b.bad || list > b.left()) return ci;
    Cur l(b.p + b.i, list);
    uint32_t cl = l.u24();
    const uint8_t* der = l.take(cl);
    if (l.bad || cl == 0) return ci;
    const uint8_t* q = der;
    X509* x = d2i_X509(nullptr, &q, static_cast<long>(cl));
    if (!x) return ci;
    ci.seen = true;
    ci.subject = x509_name(X509_get_subject_name(x));
    ci.issuer = x509_name(X509_get_issuer_name(x));
    ci.not_before = asn1_time_iso(X509_get0_notBefore(x));
    ci.not_after = asn1_time_iso(X509_get0_notAfter(x));
    ci.self_signed = X509_NAME_cmp(X509_get_subject_name(x), X509_get_issuer_name(x)) == 0 &&
                     X509_verify(x, X509_get0_pubkey(x)) == 1;
    int nb = X509_cmp_time(X509_get0_notBefore(x), &now);
    int na = X509_cmp_time(X509_get0_notAfter(x), &now);
    ci.not_yet_valid = nb > 0;
    ci.expired = na < 0;
    unsigned char md[SHA256_DIGEST_LENGTH];
    unsigned int mdl = 0;
    if (X509_digest(x, EVP_sha256(), md, &mdl) == 1) ci.sha256 = hex_lower(md, mdl);
    X509_free(x);
    return ci;
}

// Collects TLS records of one direction and splits out handshake messages.
class HandshakeStream {
public:
    // Adds TCP payload bytes. Returns false when the stream is not TLS.
    bool feed(const uint8_t* d, size_t n) {
        if (done_ || failed_) return !failed_;
        if (buf_.size() + n > kMaxRecordsBytes) { failed_ = true; return false; }
        buf_.insert(buf_.end(), d, d + n);
        // Records: type(1) version(2) length(2)
        size_t off = 0;
        while (buf_.size() - off >= 5) {
            uint8_t type = buf_[off];
            uint16_t ver = static_cast<uint16_t>((buf_[off + 1] << 8) | buf_[off + 2]);
            size_t len = static_cast<size_t>((buf_[off + 3] << 8) | buf_[off + 4]);
            if (!first_checked_) {
                first_checked_ = true;
                if ((type != 22 && type != 20 && type != 21) || (ver >> 8) != 3 || len == 0 || len > 18432) {
                    failed_ = true;
                    return false;
                }
            }
            if (buf_.size() - off < 5 + len) break;
            if (type == 22) {
                if (hs_.size() + len <= kMaxHandshake) hs_.insert(hs_.end(), buf_.begin() + off + 5, buf_.begin() + off + 5 + len);
            } else if (type == 20) {
                saw_ccs_ = true;
            } else if (type == 23) {
                encrypted_ = true;  // application data: TLS 1.3 certificate is inside
            }
            off += 5 + len;
        }
        buf_.erase(buf_.begin(), buf_.begin() + off);
        return true;
    }

    // Next complete handshake message, or false.
    bool next_message(std::vector<uint8_t>& out) {
        if (hs_.size() - hs_off_ < 4) return false;
        size_t len = (static_cast<size_t>(hs_[hs_off_ + 1]) << 16) | (static_cast<size_t>(hs_[hs_off_ + 2]) << 8) | hs_[hs_off_ + 3];
        if (len > kMaxHandshake) { hs_off_ = hs_.size(); return false; }
        if (hs_.size() - hs_off_ < 4 + len) return false;
        out.assign(hs_.begin() + hs_off_, hs_.begin() + hs_off_ + 4 + len);
        hs_off_ += 4 + len;
        return true;
    }

    bool encrypted() const { return encrypted_; }
    bool saw_ccs() const { return saw_ccs_; }
    bool failed() const { return failed_; }
    void finish() { done_ = true; std::vector<uint8_t>().swap(buf_); std::vector<uint8_t>().swap(hs_); }

private:
    std::vector<uint8_t> buf_;
    std::vector<uint8_t> hs_;
    size_t hs_off_ = 0;
    bool first_checked_ = false;
    bool failed_ = false;
    bool done_ = false;
    bool saw_ccs_ = false;
    bool encrypted_ = false;
};

}  // namespace tlsmeta

#endif
