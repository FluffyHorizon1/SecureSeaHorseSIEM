#pragma once

// =============================================================================
// chimera_crypto.h -- device_id, Ed25519 enrolment, signature check
// =============================================================================
// device_id = (BE32(SHA-256("chimera.device_id/1\\0" || 16 raw UUID bytes)) >> 2)
//             | 2^30, for a lowercase version-4 sensor_id.
// key_id    = "ed25519:" + hex(first 16 bytes of SHA-256(raw 32-byte pubkey)).
// Verification is pure Ed25519 (RFC 8032) via OpenSSL 3 EVP over the JCS
// signing input of the received object. Small-order and non-canonical public
// keys are refused. Signature R is refused when it is on the small-order
// blocklist or is a non-canonical encoding; S must be < L.
// The public test vector key is refused by enrol(); tests use
// enrol_test_only_label(). These functions do not throw.
// =============================================================================

#include "chimera_batch.h"
#include "chimera_json.h"

#include <openssl/bn.h>
#include <openssl/evp.h>

#include <array>
#include <cstdint>
#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace seahorse::chimera {

enum class VerifyCode {
    Ok,
    Unsigned,
    ParseError,
    BadSigFormat,
    SmallOrderR,
    NonCanonicalR,
    SNotReduced,
    SmallOrderKey,
    NonCanonicalKey,
    InvalidPoint,
    BadSignature,
    UnknownKey,
    RetiredKey,
    KeyBinding,
    Internal
};

inline const char* verify_code_name(VerifyCode c) {
    const char* name = "internal";
    switch (c) {
    case VerifyCode::Ok: name = "ok"; break;
    case VerifyCode::Unsigned: name = "unsigned"; break;
    case VerifyCode::ParseError: name = "parse"; break;
    case VerifyCode::BadSigFormat: name = "sig_format"; break;
    case VerifyCode::SmallOrderR: name = "small_order_r"; break;
    case VerifyCode::NonCanonicalR: name = "noncanonical_r"; break;
    case VerifyCode::SNotReduced: name = "s_not_reduced"; break;
    case VerifyCode::SmallOrderKey: name = "small_order_key"; break;
    case VerifyCode::NonCanonicalKey: name = "noncanonical_key"; break;
    case VerifyCode::InvalidPoint: name = "invalid_point"; break;
    case VerifyCode::BadSignature: name = "bad_signature"; break;
    case VerifyCode::UnknownKey: name = "unknown_key"; break;
    case VerifyCode::RetiredKey: name = "retired_key"; break;
    case VerifyCode::KeyBinding: name = "key_binding"; break;
    case VerifyCode::Internal: name = "internal"; break;
    }
    return name;
}

enum class EnrolError {
    Ok,
    BadLength,
    NonCanonical,
    SmallOrder,
    InvalidPoint,
    TestKey,
    Identity,
    Conflict,
    Internal
};

inline const char* enrol_error_name(EnrolError e) {
    const char* name = "internal";
    switch (e) {
    case EnrolError::Ok: name = "ok"; break;
    case EnrolError::BadLength: name = "bad_length"; break;
    case EnrolError::NonCanonical: name = "noncanonical"; break;
    case EnrolError::SmallOrder: name = "small_order"; break;
    case EnrolError::InvalidPoint: name = "invalid_point"; break;
    case EnrolError::TestKey: name = "test_key"; break;
    case EnrolError::Identity: name = "identity"; break;
    case EnrolError::Conflict: name = "conflict"; break;
    case EnrolError::Internal: name = "internal"; break;
    }
    return name;
}

enum class PointClass { Ok, SmallOrder, NonCanonical, InvalidPoint, Internal };

// Published chimera.event/1 test vector key. Public and test-only.
inline constexpr uint8_t kChimeraTestOnlyPubkey[32] = {
    0x5a, 0x05, 0x68, 0x42, 0x1f, 0x69, 0x3d, 0xa7, 0x51, 0xdd, 0x50, 0x27, 0xb4, 0x5e, 0xec, 0x44,
    0x40, 0x10, 0x99, 0x31, 0x8f, 0x6d, 0x93, 0xc6, 0x83, 0x05, 0x7c, 0xfe, 0xd9, 0x46, 0x38, 0x0d
};

// Canonical encodings of the eight Ed25519 points of order dividing 8.
inline constexpr uint8_t kSmallOrderR[8][32] = {
    {0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
     0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00},
    {0xec,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
     0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x7f},
    {0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
     0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00},
    {0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
     0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x80},
    {0x26,0xe8,0x95,0x8f,0xc2,0xb2,0x27,0xb0,0x45,0xc3,0xf4,0x89,0xf2,0xef,0x98,0xf0,
     0xd5,0xdf,0xac,0x05,0xd3,0xc6,0x33,0x39,0xb1,0x38,0x02,0x88,0x6d,0x53,0xfc,0x05},
    {0x26,0xe8,0x95,0x8f,0xc2,0xb2,0x27,0xb0,0x45,0xc3,0xf4,0x89,0xf2,0xef,0x98,0xf0,
     0xd5,0xdf,0xac,0x05,0xd3,0xc6,0x33,0x39,0xb1,0x38,0x02,0x88,0x6d,0x53,0xfc,0x85},
    {0xc7,0x17,0x6a,0x70,0x3d,0x4d,0xd8,0x4f,0xba,0x3c,0x0b,0x76,0x0d,0x10,0x67,0x0f,
     0x2a,0x20,0x53,0xfa,0x2c,0x39,0xcc,0xc6,0x4e,0xc7,0xfd,0x77,0x92,0xac,0x03,0x7a},
    {0xc7,0x17,0x6a,0x70,0x3d,0x4d,0xd8,0x4f,0xba,0x3c,0x0b,0x76,0x0d,0x10,0x67,0x0f,
     0x2a,0x20,0x53,0xfa,0x2c,0x39,0xcc,0xc6,0x4e,0xc7,0xfd,0x77,0x92,0xac,0x03,0xfa}
};

// L = 2^252 + 27742317777372353535851937790883648493, little-endian.
inline constexpr uint8_t kEd25519L[32] = {
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10
};

inline bool sha256(const uint8_t* data, size_t n, uint8_t out[32]) {
    unsigned int len = 0;
    if (EVP_Digest(data, n, out, &len, EVP_sha256(), nullptr) != 1) return false;
    return len == 32;
}

inline bool is_small_order_encoding(const uint8_t enc[32]) {
    for (const auto& row : kSmallOrderR) {
        if (std::memcmp(enc, row, 32) == 0) return true;
    }
    return false;
}

inline bool s_ge_l(const uint8_t s[32]) {
    for (int i = 31; i >= 0; --i) {
        if (s[i] > kEd25519L[i]) return true;
        if (s[i] < kEd25519L[i]) return false;
    }
    return true;
}

namespace crypto_detail {

struct BnFree {
    void operator()(BIGNUM* p) const { BN_free(p); }
};
struct CtxFree {
    void operator()(BN_CTX* p) const { BN_CTX_free(p); }
};
using BnPtr = std::unique_ptr<BIGNUM, BnFree>;
using CtxPtr = std::unique_ptr<BN_CTX, CtxFree>;

inline BnPtr bn_new() { return BnPtr(BN_new()); }

struct Curve {
    BnPtr p;
    BnPtr d;
    BnPtr exp;
    BnPtr sqrtm1;
    bool ok = false;
};

inline Curve& curve() {
    static Curve c = [] {
        Curve out;
        out.p = bn_new();
        out.d = bn_new();
        out.exp = bn_new();
        out.sqrtm1 = bn_new();
        CtxPtr ctx(BN_CTX_new());
        if (!out.p || !out.d || !out.exp || !out.sqrtm1 || !ctx) return out;
        // p = 2^255 - 19
        if (BN_set_bit(out.p.get(), 255) != 1) return out;
        if (BN_sub_word(out.p.get(), 19) != 1) return out;
        BnPtr a(BN_new());
        BnPtr b(BN_new());
        BnPtr inv(BN_new());
        if (!a || !b || !inv) return out;
        if (BN_set_word(a.get(), 121665) != 1) return out;
        if (BN_set_word(b.get(), 121666) != 1) return out;
        if (!BN_mod_inverse(inv.get(), b.get(), out.p.get(), ctx.get())) return out;
        if (BN_mod_mul(out.d.get(), a.get(), inv.get(), out.p.get(), ctx.get()) != 1) return out;
        // d = -121665/121666
        if (BN_sub(out.d.get(), out.p.get(), out.d.get()) != 1) return out;
        // exp = (p+3)/8
        if (BN_copy(out.exp.get(), out.p.get()) == nullptr) return out;
        if (BN_add_word(out.exp.get(), 3) != 1) return out;
        if (BN_rshift(out.exp.get(), out.exp.get(), 3) != 1) return out;
        // sqrt(-1) = 2^((p-1)/4)
        if (BN_copy(a.get(), out.p.get()) == nullptr) return out;
        if (BN_sub_word(a.get(), 1) != 1) return out;
        if (BN_rshift(a.get(), a.get(), 2) != 1) return out;
        if (BN_set_word(b.get(), 2) != 1) return out;
        if (BN_mod_exp(out.sqrtm1.get(), b.get(), a.get(), out.p.get(), ctx.get()) != 1) return out;
        out.ok = true;
        return out;
    }();
    return c;
}

inline PointClass classify_point(const uint8_t enc[32]) {
    const Curve& c = curve();
    if (!c.ok) return PointClass::Internal;
    const int sign = (enc[31] >> 7) & 1;
    uint8_t yle[32];
    std::memcpy(yle, enc, 32);
    yle[31] = static_cast<uint8_t>(yle[31] & 0x7f);
    uint8_t ybe[32];
    for (int i = 0; i < 32; ++i) ybe[i] = yle[31 - i];

    CtxPtr ctx(BN_CTX_new());
    BnPtr y(BN_bin2bn(ybe, 32, nullptr));
    BnPtr x(BN_new());
    BnPtr x2(BN_new());
    BnPtr u(BN_new());
    BnPtr v(BN_new());
    BnPtr t(BN_new());
    if (!ctx || !y || !x || !x2 || !u || !v || !t) return PointClass::Internal;
    if (BN_cmp(y.get(), c.p.get()) >= 0) return PointClass::NonCanonical;

    // u = y^2 - 1, v = d*y^2 + 1, x2 = u/v
    if (BN_mod_sqr(t.get(), y.get(), c.p.get(), ctx.get()) != 1) return PointClass::Internal;
    if (BN_mod_mul(v.get(), c.d.get(), t.get(), c.p.get(), ctx.get()) != 1) return PointClass::Internal;
    if (BN_add_word(v.get(), 1) != 1) return PointClass::Internal;
    if (BN_cmp(v.get(), c.p.get()) >= 0) {
        if (BN_sub(v.get(), v.get(), c.p.get()) != 1) return PointClass::Internal;
    }
    if (BN_is_zero(v.get())) return PointClass::InvalidPoint;
    if (BN_mod_sub(u.get(), t.get(), BN_value_one(), c.p.get(), ctx.get()) != 1)
        return PointClass::Internal;
    if (!BN_mod_inverse(t.get(), v.get(), c.p.get(), ctx.get())) return PointClass::InvalidPoint;
    if (BN_mod_mul(x2.get(), u.get(), t.get(), c.p.get(), ctx.get()) != 1) return PointClass::Internal;

    if (BN_mod_exp(x.get(), x2.get(), c.exp.get(), c.p.get(), ctx.get()) != 1)
        return PointClass::Internal;
    if (BN_mod_sqr(t.get(), x.get(), c.p.get(), ctx.get()) != 1) return PointClass::Internal;
    if (BN_cmp(t.get(), x2.get()) != 0) {
        if (BN_mod_mul(x.get(), x.get(), c.sqrtm1.get(), c.p.get(), ctx.get()) != 1)
            return PointClass::Internal;
        if (BN_mod_sqr(t.get(), x.get(), c.p.get(), ctx.get()) != 1) return PointClass::Internal;
        if (BN_cmp(t.get(), x2.get()) != 0) return PointClass::InvalidPoint;
    }
    // x == 0 with the sign bit set is a non-canonical encoding of the same point
    // (the identity, or any other point with x = 0). Reject it before negating,
    // because p - 0 is p, not 0, until it is reduced.
    if (BN_is_zero(x.get()) && sign == 1) return PointClass::NonCanonical;
    const int x_odd = BN_is_bit_set(x.get(), 0);
    if (x_odd != sign) {
        if (BN_sub(x.get(), c.p.get(), x.get()) != 1) return PointClass::Internal;
        if (BN_cmp(x.get(), c.p.get()) >= 0) {
            if (BN_sub(x.get(), x.get(), c.p.get()) != 1) return PointClass::Internal;
        }
    }
    if (BN_is_zero(x.get()) && sign == 1) return PointClass::NonCanonical;
    if (is_small_order_encoding(enc)) return PointClass::SmallOrder;
    return PointClass::Ok;
}

} // namespace crypto_detail

inline PointClass classify_ed25519_point(const uint8_t enc[32]) {
    try {
        return crypto_detail::classify_point(enc);
    } catch (...) {
        return PointClass::Internal;
    }
}

inline bool is_test_only_pubkey(const uint8_t pk[32]) {
    return std::memcmp(pk, kChimeraTestOnlyPubkey, 32) == 0;
}

inline std::string to_hex(const uint8_t* p, size_t n) {
    static const char* hex = "0123456789abcdef";
    std::string o;
    o.resize(n * 2);
    for (size_t i = 0; i < n; ++i) {
        o[i * 2] = hex[p[i] >> 4];
        o[i * 2 + 1] = hex[p[i] & 0xF];
    }
    return o;
}

inline bool from_hex(const std::string& s, std::vector<uint8_t>& out) {
    if (s.size() % 2 != 0) return false;
    out.clear();
    out.reserve(s.size() / 2);
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < s.size(); i += 2) {
        const int hi = nib(s[i]);
        const int lo = nib(s[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return true;
}

inline std::string key_id_for_pubkey(const uint8_t pk[32]) {
    uint8_t dig[32];
    if (!sha256(pk, 32, dig)) return {};
    return "ed25519:" + to_hex(dig, 16);
}

inline int b64url_val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-') return 62;
    if (c == '_') return 63;
    return -1;
}

// Exactly 86 unpadded base64url characters, decoding to 64 bytes, with the
// unused low 4 bits of the final quantum clear.
inline bool b64url_decode_sig(const std::string& s, uint8_t out[64]) {
    if (s.size() != 86) return false;
    int vals[86];
    for (size_t i = 0; i < 86; ++i) {
        vals[i] = b64url_val(s[i]);
        if (vals[i] < 0) return false;
    }
    size_t o = 0;
    size_t i = 0;
    while (i + 4 <= 84) {
        const int n = (vals[i] << 18) | (vals[i + 1] << 12) | (vals[i + 2] << 6) | vals[i + 3];
        out[o++] = static_cast<uint8_t>((n >> 16) & 0xFF);
        out[o++] = static_cast<uint8_t>((n >> 8) & 0xFF);
        out[o++] = static_cast<uint8_t>(n & 0xFF);
        i += 4;
    }
    // Two characters → one byte. The low 4 bits must be zero.
    const int n = (vals[84] << 6) | vals[85];
    if ((n & 0x0F) != 0) return false;
    out[o++] = static_cast<uint8_t>((n >> 4) & 0xFF);
    return o == 64;
}

inline std::string b64url_encode(const uint8_t* p, size_t n) {
    static const char* a = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string o;
    size_t i = 0;
    while (i + 3 <= n) {
        const unsigned n24 = (static_cast<unsigned>(p[i]) << 16) |
                             (static_cast<unsigned>(p[i + 1]) << 8) |
                             static_cast<unsigned>(p[i + 2]);
        o.push_back(a[(n24 >> 18) & 63]);
        o.push_back(a[(n24 >> 12) & 63]);
        o.push_back(a[(n24 >> 6) & 63]);
        o.push_back(a[n24 & 63]);
        i += 3;
    }
    if (n - i == 1) {
        const unsigned n8 = p[i];
        o.push_back(a[(n8 >> 2) & 63]);
        o.push_back(a[(n8 & 3) << 4]);
    } else if (n - i == 2) {
        const unsigned n16 = (static_cast<unsigned>(p[i]) << 8) | p[i + 1];
        o.push_back(a[(n16 >> 10) & 63]);
        o.push_back(a[(n16 >> 4) & 63]);
        o.push_back(a[(n16 & 0xF) << 2]);
    }
    return o;
}

inline bool key_id_syntax(const std::string& s) {
    if (s.empty() || s.size() > 128) return false;
    for (unsigned char c : s) {
        const bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                        (c >= '0' && c <= '9') || c == '.' || c == '_' || c == ':' || c == '-';
        if (!ok) return false;
    }
    return true;
}

// Cryptographic check of one already-parsed object against one public key.
// Does not consult the enrolment store. `expect_key_id` NULL skips the label
// comparison (the signature does not cover key_id).
inline VerifyCode verify_parsed(const JVal& root, const uint8_t pk[32],
                                const char* expect_key_id) {
    try {
        if (root.type != JType::Object) return VerifyCode::ParseError;
        const JVal* sig = j_get(root, "sig");
        if (!sig) return VerifyCode::Unsigned;
        if (sig->type != JType::Object) return VerifyCode::BadSigFormat;
        std::string bad;
        if (!j_keys_allowed(*sig, {"alg", "key_id", "value"}, &bad)) return VerifyCode::BadSigFormat;
        const JVal* alg = j_get(*sig, "alg");
        const JVal* kid = j_get(*sig, "key_id");
        const JVal* val = j_get(*sig, "value");
        if (!alg || !kid || !val) return VerifyCode::BadSigFormat;
        if (alg->type != JType::String || alg->str != "ed25519") return VerifyCode::BadSigFormat;
        if (kid->type != JType::String || !key_id_syntax(kid->str)) return VerifyCode::BadSigFormat;
        if (val->type != JType::String) return VerifyCode::BadSigFormat;
        if (expect_key_id && kid->str != expect_key_id) return VerifyCode::UnknownKey;
        uint8_t raw[64];
        if (!b64url_decode_sig(val->str, raw)) return VerifyCode::BadSigFormat;

        const PointClass pc = classify_ed25519_point(pk);
        if (pc == PointClass::SmallOrder) return VerifyCode::SmallOrderKey;
        if (pc == PointClass::NonCanonical) return VerifyCode::NonCanonicalKey;
        if (pc == PointClass::InvalidPoint) return VerifyCode::InvalidPoint;
        if (pc != PointClass::Ok) return VerifyCode::Internal;

        if (is_small_order_encoding(raw)) return VerifyCode::SmallOrderR;
        const PointClass rc = classify_ed25519_point(raw);
        if (rc == PointClass::NonCanonical || rc == PointClass::InvalidPoint)
            return VerifyCode::NonCanonicalR;
        if (rc == PointClass::Internal) return VerifyCode::Internal;
        if (s_ge_l(raw + 32)) return VerifyCode::SNotReduced;

        const std::string msg = signing_input(root);
        if (msg.empty()) return VerifyCode::ParseError;

        EVP_PKEY* pkey = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, pk, 32);
        if (!pkey) return VerifyCode::Internal;
        EVP_MD_CTX* ctx = EVP_MD_CTX_new();
        if (!ctx) { EVP_PKEY_free(pkey); return VerifyCode::Internal; }
        int vr = 0;
        if (EVP_DigestVerifyInit(ctx, nullptr, nullptr, nullptr, pkey) == 1) {
            vr = EVP_DigestVerify(ctx, raw, 64,
                                  reinterpret_cast<const unsigned char*>(msg.data()), msg.size());
        }
        EVP_MD_CTX_free(ctx);
        EVP_PKEY_free(pkey);
        return vr == 1 ? VerifyCode::Ok : VerifyCode::BadSignature;
    } catch (...) {
        return VerifyCode::Internal;
    }
}

inline bool uuid_bytes(const std::string& s, uint8_t out[16], bool require_v4) {
    if (s.size() != 36) return false;
    const int dash_at[] = {8, 13, 18, 23};
    for (int d : dash_at)
        if (s[static_cast<size_t>(d)] != '-') return false;
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        return -1; // sensor and event ids are lowercase on the wire we accept here
    };
    int bi = 0;
    for (size_t i = 0; i < s.size();) {
        if (s[i] == '-') { ++i; continue; }
        if (i + 1 >= s.size()) return false;
        const int hi = nib(s[i]);
        const int lo = nib(s[i + 1]);
        if (hi < 0 || lo < 0 || bi >= 16) return false;
        out[bi++] = static_cast<uint8_t>((hi << 4) | lo);
        i += 2;
    }
    if (bi != 16) return false;
    if (!require_v4) return true;
    if ((out[6] >> 4) != 4) return false;
    if ((out[8] & 0xC0) != 0x80) return false;
    return true;
}

inline bool device_id_from_sensor_id(const std::string& sensor_id, int32_t& out) {
    uint8_t raw[16];
    if (!uuid_bytes(sensor_id, raw, true)) return false;
    std::string msg = "chimera.device_id/1";
    msg.push_back('\0');
    msg.append(reinterpret_cast<const char*>(raw), 16);
    uint8_t dig[32];
    if (!sha256(reinterpret_cast<const uint8_t*>(msg.data()), msg.size(), dig)) return false;
    const uint32_t be = (static_cast<uint32_t>(dig[0]) << 24) |
                        (static_cast<uint32_t>(dig[1]) << 16) |
                        (static_cast<uint32_t>(dig[2]) << 8) |
                        static_cast<uint32_t>(dig[3]);
    const uint32_t id = (be >> 2) | 0x40000000u;
    out = static_cast<int32_t>(id);
    return id >= static_cast<uint32_t>(kChimeraDeviceMin) &&
           id <= static_cast<uint32_t>(kChimeraDeviceMax);
}

// event_id / session_id: canonical 8-4-4-4-12 hex, either case. sensor_id uses
// uuid_bytes(..., true), which is lowercase version 4 only.
inline bool uuid_any_case(const std::string& s) {
    if (s.size() != 36) return false;
    const int dash_at[] = {8, 13, 18, 23};
    for (int d : dash_at)
        if (s[static_cast<size_t>(d)] != '-') return false;
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '-') continue;
        const unsigned char c = static_cast<unsigned char>(s[i]);
        const bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (!hex) return false;
    }
    return true;
}

struct EnrolmentKey {
    std::string tenant;
    std::string sensor_id;
    std::string key_id;
    uint8_t pk[32] = {};
    bool retired = false;
};

class EnrolmentStore {
public:
    EnrolError enrol(const std::string& tenant, const std::string& sensor_id,
                     const uint8_t pk[32], bool retired) {
        return enrol_impl(tenant, sensor_id, pk, retired, nullptr, false);
    }

    // Binds an opaque label such as the published vector's "test-only-k1".
    // Still refuses small-order and non-canonical keys. Not used for the
    // enrolment file.
    EnrolError enrol_test_only_label(const std::string& tenant, const std::string& sensor_id,
                                     const std::string& key_id, const uint8_t pk[32],
                                     bool retired) {
        return enrol_impl(tenant, sensor_id, pk, retired, key_id.c_str(), true);
    }

    // Looks up key_id and checks it is bound to this tenant and sensor.
    VerifyCode verify(const JVal& root, const std::string& tenant,
                      const std::string& sensor_id) const {
        try {
            if (root.type != JType::Object) return VerifyCode::ParseError;
            const JVal* sig = j_get(root, "sig");
            if (!sig) return VerifyCode::Unsigned;
            if (sig->type != JType::Object) return VerifyCode::BadSigFormat;
            const JVal* kid = j_get(*sig, "key_id");
            if (!kid || kid->type != JType::String || !key_id_syntax(kid->str))
                return VerifyCode::BadSigFormat;
            std::lock_guard<std::mutex> lock(mu_);
            const auto it = by_id_.find(kid->str);
            if (it == by_id_.end()) return VerifyCode::UnknownKey;
            const EnrolmentKey& k = it->second;
            if (k.tenant != tenant || k.sensor_id != sensor_id) return VerifyCode::KeyBinding;
            if (k.retired) return VerifyCode::RetiredKey;
            return verify_parsed(root, k.pk, kid->str.c_str());
        } catch (...) {
            return VerifyCode::Internal;
        }
    }

    std::size_t size() const {
        std::lock_guard<std::mutex> lock(mu_);
        return by_id_.size();
    }

private:
    mutable std::mutex mu_;
    std::map<std::string, EnrolmentKey> by_id_;

    EnrolError enrol_impl(const std::string& tenant, const std::string& sensor_id,
                          const uint8_t pk[32], bool retired, const char* forced_label,
                          bool allow_test_key) {
        try {
            if (!tenant_ok(tenant) || !sensor_ok(sensor_id)) return EnrolError::Identity;
            if (!allow_test_key && is_test_only_pubkey(pk)) return EnrolError::TestKey;
            const PointClass pc = classify_ed25519_point(pk);
            if (pc == PointClass::SmallOrder) return EnrolError::SmallOrder;
            if (pc == PointClass::NonCanonical) return EnrolError::NonCanonical;
            if (pc == PointClass::InvalidPoint) return EnrolError::InvalidPoint;
            if (pc != PointClass::Ok) return EnrolError::Internal;
            std::string kid = forced_label ? std::string(forced_label) : key_id_for_pubkey(pk);
            if (!key_id_syntax(kid) || kid.empty()) return EnrolError::Identity;
            if (!forced_label) {
                const std::string derived = key_id_for_pubkey(pk);
                if (derived.empty() || derived != kid) return EnrolError::Internal;
            }
            std::lock_guard<std::mutex> lock(mu_);
            const auto it = by_id_.find(kid);
            if (it != by_id_.end()) {
                const EnrolmentKey& cur = it->second;
                if (cur.tenant != tenant || cur.sensor_id != sensor_id ||
                    std::memcmp(cur.pk, pk, 32) != 0) {
                    return EnrolError::Conflict;
                }
                it->second.retired = retired;
                return EnrolError::Ok;
            }
            EnrolmentKey rec;
            rec.tenant = tenant;
            rec.sensor_id = sensor_id;
            rec.key_id = kid;
            std::memcpy(rec.pk, pk, 32);
            rec.retired = retired;
            by_id_.emplace(kid, rec);
            return EnrolError::Ok;
        } catch (...) {
            return EnrolError::Internal;
        }
    }

    static bool tenant_ok(const std::string& s) {
        if (s.empty() || s.size() > 63) return false;
        auto alnum = [](unsigned char c) {
            return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
        };
        if (!alnum(static_cast<unsigned char>(s.front()))) return false;
        if (!alnum(static_cast<unsigned char>(s.back()))) return false;
        for (unsigned char c : s) {
            if (!(alnum(c) || c == '-')) return false;
        }
        return true;
    }

    static bool sensor_ok(const std::string& s) {
        uint8_t raw[16];
        return uuid_bytes(s, raw, true);
    }
};

} // namespace seahorse::chimera
