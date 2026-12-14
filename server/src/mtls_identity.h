#ifndef MTLS_IDENTITY_H
#define MTLS_IDENTITY_H

// =============================================================================
// SecureSeaHorse SIEM -- mTLS client-certificate device identity
// =============================================================================
// The ingest path used to trust device_id (and machine_ip) from the agent
// payload. Any client certificate signed by the configured CA could therefore
// write telemetry as any other device. This header is the mapping from the
// *verified* peer certificate's names to a device_id, plus the enforcement
// decision. It does not call OpenSSL; mtls_peer.h fills CertNames.
//
// Identity mapping (first tier that contains a device-id name wins; later
// tiers are not consulted -- same idea as RFC 6125, where a SAN suppresses CN):
//
//   1. DNS SAN, exact name:   device-<id>.agent.seahorse
//      A single trailing dot is ignored. Comparison is ASCII case-insensitive.
//   2. URI SAN, exact name:   urn:seahorse:device:<id>
//      ASCII case-insensitive. No path, query, or extra suffix.
//   3. Subject CN, one of:    device-<id>
//                             device-<id>.agent.seahorse
//                             <id>
//      ASCII case-insensitive for the device- prefix and the DNS form.
//
// <id> is a decimal integer in [1, 2147483647] with no leading zeros and no
// sign. Within the winning tier every matching name must carry the same id.
// A malformed name that is clearly one of these forms (for example
// device-007.agent.seahorse, or two DNS SANs with different ids) makes the
// certificate unbound: status is Invalid or Ambiguous, never a guess.
// Names that are not in one of these forms (CN=seahorse-client, a hostname
// SAN, an email SAN) are ignored. Embedded NUL bytes are part of the name,
// so a truncated "device-7001\\0..." prefix does not bind.
//
// Multiple CNs are all examined. The first CN is the one operators usually
// see; disagreement between CNs is Ambiguous.
//
// Enforcement (server.conf key mtls_device_bind; default enforce):
//   enforce  Drop the TLS session when the cert has no usable device id.
//            Drop any payload whose claimed device_id is not that id.
//            The claimed id is never rewritten onto the certificate's id.
//   warn     Accept the payload under the claimed device_id, but flag it.
//            An unbound certificate (no device id) is logged at WARN on
//            every claim: CN, peer address, and the device_id enforce
//            would have rejected. There is no once-only or rate limit.
//            An id mismatch is also written to security_events.
//   off      Legacy: trust the claimed device_id. The cert is still read
//            and the socket peer IP is still recorded.
//
// Migration: certificates issued before this mapping (installer CN
// seahorse-client, manual CN seahorse-client) have no device id. A binary
// upgrade that leaves mtls_device_bind at the default will refuse those
// agents until they are reissued or the key is set to warn or off.
// =============================================================================

#include <cstdint>
#include <string>
#include <vector>

enum class CertIdentityStatus {
    Bound,       // exactly one device id from the winning tier
    Absent,      // no name in any tier (typical legacy cert)
    Ambiguous,   // winning tier has two different ids
    Invalid      // winning tier has a device-id-shaped name that is not a valid id
};

struct CertIdentity {
    CertIdentityStatus status = CertIdentityStatus::Absent;
    int32_t device_id = 0;     // meaningful only when status == Bound
    std::string source;        // "dns", "uri", "cn", or empty
    std::string matched;       // name that decided the result (may be empty)
};

struct CertNames {
    std::vector<std::string> common_names;  // every CN, raw (may contain NUL)
    std::vector<std::string> dns_sans;
    std::vector<std::string> uri_sans;
};

enum class MtlsBindMode {
    Enforce,
    Warn,
    Off
};

enum class ClaimAction {
    Accept,   // ingest under the claimed device_id
    Flag,     // ingest under the claimed device_id, but the claim is not proven
    Reject    // do not ingest
};

struct ClaimDecision {
    ClaimAction action = ClaimAction::Reject;
    std::string reason;   // match | mismatch | unbound | ambiguous | invalid | disabled
};

// Shipped server.conf and the value used when the key is absent.
// warn and off are explicit opt-outs for a fleet still reissuing certs.
inline constexpr const char* kMtlsDeviceBindDefault = "enforce";

// Parse mtls_device_bind. Only the three spellings enforce, warn and off
// are recognised. Anything else, including true/false/0/1, fails closed to
// Enforce and sets *recognized to false. "false" must not mean off: an
// operator who writes false to mean "do not relax" would otherwise disable
// binding.
inline MtlsBindMode parse_mtls_bind_mode(const std::string& raw, bool* recognized = nullptr) {
    std::string v;
    v.reserve(raw.size());
    size_t b = 0, e = raw.size();
    while (b < e && (raw[b] == ' ' || raw[b] == '\t')) b++;
    while (e > b && (raw[e - 1] == ' ' || raw[e - 1] == '\t' || raw[e - 1] == '\r' || raw[e - 1] == '\n')) e--;
    for (size_t i = b; i < e; i++) {
        char c = raw[i];
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        v.push_back(c);
    }
    if (v == "enforce") {
        if (recognized) *recognized = true;
        return MtlsBindMode::Enforce;
    }
    if (v == "warn") {
        if (recognized) *recognized = true;
        return MtlsBindMode::Warn;
    }
    if (v == "off") {
        if (recognized) *recognized = true;
        return MtlsBindMode::Off;
    }
    if (recognized) *recognized = false;
    return MtlsBindMode::Enforce;
}

inline const char* mtls_bind_mode_str(MtlsBindMode m) {
    switch (m) {
        case MtlsBindMode::Enforce: return "enforce";
        case MtlsBindMode::Warn:    return "warn";
        case MtlsBindMode::Off:     return "off";
    }
    return "enforce";
}

// WARN text when binding is relaxed. Empty when the mode is enforce.
inline std::string mtls_relaxed_bind_warning(MtlsBindMode mode) {
    if (mode == MtlsBindMode::Enforce) return "";
    return std::string("mTLS device binding NOT enforced (mtls_device_bind=")
        + mtls_bind_mode_str(mode)
        + "): payload device_id is trusted; set enforce after reissuing certs";
}

// A cert that did not yield a device id, while binding is not enforce,
// is logged at WARN as soon as the connection is up (not on the first payload).
inline bool mtls_peer_gap_is_loud(MtlsBindMode mode, CertIdentityStatus status) {
    return mode != MtlsBindMode::Enforce && status != CertIdentityStatus::Bound;
}

inline const char* cert_identity_status_str(CertIdentityStatus s) {
    switch (s) {
        case CertIdentityStatus::Bound:     return "bound";
        case CertIdentityStatus::Absent:    return "absent";
        case CertIdentityStatus::Ambiguous: return "ambiguous";
        case CertIdentityStatus::Invalid:   return "invalid";
    }
    return "absent";
}

inline const char* claim_action_str(ClaimAction a) {
    switch (a) {
        case ClaimAction::Accept: return "accept";
        case ClaimAction::Flag:   return "flag";
        case ClaimAction::Reject: return "reject";
    }
    return "reject";
}

namespace mtls_id_detail {

inline std::string trim_copy(const std::string& s) {
    size_t b = 0, e = s.size();
    while (b < e && (s[b] == ' ' || s[b] == '\t' || s[b] == '\r' || s[b] == '\n')) b++;
    while (e > b && (s[e - 1] == ' ' || s[e - 1] == '\t' || s[e - 1] == '\r' || s[e - 1] == '\n')) e--;
    return s.substr(b, e - b);
}

inline std::string ascii_lower(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

// Decimal in [1, 2147483647], no leading zeros, no sign, nothing else.
inline bool parse_device_id_token(const std::string& token, int32_t& out) {
    if (token.empty() || token.size() > 10) return false;
    if (token[0] < '1' || token[0] > '9') return false;
    unsigned long long v = 0;
    for (char c : token) {
        if (c < '0' || c > '9') return false;
        v = v * 10ull + static_cast<unsigned>(c - '0');
        if (v > 2147483647ull) return false;
    }
    out = static_cast<int32_t>(v);
    return true;
}

inline std::string normalize_dns(std::string s) {
    s = ascii_lower(trim_copy(s));
    if (!s.empty() && s.back() == '.') s.pop_back();
    return s;
}

// device-<id>.agent.seahorse
inline bool match_dns_identity(const std::string& raw, int32_t& id) {
    const std::string s = normalize_dns(raw);
    const std::string prefix = "device-";
    const std::string suffix = ".agent.seahorse";
    if (s.size() < prefix.size() + suffix.size()) return false;
    if (s.compare(0, prefix.size(), prefix) != 0) return false;
    if (s.compare(s.size() - suffix.size(), suffix.size(), suffix) != 0) return false;
    const std::string mid = s.substr(prefix.size(), s.size() - prefix.size() - suffix.size());
    return parse_device_id_token(mid, id);
}

// True when the name is trying to be our DNS identity, even if <id> is bad.
inline bool looks_like_dns_identity(const std::string& raw) {
    const std::string s = normalize_dns(raw);
    const std::string prefix = "device-";
    const std::string suffix = ".agent.seahorse";
    if (s.size() < prefix.size() + suffix.size()) return false;
    if (s.compare(0, prefix.size(), prefix) != 0) return false;
    if (s.compare(s.size() - suffix.size(), suffix.size(), suffix) != 0) return false;
    return true;
}

inline bool match_uri_identity(const std::string& raw, int32_t& id) {
    const std::string s = ascii_lower(trim_copy(raw));
    const std::string prefix = "urn:seahorse:device:";
    if (s.compare(0, prefix.size(), prefix) != 0) return false;
    return parse_device_id_token(s.substr(prefix.size()), id);
}

inline bool looks_like_uri_identity(const std::string& raw) {
    const std::string s = ascii_lower(trim_copy(raw));
    const std::string prefix = "urn:seahorse:device:";
    return s.compare(0, prefix.size(), prefix) == 0;
}

struct TierAccum {
    int valid = 0;
    int invalid = 0;
    bool conflict = false;
    int32_t id = 0;
    std::string matched;
};

inline void note_name(TierAccum& t, bool ok, int32_t id, const std::string& name) {
    if (!ok) {
        t.invalid++;
        if (t.matched.empty()) t.matched = name;
        return;
    }
    if (t.valid > 0 && t.id != id) t.conflict = true;
    if (t.valid == 0) {
        t.id = id;
        t.matched = name;
    }
    t.valid++;
}

inline CertIdentity finish_tier(const TierAccum& t, const char* source) {
    CertIdentity out;
    out.source = source;
    out.matched = t.matched;
    if (t.conflict) {
        out.status = CertIdentityStatus::Ambiguous;
        out.device_id = 0;
        return out;
    }
    if (t.invalid > 0 || t.valid == 0) {
        out.status = (t.invalid > 0) ? CertIdentityStatus::Invalid : CertIdentityStatus::Absent;
        if (out.status != CertIdentityStatus::Invalid) out.source.clear();
        return out;
    }
    out.status = CertIdentityStatus::Bound;
    out.device_id = t.id;
    return out;
}

// CN is "in tier" when it is the DNS form, a device-<id> label, or all digits.
inline bool cn_in_tier(const std::string& raw, bool& ok, int32_t& id) {
    ok = false;
    id = 0;
    if (raw.find('\0') != std::string::npos) {
        // Embedded NUL: still "in tier" if the bytes before the NUL look like
        // a device identity, so the truncated prefix cannot bind.
        const std::string prefix(raw.data(), raw.find('\0'));
        std::string lower = ascii_lower(trim_copy(prefix));
        if (looks_like_dns_identity(prefix) || lower.rfind("device-", 0) == 0) {
            ok = false;
            return true;
        }
        bool digits = !prefix.empty();
        for (char c : prefix) if (c < '0' || c > '9') digits = false;
        if (digits) { ok = false; return true; }
        return false;
    }
    if (looks_like_dns_identity(raw)) {
        ok = match_dns_identity(raw, id);
        return true;
    }
    const std::string trimmed = trim_copy(raw);
    const std::string lower = ascii_lower(trimmed);
    if (lower.rfind("device-", 0) == 0) {
        ok = parse_device_id_token(lower.substr(7), id);
        return true;
    }
    if (trimmed.empty()) return false;
    for (char c : trimmed) {
        if (c < '0' || c > '9') return false;
    }
    ok = parse_device_id_token(trimmed, id);
    return true;
}

} // namespace mtls_id_detail

inline CertIdentity derive_device_identity(const CertNames& names) {
    using namespace mtls_id_detail;
    TierAccum dns;
    bool any_dns = false;
    for (const auto& n : names.dns_sans) {
        if (!looks_like_dns_identity(n)) continue;
        any_dns = true;
        int32_t id = 0;
        const bool ok = match_dns_identity(n, id);
        note_name(dns, ok, id, n);
    }
    if (any_dns) return finish_tier(dns, "dns");

    TierAccum uri;
    bool any_uri = false;
    for (const auto& n : names.uri_sans) {
        if (!looks_like_uri_identity(n)) continue;
        any_uri = true;
        int32_t id = 0;
        const bool ok = match_uri_identity(n, id);
        note_name(uri, ok, id, n);
    }
    if (any_uri) return finish_tier(uri, "uri");

    TierAccum cn;
    bool any_cn = false;
    for (const auto& n : names.common_names) {
        bool ok = false;
        int32_t id = 0;
        if (!cn_in_tier(n, ok, id)) continue;
        any_cn = true;
        note_name(cn, ok, id, n);
    }
    if (any_cn) return finish_tier(cn, "cn");

    CertIdentity absent;
    absent.status = CertIdentityStatus::Absent;
    return absent;
}

// WARN line for warn-mode when the peer certificate has no device id.
// `claimed_device_id` is the payload identity enforce would have rejected.
// Emitted on every such claim; callers must not suppress repeats.
inline std::string format_unbound_warn_line(const std::string& common_name,
                                            const std::string& peer_ip,
                                            int32_t claimed_device_id) {
    std::string cn = common_name.empty() ? std::string("-") : common_name;
    for (char& c : cn) {
        if (static_cast<unsigned char>(c) < 32 || c == '\x7f') c = '?';
    }
    const std::string peer = peer_ip.empty() ? std::string("unknown") : peer_ip;
    return std::string("[MTLS] unbound cn=") + cn
        + " peer_ip=" + peer
        + " would_reject_device_id=" + std::to_string(claimed_device_id)
        + " bind=warn";
}

inline ClaimDecision evaluate_device_claim(MtlsBindMode mode, const CertIdentity& ident, int32_t claimed) {
    ClaimDecision d;
    if (mode == MtlsBindMode::Off) {
        d.action = ClaimAction::Accept;
        d.reason = "disabled";
        return d;
    }
    if (ident.status == CertIdentityStatus::Bound && ident.device_id == claimed && claimed > 0) {
        d.action = ClaimAction::Accept;
        d.reason = "match";
        return d;
    }
    if (ident.status == CertIdentityStatus::Bound) d.reason = "mismatch";
    else if (ident.status == CertIdentityStatus::Ambiguous) d.reason = "ambiguous";
    else if (ident.status == CertIdentityStatus::Invalid) d.reason = "invalid";
    else d.reason = "unbound";

    d.action = (mode == MtlsBindMode::Enforce) ? ClaimAction::Reject : ClaimAction::Flag;
    return d;
}

#endif
