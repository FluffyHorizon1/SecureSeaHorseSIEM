#ifndef BLOCKLIST_WIRE_H
#define BLOCKLIST_WIRE_H

// =============================================================================
// SecureSeaHorse SIEM -- Phase 37: signed blocklist (SSH-BLOCKLIST/1)
// =============================================================================
// Kept identical in server/src and client/src; test_blocklist_enforcer checks.
//
// The agent asks (MSG_BLOCKLIST_REQ), the server answers (MSG_BLOCKLIST):
//
//   request   SSH-BLREQ/1 <device_id> <nonce: 32 hex>\n
//   reply     <64-byte Ed25519 signature><text>
//   text      SSH-BLOCKLIST/1\n
//             device <device_id>\n
//             nonce <32 hex>\n
//             <ip or CIDR> <seconds left>\n   (0..kBlocklistMaxEntries, any order)
//             end <entry count>\n
//
// The signature covers the whole text. It binds the list to one device and one
// request, so a captured list cannot be replayed or handed to another agent.
// Lifetimes are relative, so agent clock skew does not matter. Every reply is a
// full snapshot: an address that is missing is no longer blocked.
//
// Parsing is strict. Anything unexpected rejects the whole message.
// =============================================================================

#include "ip_addr.h"

#include <cstdint>
#include <cstdio>
#include <memory>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>

namespace seahorse {

constexpr size_t  kBlocklistMaxEntries  = 10000;
constexpr int64_t kBlocklistMaxLifetime = 604800;   // seconds
constexpr size_t  kBlocklistSigLen      = 64;
// Only an agent that asked gets a list, so the 64 KiB limit up to which older
// agents skip unknown messages does not matter here.
constexpr size_t  kBlocklistMaxPayload  = 600000;

struct BlocklistItem {
    std::string ip;           // address or CIDR, canonical form
    int64_t     seconds = 0;  // left to live
};

struct PkeyFree { void operator()(EVP_PKEY* k) const { EVP_PKEY_free(k); } };
struct MdFree   { void operator()(EVP_MD_CTX* c) const { EVP_MD_CTX_free(c); } };
struct BioFree  { void operator()(BIO* b) const { BIO_free(b); } };
using PkeyPtr = std::unique_ptr<EVP_PKEY, PkeyFree>;

// Null unless the file holds an Ed25519 key of the requested kind.
inline PkeyPtr load_ed25519_pem(const std::string& path, bool private_key) {
    std::unique_ptr<BIO, BioFree> bio(BIO_new_file(path.c_str(), "rb"));
    if (!bio) return nullptr;
    // An empty passphrase, so an encrypted key fails instead of prompting.
    char none[] = "";
    PkeyPtr key(private_key
        ? PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr, none)
        : PEM_read_bio_PUBKEY(bio.get(), nullptr, nullptr, nullptr));
    if (key && EVP_PKEY_id(key.get()) != EVP_PKEY_ED25519) key.reset();
    return key;
}

inline std::string blocklist_nonce() {
    uint8_t raw[16];
    if (RAND_bytes(raw, sizeof(raw)) != 1) return "";
    std::string out;
    char hex[3];
    for (uint8_t b : raw) { std::snprintf(hex, sizeof(hex), "%02x", b); out += hex; }
    return out;
}

inline bool blocklist_nonce_ok(const std::string& n) {
    return n.size() == 32 && n.find_first_not_of("0123456789abcdef") == std::string::npos;
}

// Plain decimal: no sign, no leading zero, no more than max.
inline bool blocklist_number(const std::string& s, int64_t max, int64_t& out) {
    if (s.empty() || s.size() > 10 || (s.size() > 1 && s[0] == '0') ||
        s.find_first_not_of("0123456789") != std::string::npos) return false;
    out = std::stoll(s);
    return out <= max;
}

inline std::string build_blocklist_request(int32_t device_id, const std::string& nonce) {
    return "SSH-BLREQ/1 " + std::to_string(device_id) + " " + nonce + "\n";
}

inline bool parse_blocklist_request(const std::string& s, int32_t& device_id, std::string& nonce) {
    const std::string head = "SSH-BLREQ/1 ";
    if (s.size() > 64 || s.compare(0, head.size(), head) != 0 || s.back() != '\n') return false;
    const size_t sp = s.find(' ', head.size());
    if (sp == std::string::npos) return false;
    int64_t dev = 0;
    if (!blocklist_number(s.substr(head.size(), sp - head.size()), INT32_MAX, dev) || dev == 0)
        return false;
    const std::string n = s.substr(sp + 1, s.size() - sp - 2);
    if (!blocklist_nonce_ok(n)) return false;
    device_id = static_cast<int32_t>(dev);
    nonce = n;
    return true;
}

// Turn an absolute expiry into a list entry. Lapsed blocks are skipped. False
// when the list is full and the block was left out.
inline bool add_blocklist_item(std::vector<BlocklistItem>& items, const std::string& ip,
                               int64_t expires_ms, int64_t now_ms) {
    if (expires_ms <= now_ms) return true;
    if (items.size() >= kBlocklistMaxEntries) return false;
    const int64_t left = (expires_ms - now_ms + 999) / 1000;
    items.push_back({ip, left < kBlocklistMaxLifetime ? left : kBlocklistMaxLifetime});
    return true;
}

inline std::string blocklist_text(int32_t device_id, const std::string& nonce,
                                  const std::vector<BlocklistItem>& items) {
    std::string t = "SSH-BLOCKLIST/1\ndevice " + std::to_string(device_id)
                  + "\nnonce " + nonce + "\n";
    for (const auto& i : items) t += i.ip + " " + std::to_string(i.seconds) + "\n";
    return t + "end " + std::to_string(items.size()) + "\n";
}

// Signature followed by text. Empty on failure.
inline std::string sign_blocklist(EVP_PKEY* key, const std::string& text) {
    std::unique_ptr<EVP_MD_CTX, MdFree> ctx(EVP_MD_CTX_new());
    uint8_t sig[kBlocklistSigLen];
    size_t len = sizeof(sig);
    if (!key || !ctx
        || EVP_DigestSignInit(ctx.get(), nullptr, nullptr, nullptr, key) != 1
        || EVP_DigestSign(ctx.get(), sig, &len,
                          reinterpret_cast<const uint8_t*>(text.data()), text.size()) != 1
        || len != sizeof(sig)) return "";
    return std::string(reinterpret_cast<const char*>(sig), len) + text;
}

// Nothing in the text is looked at before the signature has been checked.
// Returns an empty string on success, otherwise the reason.
inline std::string open_blocklist(EVP_PKEY* key, const std::string& payload,
                                  int32_t device_id, const std::string& nonce,
                                  std::vector<BlocklistItem>& out) {
    out.clear();
    if (payload.size() <= kBlocklistSigLen || payload.size() > kBlocklistMaxPayload)
        return "bad size";
    const std::string text = payload.substr(kBlocklistSigLen);
    std::unique_ptr<EVP_MD_CTX, MdFree> ctx(EVP_MD_CTX_new());
    if (!key || !ctx
        || EVP_DigestVerifyInit(ctx.get(), nullptr, nullptr, nullptr, key) != 1
        || EVP_DigestVerify(ctx.get(), reinterpret_cast<const uint8_t*>(payload.data()),
                            kBlocklistSigLen, reinterpret_cast<const uint8_t*>(text.data()),
                            text.size()) != 1) return "bad signature";

    std::vector<std::string> lines;
    for (size_t pos = 0; pos < text.size();) {
        const size_t nl = text.find('\n', pos);
        if (nl == std::string::npos) return "truncated";
        lines.push_back(text.substr(pos, nl - pos));
        pos = nl + 1;
    }
    if (lines.size() < 4 || lines[0] != "SSH-BLOCKLIST/1") return "unknown format";
    if (lines[1] != "device " + std::to_string(device_id)) return "for another device";
    if (nonce.empty() || lines[2] != "nonce " + nonce) return "not an answer to our request";
    const size_t count = lines.size() - 4;
    if (count > kBlocklistMaxEntries) return "too many entries";
    if (lines.back() != "end " + std::to_string(count)) return "bad entry count";

    std::vector<BlocklistItem> items;
    std::set<std::string> seen;
    for (size_t i = 3; i < 3 + count; ++i) {
        const size_t sp = lines[i].find(' ');
        BlocklistItem it;
        IpRange r;
        if (sp == std::string::npos) return "bad entry";
        it.ip = lines[i].substr(0, sp);
        if (!parse_ip_range(it.ip, r) || r.canonical().str() != it.ip) return "bad address";
        if (!blocklist_number(lines[i].substr(sp + 1), kBlocklistMaxLifetime, it.seconds)
            || it.seconds == 0) return "bad lifetime";
        if (!seen.insert(it.ip).second) return "duplicate address";
        items.push_back(std::move(it));
    }
    out = std::move(items);
    return "";
}

} // namespace seahorse

#endif
