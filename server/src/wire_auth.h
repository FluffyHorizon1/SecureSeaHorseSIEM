#ifndef WIRE_AUTH_H
#define WIRE_AUTH_H

// =============================================================================
// SecureSeaHorse SIEM -- ingest message authentication policy
// =============================================================================
// Pure decisions for the TLS session and each packet. No OpenSSL, so the
// fail-closed rules can be tested without a handshake.
//
//   * hmac_enabled and a failed key export drop the connection. There is
//     no CRC fallback for that session, even if allow_protocol_v1 is set.
//   * Every protocol v2 packet is HMAC-checked. payload_len == 0 still
//     requires a MAC, over the 11-byte header prefix (magic, version,
//     msg_type, payload_len) -- the same bytes build_v2_header signs.
//     The 32-byte hmac field is not part of that input.
//   * Protocol v1 (CRC32 only) is accepted only when allow_protocol_v1
//     is set. The shipped default is false.
// =============================================================================

#include <cstddef>
#include <cstdint>
#include <cstring>

// Shipped and code default. server.cpp passes this to conf.get_bool.
constexpr bool kAllowProtocolV1Default = false;

// Bytes of the on-wire v2 header covered by the HMAC when payload_len is 0.
// Layout: magic(4) + version(2) + msg_type(1) + payload_len(4).
constexpr size_t V2_ZERO_PAYLOAD_HMAC_LEN = 11;

enum class SessionAuth : uint8_t {
    Ready,            // hmac_enabled and the session key was derived
    HmacDisabled,     // operator turned HMAC off; v2 cannot be checked
    DropConnection    // hmac_enabled and key derivation failed
};

enum class PacketAuth : uint8_t {
    VerifyHmacPayload,  // v2, payload_len > 0: MAC the payload
    VerifyHmacHeader,   // v2, payload_len == 0: MAC the 11-byte prefix
    AcceptV1,           // v1 and allow_protocol_v1
    DropConnection
};

// hmac_enabled off ignores derive_ok: a key we were told not to use is not
// a reason to start checking (or skipping) MACs.
inline SessionAuth session_auth_after_derive(bool hmac_enabled, bool derive_ok) {
    if (!hmac_enabled) return SessionAuth::HmacDisabled;
    if (!derive_ok) return SessionAuth::DropConnection;
    return SessionAuth::Ready;
}

// Copy the zero-payload MAC input out of an on-wire v2 header.
// Bytes at offset 11 and beyond (the hmac field) are not copied.
// A short buffer yields zeros so a caller cannot MAC uninitialised stack.
inline void v2_zero_payload_hmac_input(const uint8_t* wire_header, size_t wire_len,
                                       uint8_t out[V2_ZERO_PAYLOAD_HMAC_LEN]) {
    std::memset(out, 0, V2_ZERO_PAYLOAD_HMAC_LEN);
    if (!wire_header) return;
    const size_t n = wire_len < V2_ZERO_PAYLOAD_HMAC_LEN ? wire_len
                                                         : V2_ZERO_PAYLOAD_HMAC_LEN;
    if (n > 0) std::memcpy(out, wire_header, n);
}

// Decide what to do with one frame. A DropConnection session stays closed
// for v1 as well: allow_protocol_v1 must not turn a failed key export into
// a CRC session. v2 is never accepted without a MAC check.
inline PacketAuth authenticate_packet(SessionAuth session, bool allow_protocol_v1,
                                      uint16_t version, uint32_t payload_len) {
    if (session == SessionAuth::DropConnection)
        return PacketAuth::DropConnection;

    if (version == 1)
        return allow_protocol_v1 ? PacketAuth::AcceptV1 : PacketAuth::DropConnection;

    if (version == 2) {
        if (session != SessionAuth::Ready)
            return PacketAuth::DropConnection;
        return payload_len == 0 ? PacketAuth::VerifyHmacHeader
                                : PacketAuth::VerifyHmacPayload;
    }

    return PacketAuth::DropConnection;
}

// True only when this frame was a v2 MAC check and the MAC matched.
// Header and payload coverage both require hmac_ok; there is no plen == 0 bypass.
inline bool v2_hmac_satisfied(PacketAuth decision, bool hmac_ok) {
    if (decision == PacketAuth::VerifyHmacHeader ||
        decision == PacketAuth::VerifyHmacPayload) {
        return hmac_ok;
    }
    return false;
}

#endif
