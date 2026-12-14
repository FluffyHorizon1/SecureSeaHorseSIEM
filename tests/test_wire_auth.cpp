// Ingest authentication policy. Pins the three fail-closed rules:
//   * hmac_enabled and a failed key derivation drop the connection
//   * every v2 packet requires a valid HMAC, including payload_len == 0
//   * protocol v1 is accepted only when allow_protocol_v1 is set (default false)
// Pure functions plus a source/config lock so server.cpp cannot grow a bypass.
#include "test_util.h"
#include "server_protocol.h"
#include "wire_auth.h"

#include <cstdint>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>

#ifndef SEAHORSE_SOURCE_DIR
#define SEAHORSE_SOURCE_DIR "."
#endif

static std::string read_file(const std::string& path) {
    std::ifstream in(path);
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

static bool contains(const std::string& hay, const std::string& needle) {
    return hay.find(needle) != std::string::npos;
}

// Shipped "key = false" with optional trailing comment. Comments-only lines ignored.
static bool shipped_false(const std::string& conf, const std::string& key) {
    std::stringstream ss(conf);
    std::string line;
    while (std::getline(ss, line)) {
        auto hash = line.find('#');
        if (hash != std::string::npos) line = line.substr(0, hash);
        auto eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string k = line.substr(0, eq);
        std::string v = line.substr(eq + 1);
        auto trim = [](std::string s) {
            while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r')) s.pop_back();
            size_t i = 0;
            while (i < s.size() && (s[i] == ' ' || s[i] == '\t')) ++i;
            return s.substr(i);
        };
        k = trim(k);
        v = trim(v);
        if (k == key) return v == "false" || v == "0" || v == "no" || v == "off";
    }
    return false;
}

int main() {
    std::printf("test_wire_auth\n");

    // ---- key derivation: fail closed when HMAC is on -------------------
    CHECK(session_auth_after_derive(true, true) == SessionAuth::Ready);
    CHECK(session_auth_after_derive(true, false) == SessionAuth::DropConnection);
    CHECK(session_auth_after_derive(false, false) == SessionAuth::HmacDisabled);
    CHECK(session_auth_after_derive(false, true) == SessionAuth::HmacDisabled);

    // A failed derive drops the session even if the operator allowed v1.
    // That flag must not turn an export failure into a CRC session.
    CHECK(authenticate_packet(SessionAuth::DropConnection, true, 1, 0)
          == PacketAuth::DropConnection);
    CHECK(authenticate_packet(SessionAuth::DropConnection, true, 2, 0)
          == PacketAuth::DropConnection);
    CHECK(authenticate_packet(SessionAuth::DropConnection, false, 2, 32)
          == PacketAuth::DropConnection);

    // ---- v2: HMAC required at every payload length ----------------------
    const uint32_t lengths[] = {0u, 1u, 16u, 1024u, 0xFFFFFFFFu};
    for (uint32_t plen : lengths) {
        PacketAuth d = authenticate_packet(SessionAuth::Ready, false, 2, plen);
        if (plen == 0) {
            CHECK(d == PacketAuth::VerifyHmacHeader);
        } else {
            CHECK(d == PacketAuth::VerifyHmacPayload);
        }
        // Invalid MAC is not accepted, including the zero-length case.
        CHECK(v2_hmac_satisfied(d, false) == false);
        CHECK(v2_hmac_satisfied(d, true) == true);
        // No session key: do not accept the frame unverified.
        CHECK(authenticate_packet(SessionAuth::HmacDisabled, true, 2, plen)
              == PacketAuth::DropConnection);
    }
    // v1 is not an HMAC success.
    CHECK(v2_hmac_satisfied(PacketAuth::AcceptV1, true) == false);
    CHECK(v2_hmac_satisfied(PacketAuth::DropConnection, true) == false);

    // Zero-length MAC input is the 11-byte prefix. The hmac field (offset 11)
    // is not covered, matching build_v2_header.
    {
        uint8_t hdr[44];
        std::memset(hdr, 0, sizeof(hdr));
        hdr[0] = 0xDE; hdr[1] = 0xAD; hdr[2] = 0xBE; hdr[3] = 0xEF;
        hdr[4] = 0x00; hdr[5] = 0x02;          // version 2
        hdr[6] = 0x01;                          // msg_type
        // payload_len at [7..10] stays 0
        std::memset(hdr + V2_ZERO_PAYLOAD_HMAC_LEN, 0xAB, 32);

        uint8_t mac[V2_ZERO_PAYLOAD_HMAC_LEN];
        v2_zero_payload_hmac_input(hdr, sizeof(hdr), mac);
        CHECK(V2_ZERO_PAYLOAD_HMAC_LEN == 11);
        CHECK(std::memcmp(mac, hdr, V2_ZERO_PAYLOAD_HMAC_LEN) == 0);
        CHECK(mac[0] == 0xDE && mac[3] == 0xEF);
        CHECK(mac[5] == 0x02);
        CHECK(mac[6] == 0x01);
        CHECK(mac[7] == 0 && mac[10] == 0);

        uint8_t flipped_type[44];
        std::memcpy(flipped_type, hdr, sizeof(hdr));
        flipped_type[6] = 0x0C;
        uint8_t mac_type[V2_ZERO_PAYLOAD_HMAC_LEN];
        v2_zero_payload_hmac_input(flipped_type, sizeof(flipped_type), mac_type);
        CHECK(std::memcmp(mac, mac_type, V2_ZERO_PAYLOAD_HMAC_LEN) != 0);

        uint8_t flipped_hmac[44];
        std::memcpy(flipped_hmac, hdr, sizeof(hdr));
        flipped_hmac[11] = 0x00;
        flipped_hmac[42] = 0x00;
        uint8_t mac_hmac[V2_ZERO_PAYLOAD_HMAC_LEN];
        v2_zero_payload_hmac_input(flipped_hmac, sizeof(flipped_hmac), mac_hmac);
        CHECK(std::memcmp(mac, mac_hmac, V2_ZERO_PAYLOAD_HMAC_LEN) == 0);

        uint8_t zeros[V2_ZERO_PAYLOAD_HMAC_LEN];
        v2_zero_payload_hmac_input(nullptr, 44, zeros);
        uint8_t expect0[V2_ZERO_PAYLOAD_HMAC_LEN] = {};
        CHECK(std::memcmp(zeros, expect0, V2_ZERO_PAYLOAD_HMAC_LEN) == 0);

        uint8_t short_hdr[4] = {0xDE, 0xAD, 0xBE, 0xEF};
        uint8_t mac_short[V2_ZERO_PAYLOAD_HMAC_LEN];
        v2_zero_payload_hmac_input(short_hdr, sizeof(short_hdr), mac_short);
        CHECK(mac_short[0] == 0xDE && mac_short[3] == 0xEF);
        CHECK(mac_short[4] == 0 && mac_short[10] == 0);
    }

    // ---- v1 is gated; default is false ----------------------------------
    CHECK(kAllowProtocolV1Default == false);
    {
        AppConfig c;
        CHECK(c.get_bool("allow_protocol_v1", kAllowProtocolV1Default) == false);
        c.set("allow_protocol_v1", "false");
        CHECK(c.get_bool("allow_protocol_v1", kAllowProtocolV1Default) == false);
        c.set("allow_protocol_v1", "true");
        CHECK(c.get_bool("allow_protocol_v1", kAllowProtocolV1Default) == true);
        c.set("allow_protocol_v1", "0");
        CHECK(c.get_bool("allow_protocol_v1", kAllowProtocolV1Default) == false);
    }
    CHECK(authenticate_packet(SessionAuth::Ready, false, 1, 0) == PacketAuth::DropConnection);
    CHECK(authenticate_packet(SessionAuth::HmacDisabled, false, 1, 0) == PacketAuth::DropConnection);
    CHECK(authenticate_packet(SessionAuth::Ready, true, 1, 0) == PacketAuth::AcceptV1);
    CHECK(authenticate_packet(SessionAuth::HmacDisabled, true, 1, 0) == PacketAuth::AcceptV1);
    // Unknown versions are not a quiet accept.
    CHECK(authenticate_packet(SessionAuth::Ready, true, 0, 0) == PacketAuth::DropConnection);
    CHECK(authenticate_packet(SessionAuth::Ready, true, 99, 8) == PacketAuth::DropConnection);

    // ---- server.cpp and shipped conf stay wired to this policy ----------
    {
        const std::string root = SEAHORSE_SOURCE_DIR;
        const std::string server = read_file(root + "/server/src/server.cpp");
        CHECK(!server.empty());
        CHECK(contains(server, "session_auth_after_derive"));
        CHECK(contains(server, "authenticate_packet"));
        CHECK(contains(server, "v2_hmac_satisfied"));
        CHECK(contains(server, "v2_zero_payload_hmac_input"));
        CHECK(contains(server, "allow_protocol_v1"));
        CHECK(contains(server, "kAllowProtocolV1Default"));
        // The old bypasses. hmac_ready was the flag that stayed false after
        // a failed derive and then skipped the MAC.
        CHECK(!contains(server, "hmac_ready"));
        CHECK(!contains(server, "v1 fallback"));
        CHECK(!contains(server, "HMAC derivation failed --"));

        const std::string conf = read_file(root + "/server/config/server.conf");
        CHECK(!conf.empty());
        CHECK(shipped_false(conf, "allow_protocol_v1"));
    }

    TEST_MAIN_RETURN();
}
