// Operator context on wire-auth failure lines: peer endpoint, pre- vs
// post-handshake fields, CN escaping, remembered device_id, and the
// per-address log limit. Pure functions plus a getpeername check and a
// source lock so server.cpp stays on this path.
#include "test_util.h"
#include "wire_auth_log.h"
#include "socket_io.h"

#include <cstdint>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#ifndef SEAHORSE_SOURCE_DIR
#define SEAHORSE_SOURCE_DIR "."
#endif

#ifndef INVALID_SOCKET
#define INVALID_SOCKET (-1)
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

static bool one_line(const std::string& s) {
    return s.find('\n') == std::string::npos && s.find('\r') == std::string::npos;
}

static void close_sock(SOCKET s) {
#if defined(_WIN32)
    closesocket(s);
#else
    close(s);
#endif
}

static void check_ipv4_peer_port() {
    SOCKET lst = ::socket(AF_INET, SOCK_STREAM, 0);
    CHECK(lst != INVALID_SOCKET);
    sockaddr_in addr;
    std::memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    CHECK(::bind(lst, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    CHECK(::listen(lst, 1) == 0);

    SOCKET cli = ::socket(AF_INET, SOCK_STREAM, 0);
    CHECK(cli != INVALID_SOCKET);
    socklen_t alen = sizeof(addr);
    CHECK(::getsockname(lst, reinterpret_cast<sockaddr*>(&addr), &alen) == 0);
    CHECK(::connect(cli, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    SOCKET acc = ::accept(lst, nullptr, nullptr);
    CHECK(acc != INVALID_SOCKET);

    sockaddr_in local;
    std::memset(&local, 0, sizeof(local));
    socklen_t llen = sizeof(local);
    CHECK(::getsockname(cli, reinterpret_cast<sockaddr*>(&local), &llen) == 0);
    const uint16_t port = ntohs(local.sin_port);

    const SocketPeer peer = socket_peer(acc);
    CHECK(peer.ok);
    CHECK(!peer.ipv6);
    CHECK(peer.address == "127.0.0.1");
    CHECK(peer.port == port);
    CHECK(format_peer_endpoint(peer.ok, peer.ipv6, peer.address, peer.port)
          == "127.0.0.1:" + std::to_string(port));
    // A listening socket has no peer. The failure spelling is "unknown".
    CHECK(socket_peer_ip(lst) == "unknown");
    const SocketPeer none = socket_peer(lst);
    CHECK(!none.ok);
    CHECK(format_peer_endpoint(none.ok, none.ipv6, none.address, none.port) == "unknown");

    close_sock(acc);
    close_sock(cli);
    close_sock(lst);
}

static void check_ipv6_peer_port() {
    SOCKET lst = ::socket(AF_INET6, SOCK_STREAM, 0);
    if (lst == INVALID_SOCKET) {
        std::printf("  [SKIP] IPv6 socket unavailable\n");
        return;
    }
    int v6only = 1;
    ::setsockopt(lst, IPPROTO_IPV6, IPV6_V6ONLY,
                 reinterpret_cast<const char*>(&v6only),
                 static_cast<int>(sizeof(v6only)));
    sockaddr_in6 addr;
    std::memset(&addr, 0, sizeof(addr));
    addr.sin6_family = AF_INET6;
    addr.sin6_addr = in6addr_loopback;
    addr.sin6_port = 0;
    if (::bind(lst, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
        ::listen(lst, 1) != 0) {
        close_sock(lst);
        std::printf("  [SKIP] IPv6 loopback bind failed\n");
        return;
    }
    socklen_t alen = sizeof(addr);
    if (::getsockname(lst, reinterpret_cast<sockaddr*>(&addr), &alen) != 0) {
        close_sock(lst);
        std::printf("  [SKIP] IPv6 getsockname failed\n");
        return;
    }
    SOCKET cli = ::socket(AF_INET6, SOCK_STREAM, 0);
    if (cli == INVALID_SOCKET ||
        ::connect(cli, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        if (cli != INVALID_SOCKET) close_sock(cli);
        close_sock(lst);
        std::printf("  [SKIP] IPv6 connect failed\n");
        return;
    }
    SOCKET acc = ::accept(lst, nullptr, nullptr);
    CHECK(acc != INVALID_SOCKET);
    sockaddr_in6 local;
    std::memset(&local, 0, sizeof(local));
    socklen_t llen = sizeof(local);
    CHECK(::getsockname(cli, reinterpret_cast<sockaddr*>(&local), &llen) == 0);

    const SocketPeer peer = socket_peer(acc);
    CHECK(peer.ok);
    CHECK(peer.ipv6);
    CHECK(peer.port == ntohs(local.sin6_port));
    const std::string rendered =
        format_peer_endpoint(peer.ok, peer.ipv6, peer.address, peer.port);
    CHECK(rendered == "[" + peer.address + "]:" + std::to_string(peer.port));
    CHECK(one_line(rendered));

    close_sock(acc);
    close_sock(cli);
    close_sock(lst);
}

int main() {
    std::printf("test_wire_auth_log\n");

    // ---- IPv4 plus port; a failed lookup is "unknown" -------------------
    CHECK(format_peer_endpoint(true, false, "192.0.2.10", 54321) == "192.0.2.10:54321");
    CHECK(format_peer_endpoint(true, false, "127.0.0.1", 1) == "127.0.0.1:1");
    CHECK(format_peer_endpoint(false, false, "192.0.2.10", 54321) == "unknown");
    CHECK(format_peer_endpoint(false, false, "", 0) == "unknown");
    CHECK(format_peer_endpoint(true, false, "", 9) == "unknown");
    CHECK(format_peer_endpoint(true, true, "2001:db8::5", 443) == "[2001:db8::5]:443");

    unsigned char dig[32];
    std::memset(dig, 0xAB, sizeof(dig));
    const std::string pin = format_sha256_fingerprint(dig, sizeof(dig));
    CHECK(pin.size() == 32 * 2 + 31);
    CHECK(pin.substr(0, 8) == "AB:AB:AB");
    CHECK(pin.substr(pin.size() - 2) == "AB");
    unsigned char few[] = {0x00, 0x0a, 0xff};
    CHECK(format_sha256_fingerprint(few, 3) == "00:0A:FF");
    CHECK(format_sha256_fingerprint(nullptr, 32).empty());
    CHECK(format_sha256_fingerprint(few, 0).empty());

#if defined(_WIN32)
    WSADATA w;
    CHECK(WSAStartup(MAKEWORD(2, 2), &w) == 0);
#endif
    check_ipv4_peer_port();
    check_ipv6_peer_port();
#if defined(_WIN32)
    WSACleanup();
#endif

    // ---- pre-handshake claims no cert, CN, or device_id -----------------
    {
        WireAuthLogContext planted = wire_auth_log_pre_handshake("192.0.2.10:40000", "192.0.2.10");
        planted.cert_sha256 = "AA:BB:CC";
        planted.cn = "good\r\n[ERROR] forged";
        planted.remember_device(7);
        const std::string suffix = wire_auth_failure_suffix(planted);
        CHECK(suffix == " peer=192.0.2.10:40000 cert=none cn=none device_id=unknown");
        CHECK(suffix.find("AA:BB") == std::string::npos);
        CHECK(suffix.find("forged") == std::string::npos);
        CHECK(suffix.find("device_id=7") == std::string::npos);
        CHECK(one_line(suffix));

        const WireAuthLogContext failed = wire_auth_log_pre_handshake("unknown", "unknown");
        CHECK(wire_auth_failure_suffix(failed)
              == " peer=unknown cert=none cn=none device_id=unknown");
    }

    // ---- post-handshake uses cert, escaped CN, and a remembered id ------
    {
        WireAuthLogContext ctx = wire_auth_log_post_handshake(
            "192.0.2.10:40000", "192.0.2.10", "AA:BB:CC", "good\r\n[ERROR] forged");
        const std::string before = wire_auth_failure_suffix(ctx);
        CHECK(before.find("peer=192.0.2.10:40000") != std::string::npos);
        CHECK(before.find("cert=AA:BB:CC") != std::string::npos);
        CHECK(before.find("cn=good\\r\\n[ERROR] forged") != std::string::npos);
        CHECK(before.find("device_id=unknown") != std::string::npos);
        CHECK(one_line(before));

        const std::string line = wire_auth_failure_line(
            "HMAC verification FAILED. Dropping packet.", ctx,
            WireAuthLogDecision{true, 0});
        CHECK(one_line(line));
        CHECK(line.find("cn=good\\r\\n[ERROR] forged") != std::string::npos);
        CHECK(line.find("HMAC verification FAILED. Dropping packet. peer=") == 0);

        ctx.remember_device(42);
        const std::string once = wire_auth_failure_suffix(ctx);
        const std::string twice = wire_auth_failure_suffix(ctx);
        CHECK(once.find("device_id=42") != std::string::npos);
        CHECK(twice.find("device_id=42") != std::string::npos);
        CHECK(once == twice);

        WireAuthLogContext empty_names = wire_auth_log_post_handshake(
            "192.0.2.10:1", "192.0.2.10", "", "");
        const std::string bare = wire_auth_failure_suffix(empty_names);
        CHECK(bare.find("cert=none") != std::string::npos);
        CHECK(bare.find("cn=none") != std::string::npos);
        CHECK(bare.find("device_id=unknown") != std::string::npos);
    }

    // ---- escaping: controls, DEL, backslash; CN is not a format ---------
    {
        const std::string mixed = std::string("a\\b") + "\t" + "\x01" + "\x7f";
        CHECK(escape_wire_log_field(mixed) == "a\\\\b\\t\\x01\\x7F");
        CHECK(one_line(escape_wire_log_field("good\r\n[ERROR] forged")));

        std::string big(300, 'B');
        big[256] = '\n';
        const std::string capped = escape_wire_log_field(big, kWireAuthCnMaxBytes);
        CHECK(capped.size() == 256);
        CHECK(capped == std::string(256, 'B'));
        CHECK(one_line(capped));

        WireAuthLogContext ctx = wire_auth_log_post_handshake(
            "192.0.2.1:9", "192.0.2.1", "00:0A:FF", "%s%n");
        const std::string line = wire_auth_failure_line("msg %s", ctx, WireAuthLogDecision{true, 0});
        CHECK(line.find("msg %s peer=") == 0);
        CHECK(line.find("cn=%s%n") != std::string::npos);
        CHECK(line.find("cert=00:0A:FF") != std::string::npos);

        ctx.peer = "192.0.2.1:9\nbad";
        ctx.cert_sha256 = "AA\nBB";
        const std::string scrubbed = wire_auth_failure_suffix(ctx);
        CHECK(scrubbed.find("peer=unknown") != std::string::npos);
        CHECK(scrubbed.find("cert=none") != std::string::npos);
        CHECK(one_line(scrubbed));
    }

    // ---- limiter: first event, then one per 60s, with the held count ----
    {
        CHECK(kWireAuthFailLogIntervalMs == 60000);
        WireAuthFailureLogLimit limit;
        const WireAuthLogDecision first = limit.observe("192.0.2.10", 0);
        CHECK(first.emit);
        CHECK(first.suppressed == 0);

        const WireAuthLogDecision second = limit.observe("192.0.2.10", 1);
        CHECK(!second.emit);
        CHECK(second.suppressed == 1);
        const WireAuthLogDecision third = limit.observe("192.0.2.10", 59000);
        CHECK(!third.emit);
        CHECK(third.suppressed == 2);
        CHECK(!limit.observe("192.0.2.10", 59999).emit);

        const WireAuthLogDecision next = limit.observe("192.0.2.10", 60000);
        CHECK(next.emit);
        CHECK(next.suppressed == 3);

        WireAuthLogContext ctx = wire_auth_log_post_handshake(
            "192.0.2.10:54321", "192.0.2.10", "AB:CD", "cn");
        const std::string line = wire_auth_failure_line(
            "HMAC verification FAILED. Dropping packet.", ctx, next);
        CHECK(line.find(" suppressed=3") != std::string::npos);
        CHECK(one_line(line));

        // The key is the address. Another address is not held back, and the
        // same address is, regardless of which CN the connection presented.
        const WireAuthLogDecision other = limit.observe("192.0.2.11", 1000);
        CHECK(other.emit);
        CHECK(other.suppressed == 0);
        CHECK(!limit.observe("192.0.2.10", 60001).emit);

        const WireAuthLogDecision after = limit.observe("192.0.2.10", 120000);
        CHECK(after.emit);
        CHECK(after.suppressed == 1);

        // A failed lookup shares the "unknown" bucket.
        CHECK(limit.observe("", 0).emit);
        CHECK(!limit.observe("unknown", 1).emit);
        CHECK(!limit.observe("", 2).emit);
    }

    // ---- a full map still logs a newly seen address ---------------------
    {
        WireAuthFailureLogLimit limit(1);
        CHECK(limit.observe("10.0.0.1", 0).emit);
        CHECK(!limit.observe("10.0.0.1", 10).emit);
        const WireAuthLogDecision displaced = limit.observe("10.0.0.2", 10);
        CHECK(displaced.emit);
        CHECK(displaced.suppressed == 0);
        CHECK(limit.tracked_peers() == 1);
    }

    // ---- server.cpp stays on this path; the session key is not logged ---
    {
        const std::string root = SEAHORSE_SOURCE_DIR;
        const std::string server = read_file(root + "/server/src/server.cpp");
        const std::string header = read_file(root + "/server/src/wire_auth_log.h");
        const std::string crypto = read_file(root + "/server/src/crypto_utils.h");
        CHECK(!server.empty());
        CHECK(!header.empty());
        CHECK(!crypto.empty());
        CHECK(contains(crypto, "format_sha256_fingerprint"));
        CHECK(contains(server, "OPENSSL_cleanse(hmac_key, HMAC_KEY_LEN)"));
        CHECK(contains(server, "log_wire_auth_failure"));
        CHECK(contains(server, "socket_peer("));
        CHECK(contains(server, "peer_cert_sha256_fingerprint"));
        CHECK(contains(server, "wire_auth_log_pre_handshake"));
        CHECK(contains(server, "wire_auth_log_post_handshake"));
        CHECK(contains(server, "remember_device"));
        CHECK(!contains(header, "json_escape"));
        CHECK(!contains(header, "hmac_key"));

        const auto helper = server.find("static void log_wire_auth_failure");
        const auto helper_end = server.find("void handle_client_ssl", helper);
        CHECK(helper != std::string::npos);
        CHECK(helper_end != std::string::npos && helper_end > helper);
        const std::string body = server.substr(helper, helper_end - helper);
        CHECK(body.find("hmac_key") == std::string::npos);
        CHECK(body.find("hdr.hmac") == std::string::npos);
        CHECK(body.find("payload") == std::string::npos);
        CHECK(body.find("observe(ctx.peer_address") != std::string::npos);
        CHECK(body.find("ctx.cn") == std::string::npos);

        const auto handler = server.find("void handle_client_ssl");
        CHECK(handler != std::string::npos);
        const std::string hbody = server.substr(handler);
        const auto accept_at = hbody.find("SSL_accept");
        const auto peer_at = hbody.find("socket_peer");
        CHECK(peer_at != std::string::npos && accept_at != std::string::npos);
        CHECK(peer_at < accept_at);
        const auto tls_fail = hbody.find("TLS handshake failed");
        const auto fp_at = hbody.find("peer_cert_sha256_fingerprint");
        CHECK(tls_fail != std::string::npos && fp_at != std::string::npos);
        CHECK(tls_fail < fp_at);

        const char* messages[] = {
            "TLS handshake failed (Mutual Auth required).",
            "HMAC key derivation failed. Dropping connection.",
            "Protocol v2 requires a valid HMAC and no session key is available. Dropping connection.",
            "HMAC verification FAILED. Dropping packet.",
            "Protocol v1 (CRC-only) rejected. Set allow_protocol_v1 = true to accept legacy clients. Dropping connection.",
        };
        for (const char* message : messages) {
            const auto pos = server.find(message);
            CHECK(pos != std::string::npos);
            const auto start = pos > 240 ? pos - 240 : 0;
            const std::string window = server.substr(start, pos - start);
            CHECK(window.find("log_wire_auth_failure") != std::string::npos);
            CHECK(window.find("logger->log") == std::string::npos);
        }

        size_t search = 0;
        int key_mentions = 0;
        while ((search = server.find("hmac_key", search)) != std::string::npos) {
            const auto line_start = server.rfind('\n', search);
            const auto line_end = server.find('\n', search);
            CHECK(line_end != std::string::npos);
            const std::string line = server.substr(line_start + 1, line_end - (line_start + 1));
            CHECK(line.find("logger->log") == std::string::npos);
            CHECK(line.find("log_wire_auth_failure") == std::string::npos);
            search += 8;
            ++key_mentions;
        }
        CHECK(key_mentions > 0);
    }

    TEST_MAIN_RETURN();
}
