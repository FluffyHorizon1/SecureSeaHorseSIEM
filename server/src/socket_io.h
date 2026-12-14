#ifndef SOCKET_IO_H
#define SOCKET_IO_H

// =============================================================================
// POSIX socket writes must not kill the process when the peer has already
// gone away. Two independent controls:
//   * ignore_sigpipe() installs SIG_IGN so SSL_write / send cannot raise
//     SIGPIPE (the process-default action is to terminate).
//   * seahorse_send() passes MSG_NOSIGNAL so the kernel suppresses SIGPIPE
//     for that write even if a later library resets the signal disposition.
// Windows has no SIGPIPE and no MSG_NOSIGNAL; both are no-ops there
// (send flags stay 0).
// =============================================================================

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#endif

#include <cstdint>
#include <csignal>
#include <cstring>
#include <string>

// The project uses SOCKET for both platforms. winsock provides it on Windows.
// On POSIX the translation unit that includes this header has either
// `using SOCKET = int` or `#define SOCKET int` (rest_server.h). Fall back to
// int when neither is visible so this header still compiles on its own.
#if !defined(_WIN32) && !defined(SOCKET)
using SOCKET = int;
#endif

inline int seahorse_send_flags() {
#if defined(_WIN32)
    return 0;
#elif defined(MSG_NOSIGNAL)
    return MSG_NOSIGNAL;
#else
    return 0;
#endif
}

inline int seahorse_send(SOCKET sock, const char* buf, int len) {
    return ::send(sock, buf, len, seahorse_send_flags());
}

inline void ignore_sigpipe() {
#if !defined(_WIN32)
    std::signal(SIGPIPE, SIG_IGN);
#else
    (void)0;
#endif
}

// getpeername result. ok is false when the socket has no peer, the call
// fails, or the family is neither IPv4 nor IPv6. address has no port.
// port is host order. This is the kernel's view of the peer, not an
// address taken from an agent payload.
struct SocketPeer {
    bool ok = false;
    bool ipv6 = false;
    std::string address;
    uint16_t port = 0;
};

inline SocketPeer socket_peer(SOCKET sock) {
    SocketPeer peer;
    sockaddr_storage ss;
    std::memset(&ss, 0, sizeof(ss));
    socklen_t len = static_cast<socklen_t>(sizeof(ss));
    if (getpeername(sock, reinterpret_cast<sockaddr*>(&ss), &len) != 0)
        return peer;
    char buf[INET6_ADDRSTRLEN] = {};
    if (ss.ss_family == AF_INET) {
        const auto* in = reinterpret_cast<const sockaddr_in*>(&ss);
        if (!inet_ntop(AF_INET, &in->sin_addr, buf, sizeof(buf)) || buf[0] == '\0')
            return peer;
        peer.ok = true;
        peer.address = buf;
        peer.port = ntohs(in->sin_port);
        return peer;
    }
    if (ss.ss_family == AF_INET6) {
        const auto* in6 = reinterpret_cast<const sockaddr_in6*>(&ss);
        if (!inet_ntop(AF_INET6, &in6->sin6_addr, buf, sizeof(buf)) || buf[0] == '\0')
            return peer;
        peer.ok = true;
        peer.ipv6 = true;
        peer.address = buf;
        peer.port = ntohs(in6->sin6_port);
        return peer;
    }
    return peer;
}

// Address only. "unknown" when socket_peer has no address. Telemetry and
// other report handlers keep using this; the port stays off this string.
inline std::string socket_peer_ip(SOCKET sock) {
    const SocketPeer peer = socket_peer(sock);
    if (!peer.ok || peer.address.empty()) return "unknown";
    return peer.address;
}

#endif
