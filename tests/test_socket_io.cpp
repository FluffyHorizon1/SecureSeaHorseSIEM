// SIGPIPE is ignored and POSIX sends pass MSG_NOSIGNAL. Windows is a no-op.
#include "test_util.h"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")
#else
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <csignal>
#endif

#include "socket_io.h"

#ifndef INVALID_SOCKET
#define INVALID_SOCKET (-1)
#endif

static void close_sock(SOCKET s) {
#if defined(_WIN32)
    closesocket(s);
#else
    close(s);
#endif
}

int main() {
    std::printf("test_socket_io\n");

#if defined(_WIN32)
    CHECK(seahorse_send_flags() == 0);
    ignore_sigpipe();  // must compile and return; there is no SIGPIPE
    WSADATA w;
    CHECK(WSAStartup(MAKEWORD(2, 2), &w) == 0);
#else
    CHECK(seahorse_send_flags() == MSG_NOSIGNAL);
    ignore_sigpipe();
    auto prev = std::signal(SIGPIPE, SIG_DFL);
    CHECK(prev == SIG_IGN);
    std::signal(SIGPIPE, SIG_IGN);
#endif

    SOCKET lst = ::socket(AF_INET, SOCK_STREAM, 0);
    CHECK(lst != INVALID_SOCKET);
    sockaddr_in addr;
    std::memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    CHECK(::bind(lst, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    CHECK(::listen(lst, 1) == 0);
    socklen_t alen = sizeof(addr);
    CHECK(::getsockname(lst, reinterpret_cast<sockaddr*>(&addr), &alen) == 0);

    SOCKET cli = ::socket(AF_INET, SOCK_STREAM, 0);
    CHECK(cli != INVALID_SOCKET);
    CHECK(::connect(cli, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    SOCKET acc = ::accept(lst, nullptr, nullptr);
    CHECK(acc != INVALID_SOCKET);

    // The accepted socket's peer is the loopback client, not a payload field.
    CHECK(socket_peer_ip(acc) == "127.0.0.1");
    CHECK(socket_peer_ip(lst) == "unknown");  // listening socket has no peer

    const char ping[] = "x";
    CHECK(seahorse_send(cli, ping, 1) == 1);

#if !defined(_WIN32)
    // Closing one end of a socketpair makes the next send fail with EPIPE.
    // Without SIG_IGN or MSG_NOSIGNAL that signal kills the process.
    int sp[2] = {-1, -1};
    CHECK(::socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);
    ::close(sp[1]);
    CHECK(seahorse_send(sp[0], ping, 1) < 0);
    ::close(sp[0]);
#endif

    close_sock(acc);
    close_sock(cli);
    close_sock(lst);
#if defined(_WIN32)
    WSACleanup();
#endif

    TEST_MAIN_RETURN();
}
