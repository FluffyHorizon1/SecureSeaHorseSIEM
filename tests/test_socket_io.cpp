// SIGPIPE is ignored and POSIX sends pass MSG_NOSIGNAL. Windows is a no-op.
// A server that stops ends the sessions of agents that say nothing.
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
#include <sys/time.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <csignal>
#endif

#include "agent_sockets.h"
#include "socket_io.h"

#include <chrono>
#include <thread>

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

// A connection over loopback: `agent` is one end, `session` the other.
static void connect_pair(SOCKET lst, const sockaddr_in& addr, SOCKET& agent, SOCKET& session) {
    agent = ::socket(AF_INET, SOCK_STREAM, 0);
    CHECK(::connect(agent, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == 0);
    session = ::accept(lst, nullptr, nullptr);
    CHECK(session != INVALID_SOCKET);
}

static void silent_agents_do_not_hold_up_a_stop(SOCKET lst, const sockaddr_in& addr) {
    SOCKET silent = INVALID_SOCKET, silent_session = INVALID_SOCKET;
    SOCKET gone = INVALID_SOCKET, gone_session = INVALID_SOCKET;
    SOCKET other = INVALID_SOCKET, other_session = INVALID_SOCKET;
    connect_pair(lst, addr, silent, silent_session);
    connect_pair(lst, addr, gone, gone_session);

    AgentSockets sockets;
    CHECK(sockets.add(silent_session));
    CHECK(sockets.add(gone_session));
    sockets.close(gone_session);
    // On POSIX this one gets the number the closed socket had. It is not in the
    // list, so it has to stay open.
    connect_pair(lst, addr, other, other_session);

    // So that this fails, and does not hang, when nothing wakes the thread.
#if defined(_WIN32)
    const DWORD limit = 20000;
#else
    timeval limit{};
    limit.tv_sec = 20;
#endif
    CHECK(::setsockopt(silent_session, SOL_SOCKET, SO_RCVTIMEO,
                       reinterpret_cast<const char*>(&limit), sizeof(limit)) == 0);

    int got = 1;
    std::thread session([&] {
        char byte = 0;
        got = static_cast<int>(::recv(silent_session, &byte, 1, 0));   // the agent says nothing
        sockets.close(silent_session);
    });
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    const auto t0 = std::chrono::steady_clock::now();
    sockets.end_all();
    session.join();
    CHECK(got <= 0);
    CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds(5));

    char byte = 0;
    CHECK(seahorse_send(other, "x", 1) == 1);
    CHECK(::recv(other_session, &byte, 1, 0) == 1 && byte == 'x');
    CHECK(!sockets.add(other_session));                 // too late: the server is stopping
    for (SOCKET s : {silent, gone, other, other_session}) close_sock(s);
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
    CHECK(::listen(lst, 4) == 0);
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

    silent_agents_do_not_hold_up_a_stop(lst, addr);

    close_sock(acc);
    close_sock(cli);
    close_sock(lst);
#if defined(_WIN32)
    WSACleanup();
#endif

    TEST_MAIN_RETURN();
}
