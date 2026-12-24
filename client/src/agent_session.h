#ifndef SEAHORSE_AGENT_SESSION_H
#define SEAHORSE_AGENT_SESSION_H

// =============================================================================
// SecureSeaHorse Agent -- socket timeouts, and ending a TLS session that a
// second thread reads from
// =============================================================================

#ifndef NOMINMAX
#define NOMINMAX
#endif

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <csignal>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
typedef int SOCKET;
#endif

#include <openssl/ssl.h>

#include <atomic>
#include <thread>

// Writing to a connection the server has already closed raises SIGPIPE, whose
// default action ends the process without a log line. Ignored, the write
// fails and the agent reconnects. Windows has no such signal.
inline void ignore_broken_pipe() {
#ifndef _WIN32
    std::signal(SIGPIPE, SIG_IGN);
#endif
}

// Limit for connecting and the TLS handshake, and for every later write. The
// server's machine can disappear without closing the connection; without a
// limit the agent then waits for ever and does not react to a stop either.
// Long enough for a server that is busy but alive.
constexpr int SOCKET_TIMEOUT_S = 30;

// `option` is SO_RCVTIMEO or SO_SNDTIMEO; 0 seconds means no limit. On Linux
// the send timeout also limits connect().
inline bool set_socket_timeout(SOCKET s, int option, int seconds) {
    if (seconds < 0) return false;
#ifdef _WIN32
    const DWORD ms = static_cast<DWORD>(seconds) * 1000;
    return setsockopt(s, SOL_SOCKET, option, reinterpret_cast<const char*>(&ms), sizeof(ms)) == 0;
#else
    struct timeval tv {};
    tv.tv_sec = seconds;
    return setsockopt(s, SOL_SOCKET, option, &tv, sizeof(tv)) == 0;
#endif
}

// Ends a session. The receiver is normally blocked in SSL_read on `ssl`, so
// the socket is shut down first, which wakes it, and nothing is freed or
// closed before it has finished. There is no TLS close_notify: writing one
// needs the SSL object while the receiver may still be inside it, and the
// server treats a plain end of the connection the same way.
inline void end_session(SSL* ssl, SOCKET s, std::atomic<bool>& session_alive, std::thread& receiver) {
    session_alive = false;
#ifdef _WIN32
    shutdown(s, SD_BOTH);
#else
    shutdown(s, SHUT_RDWR);
#endif
    if (receiver.joinable()) receiver.join();
    SSL_free(ssl);
#ifdef _WIN32
    closesocket(s);
#else
    close(s);
#endif
}

#endif
