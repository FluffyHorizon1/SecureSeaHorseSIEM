#ifndef AGENT_SOCKETS_H
#define AGENT_SOCKETS_H

// =============================================================================
// SecureSeaHorse SIEM -- the sockets of the agents that are connected
// =============================================================================
// A session waits up to connection_timeout_s for its agent, and a laptop that
// was closed says nothing. A server that stops must not wait for that: systemd
// kills it after 90 seconds, and the rows that wait for the database are only
// in its memory.
// =============================================================================

#include "socket_io.h"

#include <mutex>
#include <set>

class AgentSockets {
public:
    // False when the server is stopping: the caller closes the socket itself.
    bool add(SOCKET s) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!stopping_) open_.insert(s);
        return !stopping_;
    }

    // Closes a socket that was added. Under the lock, because a moment later the
    // same number can belong to another connection.
    void close(SOCKET s) {
        std::lock_guard<std::mutex> lock(mutex_);
        open_.erase(s);
#if defined(_WIN32)
        ::closesocket(s);
#else
        ::close(s);
#endif
    }

    // Ends every connection. That wakes the threads that read from them, and
    // each closes its own socket.
    void end_all() {
        std::lock_guard<std::mutex> lock(mutex_);
        stopping_ = true;
        for (const SOCKET s : open_) {
#if defined(_WIN32)
            // Here shutdown() only stops the calls that come after it. A recv()
            // or send() that is waiting already has to be cancelled as well.
            (void)::shutdown(s, SD_BOTH);
            (void)::CancelIoEx(reinterpret_cast<HANDLE>(s), nullptr);
#else
            (void)::shutdown(s, SHUT_RDWR);
#endif
        }
    }

private:
    std::mutex       mutex_;
    std::set<SOCKET> open_;
    bool             stopping_ = false;
};

#endif
