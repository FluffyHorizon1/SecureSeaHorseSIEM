// How the agent ends a TLS session (client/src/agent_session.h). It freed the
// SSL object and closed the socket while the receiver thread was still
// blocked in SSL_read on both, which ended the process on a dead link, a
// reset or a stop. A write to a closed connection ended it with SIGPIPE.
// And a server that stopped answering held the agent for ever.
#include "test_util.h"

#ifdef _WIN32
int main() {
    std::printf("test_agent_session: skipped on Windows (uses socketpair and fork)\n");
    return 0;
}
#else
#include "agent_session.h"

#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <string>
#include <thread>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

using Clock = std::chrono::steady_clock;

static double seconds_since(Clock::time_point t) {
    return std::chrono::duration<double>(Clock::now() - t).count();
}

// A server context with a throwaway self-signed certificate.
static SSL_CTX* server_ctx() {
    EVP_PKEY* key = EVP_RSA_gen(2048);
    X509* cert = X509_new();
    X509_gmtime_adj(X509_getm_notBefore(cert), 0);
    X509_gmtime_adj(X509_getm_notAfter(cert), 3600);
    X509_set_pubkey(cert, key);
    X509_sign(cert, key, EVP_sha256());
    SSL_CTX* ctx = SSL_CTX_new(TLS_server_method());
    SSL_CTX_use_certificate(ctx, cert);
    SSL_CTX_use_PrivateKey(ctx, key);
    X509_free(cert);
    EVP_PKEY_free(key);
    return ctx;
}

static std::atomic<bool> g_receiver_done{false};
static std::atomic<int>  g_freed{0};
static std::atomic<bool> g_freed_while_reading{false};

// Called by SSL_free().
static void on_ssl_free(void*, void* tag, CRYPTO_EX_DATA*, int, long, void*) {
    if (!tag) return;
    ++g_freed;
    if (!g_receiver_done) g_freed_while_reading = true;
}

struct Pair {
    int agent_fd = -1;
    int server_fd = -1;
    SSL* agent = nullptr;
    SSL* server = nullptr;
};

static Pair connected(SSL_CTX* sctx, SSL_CTX* cctx) {
    Pair p;
    int fds[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0) return p;
    p.agent_fd = fds[0];
    p.server_fd = fds[1];
    p.agent = SSL_new(cctx);
    p.server = SSL_new(sctx);
    SSL_set_fd(p.agent, p.agent_fd);
    SSL_set_fd(p.server, p.server_fd);
    std::thread accept([&p] { SSL_accept(p.server); });
    CHECK(SSL_connect(p.agent) == 1);
    accept.join();
    return p;
}

static void test_receiver_finishes_first(SSL_CTX* sctx, SSL_CTX* cctx, int tag_index) {
    Pair p = connected(sctx, cctx);
    static int tag = 1;
    SSL_set_ex_data(p.agent, tag_index, &tag);

    std::atomic<bool> session_alive{true};
    std::thread receiver([&] {
        char c;
        while (SSL_read(p.agent, &c, 1) > 0) {}
        // Long enough for a teardown that does not wait to get ahead.
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        g_receiver_done = true;
    });
    std::this_thread::sleep_for(std::chrono::milliseconds(100));  // now inside SSL_read

    // The peer is silent, as on a dead link: nothing but the shutdown wakes
    // the receiver.
    const auto t0 = Clock::now();
    end_session(p.agent, p.agent_fd, session_alive, receiver);
    const double took = seconds_since(t0);
    CHECK(!session_alive);
    CHECK(!receiver.joinable());
    CHECK(g_receiver_done);
    CHECK(g_freed == 1);
    CHECK(!g_freed_while_reading);
    CHECK(took < 5.0);
    CHECK(send(p.agent_fd, "x", 1, MSG_NOSIGNAL) == -1);  // closed

    // Without heartbeats there is no receiver.
    Pair q = connected(sctx, cctx);
    std::thread none;
    CHECK_NOTHROW(end_session(q.agent, q.agent_fd, session_alive, none));

    for (Pair* x : { &p, &q }) {
        SSL_free(x->server);
        close(x->server_fd);
    }
}

// The server goes away and the agent writes. In a child, because the default
// action would end this test.
static void test_write_after_peer_closed(SSL_CTX* sctx, SSL_CTX* cctx) {
    const pid_t child = fork();
    if (child == 0) {
        ignore_broken_pipe();
        Pair p = connected(sctx, cctx);
        close(p.server_fd);
        int rc = 1;
        for (int i = 0; i < 10 && rc > 0; ++i) rc = SSL_write(p.agent, "report", 6);
        _exit(rc <= 0 ? 0 : 1);
    }
    int status = 0;
    waitpid(child, &status, 0);
    CHECK(!WIFSIGNALED(status));
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

// The server took the connection and then went silent, once during the
// handshake and once while the agent has more to send than the socket holds.
static void test_silent_peer(SSL_CTX* sctx, SSL_CTX* cctx) {
    int fds[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0) { CHECK(false); return; }
    CHECK(set_socket_timeout(fds[0], SO_RCVTIMEO, 1));
    CHECK(set_socket_timeout(fds[0], SO_SNDTIMEO, 1));
    CHECK(!set_socket_timeout(fds[0], SO_RCVTIMEO, -1));
    SSL* ssl = SSL_new(cctx);
    SSL_set_fd(ssl, fds[0]);
    alarm(20);  // a missing timeout fails the test instead of hanging it
    auto t0 = Clock::now();
    CHECK(SSL_connect(ssl) <= 0);
    std::printf("  handshake given up after %.1f s\n", seconds_since(t0));
    CHECK(seconds_since(t0) > 0.5 && seconds_since(t0) < 10.0);
    SSL_free(ssl);
    close(fds[0]);
    close(fds[1]);

    Pair p = connected(sctx, cctx);
    CHECK(set_socket_timeout(p.agent_fd, SO_SNDTIMEO, 1));
    const std::string block(1 << 20, 'x');
    t0 = Clock::now();
    int rc = 1;
    while (rc > 0) rc = SSL_write(p.agent, block.data(), static_cast<int>(block.size()));
    std::printf("  write given up after %.1f s\n", seconds_since(t0));
    CHECK(seconds_since(t0) < 10.0);
    alarm(0);
    std::atomic<bool> session_alive{true};
    std::thread none;
    end_session(p.agent, p.agent_fd, session_alive, none);
    SSL_free(p.server);
    close(p.server_fd);
}

int main() {
    std::printf("test_agent_session\n");
    SSL_CTX* sctx = server_ctx();
    SSL_CTX* cctx = SSL_CTX_new(TLS_client_method());
    const int tag_index = SSL_get_ex_new_index(0, nullptr, nullptr, nullptr, on_ssl_free);

    test_write_after_peer_closed(sctx, cctx);
    std::signal(SIGPIPE, SIG_IGN);
    test_receiver_finishes_first(sctx, cctx, tag_index);
    test_silent_peer(sctx, cctx);

    SSL_CTX_free(cctx);
    SSL_CTX_free(sctx);
    TEST_MAIN_RETURN();
}
#endif
