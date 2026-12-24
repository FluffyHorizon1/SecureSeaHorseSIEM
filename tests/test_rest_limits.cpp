// RestServer against clients that hold on to their connection. Nobody has
// authenticated at that point, so a slow client must not cost the process more
// than a fixed number of threads and descriptors for a fixed time.
// Loopback sockets only.
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/time.h>
#endif

#include <chrono>
#include <cstdio>
#include <ctime>
#include <string>
#include <thread>
#include <vector>

#include "rest_server.h"
#include "test_util.h"

using Clock = std::chrono::steady_clock;

static void sleep_ms(int ms) { std::this_thread::sleep_for(std::chrono::milliseconds(ms)); }

static double seconds_since(Clock::time_point t) {
    return std::chrono::duration<double>(Clock::now() - t).count();
}

static sockaddr_in loopback(int port) {
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(static_cast<uint16_t>(port));
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return a;
}

static int free_port() {
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in a = loopback(0);
    socklen_t len = sizeof(a);
    int port = 0;
    if (bind(s, reinterpret_cast<sockaddr*>(&a), sizeof(a)) == 0
        && getsockname(s, reinterpret_cast<sockaddr*>(&a), &len) == 0)
        port = ntohs(a.sin_port);
    closesocket(s);
    return port;
}

static SOCKET open_client(int port, int receive_buffer = 0) {
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
#ifdef _WIN32
    DWORD tv = 15000;
#else
    struct timeval tv;
    tv.tv_sec = 15; tv.tv_usec = 0;
#endif
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
    if (receive_buffer > 0)
        setsockopt(s, SOL_SOCKET, SO_RCVBUF,
                   reinterpret_cast<const char*>(&receive_buffer), sizeof(receive_buffer));
    sockaddr_in a = loopback(port);
    if (connect(s, reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0) {
        closesocket(s);
        return INVALID_SOCKET;
    }
    return s;
}

static bool send_text(SOCKET s, const std::string& t) {
    return seahorse_send(s, t.data(), static_cast<int>(t.size())) == static_cast<int>(t.size());
}

static std::string read_to_end(SOCKET s) {
    std::string out;
    std::vector<char> buf(65536);
    for (;;) {
        const auto n = recv(s, buf.data(), static_cast<int>(buf.size()), 0);
        if (n <= 0) return out;
        out.append(buf.data(), static_cast<size_t>(n));
    }
}

static const char* const kGet = "GET /small HTTP/1.1\r\nHost: x\r\n\r\n";

static bool answers(int port) {
    SOCKET s = open_client(port);
    if (s == INVALID_SOCKET) return false;
    send_text(s, kGet);
    const std::string r = read_to_end(s);
    closesocket(s);
    return r.compare(0, 12, "HTTP/1.1 200") == 0;
}

// The server gives a slot back a moment after the client has its answer.
static bool answers_soon(int port) {
    const auto t0 = Clock::now();
    while (!answers(port)) {
        if (seconds_since(t0) > 5.0) return false;
        sleep_ms(20);
    }
    return true;
}

static const size_t kBigBody = 32u * 1024u * 1024u;

static void add_routes(RestServer& srv) {
    srv.get("/small", [](const HttpRequest&) { return HttpResponse::json("{}"); }, false);
    srv.get("/big", [](const HttpRequest&) {
        return HttpResponse::json(std::string(kBigBody, 'x'));
    }, false);
    srv.get("/busy", [](const HttpRequest&) { sleep_ms(1800); return HttpResponse::json("{}"); }, false);
}

int main() {
    std::printf("test_rest_limits\n");
#ifdef _WIN32
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        std::printf("WSAStartup failed\n");
        return 1;
    }
#endif
    CHECK(RestConfig{}.max_connections == 64);
    CHECK(RestConfig{}.request_deadline == 10);
    CHECK(RestConfig{}.send_timeout == 10);

    RestConfig cfg;
    cfg.max_connections = 4;
    cfg.request_deadline = 2;
    cfg.send_timeout = 1;

    // One byte every now and then used to keep a connection for up to 1024
    // reads, because only the wait for each single byte was limited.
    {
        cfg.port = free_port();
        RestServer srv(cfg);
        add_routes(srv);
        CHECK(srv.start());
        SOCKET s = open_client(cfg.port);
        const auto t0 = Clock::now();
        // The server's answer or its closing the connection ends the trickle.
        std::thread trickle([&] {
            while (seconds_since(t0) < 8.0 && send_text(s, "x")) sleep_ms(100);
        });
        read_to_end(s);
        const double held = seconds_since(t0);
        std::printf("    a trickling client was dropped after %.1f s\n", held);
        CHECK(held < 5.0);
        trickle.join();
        closesocket(s);
        CHECK(answers(cfg.port));
    }

    // More connections than the cap: the rest are closed at once, and the API
    // is back when the slow ones have run into the deadline.
    {
        cfg.port = free_port();
        RestServer srv(cfg);
        add_routes(srv);
        CHECK(srv.start());
        std::vector<SOCKET> slow;
        for (int i = 0; i < 4; ++i) {
            slow.push_back(open_client(cfg.port));
            send_text(slow.back(), "GET ");
        }
        sleep_ms(200);
        const auto t0 = Clock::now();
        SOCKET fifth = open_client(cfg.port);
        CHECK(read_to_end(fifth).empty());
        CHECK(seconds_since(t0) < 1.0);
        closesocket(fifth);
        CHECK(srv.total_requests() == 4);
        sleep_ms(2500);
        CHECK(answers_soon(cfg.port));
        for (SOCKET s : slow) closesocket(s);
        // Slots are given back after ordinary requests too.
        bool all = true;
        for (int i = 0; i < 20; ++i) all = answers_soon(cfg.port) && all;
        CHECK(all);
    }

    // A client that asks for a large answer and does not read it.
    {
        cfg.port = free_port();
        cfg.max_connections = 1;
        RestServer srv(cfg);
        add_routes(srv);
        CHECK(srv.start());
        SOCKET s = open_client(cfg.port, 4096);
        send_text(s, "GET /big HTTP/1.1\r\n\r\n");
        sleep_ms(200);
        CHECK(!answers(cfg.port));               // the only slot is taken
        const auto t0 = Clock::now();
        bool free_again = false;
        while (!free_again && seconds_since(t0) < 10.0) {
            sleep_ms(100);
            free_again = answers(cfg.port);
        }
        std::printf("    a client that does not read was dropped after %.1f s\n", seconds_since(t0));
        CHECK(free_again);
        closesocket(s);
        // One that reads gets all of it, once the slot is free again.
        std::string r;
        for (int i = 0; i < 100 && r.empty(); ++i) {
            sleep_ms(20);
            s = open_client(cfg.port);
            send_text(s, "GET /big HTTP/1.1\r\n\r\n");
            r = read_to_end(s);
            closesocket(s);
        }
        const size_t body = r.find("\r\n\r\n");
        CHECK(body != std::string::npos && r.size() - body - 4 == kBigBody);
        cfg.max_connections = 4;
    }

    // stop() returns after the requests that are being answered: they use the
    // object and what the handlers refer to.
    {
        cfg.port = free_port();
        RestServer srv(cfg);
        add_routes(srv);
        CHECK(srv.start());
        SOCKET s = open_client(cfg.port);
        send_text(s, "GET /busy HTTP/1.1\r\n\r\n");
        sleep_ms(150);
        srv.stop();
#ifdef _WIN32
        u_long nonblocking = 1;
        ioctlsocket(s, static_cast<long>(FIONBIO), &nonblocking);
        char c = 0;
        CHECK(recv(s, &c, 1, 0) == 1);
#else
        char c = 0;
        CHECK(recv(s, &c, 1, MSG_DONTWAIT) == 1);
#endif
        closesocket(s);
    }

#ifndef _WIN32
    // Without a free descriptor accept() fails at once and the connection stays
    // pending, so the listener used to spin on a full core.
    {
        cfg.port = free_port();
        RestServer srv(cfg);
        add_routes(srv);
        CHECK(srv.start());
        SOCKET waiting = socket(AF_INET, SOCK_STREAM, 0);
        struct rlimit old {};
        getrlimit(RLIMIT_NOFILE, &old);
        struct rlimit low = old;
        low.rlim_cur = 64;
        setrlimit(RLIMIT_NOFILE, &low);
        std::vector<int> used;
        for (int fd = dup(waiting); fd >= 0; fd = dup(waiting)) used.push_back(fd);
        sockaddr_in a = loopback(cfg.port);
        CHECK(connect(waiting, reinterpret_cast<sockaddr*>(&a), sizeof(a)) == 0);
        send_text(waiting, kGet);
        const std::clock_t c0 = std::clock();
        sleep_ms(1000);
        const double cpu = static_cast<double>(std::clock() - c0) / CLOCKS_PER_SEC;
        std::printf("    CPU in one second without descriptors: %.2f s\n", cpu);
        CHECK(cpu < 0.3);
        for (int fd : used) close(fd);
        setrlimit(RLIMIT_NOFILE, &old);
        CHECK(read_to_end(waiting).compare(0, 12, "HTTP/1.1 200") == 0);
        closesocket(waiting);
    }
#endif

    TEST_MAIN_RETURN();
}
