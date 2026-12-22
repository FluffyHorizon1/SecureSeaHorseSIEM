// TLS syslog listener. Certificates are generated in a temp directory and
// removed before the process exits. Nothing here is a real key.
#include "test_util.h"
#include "syslog_ingestor.h"

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <atomic>
#include <csignal>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <thread>
#include <vector>

#ifndef _WIN32
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

using seahorse::syslog::FrameKind;
using seahorse::syslog::SyslogEvent;
using seahorse::syslog::SyslogIngestor;
using seahorse::syslog::create_syslog_tls_context;
using seahorse::syslog::take_syslog_frame;

namespace {

std::filesystem::path g_dir;

struct OwnedKey {
    EVP_PKEY* key = nullptr;
    ~OwnedKey() { EVP_PKEY_free(key); }
};

struct OwnedCert {
    X509* cert = nullptr;
    ~OwnedCert() { X509_free(cert); }
};

EVP_PKEY* make_key() {
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
    if (!ctx) return nullptr;
    EVP_PKEY* key = nullptr;
    if (EVP_PKEY_keygen_init(ctx) <= 0
        || EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 2048) <= 0
        || EVP_PKEY_keygen(ctx, &key) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        return nullptr;
    }
    EVP_PKEY_CTX_free(ctx);
    return key;
}

bool add_ext(X509* cert, int nid, const char* value) {
    X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, nullptr, nid, value);
    if (!ext) return false;
    int rc = X509_add_ext(cert, ext, -1);
    X509_EXTENSION_free(ext);
    return rc == 1;
}

bool add_uri_san(X509* cert, const std::string& uri) {
    GENERAL_NAMES* gens = sk_GENERAL_NAME_new_null();
    GENERAL_NAME* gn = GENERAL_NAME_new();
    ASN1_IA5STRING* ia5 = ASN1_IA5STRING_new();
    if (!gens || !gn || !ia5
        || ASN1_STRING_set(ia5, uri.data(), static_cast<int>(uri.size())) != 1) {
        GENERAL_NAME_free(gn);
        ASN1_IA5STRING_free(ia5);
        if (gens) sk_GENERAL_NAME_pop_free(gens, GENERAL_NAME_free);
        return false;
    }
    GENERAL_NAME_set0_value(gn, GEN_URI, ia5);
    sk_GENERAL_NAME_push(gens, gn);
    int rc = X509_add1_ext_i2d(cert, NID_subject_alt_name, gens, 0, 0);
    sk_GENERAL_NAME_pop_free(gens, GENERAL_NAME_free);
    return rc == 1;
}

X509* make_cert(EVP_PKEY* subject_key, X509* issuer, EVP_PKEY* issuer_key,
                const char* cn, int serial, bool is_ca, const char* uri,
                const char* san_conf = nullptr) {
    X509* cert = X509_new();
    if (!cert) return nullptr;
    X509_set_version(cert, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(cert), serial);
    X509_gmtime_adj(X509_getm_notBefore(cert), -60);
    X509_gmtime_adj(X509_getm_notAfter(cert), 86400);
    X509_set_pubkey(cert, subject_key);
    X509_NAME* name = X509_get_subject_name(cert);
    if (X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
            reinterpret_cast<const unsigned char*>(cn), -1, -1, 0) != 1) {
        X509_free(cert);
        return nullptr;
    }
    if (issuer)
        X509_set_issuer_name(cert, X509_get_subject_name(issuer));
    else
        X509_set_issuer_name(cert, name);
    if (is_ca) {
        if (!add_ext(cert, NID_basic_constraints, "critical,CA:TRUE")
            || !add_ext(cert, NID_key_usage, "critical,keyCertSign,cRLSign")) {
            X509_free(cert);
            return nullptr;
        }
    } else if (san_conf) {
        if (!add_ext(cert, NID_subject_alt_name, san_conf)) {
            X509_free(cert);
            return nullptr;
        }
    } else if (uri) {
        if (!add_uri_san(cert, uri)) {
            X509_free(cert);
            return nullptr;
        }
    }
    if (X509_sign(cert, issuer_key, EVP_sha256()) == 0) {
        X509_free(cert);
        return nullptr;
    }
    return cert;
}

bool write_key(const std::filesystem::path& path, EVP_PKEY* key) {
    BIO* bio = BIO_new_file(path.string().c_str(), "w");
    if (!bio) return false;
    int rc = PEM_write_bio_PrivateKey(bio, key, nullptr, nullptr, 0, nullptr, nullptr);
    BIO_free(bio);
    return rc == 1;
}

bool write_cert(const std::filesystem::path& path, X509* cert) {
    BIO* bio = BIO_new_file(path.string().c_str(), "w");
    if (!bio) return false;
    int rc = PEM_write_bio_X509(bio, cert);
    BIO_free(bio);
    return rc == 1;
}

struct Threads {
    std::mutex mu;
    std::vector<std::thread> all;
    void operator()(std::function<void()> fn) {
        std::lock_guard<std::mutex> lock(mu);
        all.emplace_back(std::move(fn));
    }
    void join() {
        std::vector<std::thread> local;
        {
            std::lock_guard<std::mutex> lock(mu);
            local.swap(all);
        }
        for (auto& t : local) if (t.joinable()) t.join();
    }
};

struct Sink {
    std::mutex mu;
    std::vector<SyslogEvent> events;
    void operator()(const SyslogEvent& ev) {
        std::lock_guard<std::mutex> lock(mu);
        events.push_back(ev);
    }
    std::vector<SyslogEvent> snapshot() {
        std::lock_guard<std::mutex> lock(mu);
        return events;
    }
};

#ifndef _WIN32
struct TlsClient {
    SSL_CTX* ctx = nullptr;
    SSL* ssl = nullptr;
    int fd = -1;
    ~TlsClient() { close_all(); }
    void close_all() {
        if (ssl) { SSL_shutdown(ssl); SSL_free(ssl); ssl = nullptr; }
        if (fd >= 0) { ::close(fd); fd = -1; }
        if (ctx) { SSL_CTX_free(ctx); ctx = nullptr; }
    }
};

bool tcp_connect(int& fd, int port) {
    fd = static_cast<int>(socket(AF_INET, SOCK_STREAM, 0));
    if (fd < 0) return false;
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<uint16_t>(port));
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    if (connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        ::close(fd);
        fd = -1;
        return false;
    }
    return true;
}

bool client_handshake(TlsClient& c, int port, const char* cert, const char* key, const char* ca,
                       bool require_server_close = false) {
    if (!tcp_connect(c.fd, port)) return false;
    c.ctx = SSL_CTX_new(TLS_client_method());
    if (!c.ctx) return false;
    SSL_CTX_set_min_proto_version(c.ctx, TLS1_2_VERSION);
    SSL_CTX_set_verify(c.ctx, SSL_VERIFY_NONE, nullptr);
    if (cert && key) {
        if (SSL_CTX_use_certificate_file(c.ctx, cert, SSL_FILETYPE_PEM) <= 0) return false;
        if (SSL_CTX_use_PrivateKey_file(c.ctx, key, SSL_FILETYPE_PEM) <= 0) return false;
    }
    if (ca && SSL_CTX_load_verify_locations(c.ctx, ca, nullptr) <= 0) return false;
    c.ssl = SSL_new(c.ctx);
    if (!c.ssl) return false;
    SSL_set_fd(c.ssl, c.fd);
    if (SSL_connect(c.ssl) != 1) return false;
    if (!require_server_close) return true;
    timeval tv;
    tv.tv_sec = 1;
    tv.tv_usec = 0;
    setsockopt(c.fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    char scratch = 0;
    const int n = SSL_read(c.ssl, &scratch, 1);
    return n > 0;
}

bool send_all(SSL* ssl, const std::string& bytes) {
    size_t off = 0;
    while (off < bytes.size()) {
        int n = SSL_write(ssl, bytes.data() + off, static_cast<int>(bytes.size() - off));
        if (n <= 0) return false;
        off += static_cast<size_t>(n);
    }
    return true;
}

std::string rfc5424(const std::string& msg) {
    return "<34>1 2026-12-14T00:00:00Z collector sshd 1 ID47 - " + msg;
}

bool wait_for(Sink& sink, size_t n, int ms) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
    while (std::chrono::steady_clock::now() < deadline) {
        if (sink.snapshot().size() >= n) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    return sink.snapshot().size() >= n;
}

#endif // !_WIN32

} // namespace

int main() {
    std::printf("test_syslog_listener\n");
    std::fflush(stdout);
#ifndef _WIN32
    std::signal(SIGPIPE, SIG_IGN);
#endif

    {
        auto need = take_syslog_frame("", 100);
        CHECK(need.kind == FrameKind::NeedMore);
        auto lf = take_syslog_frame("<14>hello\n", 100);
        CHECK(lf.kind == FrameKind::Ok);
        CHECK(lf.message == "<14>hello");
        auto oct = take_syslog_frame("5 <14>x", 100);
        CHECK(oct.kind == FrameKind::Ok);
        CHECK(oct.message == "<14>x");
        auto big = take_syslog_frame("5 <14>x", 3);
        CHECK(big.kind == FrameKind::TooLarge);
        auto partial = take_syslog_frame("5 <14", 100);
        CHECK(partial.kind == FrameKind::NeedMore);
        auto bad_sep = take_syslog_frame("5x<14>x", 100);
        CHECK(bad_sep.kind == FrameKind::Bad);
        auto zero = take_syslog_frame("0 ", 100);
        CHECK(zero.kind == FrameKind::Bad);
        auto digits = take_syslog_frame("12345678901 ", 100);
        CHECK(digits.kind == FrameKind::TooLarge);
        std::string huge(80, 'B');
        huge.push_back('\n');
        auto lf_big = take_syslog_frame(huge, 64);
        CHECK(lf_big.kind == FrameKind::TooLarge);
    }
#ifndef _WIN32

    g_dir = std::filesystem::temp_directory_path() / "seahorse-syslog-listener-test";
    std::filesystem::remove_all(g_dir);
    std::filesystem::create_directories(g_dir);
    const auto ca_crt = g_dir / "ca.crt";
    const auto ca_key_path = g_dir / "ca.key";
    const auto srv_crt = g_dir / "server.crt";
    const auto srv_key_path = g_dir / "server.key";
    const auto cli_crt = g_dir / "client.crt";
    const auto cli_key_path = g_dir / "client.key";
    const auto other_crt = g_dir / "other.crt";
    const auto other_key_path = g_dir / "other.key";
    const auto other_ca = g_dir / "other-ca.crt";
    const auto absent_crt = g_dir / "absent.crt";
    const auto absent_key_path = g_dir / "absent.key";
    const auto amb_crt = g_dir / "ambiguous.crt";
    const auto amb_key_path = g_dir / "ambiguous.key";
    const auto bad_crt = g_dir / "invalid.crt";
    const auto bad_key_path = g_dir / "invalid.key";

    OwnedKey ca_key{make_key()};
    OwnedKey srv_key{make_key()};
    OwnedKey cli_key{make_key()};
    OwnedKey other_ca_key{make_key()};
    OwnedKey other_cli_key{make_key()};
    OwnedKey absent_key{make_key()};
    OwnedKey amb_key{make_key()};
    OwnedKey bad_key{make_key()};
    CHECK(ca_key.key && srv_key.key && cli_key.key && other_ca_key.key && other_cli_key.key);
    CHECK(absent_key.key && amb_key.key && bad_key.key);

    OwnedCert ca{make_cert(ca_key.key, nullptr, ca_key.key, "SeaHorse-Test-CA", 1, true, nullptr)};
    OwnedCert server{make_cert(srv_key.key, ca.cert, ca_key.key, "seahorse-syslog", 2, false, nullptr)};
    OwnedCert client{make_cert(cli_key.key, ca.cert, ca_key.key, "device-4242", 3, false,
                               "urn:seahorse:device:4242")};
    OwnedCert other_ca_cert{make_cert(other_ca_key.key, nullptr, other_ca_key.key, "Other-CA", 1, true, nullptr)};
    OwnedCert other_client{make_cert(other_cli_key.key, other_ca_cert.cert, other_ca_key.key,
                                     "device-9", 2, false, "urn:seahorse:device:9")};
    OwnedCert absent{make_cert(absent_key.key, ca.cert, ca_key.key, "collector", 4, false, nullptr)};
    OwnedCert ambiguous{make_cert(amb_key.key, ca.cert, ca_key.key, "collector", 5, false, nullptr,
                                  "DNS:device-1.agent.seahorse,DNS:device-2.agent.seahorse")};
    OwnedCert invalid_id{make_cert(bad_key.key, ca.cert, ca_key.key, "collector", 6, false, nullptr,
                                   "DNS:device-007.agent.seahorse")};
    CHECK(ca.cert && server.cert && client.cert && other_ca_cert.cert && other_client.cert);
    CHECK(absent.cert && ambiguous.cert && invalid_id.cert);
    CHECK(write_key(ca_key_path, ca_key.key));
    CHECK(write_cert(ca_crt, ca.cert));
    CHECK(write_key(srv_key_path, srv_key.key));
    CHECK(write_cert(srv_crt, server.cert));
    CHECK(write_key(cli_key_path, cli_key.key));
    CHECK(write_cert(cli_crt, client.cert));
    CHECK(write_cert(other_ca, other_ca_cert.cert));
    CHECK(write_key(other_key_path, other_cli_key.key));
    CHECK(write_cert(other_crt, other_client.cert));
    CHECK(write_key(absent_key_path, absent_key.key));
    CHECK(write_cert(absent_crt, absent.cert));
    CHECK(write_key(amb_key_path, amb_key.key));
    CHECK(write_cert(amb_crt, ambiguous.cert));
    CHECK(write_key(bad_key_path, bad_key.key));
    CHECK(write_cert(bad_crt, invalid_id.cert));

    SSL_CTX* ctx = create_syslog_tls_context(srv_crt.string(), srv_key_path.string(), ca_crt.string());
    CHECK(ctx != nullptr);

    Sink sink;
    Threads pool;
    SyslogIngestor ingestor([&](const SyslogEvent& ev) { sink(ev); });
    ingestor.set_runner([&](std::function<void()> fn) { pool(std::move(fn)); });
    SyslogIngestor::ListenerConfig cfg;
    cfg.transport = seahorse::syslog::Transport::TcpTls;
    cfg.port = 0;
    cfg.bind = "127.0.0.1";
    cfg.tls_ctx = ctx;
    cfg.max_message_bytes = 128;
    cfg.max_connections = 2;
    cfg.max_events_per_sec = 3;
    cfg.handshake_timeout_s = 1;
    cfg.idle_timeout_s = 5;
    cfg.device_id = 9000;
    CHECK(ingestor.add_listener(cfg));
    CHECK(ingestor.start());
    const int port = ingestor.bound_port();
    CHECK(port > 0);

    {
        TlsClient good;
        CHECK(client_handshake(good, port, cli_crt.string().c_str(), cli_key_path.string().c_str(),
                               ca_crt.string().c_str()));
        const std::string msg = rfc5424("accepted octet");
        CHECK(send_all(good.ssl, std::to_string(msg.size()) + " " + msg));
        const std::string lf = rfc5424("accepted lf");
        CHECK(send_all(good.ssl, lf + "\n"));
        CHECK(wait_for(sink, 2, 3000));
        auto got = sink.snapshot();
        CHECK(got.size() >= 2);
        CHECK(got[0].message.find("accepted octet") != std::string::npos);
        CHECK(got[0].device_id == 4242);
        CHECK(got[0].hostname == "collector");
        CHECK(got[0].appname == "sshd");
        CHECK(got[0].peer_ip == "127.0.0.1");
        CHECK(got[1].message.find("accepted lf") != std::string::npos);
        good.close_all();
    }

    {
        TlsClient bare;
        CHECK(!client_handshake(bare, port, nullptr, nullptr, ca_crt.string().c_str(), true));
        bare.close_all();
    }
    {
        TlsClient other;
        CHECK(!client_handshake(other, port, other_crt.string().c_str(), other_key_path.string().c_str(),
                                other_ca.string().c_str(), true));
        other.close_all();
    }

    {
        TlsClient big;
        CHECK(client_handshake(big, port, cli_crt.string().c_str(), cli_key_path.string().c_str(),
                               ca_crt.string().c_str()));
        const auto before_big = ingestor.counters().frame_too_large;
        const size_t before_sink = sink.snapshot().size();
        (void)send_all(big.ssl, "200 " + std::string(200, 'A'));
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
        CHECK(ingestor.counters().frame_too_large == before_big + 1);
        CHECK(sink.snapshot().size() == before_sink);
        char scratch = 0;
        CHECK(SSL_read(big.ssl, &scratch, 1) <= 0);
        big.close_all();
    }

    {
        const std::string msg = rfc5424("rate");
        const std::string frame = std::to_string(msg.size()) + " " + msg;
        TlsClient fast;
        CHECK(client_handshake(fast, port, cli_crt.string().c_str(), cli_key_path.string().c_str(),
                               ca_crt.string().c_str()));
        const size_t before = sink.snapshot().size();
        const auto limited_before = ingestor.counters().rate_limited;
        for (int i = 0; i < 6; ++i) CHECK(send_all(fast.ssl, frame));
        std::this_thread::sleep_for(std::chrono::milliseconds(400));
        const size_t added = sink.snapshot().size() - before;
        CHECK(added == 3);
        CHECK(ingestor.counters().rate_limited == limited_before + 3);
        fast.close_all();
    }

    {
        TlsClient none;
        CHECK(client_handshake(none, port, absent_crt.string().c_str(), absent_key_path.string().c_str(),
                               ca_crt.string().c_str()));
        const std::string msg = rfc5424("no device id");
        CHECK(send_all(none.ssl, std::to_string(msg.size()) + " " + msg));
        CHECK(wait_for(sink, sink.snapshot().size() + 1, 3000));
        CHECK(sink.snapshot().back().device_id == 9000);
        none.close_all();
    }
    {
        const auto rejected = ingestor.counters().rejected_handshake;
        TlsClient amb;
        CHECK(!client_handshake(amb, port, amb_crt.string().c_str(), amb_key_path.string().c_str(),
                                ca_crt.string().c_str(), true));
        amb.close_all();
        TlsClient bad;
        CHECK(!client_handshake(bad, port, bad_crt.string().c_str(), bad_key_path.string().c_str(),
                                ca_crt.string().c_str(), true));
        bad.close_all();
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        CHECK(ingestor.counters().rejected_handshake >= rejected + 2);
    }

    ingestor.stop();
    pool.join();
    CHECK(ingestor.counters().rejected_handshake >= 2);
    CHECK(ingestor.counters().frame_too_large >= 1);
    CHECK(ingestor.counters().accepted >= 1);

    // Connection cap. A fresh listener so the previous sockets are gone.
    Sink sink2;
    Threads pool2;
    SSL_CTX* ctx2 = create_syslog_tls_context(srv_crt.string(), srv_key_path.string(), ca_crt.string());
    CHECK(ctx2 != nullptr);
    SyslogIngestor limited([&](const SyslogEvent& ev) { sink2(ev); });
    limited.set_runner([&](std::function<void()> fn) { pool2(std::move(fn)); });
    SyslogIngestor::ListenerConfig cap = cfg;
    cap.tls_ctx = ctx2;
    cap.max_connections = 1;
    cap.max_events_per_sec = 100;
    CHECK(limited.add_listener(cap));
    CHECK(limited.start());
    const int port2 = limited.bound_port();
    TlsClient held;
    CHECK(client_handshake(held, port2, cli_crt.string().c_str(), cli_key_path.string().c_str(),
                           ca_crt.string().c_str()));
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    TlsClient extra;
    const bool second = client_handshake(extra, port2, cli_crt.string().c_str(),
                                         cli_key_path.string().c_str(), ca_crt.string().c_str());
    CHECK(!second);
    CHECK(limited.counters().refused_connections >= 1);
    extra.close_all();
    held.close_all();
    limited.stop();
    pool2.join();

    // No bytes after TCP connect: handshake timeout closes it.
    Sink sink3;
    Threads pool3;
    SSL_CTX* ctx3 = create_syslog_tls_context(srv_crt.string(), srv_key_path.string(), ca_crt.string());
    CHECK(ctx3 != nullptr);
    SyslogIngestor slow([&](const SyslogEvent& ev) { sink3(ev); });
    slow.set_runner([&](std::function<void()> fn) { pool3(std::move(fn)); });
    SyslogIngestor::ListenerConfig slow_cfg = cfg;
    slow_cfg.tls_ctx = ctx3;
    slow_cfg.handshake_timeout_s = 1;
    slow_cfg.max_connections = 4;
    CHECK(slow.add_listener(slow_cfg));
    CHECK(slow.start());
    int raw_fd = -1;
    CHECK(tcp_connect(raw_fd, slow.bound_port()));
    std::this_thread::sleep_for(std::chrono::milliseconds(1500));
    char scratch = 0;
    const int nread = static_cast<int>(::recv(raw_fd, &scratch, 1, 0));
    CHECK(nread <= 0);
    ::close(raw_fd);
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    CHECK(slow.counters().rejected_handshake >= 1);
    slow.stop();
    pool3.join();

    // No set_runner: the server path owns conn_threads_. Repeated
    // connect/close must not leave one unreaped thread per cycle.
    {
        SSL_CTX* ctx_reap = create_syslog_tls_context(
            srv_crt.string(), srv_key_path.string(), ca_crt.string());
        CHECK(ctx_reap != nullptr);
        SyslogIngestor reaper([](const SyslogEvent&) {});
        SyslogIngestor::ListenerConfig reap_cfg = cfg;
        reap_cfg.tls_ctx = ctx_reap;
        reap_cfg.max_connections = 64;
        reap_cfg.handshake_timeout_s = 5;
        CHECK(reaper.add_listener(reap_cfg));
        CHECK(reaper.start());
        const int reap_port = reaper.bound_port();
        CHECK(reap_port > 0);

        int held = -1;
        CHECK(tcp_connect(held, reap_port));
        bool spawned = false;
        for (int i = 0; i < 50 && !spawned; ++i) {
            if (reaper.connection_thread_count() >= 1) spawned = true;
            else std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
        CHECK(spawned);
        ::close(held);

        constexpr int kCycles = 24;
        for (int i = 0; i < kCycles; ++i) {
            int fd = -1;
            CHECK(tcp_connect(fd, reap_port));
            ::close(fd);
        }
        bool reaped = false;
        for (int i = 0; i < 100; ++i) {
            const auto rejected = reaper.counters().rejected_handshake;
            const auto live = reaper.connection_thread_count();
            if (rejected >= static_cast<uint64_t>(kCycles + 1) && live <= 1) {
                reaped = true;
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        CHECK(reaped);
        CHECK(reaper.connection_thread_count() <= 1);
        CHECK(reaper.connection_thread_count() < static_cast<size_t>(kCycles));
        reaper.stop();
        CHECK(reaper.connection_thread_count() == 0);
        SSL_CTX_free(ctx_reap);
    }

    // Non-loopback without allow_remote does not listen.
    SyslogIngestor closed([&](const SyslogEvent&) {});
    SyslogIngestor::ListenerConfig remote;
    remote.transport = seahorse::syslog::Transport::TcpTls;
    remote.bind = "0.0.0.0";
    remote.allow_remote = false;
    remote.tls_ctx = ctx;
    remote.port = 0;
    CHECK(closed.add_listener(remote));
    CHECK(!closed.start());
    CHECK(closed.bound_port() == 0);

    SyslogIngestor disabled([&](const SyslogEvent&) {});
    SyslogIngestor::ListenerConfig off = cfg;
    off.tls_ctx = ctx;
    off.port = 0;
    CHECK(disabled.add_listener(off));
    CHECK(!seahorse::syslog::start_syslog_listener(disabled, false));
    CHECK(disabled.bound_port() == 0);

    SSL_CTX_free(ctx);
    SSL_CTX_free(ctx2);
    SSL_CTX_free(ctx3);
    std::filesystem::remove_all(g_dir);
#endif
    TEST_MAIN_RETURN();
}
