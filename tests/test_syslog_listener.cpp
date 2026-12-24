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
#include <functional>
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

// A CRL from the test CA that revokes the given serial numbers.
bool write_crl(const std::filesystem::path& path, X509* issuer, EVP_PKEY* issuer_key,
               const std::vector<long>& revoked) {
    X509_CRL* crl = X509_CRL_new();
    ASN1_TIME* from = X509_gmtime_adj(nullptr, -60);
    ASN1_TIME* until = X509_gmtime_adj(nullptr, 86400);
    bool ok = crl && from && until
        && X509_CRL_set_version(crl, 1) == 1
        && X509_CRL_set_issuer_name(crl, X509_get_subject_name(issuer)) == 1
        && X509_CRL_set1_lastUpdate(crl, from) == 1
        && X509_CRL_set1_nextUpdate(crl, until) == 1;
    for (size_t i = 0; ok && i < revoked.size(); ++i) {
        X509_REVOKED* entry = X509_REVOKED_new();
        ASN1_INTEGER* serial = ASN1_INTEGER_new();
        ok = entry && serial && ASN1_INTEGER_set(serial, revoked[i]) == 1
            && X509_REVOKED_set_serialNumber(entry, serial) == 1
            && X509_REVOKED_set_revocationDate(entry, from) == 1
            && X509_CRL_add0_revoked(crl, entry) == 1;
        if (!ok) X509_REVOKED_free(entry);
        ASN1_INTEGER_free(serial);
    }
    ok = ok && X509_CRL_sort(crl) == 1
        && X509_CRL_sign(crl, issuer_key, EVP_sha256()) != 0;
    if (ok) {
        BIO* bio = BIO_new_file(path.string().c_str(), "w");
        ok = bio && PEM_write_bio_X509_CRL(bio, crl) == 1;
        BIO_free(bio);
    }
    ASN1_TIME_free(from);
    ASN1_TIME_free(until);
    X509_CRL_free(crl);
    return ok;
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
                       bool require_server_close = false,
                       SSL_SESSION* offer = nullptr, int max_version = 0) {
    if (!tcp_connect(c.fd, port)) return false;
    c.ctx = SSL_CTX_new(TLS_client_method());
    if (!c.ctx) return false;
    SSL_CTX_set_min_proto_version(c.ctx, TLS1_2_VERSION);
    if (max_version != 0) SSL_CTX_set_max_proto_version(c.ctx, max_version);
    SSL_CTX_set_verify(c.ctx, SSL_VERIFY_NONE, nullptr);
    if (cert && key) {
        if (SSL_CTX_use_certificate_file(c.ctx, cert, SSL_FILETYPE_PEM) <= 0) return false;
        if (SSL_CTX_use_PrivateKey_file(c.ctx, key, SSL_FILETYPE_PEM) <= 0) return false;
    }
    if (ca && SSL_CTX_load_verify_locations(c.ctx, ca, nullptr) <= 0) return false;
    c.ssl = SSL_new(c.ctx);
    if (!c.ssl) return false;
    SSL_set_fd(c.ssl, c.fd);
    if (offer && SSL_set_session(c.ssl, offer) != 1) return false;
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

// The peer can see a refusal before the listener has counted it.
bool eventually(const std::function<bool()>& reached) {
    for (int i = 0; i < 100; ++i) {
        if (reached()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    return reached();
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
        CHECK(eventually([&] { return ingestor.counters().frame_too_large == before_big + 1; }));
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
        // In one write, which is more than the receive buffer holds: that must
        // not count against the single message.
        const auto too_large_before = ingestor.counters().frame_too_large;
        CHECK(send_all(fast.ssl, frame + frame + frame + frame + frame + frame));
        CHECK(eventually([&] { return ingestor.counters().rate_limited == limited_before + 3; }));
        const size_t added = sink.snapshot().size() - before;
        CHECK(added == 3);
        CHECK(ingestor.counters().frame_too_large == too_large_before);
        fast.close_all();
    }

    {
        TlsClient none;
        CHECK(client_handshake(none, port, absent_crt.string().c_str(), absent_key_path.string().c_str(),
                               ca_crt.string().c_str()));
        const std::string msg = rfc5424("no device id");
        const size_t before = sink.snapshot().size();
        CHECK(send_all(none.ssl, std::to_string(msg.size()) + " " + msg));
        CHECK(wait_for(sink, before + 1, 3000));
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
        CHECK(eventually([&] { return ingestor.counters().rejected_handshake >= rejected + 2; }));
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
                                         cli_key_path.string().c_str(), ca_crt.string().c_str(),
                                         true);
    // The limit applies once the certificate is accepted, so the handshake
    // may complete before the server closes the connection.
    CHECK(!second);
    CHECK(limited.counters().refused_connections == 1);
    CHECK(limited.counters().accepted == 1);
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

    // A handshake has one deadline, however slowly the bytes arrive, and
    // clients that never show a certificate do not use up max_connections.
    {
        SSL_CTX* ctx_drip = create_syslog_tls_context(
            srv_crt.string(), srv_key_path.string(), ca_crt.string());
        CHECK(ctx_drip != nullptr);
        Sink drip_sink;
        SyslogIngestor dripper([&](const SyslogEvent& ev) { drip_sink(ev); });
        SyslogIngestor::ListenerConfig drip_cfg = cfg;
        drip_cfg.tls_ctx = ctx_drip;
        drip_cfg.handshake_timeout_s = 3;
        drip_cfg.idle_timeout_s = 60;
        drip_cfg.max_connections = 2;
        CHECK(dripper.add_listener(drip_cfg));
        CHECK(dripper.start());
        const int drip_port = dripper.bound_port();

        // The start of a 512-byte ClientHello record, then one byte at a time.
        const char hello[] = {0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01};
        int drips[4] = {-1, -1, -1, -1};
        for (int& fd : drips) {
            CHECK(tcp_connect(fd, drip_port));
            (void)::send(fd, hello, sizeof(hello), 0);
        }
        TlsClient collector;
        CHECK(client_handshake(collector, drip_port, cli_crt.string().c_str(),
                               cli_key_path.string().c_str(), ca_crt.string().c_str()));
        const std::string msg = rfc5424("past the queue");
        CHECK(collector.ssl
              && send_all(collector.ssl, std::to_string(msg.size()) + " " + msg));
        CHECK(wait_for(drip_sink, 1, 1500));
        CHECK(dripper.counters().rejected_handshake == 0);
        for (int i = 0; i < 12; ++i) {                     // 12 x 300 ms = 3.6 s
            for (int fd : drips) (void)::send(fd, "x", 1, 0);
            std::this_thread::sleep_for(std::chrono::milliseconds(300));
        }
        CHECK(eventually([&] { return dripper.counters().rejected_handshake == 4; }));
        for (int fd : drips) ::close(fd);

        // Beyond kMaxHandshakes a new connection is refused, and the
        // collector that is already connected is not affected.
        std::vector<int> silent(static_cast<size_t>(SyslogIngestor::kMaxHandshakes) + 3, -1);
        for (int& fd : silent) CHECK(tcp_connect(fd, drip_port));
        CHECK(eventually([&] { return dripper.counters().refused_connections == 3; }));
        CHECK(collector.ssl
              && send_all(collector.ssl, std::to_string(msg.size()) + " " + msg));
        CHECK(wait_for(drip_sink, 2, 1500));
        for (int fd : silent) ::close(fd);
        collector.close_all();

        // stop() does not wait for a pending handshake to run out.
        int last = -1;
        CHECK(tcp_connect(last, drip_port));
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
        const auto stop_from = std::chrono::steady_clock::now();
        dripper.stop();
        CHECK(std::chrono::steady_clock::now() - stop_from < std::chrono::milliseconds(1500));
        ::close(last);
        SSL_CTX_free(ctx_drip);
    }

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

    // The idle limit counts from the last complete message. A collector that
    // keeps sending outlives it; a silent one, or one that only trickles an
    // unfinished message, is closed, counted and logged.
    {
        SSL_CTX* ctx_idle = create_syslog_tls_context(
            srv_crt.string(), srv_key_path.string(), ca_crt.string());
        CHECK(ctx_idle != nullptr);
        Sink idle_sink;
        std::mutex log_mu;
        std::vector<std::string> log_lines;
        SyslogIngestor idler([&](const SyslogEvent& ev) { idle_sink(ev); });
        idler.set_logger([&](const std::string& line) {
            std::lock_guard<std::mutex> lock(log_mu);
            log_lines.push_back(line);
        });
        SyslogIngestor::ListenerConfig idle_cfg = cfg;
        idle_cfg.tls_ctx = ctx_idle;
        idle_cfg.idle_timeout_s = 2;
        idle_cfg.handshake_timeout_s = 5;
        idle_cfg.max_connections = 4;
        idle_cfg.max_events_per_sec = 100;
        CHECK(idler.add_listener(idle_cfg));
        CHECK(idler.start());

        TlsClient busy;
        TlsClient trickle;
        CHECK(client_handshake(busy, idler.bound_port(), cli_crt.string().c_str(),
                               cli_key_path.string().c_str(), ca_crt.string().c_str()));
        CHECK(client_handshake(trickle, idler.bound_port(), cli_crt.string().c_str(),
                               cli_key_path.string().c_str(), ca_crt.string().c_str()));
        const std::string msg = rfc5424("still here");
        const std::string frame = std::to_string(msg.size()) + " " + msg;
        constexpr size_t kSent = 12;               // 12 x 400 ms = 4.8 s
        bool all_sent = true;
        for (size_t i = 0; i < kSent; ++i) {
            if (!send_all(busy.ssl, frame)) all_sent = false;
            (void)send_all(trickle.ssl, i == 0 ? "50 <" : "x");
            std::this_thread::sleep_for(std::chrono::milliseconds(400));
        }
        CHECK(all_sent);
        CHECK(wait_for(idle_sink, kSent, 1000));
        CHECK(idle_sink.snapshot().size() == kSent);
        CHECK(idler.counters().idle_closed == 1);          // the trickler
        char byte = 0;
        CHECK(SSL_read(trickle.ssl, &byte, 1) <= 0);

        // Now the busy one goes quiet.
        bool closed = false;
        for (int i = 0; i < 100 && !closed; ++i) {
            closed = idler.counters().idle_closed == 2;
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        CHECK(closed);
        {
            std::lock_guard<std::mutex> lock(log_mu);
            size_t idle_lines = 0;
            for (const auto& line : log_lines)
                if (line.find("closed idle connection from 127.0.0.1 (device 4242)")
                        != std::string::npos) ++idle_lines;
            CHECK(idle_lines == 2);
        }
        idler.stop();
        SSL_CTX_free(ctx_idle);
    }

    // A slow sink does not make the peer idle: messages that arrived while it
    // was busy for longer than the limit are still handed over.
    {
        SSL_CTX* ctx_lag = create_syslog_tls_context(
            srv_crt.string(), srv_key_path.string(), ca_crt.string());
        CHECK(ctx_lag != nullptr);
        Sink lag_sink;
        SyslogIngestor lagger([&](const SyslogEvent& ev) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1300));
            lag_sink(ev);
        });
        SyslogIngestor::ListenerConfig lag_cfg = cfg;
        lag_cfg.tls_ctx = ctx_lag;
        lag_cfg.idle_timeout_s = 1;
        lag_cfg.handshake_timeout_s = 5;
        lag_cfg.max_connections = 4;
        lag_cfg.max_events_per_sec = 100;
        lag_cfg.max_message_bytes = 4096;
        CHECK(lagger.add_listener(lag_cfg));
        CHECK(lagger.start());
        TlsClient burst;
        CHECK(client_handshake(burst, lagger.bound_port(), cli_crt.string().c_str(),
                               cli_key_path.string().c_str(), ca_crt.string().c_str()));
        const std::string msg = rfc5424("burst");
        const std::string frame = std::to_string(msg.size()) + " " + msg;
        CHECK(burst.ssl && send_all(burst.ssl, frame + frame + frame));
        CHECK(wait_for(lag_sink, 3, 8000));
        burst.close_all();
        lagger.stop();
        SSL_CTX_free(ctx_lag);
    }

    // Sessions are not resumed: a collector that offers its previous session
    // gets a full handshake, in which its certificate is checked again.
    for (int version : {TLS1_2_VERSION, TLS1_3_VERSION}) {
        SSL_CTX* ctx_res = create_syslog_tls_context(
            srv_crt.string(), srv_key_path.string(), ca_crt.string());
        CHECK(ctx_res != nullptr);
        Sink res_sink;
        SyslogIngestor resumer([&](const SyslogEvent& ev) { res_sink(ev); });
        SyslogIngestor::ListenerConfig res_cfg = cfg;
        res_cfg.tls_ctx = ctx_res;
        res_cfg.handshake_timeout_s = 5;
        res_cfg.max_connections = 4;
        CHECK(resumer.add_listener(res_cfg));
        CHECK(resumer.start());
        const std::string msg = rfc5424("resumption");
        const std::string frame = std::to_string(msg.size()) + " " + msg;

        TlsClient first;
        CHECK(client_handshake(first, resumer.bound_port(), cli_crt.string().c_str(),
                               cli_key_path.string().c_str(), ca_crt.string().c_str(),
                               false, nullptr, version));
        CHECK(send_all(first.ssl, frame));
        CHECK(wait_for(res_sink, 1, 3000));
        // TLS 1.3 tickets arrive after the handshake; read so one is kept.
        timeval tv;
        tv.tv_sec = 0;
        tv.tv_usec = 300000;
        setsockopt(first.fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        char byte = 0;
        CHECK(SSL_read(first.ssl, &byte, 1) <= 0);
        SSL_SESSION* session = SSL_get1_session(first.ssl);
        CHECK(session != nullptr);
        first.close_all();

        TlsClient again;
        CHECK(client_handshake(again, resumer.bound_port(), cli_crt.string().c_str(),
                               cli_key_path.string().c_str(), ca_crt.string().c_str(),
                               false, session, version));
        CHECK(again.ssl && SSL_session_reused(again.ssl) == 0);
        CHECK(again.ssl && send_all(again.ssl, frame));
        CHECK(wait_for(res_sink, 2, 3000));
        CHECK(resumer.counters().rejected_handshake == 0);
        SSL_SESSION_free(session);
        again.close_all();
        resumer.stop();
        SSL_CTX_free(ctx_res);
    }

    // crl_path covers the listener: a revoked certificate is refused, and a
    // replaced CRL counts from the next handshake. A CRL that does not load
    // gives no context, so there is no listener without the check.
    {
        const std::string crl = (g_dir / "crl.pem").string();
        CHECK(create_syslog_tls_context(srv_crt.string(), srv_key_path.string(),
                                        ca_crt.string(), crl) == nullptr);
        std::ofstream(crl) << "not a CRL\n";
        CHECK(create_syslog_tls_context(srv_crt.string(), srv_key_path.string(),
                                        ca_crt.string(), crl) == nullptr);

        CHECK(write_crl(crl, ca.cert, ca_key.key, {4}));      // absent.crt
        SSL_CTX* ctx_crl = create_syslog_tls_context(
            srv_crt.string(), srv_key_path.string(), ca_crt.string(), crl);
        CHECK(ctx_crl != nullptr);
        Sink crl_sink;
        SyslogIngestor checked([&](const SyslogEvent& ev) { crl_sink(ev); });
        SyslogIngestor::ListenerConfig crl_cfg = cfg;
        crl_cfg.tls_ctx = ctx_crl;
        crl_cfg.handshake_timeout_s = 5;
        crl_cfg.max_connections = 4;
        CHECK(checked.add_listener(crl_cfg));
        CHECK(checked.start());
        const std::string msg = rfc5424("crl");
        const std::string frame = std::to_string(msg.size()) + " " + msg;

        TlsClient revoked;
        CHECK(!client_handshake(revoked, checked.bound_port(), absent_crt.string().c_str(),
                                absent_key_path.string().c_str(), ca_crt.string().c_str(), true));
        CHECK(eventually([&] { return checked.counters().rejected_handshake == 1; }));
        CHECK(checked.counters().accepted == 0);

        TlsClient valid;
        CHECK(client_handshake(valid, checked.bound_port(), cli_crt.string().c_str(),
                               cli_key_path.string().c_str(), ca_crt.string().c_str()));
        CHECK(send_all(valid.ssl, frame));
        CHECK(wait_for(crl_sink, 1, 3000));
        valid.close_all();

        CHECK(write_crl(crl, ca.cert, ca_key.key, {3, 4}));   // client.crt too
        TlsClient late;
        CHECK(!client_handshake(late, checked.bound_port(), cli_crt.string().c_str(),
                                cli_key_path.string().c_str(), ca_crt.string().c_str(), true));
        CHECK(eventually([&] { return checked.counters().rejected_handshake == 2; }));
        CHECK(checked.counters().accepted == 1);
        checked.stop();
        SSL_CTX_free(ctx_crl);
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
