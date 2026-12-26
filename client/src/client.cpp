#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef NOMINMAX
#define NOMINMAX   // Prevent Windows.h from defining min/max macros
#endif

#include <iostream>
#include <fstream>
#include <string>
#include <vector>
#include <thread>
#include <chrono>
#include <cstring>
#include <sstream>
#include <mutex>
#include <iomanip>
#include <algorithm>
#include <climits>
#include <csignal>  
#include <atomic>   

// --- OPENSSL INCLUDES ---
#include <openssl/ssl.h>
#include <openssl/err.h>

// --- Phase 1 + 3 + 6 Headers ---
#ifndef SEAHORSE_VERSION
#define SEAHORSE_VERSION "6.0.0"
#endif

#include "client_protocol.h" 
#include "crypto_utils.h"    // Phase 3: HMAC, CRL, OCSP, heartbeat types
#include "fim_common.h"      // Phase 6: FIM data structures
#include "fim_scanner.h"     // Phase 6: File integrity scanner
#include "process_monitor.h"     // Phase 11: Process monitoring
#include "connection_inventory.h" // Phase 12: Connection inventory
#include "session_tracker.h"     // Phase 13: Session & auth tracking
#include "software_inventory.h"  // Phase 14: Software inventory
#include "log_batch.h"           // MSG_LOG_BATCH (0x0C)
#include "blocklist_enforcer.h"  // Phase 37: signed blocklist, dry run
#ifdef _WIN32
#include "win_event_log.h"
#else
#include "log_tail.h"
#endif
#include <filesystem>
#include <system_error>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h> 
#include <winevt.h> 
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "wevtapi.lib") 
#pragma comment(lib, "libssl.lib")
#pragma comment(lib, "libcrypto.lib")
#ifndef EvtFormatMessageEventString
#define EvtFormatMessageEventString 1
#endif
#else
#include <sys/socket.h>
#include <netinet/in.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/sysinfo.h> 
#include <sys/statvfs.h>
#include <ifaddrs.h> 
#include <net/if.h>
#include <pwd.h>
#define INVALID_SOCKET -1
#define closesocket close
typedef int SOCKET;
#endif

// =============================================================================
// GLOBAL CONTROL
// =============================================================================
std::atomic<bool> g_running(true);

void handle_signal(int sig) {
    (void)sig;
    g_running = false;
}

// --- NETWORK ORDER HELPERS ---
inline uint64_t htonll_custom(uint64_t val) {
    static const int num = 42;
    if (*(const char*)&num == 42) {
        return (((uint64_t)htonl((uint32_t)val)) << 32) | htonl((uint32_t)(val >> 32));
    }
    return val;
}

// =============================================================================
// GLOBAL STATE
// =============================================================================
static std::unique_ptr<AsyncLogger> logger;
std::mutex scrape_mutex;

// Phase 3: Heartbeat state
static std::atomic<uint32_t>  heartbeat_seq{0};
static std::atomic<bool>      pong_received{true};   // Start true = healthy
static std::atomic<int64_t>   last_pong_time_ms{0};

// Phase 6: FIM state
static std::unique_ptr<FimScanner> fim_scanner;
static std::atomic<bool> fim_initial_scan_done{false};
static std::unique_ptr<ProcessScanner>    proc_scanner;     // Phase 11
static std::unique_ptr<ConnectionScanner> conn_scanner;     // Phase 12
static std::unique_ptr<SessionScanner>    sess_scanner;     // Phase 13

// Auth-log collection (MSG_LOG_BATCH). Offsets / Evt bookmarks are committed
// only after a successful send.
static bool   g_auth_log_enabled = true;
static int    g_auth_log_max_events = 32;
static size_t g_auth_log_max_bytes  = kLogBatchMaxBytes;
static LogBatch              g_pending_batch;
#ifdef _WIN32
static std::string           g_ev_bookmark_path;
static std::string           g_pending_bookmark_xml;
#else
static std::unique_ptr<LogTailTracker> g_log_tailer;
static std::vector<FileCursor>         g_pending_tail_commits;
// TLS metadata (HAN-189): lines written by the passive scs-tls-meta collector.
static bool        g_tls_meta_enabled = false;
static std::string g_tls_meta_file;
static std::unique_ptr<LogTailTracker> g_tls_tailer;
static bool        g_tls_commit_pending = false;
static FileCursor  g_tls_pending_cursor;
#endif

static void auth_log_reset_pending() {
    g_pending_batch = LogBatch{};
#ifdef _WIN32
    g_pending_bookmark_xml.clear();
#else
    g_pending_tail_commits.clear();
    g_tls_commit_pending = false;
#endif
}

static void preview_into_chunk(RawTelemetry& r, const std::string& text) {
    if (text.empty()) return;
    const size_t cap = sizeof(r.raw_log_chunk) - 1;
    if (text.size() <= cap) {
        safe_strncpy(r.raw_log_chunk, text.c_str(), sizeof(r.raw_log_chunk));
    } else {
        // Keep the tail so the newest line / Event XML suffix is visible to regex.
        std::string tail = text.substr(text.size() - cap);
        safe_strncpy(r.raw_log_chunk, tail.c_str(), sizeof(r.raw_log_chunk));
    }
}
static std::unique_ptr<SoftwareScanner>   sw_scanner;       // Phase 14
static std::unique_ptr<seahorse::BlocklistEnforcer> enforcer; // Phase 37
static std::atomic<bool> proc_initial_done{false};
static std::atomic<bool> conn_initial_done{false};
static std::atomic<bool> sw_initial_done{false};

// =============================================================================
// OPENSSL INITIALIZATION -- Phase 3 Upgraded
// =============================================================================
void init_openssl() {
    SSL_load_error_strings();
    OpenSSL_add_ssl_algorithms();
}

void cleanup_openssl() {
    EVP_cleanup();
}

// Phase 3: OCSP must-staple flag (stored globally for callback)
static bool g_ocsp_must_staple = false;

SSL_CTX* create_client_context(const AppConfig& conf) {
    const SSL_METHOD* method = TLS_client_method();
    SSL_CTX* ctx = SSL_CTX_new(method);
    if (!ctx) {
        logger->log(AsyncLogger::ERROR_LOG, "Unable to create SSL context");
        exit(EXIT_FAILURE);
    }

    std::string ca_path   = conf.get("ca_path", "ca.crt");
    std::string cert_path = conf.get("client_crt", "client.crt");
    std::string key_path  = conf.get("client_key", "client.key");

    if (SSL_CTX_load_verify_locations(ctx, ca_path.c_str(), NULL) <= 0) {
        logger->log(AsyncLogger::WARN, "Failed to load CA: " + ca_path);
    }
    if (SSL_CTX_use_certificate_file(ctx, cert_path.c_str(), SSL_FILETYPE_PEM) <= 0 ||
        SSL_CTX_use_PrivateKey_file(ctx, key_path.c_str(), SSL_FILETYPE_PEM) <= 0) {
        logger->log(AsyncLogger::ERROR_LOG, "Failed to load client mTLS certs from " + cert_path);
        exit(EXIT_FAILURE);
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    // Disable legacy/insecure options
    SSL_CTX_set_options(ctx, SSL_OP_NO_SSLv2 | SSL_OP_NO_SSLv3
                          | SSL_OP_NO_TLSv1 | SSL_OP_NO_TLSv1_1
                          | SSL_OP_NO_COMPRESSION
                          | SSL_OP_NO_RENEGOTIATION);
    SSL_CTX_set_cipher_list(ctx,
        "ECDHE-ECDSA-AES256-GCM-SHA384:"
        "ECDHE-RSA-AES256-GCM-SHA384:"
        "ECDHE-ECDSA-CHACHA20-POLY1305:"
        "ECDHE-RSA-CHACHA20-POLY1305:"
        "ECDHE-ECDSA-AES128-GCM-SHA256:"
        "ECDHE-RSA-AES128-GCM-SHA256");

    // =========================================================================
    // PHASE 3 [CRL]: Load Certificate Revocation List
    // =========================================================================
    // CRL checking is off when crl_path is empty. A configured path must load.
    std::string crl_path = conf.get("crl_path", "");
    if (!crl_path.empty()) {
        if (!load_crl(ctx, crl_path)) {
            std::cerr << "[CRL] Refusing to connect: crl_path is set but the CRL could not be loaded: "
                      << crl_path << "\n";
            logger->log(AsyncLogger::ERROR_LOG,
                "CRL load failed: " + crl_path + ". crl_path is set; refusing to connect.");
            exit(EXIT_FAILURE);
        }
        logger->log(AsyncLogger::INFO, "CRL loaded: " + crl_path);
    }

    // =========================================================================
    // PHASE 3 [OCSP]: Request stapled OCSP response during handshake
    // =========================================================================
    bool ocsp_enabled = conf.get_bool("ocsp_stapling", true);
    g_ocsp_must_staple = conf.get_bool("ocsp_must_staple", false);

    if (ocsp_enabled) {
        enable_ocsp_stapling_client(ctx, &g_ocsp_must_staple);
        logger->log(AsyncLogger::INFO, "OCSP stapling: enabled"
            + std::string(g_ocsp_must_staple ? " (must-staple)" : " (soft-fail)"));
    }

    return ctx;
}

// =============================================================================
// SYSTEM HELPERS (unchanged from Phase 1)
// =============================================================================
bool is_elevated() {
#ifdef _WIN32
    BOOL fRet = FALSE;
    HANDLE hToken = NULL;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken)) {
        TOKEN_ELEVATION Elevation;
        DWORD cbSize = sizeof(TOKEN_ELEVATION);
        if (GetTokenInformation(hToken, TokenElevation, &Elevation, sizeof(Elevation), &cbSize))
            fRet = Elevation.TokenIsElevated;
    }
    if (hToken) CloseHandle(hToken);
    return fRet;
#else
    return geteuid() == 0;
#endif
}

void get_primary_ip(char* buffer, size_t size) {
    safe_strncpy(buffer, "127.0.0.1", size);
#ifdef _WIN32
    ULONG outBufLen = 15000;
    PIP_ADAPTER_ADDRESSES pAddresses = (PIP_ADAPTER_ADDRESSES)malloc(outBufLen);
    if (!pAddresses) return;
    if (GetAdaptersAddresses(AF_INET, GAA_FLAG_INCLUDE_PREFIX, NULL, pAddresses, &outBufLen) == NO_ERROR) {
        PIP_ADAPTER_ADDRESSES pCurr = pAddresses;
        while (pCurr) {
            if (pCurr->OperStatus == IfOperStatusUp && pCurr->IfType != IF_TYPE_SOFTWARE_LOOPBACK) {
                PIP_ADAPTER_UNICAST_ADDRESS pUnicast = pCurr->FirstUnicastAddress;
                if (pUnicast) {
                    sockaddr_in* sa_in = (sockaddr_in*)pUnicast->Address.lpSockaddr;
                    inet_ntop(AF_INET, &(sa_in->sin_addr), buffer, (socklen_t)size);
                    break;
                }
            }
            pCurr = pCurr->Next;
        }
    }
    free(pAddresses);
#else
    struct ifaddrs* ifaddr, * ifa;
    if (getifaddrs(&ifaddr) == -1) return;
    for (ifa = ifaddr; ifa != NULL; ifa = ifa->ifa_next) {
        if (ifa->ifa_addr && ifa->ifa_addr->sa_family == AF_INET) {
            if (!(ifa->ifa_flags & IFF_LOOPBACK) && (ifa->ifa_flags & IFF_RUNNING)) {
                struct sockaddr_in* sa_in = (struct sockaddr_in*)ifa->ifa_addr;
                inet_ntop(AF_INET, &(sa_in->sin_addr), buffer, size);
                break;
            }
        }
    }
    freeifaddrs(ifaddr);
#endif
}

// Every address of this host, IPv4 and IPv6. The enforcer must never block one.
static std::vector<std::string> get_local_addresses() {
    std::vector<std::string> out;
    auto add = [&out](const sockaddr* sa) {
        char buf[INET6_ADDRSTRLEN] = {};
        if (sa && sa->sa_family == AF_INET)
            inet_ntop(AF_INET, &reinterpret_cast<const sockaddr_in*>(sa)->sin_addr, buf, sizeof(buf));
        else if (sa && sa->sa_family == AF_INET6)
            inet_ntop(AF_INET6, &reinterpret_cast<const sockaddr_in6*>(sa)->sin6_addr, buf, sizeof(buf));
        if (buf[0]) out.push_back(buf);
    };
#ifdef _WIN32
    ULONG len = 15000;
    std::vector<uint64_t> buf;   // aligned for the structs inside
    ULONG rc = ERROR_BUFFER_OVERFLOW;
    for (int i = 0; i < 3 && rc == ERROR_BUFFER_OVERFLOW; ++i) {
        buf.resize(len / sizeof(uint64_t) + 1);
        rc = GetAdaptersAddresses(AF_UNSPEC, 0, NULL,
                                  reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()), &len);
    }
    if (rc != NO_ERROR) return out;
    for (auto* p = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()); p; p = p->Next)
        for (auto* u = p->FirstUnicastAddress; u; u = u->Next) add(u->Address.lpSockaddr);
#else
    struct ifaddrs* list = nullptr;
    if (getifaddrs(&list) == -1) return out;
    for (auto* p = list; p; p = p->ifa_next) add(p->ifa_addr);
    freeifaddrs(list);
#endif
    return out;
}

static int64_t steady_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
}

// =============================================================================
// METRIC GATHERING (unchanged from v1.0.1)
// =============================================================================
void get_machine_info(RawTelemetry& r) {
    char hostname[64];
    if (gethostname(hostname, sizeof(hostname)) == 0) safe_strncpy(r.machine_name, hostname, sizeof(r.machine_name));
    get_primary_ip(r.machine_ip, sizeof(r.machine_ip));
#ifdef _WIN32
    DWORD len = 32; GetUserNameA(r.os_user, &len);
#else
    struct passwd* pw = getpwuid(geteuid());
    if (pw) safe_strncpy(r.os_user, pw->pw_name, sizeof(r.os_user));
#endif
}

void get_raw_cpu(RawTelemetry& r) {
#ifdef _WIN32
    FILETIME idle, kernel, user;
    if (GetSystemTimes(&idle, &kernel, &user)) {
        auto to_u64 = [](FILETIME f) { return ((uint64_t)f.dwHighDateTime << 32) | f.dwLowDateTime; };
        r.cpu_idle_ticks = to_u64(idle);
        r.cpu_kernel_ticks = to_u64(kernel);
        r.cpu_user_ticks = to_u64(user);
    }
#else
    std::ifstream f("/proc/stat");
    std::string lbl; uint64_t u, n, s, i, iw, irq, sirq, st;
    if (f >> lbl >> u >> n >> s >> i >> iw >> irq >> sirq >> st) {
        r.cpu_user_ticks = u + n;
        r.cpu_kernel_ticks = s + irq + sirq;
        r.cpu_idle_ticks = i + iw;
    }
#endif
}

void get_raw_memory(RawTelemetry& r) {
#ifdef _WIN32
    MEMORYSTATUSEX m; m.dwLength = sizeof(m);
    GlobalMemoryStatusEx(&m);
    r.ram_total_bytes = m.ullTotalPhys;
    r.ram_avail_bytes = m.ullAvailPhys;
#else
    std::ifstream f("/proc/meminfo");
    std::string token; uint64_t val; std::string unit;
    while (f >> token >> val >> unit) {
        if (token == "MemTotal:") r.ram_total_bytes = val * 1024;
        else if (token == "MemAvailable:") r.ram_avail_bytes = val * 1024;
    }
#endif
}

void get_raw_disk(RawTelemetry& r) {
#ifdef _WIN32
    ULARGE_INTEGER freeBytes, totalBytes;
    if (GetDiskFreeSpaceExA("C:\\", NULL, &totalBytes, &freeBytes)) {
        r.disk_total_bytes = totalBytes.QuadPart;
        r.disk_free_bytes = freeBytes.QuadPart;
    }
#else
    struct statvfs st;
    if (statvfs("/", &st) == 0) {
        r.disk_total_bytes = (uint64_t)st.f_frsize * st.f_blocks;
        r.disk_free_bytes = (uint64_t)st.f_frsize * st.f_bavail;
    }
#endif
}

void get_raw_network(RawTelemetry& r) {
#ifdef _WIN32
    MIB_IF_ROW2 row;
    SecureZeroMemory(&row, sizeof(row));
    row.InterfaceIndex = 0;
    PMIB_IF_TABLE2 ifTable;
    if (GetIfTable2(&ifTable) == NO_ERROR) {
        for (ULONG i = 0; i < ifTable->NumEntries; i++) {
            if (ifTable->Table[i].InterfaceAndOperStatusFlags.HardwareInterface &&
                ifTable->Table[i].OperStatus == IfOperStatusUp) {
                r.net_bytes_in += ifTable->Table[i].InOctets;
                r.net_bytes_out += ifTable->Table[i].OutOctets;
            }
        }
        FreeMibTable(ifTable);
    }
#else
    std::ifstream f("/proc/net/dev");
    std::string line;
    std::getline(f, line); std::getline(f, line);
    while (std::getline(f, line)) {
        if (line.find("lo:") != std::string::npos) continue;
        size_t colon = line.find(':');
        if (colon != std::string::npos) {
            std::istringstream ss(line.substr(colon + 1));
            uint64_t rx, tx, dummy;
            ss >> rx;
            for (int i = 0; i < 7; i++) ss >> dummy;
            ss >> tx;
            r.net_bytes_in += rx;
            r.net_bytes_out += tx;
        }
    }
#endif
}

bool send_exact_ssl(SSL* ssl, const void* buf, size_t len);

void scrape_logs(RawTelemetry& r) {
    std::lock_guard<std::mutex> lock(scrape_mutex);
    std::memset(r.raw_log_chunk, 0, sizeof(r.raw_log_chunk));
    auth_log_reset_pending();
    if (!g_auth_log_enabled) return;

    const auto now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    g_pending_batch.timestamp_ms = now_ms;

#ifdef _WIN32
    auto poll = win_event_log::poll_security_logons(g_ev_bookmark_path, g_auth_log_max_events);
    g_pending_bookmark_xml = poll.bookmark_xml;
    if (poll.baseline) {
        // First run / stale bookmark: persist the anchor immediately so the
        // next cycle starts from "now". No historical events are sent.
        if (!g_pending_bookmark_xml.empty())
            win_event_log::persist_bookmark(g_ev_bookmark_path, g_pending_bookmark_xml);
        return;
    }
    std::string preview;
    size_t used = 0;
    for (const auto& xml : poll.events_xml) {
        if (static_cast<int>(g_pending_batch.records.size()) >= g_auth_log_max_events) break;
        if (used + xml.size() > g_auth_log_max_bytes) break;
        LogRecord rec;
        rec.source = kAuthSourceWindowsSecurity;
        rec.timestamp_ms = now_ms;
        rec.text = xml;
        used += xml.size();
        preview = xml;  // last event is the preview
        g_pending_batch.records.push_back(std::move(rec));
    }
    preview_into_chunk(r, preview);
#else
    if (!g_log_tailer) return;

    auto ingest_file = [&](const std::string& path, const char* source) -> bool {
        auto rd = g_log_tailer->read_new(path, g_auth_log_max_bytes);
        // Always queue the cursor: baseline and empty reads must still advance
        // (or hold) state so we don't re-baseline every cycle.
        g_pending_tail_commits.push_back(rd.cursor);
        if (rd.baseline) {
            // Commit baseline immediately (EOF anchor, no data).
            g_log_tailer->commit(rd.cursor);
            // Drop it from pending so we don't double-commit later.
            g_pending_tail_commits.pop_back();
            return false; // path existed but was baselined
        }
        if (rd.data.empty()) return false;
        auto lines = split_log_lines(rd.data);
        std::string last_line;
        for (const auto& line : lines) {
            if (static_cast<int>(g_pending_batch.records.size()) >= g_auth_log_max_events) break;
            LogRecord rec;
            rec.source = source;
            rec.timestamp_ms = now_ms;
            rec.text = line;
            last_line = line;
            g_pending_batch.records.push_back(std::move(rec));
        }
        preview_into_chunk(r, last_line);
        return true;
    };

    // Auth first (auth.log or secure), then syslog/messages. Each family
    // uses the first path that exists; if both auth paths exist both are read.
    bool saw_auth = false;
    for (const char* path : { "/var/log/auth.log", "/var/log/secure" }) {
        struct stat st {};
        if (stat(path, &st) != 0) continue;
        ingest_file(path, kAuthSourceLinuxAuth);
        saw_auth = true;
    }
    for (const char* path : { "/var/log/syslog", "/var/log/messages" }) {
        struct stat st {};
        if (stat(path, &st) != 0) continue;
        ingest_file(path, kAuthSourceLinuxSyslog);
        break; // same "first existing" policy as the original scrape
    }
    (void)saw_auth;
#endif
}


#ifndef _WIN32
// Reads complete new lines from the TLS metadata file and adds them to the
// pending log batch with source "tls-metadata". The cursor only moves past
// lines that were queued, so a full batch leaves the rest for the next cycle.
void scrape_tls_meta() {
    if (!g_tls_meta_enabled || !g_tls_tailer || g_tls_meta_file.empty()) return;
    const int room = kLogBatchMaxRecords - static_cast<int>(g_pending_batch.records.size());
    if (room <= 0) return;
    auto rd = g_tls_tailer->read_new(g_tls_meta_file, 128 * 1024);
    if (rd.baseline) {
        g_tls_tailer->commit(rd.cursor);
        return;
    }
    if (rd.data.empty()) return;
    const auto now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    size_t pos = 0;
    int added = 0;
    while (added < room) {
        size_t nl = rd.data.find('\n', pos);
        if (nl == std::string::npos) break;  // partial line: wait for the rest
        std::string line = rd.data.substr(pos, nl - pos);
        pos = nl + 1;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty() || line.size() > 4096) continue;
        if (line.rfind("{\"event_type\":\"tls_metadata\"", 0) != 0) continue;
        LogRecord rec;
        rec.source = "tls-metadata";
        rec.timestamp_ms = now_ms;
        rec.text = line;
        g_pending_batch.records.push_back(std::move(rec));
        ++added;
    }
    if (pos == 0) return;
    // rd.cursor.offset is the end of what was read; step back over the unread tail.
    FileCursor c = rd.cursor;
    if (rd.rotated) {
        // data = remainder of the rotated file (.1) + start of the new file.
        const size_t left = rd.rotated_leftover.size();
        c.offset = pos > left ? pos - left : 0;
    } else {
        const size_t unread = rd.data.size() - pos;
        if (c.offset >= unread) c.offset -= unread;
    }
    g_tls_pending_cursor = c;
    g_tls_commit_pending = true;
}
#endif

bool send_log_batch(SSL* ssl, int32_t device_id, const uint8_t* hmac_key) {
    if (g_pending_batch.records.empty()) return true;
    g_pending_batch.device_id = device_id;
    std::string data = serialize_log_batch(g_pending_batch);
    if (data.size() > 1048576) return false;
    PacketHeaderV2 hdr = build_v2_header(MSG_LOG_BATCH,
        static_cast<uint32_t>(data.size()),
        reinterpret_cast<const uint8_t*>(data.data()), hmac_key);
    if (!send_exact_ssl(ssl, &hdr, sizeof(hdr))) return false;
    if (!send_exact_ssl(ssl, data.data(), static_cast<int>(data.size()))) return false;
    if (logger) {
        logger->log(AsyncLogger::DEBUG, "LOG_BATCH sent records="
            + std::to_string(g_pending_batch.records.size()));
    }
    return true;
}

void commit_auth_log_state() {
#ifdef _WIN32
    if (!g_pending_bookmark_xml.empty())
        win_event_log::persist_bookmark(g_ev_bookmark_path, g_pending_bookmark_xml);
#else
    if (g_log_tailer) {
        for (const auto& c : g_pending_tail_commits)
            g_log_tailer->commit(c);
    }
    if (g_tls_tailer && g_tls_commit_pending) {
        g_tls_tailer->commit(g_tls_pending_cursor);
        g_tls_commit_pending = false;
    }
#endif
    auth_log_reset_pending();
}

// =============================================================================
// PHASE 3: NETWORK HELPERS (SSL read/write with v2 headers)
// =============================================================================
bool send_exact_ssl(SSL* ssl, const void* buf, size_t len) {
    const auto* p = static_cast<const char*>(buf);
    size_t sent = 0;
    while (sent < len) {
        size_t remain = len - sent;
        // SSL_write takes an int. Payloads can be larger than INT_MAX, so
        // each call is capped and the rest is written on the next pass.
        int chunk = remain > static_cast<size_t>(INT_MAX)
            ? INT_MAX
            : static_cast<int>(remain);
        int b = SSL_write(ssl, p + sent, chunk);
        if (b <= 0) return false;
        sent += static_cast<size_t>(b);
    }
    return true;
}

bool recv_exact_ssl(SSL* ssl, void* buf, int len) {
    int total = 0;
    while (total < len) {
        int b = SSL_read(ssl, (char*)buf + total, len - total);
        if (b <= 0) return false;
        total += b;
    }
    return true;
}

// =============================================================================
// PHASE 3: SEND TELEMETRY (v2 with HMAC, or v1 fallback)
// =============================================================================
bool send_telemetry_v2(SSL* ssl, const RawTelemetry& r_net, const uint8_t* hmac_key) {
    PacketHeaderV2 hdr = build_v2_header(
        MSG_TELEMETRY,
        sizeof(r_net),
        reinterpret_cast<const uint8_t*>(&r_net),
        hmac_key
    );

    if (!send_exact_ssl(ssl, &hdr, sizeof(hdr))) return false;
    if (!send_exact_ssl(ssl, &r_net, sizeof(r_net))) return false;
    return true;
}

bool send_telemetry_v1(SSL* ssl, const RawTelemetry& r_net) {
    uint32_t payload_crc = calculate_crc32(
        reinterpret_cast<const uint8_t*>(&r_net), sizeof(r_net));

    PacketHeader h;
    h.magic       = htonl(PROTOCOL_MAGIC);
    h.version     = htons(1);
    h.payload_len = htonl(sizeof(r_net));
    h.checksum    = htonl(payload_crc);

    if (!send_exact_ssl(ssl, &h, sizeof(h))) return false;
    if (!send_exact_ssl(ssl, &r_net, sizeof(r_net))) return false;
    return true;
}

// =============================================================================
// PHASE 3: SEND HEARTBEAT PING
// =============================================================================
// =============================================================================
// PHASE 6: SEND FIM REPORT
// =============================================================================
bool send_fim_report(SSL* ssl, int32_t device_id, const uint8_t* hmac_key) {
    if (!fim_scanner) return true;  // FIM disabled -- not an error

    // Perform scan
    auto snapshot = fim_scanner->scan();
    logger->log(AsyncLogger::INFO, "FIM: Scanned " + std::to_string(snapshot.size())
        + " files (" + std::to_string(fim_scanner->files_hashed()) + " hashed, "
        + std::to_string(fim_scanner->scan_errors()) + " errors)");

    // Check for changes if baseline exists
    std::vector<FimEntry> baseline;
    if (fim_scanner->has_baseline()) {
        auto changes = FimScanner::diff(baseline, snapshot);
        if (!changes.empty()) {
            logger->log(AsyncLogger::WARN, "FIM: " + std::to_string(changes.size())
                + " file change(s) detected locally");
        }
    }

    // Build report
    FimReport report;
    report.device_id = device_id;
    auto now = std::chrono::system_clock::now();
    report.timestamp_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        now.time_since_epoch()).count();
    report.entries = snapshot;

    // Serialize
    std::string payload = report.serialize();

    // Send as v2 message with MSG_FIM_REPORT type
    PacketHeaderV2 hdr = build_v2_header(MSG_FIM_REPORT,
        static_cast<uint32_t>(payload.size()),
        reinterpret_cast<const uint8_t*>(payload.data()),
        hmac_key);

    if (!send_exact_ssl(ssl, &hdr, sizeof(hdr))) return false;
    if (!send_exact_ssl(ssl, payload.data(), payload.size())) return false;

    // Update baseline to current scan
    fim_scanner->update_baseline(snapshot);
    if (!fim_initial_scan_done) {
        fim_initial_scan_done = true;
        logger->log(AsyncLogger::INFO, "FIM: Initial baseline established ("
            + std::to_string(snapshot.size()) + " files)");
    }

    return true;
}

// =============================================================================
// PHASE 11: SEND PROCESS REPORT
// =============================================================================
bool send_process_report(SSL* ssl, int32_t device_id, const uint8_t* hmac_key) {
    if (!proc_scanner) return false;
    auto procs = proc_scanner->scan();
    auto changes = proc_scanner->diff(procs);

    ProcessReport report;
    report.device_id = device_id;
    report.timestamp_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    report.total_count = static_cast<uint32_t>(procs.size());
    report.processes = procs;
    report.changes = changes;

    std::string data = serialize_process_report(report);
    PacketHeaderV2 hdr = build_v2_header(MSG_PROCESS_REPORT, static_cast<uint32_t>(data.size()),
        reinterpret_cast<const uint8_t*>(data.data()), hmac_key);
    if (!send_exact_ssl(ssl, &hdr, sizeof(hdr))) return false;
    if (!send_exact_ssl(ssl, data.data(), data.size())) return false;

    proc_scanner->update_baseline(procs);
    if (!proc_initial_done) {
        proc_initial_done = true;
        logger->log(AsyncLogger::INFO, "Process Monitor: baseline (" + std::to_string(procs.size()) + " processes)");
    }
    return true;
}

// =============================================================================
// PHASE 12: SEND CONNECTION REPORT
// =============================================================================
bool send_connection_report(SSL* ssl, int32_t device_id, const uint8_t* hmac_key) {
    if (!conn_scanner) return false;
    auto conns = conn_scanner->scan();
    auto changes = conn_scanner->diff(conns);

    ConnectionReport report;
    report.device_id = device_id;
    report.timestamp_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    report.connections = conns;
    report.changes = changes;

    std::string data = serialize_connection_report(report);
    PacketHeaderV2 hdr = build_v2_header(MSG_CONN_REPORT, static_cast<uint32_t>(data.size()),
        reinterpret_cast<const uint8_t*>(data.data()), hmac_key);
    if (!send_exact_ssl(ssl, &hdr, sizeof(hdr))) return false;
    if (!send_exact_ssl(ssl, data.data(), data.size())) return false;

    conn_scanner->update_baseline(conns);
    if (!conn_initial_done) {
        conn_initial_done = true;
        logger->log(AsyncLogger::INFO, "Connection Monitor: baseline (" + std::to_string(conns.size()) + " connections)");
    }
    return true;
}

// =============================================================================
// PHASE 13: SEND SESSION REPORT
// =============================================================================
bool send_session_report(SSL* ssl, int32_t device_id, const uint8_t* hmac_key) {
    if (!sess_scanner) return false;
    auto sessions = sess_scanner->scan_sessions();
    auto auth_events = sess_scanner->collect_auth_events();

    SessionReport report;
    report.device_id = device_id;
    report.timestamp_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    report.active_sessions = sessions;
    report.auth_events = auth_events;
    report.failed_logins = 0;
    for (const auto& e : auth_events)
        if (e.type == AuthEventType::AUTH_LOGIN_FAILED) report.failed_logins++;

    std::string data = serialize_session_report(report);
    PacketHeaderV2 hdr = build_v2_header(MSG_SESSION_REPORT, static_cast<uint32_t>(data.size()),
        reinterpret_cast<const uint8_t*>(data.data()), hmac_key);
    if (!send_exact_ssl(ssl, &hdr, sizeof(hdr))) return false;
    if (!send_exact_ssl(ssl, data.data(), data.size())) return false;
    return true;
}

// =============================================================================
// PHASE 14: SEND SOFTWARE REPORT
// =============================================================================
bool send_software_report(SSL* ssl, int32_t device_id, const uint8_t* hmac_key) {
    if (!sw_scanner) return false;
    auto sw = sw_scanner->scan();
    auto changes = sw_scanner->diff(sw);

    SoftwareReport report;
    report.device_id = device_id;
    report.timestamp_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    report.software = sw;
    report.changes = changes;

    std::string data = serialize_software_report(report);
    PacketHeaderV2 hdr = build_v2_header(MSG_SOFTWARE_REPORT, static_cast<uint32_t>(data.size()),
        reinterpret_cast<const uint8_t*>(data.data()), hmac_key);
    if (!send_exact_ssl(ssl, &hdr, sizeof(hdr))) return false;
    if (!send_exact_ssl(ssl, data.data(), data.size())) return false;

    sw_scanner->update_baseline(sw);
    if (!sw_initial_done) {
        sw_initial_done = true;
        logger->log(AsyncLogger::INFO, "Software Inventory: baseline (" + std::to_string(sw.size()) + " packages)");
    }
    return true;
}

// =============================================================================
// PHASE 3: SEND HEARTBEAT PING
// =============================================================================
bool send_heartbeat_ping(SSL* ssl, int32_t device_id, const uint8_t* hmac_key) {
    HeartbeatPayload ping;
    auto now = std::chrono::system_clock::now();
    ping.timestamp_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        now.time_since_epoch()).count();
    ping.device_id = htonl(device_id);
    ping.seq       = htonl(heartbeat_seq.fetch_add(1));

    // Network-order the timestamp
    ping.timestamp_ms = static_cast<int64_t>(htonll_custom(static_cast<uint64_t>(ping.timestamp_ms)));

    PacketHeaderV2 hdr = build_v2_header(
        MSG_HEARTBEAT_PING,
        sizeof(ping),
        reinterpret_cast<const uint8_t*>(&ping),
        hmac_key
    );

    if (!send_exact_ssl(ssl, &hdr, sizeof(hdr))) return false;
    if (!send_exact_ssl(ssl, &ping, sizeof(ping))) return false;
    return true;
}

// Phase 37: ask for the signed blocklist. The receiver thread gets the answer.
static bool send_blocklist_request(SSL* ssl, int32_t device_id, const uint8_t* hmac_key) {
    const std::string body = enforcer->request(device_id);
    if (body.empty()) return true;
    PacketHeaderV2 hdr = build_v2_header(MSG_BLOCKLIST_REQ, static_cast<uint32_t>(body.size()),
        reinterpret_cast<const uint8_t*>(body.data()), hmac_key);
    return send_exact_ssl(ssl, &hdr, sizeof(hdr)) && send_exact_ssl(ssl, body.data(), body.size());
}

// =============================================================================
// PHASE 3: HEARTBEAT RECEIVER THREAD
// =============================================================================
// Runs alongside the main telemetry loop. Reads incoming pong responses
// and updates the last_pong_time_ms timestamp.
// =============================================================================
void heartbeat_receiver_thread(SSL* ssl) {
    while (g_running) {
        // Non-blocking check: set a read timeout via SSL_set_mode
        // We use a simple approach: try to read a v2 header
        PacketHeaderV2 hdr;
        if (!recv_exact_ssl(ssl, &hdr, sizeof(hdr))) {
            break;  // Connection lost
        }

        uint16_t version  = ntohs(hdr.version);
        uint8_t  msg_type = hdr.msg_type;
        uint32_t plen     = ntohl(hdr.payload_len);

        if (version == 2 && msg_type == MSG_HEARTBEAT_PONG) {
            // Read and discard the pong payload
            if (plen > 0 && plen <= 1024) {
                std::vector<char> buf(plen);
                recv_exact_ssl(ssl, buf.data(), plen);
            }

            pong_received = true;
            auto now = std::chrono::system_clock::now();
            last_pong_time_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                now.time_since_epoch()).count();

            logger->log(AsyncLogger::DEBUG, "Heartbeat PONG received");
        }
        else {
            // Unexpected message from server -- skip payload
            if (plen > 0 && plen < 65536) {
                std::vector<char> buf(plen);
                recv_exact_ssl(ssl, buf.data(), plen);
            }
        }
    }
}

// =============================================================================
// MAIN -- Phase 3 Upgraded
// =============================================================================
int main(int argc, char* argv[]) {
    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);

    // -------------------------------------------------------------------------
    // PHASE 1 [CLI]: Parse command-line arguments
    // -------------------------------------------------------------------------
    CliArgs cli = parse_client_cli(argc, argv);

    if (cli.show_help) {
        print_client_usage(argv[0]);
        return 0;
    }
    if (cli.show_version) {
        std::cout << "SecureSeaHorse Client v" << SEAHORSE_VERSION << "\n";
        return 0;
    }

    // -------------------------------------------------------------------------
    // 1. Load configuration from file, then apply CLI overrides
    // -------------------------------------------------------------------------
    AppConfig conf = load_config(cli.config_path);
    cli.apply_overrides(conf);

    std::string server_ip = conf.get("server_ip", "127.0.0.1");
    int port              = conf.get_int("port", DEFAULT_PORT);
    int my_id             = conf.get_int("device_id", 7001);

    // Phase 3 config
    bool   hmac_enabled       = conf.get_bool("hmac_enabled", true);
    int    heartbeat_interval = conf.get_int("heartbeat_interval_s", 15);
    int    heartbeat_timeout  = conf.get_int("heartbeat_timeout_s", 45);
    std::string cert_pin      = conf.get("cert_pin_sha256", "");

    // Phase 6 config: File Integrity Monitoring
    bool fim_enabled          = conf.get_bool("fim_enabled", true);
    int  fim_scan_interval    = conf.get_int("fim_scan_interval_s", 300);

    // -------------------------------------------------------------------------
    // PHASE 1 [ASYNC LOGGER]: Initialize
    // -------------------------------------------------------------------------
    {
        std::string log_path = conf.get("log_file", "client.log");
        size_t max_log_size  = conf.get_size("log_max_bytes", 10 * 1024 * 1024);
        int max_log_files    = conf.get_int("log_max_files", 5);
        logger = std::make_unique<AsyncLogger>(log_path, max_log_size, max_log_files, true);
    }

    logger->log(AsyncLogger::INFO, std::string("=== SecureSeaHorse Client v") + SEAHORSE_VERSION + " starting ===");
    logger->log(AsyncLogger::INFO, "Config loaded from: " + cli.config_path);
    logger->log(AsyncLogger::INFO, "Target: " + server_ip + ":" + std::to_string(port)
                 + " | Device ID: " + std::to_string(my_id));
    logger->log(AsyncLogger::INFO, "Security: HMAC=" + std::string(hmac_enabled ? "on" : "off")
                 + " Heartbeat=" + std::to_string(heartbeat_interval) + "s/"
                 + std::to_string(heartbeat_timeout) + "s timeout"
                 + (cert_pin.empty() ? "" : " Pin=configured"));

    // -------------------------------------------------------------------------
    // PHASE 6 [FIM SCANNER]: Initialize file integrity scanner
    // -------------------------------------------------------------------------
    if (fim_enabled) {
        FimScannerConfig fim_cfg;
        fim_cfg.enabled = true;
        fim_cfg.scan_interval_s = fim_scan_interval;
        fim_cfg.max_file_size = conf.get_size("fim_max_file_size", 100 * 1024 * 1024);
        fim_cfg.max_files     = conf.get_int("fim_max_files", 50000);
        fim_cfg.max_depth     = conf.get_int("fim_max_depth", 20);

        // Parse watch paths (comma-separated)
        std::string watch = conf.get("fim_watch_paths", "");
        if (!watch.empty()) {
            std::istringstream iss(watch);
            std::string path;
            while (std::getline(iss, path, ',')) {
                path.erase(0, path.find_first_not_of(" \t"));
                path.erase(path.find_last_not_of(" \t") + 1);
                if (!path.empty()) fim_cfg.watch_paths.push_back(path);
            }
        }
#ifdef _WIN32
        // Default Windows watch paths if none configured
        if (fim_cfg.watch_paths.empty()) {
            fim_cfg.watch_paths.push_back("C:\\Windows\\System32\\drivers\\etc");
            fim_cfg.watch_paths.push_back("C:\\Windows\\System32\\config");
        }
        fim_cfg.exclude_extensions = {".tmp", ".log", ".etl", ".evtx"};
#else
        if (fim_cfg.watch_paths.empty()) {
            fim_cfg.watch_paths.push_back("/etc");
            fim_cfg.watch_paths.push_back("/usr/sbin");
        }
        fim_cfg.exclude_extensions = {".tmp", ".log", ".swp", ".pyc"};
#endif
        // Parse user exclusions
        std::string excl_ext = conf.get("fim_exclude_ext", "");
        if (!excl_ext.empty()) {
            std::istringstream iss(excl_ext);
            std::string ext;
            while (std::getline(iss, ext, ',')) {
                ext.erase(0, ext.find_first_not_of(" \t"));
                ext.erase(ext.find_last_not_of(" \t") + 1);
                if (!ext.empty()) fim_cfg.exclude_extensions.push_back(ext);
            }
        }

        fim_scanner = std::make_unique<FimScanner>(fim_cfg);
        logger->log(AsyncLogger::INFO, "FIM: ENABLED | " + std::to_string(fim_cfg.watch_paths.size())
            + " watch path(s) | scan every " + std::to_string(fim_scan_interval) + "s"
            + " | max_files=" + std::to_string(fim_cfg.max_files));
        for (const auto& wp : fim_cfg.watch_paths) {
            logger->log(AsyncLogger::INFO, "FIM:   watch: " + wp);
        }
    } else {
        logger->log(AsyncLogger::INFO, "FIM: disabled.");
    }

    // -------------------------------------------------------------------------
    // Phase 11: Process Monitor
    // -------------------------------------------------------------------------
    bool proc_enabled = conf.get_bool("process_monitor_enabled", true);
    int  proc_interval = conf.get_int("process_scan_interval_s", 60);
    if (proc_enabled) {
        ProcessMonitorConfig pcfg;
        pcfg.enabled = true;
        pcfg.scan_interval_s = proc_interval;
        pcfg.track_cmdline = conf.get_bool("process_track_cmdline", true);
        proc_scanner = std::make_unique<ProcessScanner>(pcfg);
        logger->log(AsyncLogger::INFO, "Process Monitor: ENABLED | scan every " + std::to_string(proc_interval) + "s");
    }

    // -------------------------------------------------------------------------
    // Phase 12: Connection Inventory
    // -------------------------------------------------------------------------
    bool conn_enabled = conf.get_bool("connection_monitor_enabled", true);
    int  conn_interval = conf.get_int("connection_scan_interval_s", 60);
    if (conn_enabled) {
        ConnectionScannerConfig ccfg;
        ccfg.enabled = true;
        ccfg.scan_interval_s = conn_interval;
        conn_scanner = std::make_unique<ConnectionScanner>(ccfg);
        logger->log(AsyncLogger::INFO, "Connection Monitor: ENABLED | scan every " + std::to_string(conn_interval) + "s");
    }

    // -------------------------------------------------------------------------
    // Phase 13: Session & Auth Tracker
    // -------------------------------------------------------------------------
    bool sess_enabled = conf.get_bool("session_tracker_enabled", true);
    int  sess_interval = conf.get_int("session_scan_interval_s", 60);
    if (sess_enabled) {
        SessionScannerConfig scfg;
        scfg.enabled = true;
        scfg.scan_interval_s = sess_interval;
        sess_scanner = std::make_unique<SessionScanner>(scfg);
        logger->log(AsyncLogger::INFO, "Session Tracker: ENABLED | scan every " + std::to_string(sess_interval) + "s");
    }

    // Auth-log collection: Event IDs 4624/4625/... on Windows; auth.log or
    // secure plus syslog on Linux. State lives under auth_log_state_dir.
    g_auth_log_enabled     = conf.get_bool("auth_log_enabled", true);
    g_auth_log_max_events  = conf.get_int("auth_log_max_events_per_cycle", 32);
    if (g_auth_log_max_events < 1) g_auth_log_max_events = 1;
    if (g_auth_log_max_events > kLogBatchMaxRecords) g_auth_log_max_events = kLogBatchMaxRecords;
    int max_bytes = conf.get_int("auth_log_max_bytes_per_cycle", static_cast<int>(kLogBatchMaxBytes));
    if (max_bytes < 1024) max_bytes = 1024;
    if (max_bytes > 1048576) max_bytes = 1048576;
    g_auth_log_max_bytes = static_cast<size_t>(max_bytes);
    std::string state_dir = conf.get("auth_log_state_dir", ".seahorse");
    {
        std::error_code ec;
        std::filesystem::create_directories(state_dir, ec);
    }
#ifdef _WIN32
    g_ev_bookmark_path = state_dir + "/evt_security.bookmark";
#else
    g_log_tailer = std::make_unique<LogTailTracker>(state_dir + "/log_tail.state");
#endif
    if (g_auth_log_enabled) {
        logger->log(AsyncLogger::INFO, std::string("Auth log collection: ENABLED | state=") + state_dir);
    }
#ifndef _WIN32
    g_tls_meta_enabled = conf.get_bool("tls_meta_enabled", false);
    g_tls_meta_file    = conf.get("tls_meta_file", "/var/log/scs-tls-meta/tls.jsonl");
    if (g_tls_meta_enabled) {
        g_tls_tailer = std::make_unique<LogTailTracker>(state_dir + "/tls_tail.state");
        logger->log(AsyncLogger::INFO, "TLS metadata forwarding: ENABLED | file=" + g_tls_meta_file);
    }
#endif

    // -------------------------------------------------------------------------
    // Phase 14: Software Inventory
    // -------------------------------------------------------------------------
    bool sw_enabled = conf.get_bool("software_inventory_enabled", true);
    int  sw_interval = conf.get_int("software_scan_interval_s", 3600);
    if (sw_enabled) {
        SoftwareScannerConfig swcfg;
        swcfg.enabled = true;
        swcfg.scan_interval_s = sw_interval;
        sw_scanner = std::make_unique<SoftwareScanner>(swcfg);
        logger->log(AsyncLogger::INFO, "Software Inventory: ENABLED | scan every " + std::to_string(sw_interval) + "s");
    }

    // -------------------------------------------------------------------------
    // Phase 37: Blocklist enforcer. Dry run only: it logs, it blocks nothing.
    // -------------------------------------------------------------------------
    const int enforcer_poll = conf.get_int_clamped("enforcer_poll_s", 30, 5, 3600);
    if (conf.get_bool("enforcer_enabled", false)) {
        enforcer = std::make_unique<seahorse::BlocklistEnforcer>(
            seahorse::load_ed25519_pem(conf.get("enforcer_pubkey", ""), false),
            conf.get("enforcer_allowlist", ""),
            [](bool warn, const std::string& msg) {
                logger->log(warn ? AsyncLogger::WARN : AsyncLogger::INFO, "Enforcer: " + msg);
            });
        std::vector<std::string> problems = enforcer->problems();
        if (!hmac_enabled || heartbeat_interval <= 0)
            problems.push_back("it needs hmac_enabled and heartbeat_interval_s above 0");
        for (const auto& p : problems)
            logger->log(AsyncLogger::ERROR_LOG, "Enforcer: OFF: " + p);
        if (problems.empty())
            logger->log(AsyncLogger::INFO, "Enforcer: DRY RUN (nothing is blocked) | poll every "
                         + std::to_string(enforcer_poll) + "s");
        else
            enforcer.reset();
    }

    if (!is_elevated()) logger->log(AsyncLogger::WARN, "Not running as Admin/Root. Log scraping may fail.");

    // -------------------------------------------------------------------------
    // 2. Security Setup (Phase 3: CRL + OCSP integrated)
    // -------------------------------------------------------------------------
    init_openssl();
    SSL_CTX* ctx = create_client_context(conf);

#ifdef _WIN32
    WSADATA w;
    if (WSAStartup(MAKEWORD(2, 2), &w) != 0) return 1;
#endif

    // -------------------------------------------------------------------------
    // PHASE 1 [EXPONENTIAL BACKOFF]
    // -------------------------------------------------------------------------
    ExponentialBackoff backoff(
        conf.get_int("backoff_base_ms", 1000),
        conf.get_int("backoff_max_ms", 60000)
    );

    // -------------------------------------------------------------------------
    // 3. Primary Connection Loop
    // -------------------------------------------------------------------------
    while (g_running) {
        if (enforcer) enforcer->expire(steady_ms());
        SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_port = htons(static_cast<uint16_t>(port));
        if (inet_pton(AF_INET, server_ip.c_str(), &a.sin_addr) <= 0) {
            logger->log(AsyncLogger::ERROR_LOG, "Invalid Server IP: " + server_ip);
            break;
        }

        logger->log(AsyncLogger::INFO, "Connecting to " + server_ip + ":" + std::to_string(port)
                     + " (attempt " + std::to_string(backoff.attempt_count() + 1) + ")");

        if (connect(s, (sockaddr*)&a, sizeof(a)) < 0) {
            int delay = backoff.next_delay_ms();
            logger->log(AsyncLogger::WARN, "TCP Connection failed. Retrying in "
                         + std::to_string(delay) + "ms");
            closesocket(s);
            auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(delay);
            while (g_running && std::chrono::steady_clock::now() < deadline)
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            continue;
        }

        SSL* ssl = SSL_new(ctx);
        SSL_set1_host(ssl, server_ip.c_str());
        SSL_set_fd(ssl, (int)s);

        if (SSL_connect(ssl) <= 0) {
            int delay = backoff.next_delay_ms();
            logger->log(AsyncLogger::ERROR_LOG, "TLS Handshake failed. Retrying in "
                         + std::to_string(delay) + "ms");
            ERR_print_errors_fp(stderr);
            SSL_free(ssl);
            closesocket(s);
            auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(delay);
            while (g_running && std::chrono::steady_clock::now() < deadline)
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            continue;
        }

        // =====================================================================
        // PHASE 3 [CERT PINNING]: Verify server certificate fingerprint
        // =====================================================================
        if (!cert_pin.empty()) {
            if (!verify_cert_pin(ssl, cert_pin)) {
                logger->log(AsyncLogger::ERROR_LOG,
                    "Certificate pin mismatch! Expected: " + cert_pin + ". Aborting connection.");
                SSL_shutdown(ssl);
                SSL_free(ssl);
                closesocket(s);
                // Don't retry with backoff -- this is a hard security failure
                std::this_thread::sleep_for(std::chrono::seconds(5));
                continue;
            }
            logger->log(AsyncLogger::INFO, "Certificate pin verified.");
        }

        // Connection successful -- reset backoff
        backoff.reset();
        logger->log(AsyncLogger::INFO, "TLS Established: " + std::string(SSL_get_cipher(ssl)));

        // =====================================================================
        // PHASE 3 [HMAC]: Derive session HMAC key from TLS keying material
        // =====================================================================
        uint8_t hmac_key[HMAC_KEY_LEN] = {0};
        bool hmac_active = false;

        if (hmac_enabled) {
            if (derive_hmac_key(ssl, hmac_key)) {
                hmac_active = true;
                logger->log(AsyncLogger::INFO, "HMAC-SHA256: session key derived (protocol v2).");
            } else {
                logger->log(AsyncLogger::WARN, "HMAC key derivation failed -- falling back to CRC32 (v1).");
            }
        }

        // =====================================================================
        // PHASE 3 [HEARTBEAT]: Set socket read timeout for receiver thread
        // =====================================================================
#ifdef _WIN32
        DWORD ssl_timeout = heartbeat_timeout * 1000;
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char*)&ssl_timeout, sizeof(ssl_timeout));
#else
        struct timeval tv;
        tv.tv_sec = heartbeat_timeout; tv.tv_usec = 0;
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char*)&tv, sizeof(tv));
#endif

        if (enforcer) {
            std::vector<std::string> keep = get_local_addresses();
            keep.push_back(server_ip);
            enforcer->set_keep_open(keep);
        }

        // Launch heartbeat receiver thread
        pong_received = true;
        heartbeat_seq = 0;
        auto now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        last_pong_time_ms = now_ms;

        std::atomic<bool> session_alive{true};
        std::thread hb_receiver;

        if (hmac_active && heartbeat_interval > 0) {
            hb_receiver = std::thread([ssl, &session_alive]() {
                while (g_running && session_alive) {
                    PacketHeaderV2 hdr;
                    if (!recv_exact_ssl(ssl, &hdr, sizeof(hdr))) {
                        session_alive = false;
                        break;
                    }

                    uint16_t version  = ntohs(hdr.version);
                    uint8_t  msg_type = hdr.msg_type;
                    uint32_t plen     = ntohl(hdr.payload_len);

                    if (version == 2 && msg_type == MSG_HEARTBEAT_PONG && plen <= 1024) {
                        if (plen > 0) {
                            std::vector<char> buf(plen);
                            recv_exact_ssl(ssl, buf.data(), plen);
                        }
                        pong_received = true;
                        auto now = std::chrono::system_clock::now();
                        last_pong_time_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                            now.time_since_epoch()).count();
                        logger->log(AsyncLogger::DEBUG, "Heartbeat PONG received");
                    } else if (version == 2 && msg_type == MSG_BLOCKLIST && enforcer
                               && plen > 0 && plen <= seahorse::kBlocklistMaxPayload) {
                        // Trusted for its Ed25519 signature, not the session HMAC.
                        std::string body(plen, '\0');
                        if (!recv_exact_ssl(ssl, &body[0], static_cast<int>(plen))) {
                            session_alive = false;
                            break;
                        }
                        enforcer->on_reply(body, steady_ms());
                    } else if (plen > 0 && plen < 65536) {
                        std::vector<char> buf(plen);
                        recv_exact_ssl(ssl, buf.data(), plen);
                    }
                }
            });
        }

        // =====================================================================
        // 4. Telemetry + Heartbeat + FIM + Agent Scans Loop
        // =====================================================================
        auto last_heartbeat = std::chrono::steady_clock::now();
        auto last_fim_scan  = std::chrono::steady_clock::now() -
                              std::chrono::seconds(fim_scan_interval);
        auto last_proc_scan = std::chrono::steady_clock::now() -
                              std::chrono::seconds(proc_interval);
        auto last_conn_scan = std::chrono::steady_clock::now() -
                              std::chrono::seconds(conn_interval);
        auto last_sess_scan = std::chrono::steady_clock::now() -
                              std::chrono::seconds(sess_interval);
        auto last_sw_scan   = std::chrono::steady_clock::now() -
                              std::chrono::seconds(sw_interval);  // Trigger immediately on first iteration

        auto last_blocklist = std::chrono::steady_clock::now() -
                              std::chrono::seconds(enforcer_poll);

        while (g_running && session_alive) {
            // --- Gather telemetry ---
            RawTelemetry r{};
            r.struct_version = 1;
            r.device_id = my_id;
            auto now = std::chrono::system_clock::now();
            r.timestamp_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                now.time_since_epoch()).count();

            get_machine_info(r);
            get_raw_cpu(r);
            get_raw_memory(r);
            get_raw_disk(r);
            get_raw_network(r);
            scrape_logs(r);
#ifndef _WIN32
            scrape_tls_meta();
#endif

            // --- Network Order Conversion ---
            RawTelemetry r_net = r;
            r_net.struct_version   = htons(r.struct_version);
            r_net.device_id        = htonl(r.device_id);
            r_net.timestamp_ms     = htonll_custom(r.timestamp_ms);
            r_net.cpu_user_ticks   = htonll_custom(r.cpu_user_ticks);
            r_net.cpu_kernel_ticks = htonll_custom(r.cpu_kernel_ticks);
            r_net.cpu_idle_ticks   = htonll_custom(r.cpu_idle_ticks);
            r_net.ram_total_bytes  = htonll_custom(r.ram_total_bytes);
            r_net.ram_avail_bytes  = htonll_custom(r.ram_avail_bytes);
            r_net.disk_total_bytes = htonll_custom(r.disk_total_bytes);
            r_net.disk_free_bytes  = htonll_custom(r.disk_free_bytes);
            r_net.net_bytes_in     = htonll_custom(r.net_bytes_in);
            r_net.net_bytes_out    = htonll_custom(r.net_bytes_out);

            // --- Send with appropriate protocol version ---
            bool ok;
            if (hmac_active) {
                ok = send_telemetry_v2(ssl, r_net, hmac_key);
            } else {
                ok = send_telemetry_v1(ssl, r_net);
            }
            if (!ok) break;

            // Auth / syslog batch. HMAC/v2 only -- old v1 servers have no
            // message type for this, and the 512-byte raw_log_chunk already
            // carried a preview in the telemetry packet above.
            if (ok && hmac_active && !g_pending_batch.records.empty()) {
                if (!send_log_batch(ssl, my_id, hmac_key)) break;
                commit_auth_log_state();
            } else if (g_pending_batch.records.empty()) {
                // Still commit Linux empty-read cursors / already-handled baseline.
#ifndef _WIN32
                commit_auth_log_state();
#endif
            }

            // --- Heartbeat ping (if interval elapsed) ---
            if (hmac_active && heartbeat_interval > 0) {
                auto since_hb = std::chrono::steady_clock::now() - last_heartbeat;
                if (since_hb >= std::chrono::seconds(heartbeat_interval)) {
                    if (!send_heartbeat_ping(ssl, my_id, hmac_key)) break;
                    last_heartbeat = std::chrono::steady_clock::now();
                    logger->log(AsyncLogger::DEBUG, "Heartbeat PING sent (seq="
                                 + std::to_string(heartbeat_seq.load()) + ")");
                }

                // Check for pong timeout
                auto now_tp = std::chrono::system_clock::now();
                int64_t now_epoch = std::chrono::duration_cast<std::chrono::milliseconds>(
                    now_tp.time_since_epoch()).count();
                int64_t last_pong = last_pong_time_ms.load();
                if ((now_epoch - last_pong) > (heartbeat_timeout * 1000)) {
                    logger->log(AsyncLogger::WARN, "Heartbeat timeout -- no pong in "
                                 + std::to_string(heartbeat_timeout) + "s. Reconnecting.");
                    break;
                }
            }

            // --- Phase 37: signed blocklist ---
            if (enforcer) {
                enforcer->expire(steady_ms());
                const auto since = std::chrono::steady_clock::now() - last_blocklist;
                if (hmac_active && since >= std::chrono::seconds(enforcer_poll)) {
                    if (!send_blocklist_request(ssl, my_id, hmac_key)) break;
                    last_blocklist = std::chrono::steady_clock::now();
                }
            }

            // --- FIM scan (if interval elapsed) ---
            if (fim_scanner && hmac_active && fim_scan_interval > 0) {
                auto since_fim = std::chrono::steady_clock::now() - last_fim_scan;
                if (since_fim >= std::chrono::seconds(fim_scan_interval)) {
                    if (!send_fim_report(ssl, my_id, hmac_key)) break;
                    last_fim_scan = std::chrono::steady_clock::now();
                }
            }

            // --- Phase 11: Process scan ---
            if (proc_scanner && hmac_active) {
                auto since = std::chrono::steady_clock::now() - last_proc_scan;
                if (since >= std::chrono::seconds(proc_interval)) {
                    if (!send_process_report(ssl, my_id, hmac_key)) break;
                    last_proc_scan = std::chrono::steady_clock::now();
                }
            }

            // --- Phase 12: Connection scan ---
            if (conn_scanner && hmac_active) {
                auto since = std::chrono::steady_clock::now() - last_conn_scan;
                if (since >= std::chrono::seconds(conn_interval)) {
                    if (!send_connection_report(ssl, my_id, hmac_key)) break;
                    last_conn_scan = std::chrono::steady_clock::now();
                }
            }

            // --- Phase 13: Session scan ---
            if (sess_scanner && hmac_active) {
                auto since = std::chrono::steady_clock::now() - last_sess_scan;
                if (since >= std::chrono::seconds(sess_interval)) {
                    if (!send_session_report(ssl, my_id, hmac_key)) break;
                    last_sess_scan = std::chrono::steady_clock::now();
                }
            }

            // --- Phase 14: Software scan ---
            if (sw_scanner && hmac_active) {
                auto since = std::chrono::steady_clock::now() - last_sw_scan;
                if (since >= std::chrono::seconds(sw_interval)) {
                    if (!send_software_report(ssl, my_id, hmac_key)) break;
                    last_sw_scan = std::chrono::steady_clock::now();
                }
            }

            std::this_thread::sleep_for(std::chrono::milliseconds(CLIENT_SLEEP_MS));
        }

        // --- Session teardown ---
        session_alive = false;
        logger->log(AsyncLogger::INFO, "Closing connection. Will reconnect with backoff.");
        SSL_shutdown(ssl);
        SSL_free(ssl);
        closesocket(s);

        // Wait for receiver thread to notice the closed socket
        if (hb_receiver.joinable()) {
            hb_receiver.join();
        }

        // Clear HMAC key from memory
        OPENSSL_cleanse(hmac_key, HMAC_KEY_LEN);

        if (g_running) {
            int delay = backoff.next_delay_ms();
            logger->log(AsyncLogger::INFO, "Reconnecting in " + std::to_string(delay) + "ms...");
            auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(delay);
            while (g_running && std::chrono::steady_clock::now() < deadline)
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    }

    logger->log(AsyncLogger::INFO, "=== Graceful exit ===");
    logger.reset();
    SSL_CTX_free(ctx);
    cleanup_openssl();
#ifdef _WIN32
    WSACleanup();
#endif
    return 0;
}
