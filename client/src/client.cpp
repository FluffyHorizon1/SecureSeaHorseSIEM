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
#define SEAHORSE_VERSION "5.1.2"
#endif

#include "client_protocol.h" 
#include "crypto_utils.h"    // Phase 3: HMAC, CRL, OCSP, heartbeat types
#include "fim_common.h"      // Phase 6: FIM data structures
#include "fim_scanner.h"     // Phase 6: File integrity scanner
#include "fim_worker.h"      // runs the scan beside the main loop
#include "process_monitor.h"     // Phase 11: Process monitoring
#include "connection_inventory.h" // Phase 12: Connection inventory
#include "session_tracker.h"     // Phase 13: Session & auth tracking
#include "software_inventory.h"  // Phase 14: Software inventory
#include "log_batch.h"           // MSG_LOG_BATCH (0x0C)
#include "delivery_ledger.h"     // which log positions the server has confirmed
#include "log_collect.h"         // new log lines -> MSG_LOG_BATCH messages
#include "report_frame.h"        // skip a report too big for one frame
#include "agent_session.h"       // ends a session without freeing it under the receiver
#include "scan_guard.h"          // a failing scanner costs its report, not the agent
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

// Auth-log collection (MSG_LOG_BATCH). Offsets / Evt bookmarks are saved once
// the server has confirmed the records (delivery_ledger.h).
static bool   g_auth_log_enabled = true;
static int    g_auth_log_max_events = 32;                 // records per message
static size_t g_auth_log_max_bytes  = kLogBatchMaxBytes;  // read per cycle and file
static std::vector<LogRecord> g_pending_records;
#ifdef _WIN32
using LogPosition = std::string;                          // bookmark XML
static std::string           g_ev_bookmark_path;
static std::string           g_ev_read_to;                // collected up to here
#else
using LogPosition = FileCursor;
static std::unique_ptr<LogTailTracker> g_log_tailer;
#endif
static std::map<std::string, LogPosition> g_pending_positions;  // after g_pending_records
static DeliveryLedger<LogPosition>        g_log_ledger;

static void auth_log_reset_pending() {
    g_pending_records.clear();
    g_pending_positions.clear();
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

#ifdef _WIN32
    auto poll = win_event_log::poll_security_logons(g_ev_read_to, g_auth_log_max_events,
                                                    g_auth_log_max_bytes);
    if (poll.baseline) {
        // First run / stale bookmark: persist the anchor immediately so the
        // next cycle starts from "now". No historical events are sent.
        if (!poll.bookmark_xml.empty()) {
            win_event_log::persist_bookmark(g_ev_bookmark_path, poll.bookmark_xml);
            g_ev_read_to = poll.bookmark_xml;
        }
        return;
    }
    if (!poll.bookmark_xml.empty() && poll.bookmark_xml != g_ev_read_to)
        g_pending_positions["security"] = poll.bookmark_xml;
    for (auto& xml : poll.events_xml)
        g_pending_records.push_back({ kAuthSourceWindowsSecurity, now_ms, std::move(xml) });
#else
    if (!g_log_tailer) return;

    // auth.log and secure when they exist, then syslog or messages, whichever
    // exists first.
    auto exists = [](const char* path) {
        struct stat st {};
        return stat(path, &st) == 0;
    };
    std::vector<LogSource> sources;
    for (const char* path : { "/var/log/auth.log", "/var/log/secure" })
        if (exists(path)) sources.push_back({ path, kAuthSourceLinuxAuth });
    for (const char* path : { "/var/log/syslog", "/var/log/messages" }) {
        if (!exists(path)) continue;
        sources.push_back({ path, kAuthSourceLinuxSyslog });
        break;
    }
    CollectedLogs got = collect_new_log_lines(*g_log_tailer, sources, g_auth_log_max_bytes, now_ms);
    g_pending_records = std::move(got.records);
    for (auto& position : got.read_to) g_pending_positions[position.path] = position;
#endif
    if (!g_pending_records.empty()) preview_into_chunk(r, g_pending_records.back().text);
}

bool send_heartbeat_ping(SSL* ssl, int32_t device_id, const uint8_t* hmac_key);

// Sends every pending record. The caller moves the read position only when
// all of them went out.
bool send_log_batches(SSL* ssl, int32_t device_id, const uint8_t* hmac_key, bool heartbeats) {
    const auto now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    std::vector<LogBatch> batches = make_log_batches(g_pending_records,
        static_cast<size_t>(g_auth_log_max_events), now_ms);
    return send_with_pings(batches, [&](LogBatch& batch) {
        batch.device_id = device_id;
        const std::string data = serialize_log_batch(batch);
        PacketHeaderV2 hdr = build_v2_header(MSG_LOG_BATCH,
            static_cast<uint32_t>(data.size()),
            reinterpret_cast<const uint8_t*>(data.data()), hmac_key);
        if (!send_exact_ssl(ssl, &hdr, sizeof(hdr))) return false;
        if (!send_exact_ssl(ssl, data.data(), data.size())) return false;
        logger->log(AsyncLogger::DEBUG, "LOG_BATCH sent records="
            + std::to_string(batch.records.size()));
        return true;
    }, [&] { return !heartbeats || send_heartbeat_ping(ssl, device_id, hmac_key); });
}

// Collecting continues after what has just been sent.
static void advance_log_position(const LogPosition& position) {
#ifdef _WIN32
    g_ev_read_to = position;
#else
    if (g_log_tailer) g_log_tailer->advance(position);
#endif
}

static void save_log_position(const LogPosition& position) {
#ifdef _WIN32
    win_event_log::persist_bookmark(g_ev_bookmark_path, position);
#else
    if (g_log_tailer) g_log_tailer->commit(position);
#endif
}

// Everything pending has been written to the session. With heartbeats the
// positions are saved when the server has confirmed them, without them now.
void log_records_sent(bool confirmed_by_pong) {
    for (const auto& p : g_pending_positions) {
        advance_log_position(p.second);
        if (confirmed_by_pong) g_log_ledger.sent(p.first, p.second);
        else save_log_position(p.second);
    }
    auth_log_reset_pending();
}

void save_confirmed_log_positions() {
    for (const auto& p : g_log_ledger.take_confirmed()) save_log_position(p.second);
}

// After a session: keep what was confirmed, collect the rest again.
void rewind_log_collection() {
    save_confirmed_log_positions();
    g_log_ledger.reset();
    auth_log_reset_pending();
#ifdef _WIN32
    g_ev_read_to = win_event_log::load_text_file(g_ev_bookmark_path);
#else
    if (g_log_tailer) g_log_tailer->rewind();
#endif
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
// `snapshot` is a finished scan (fim_worker.h). Called on the main thread, the
// only one that writes to the session.
bool send_fim_report(SSL* ssl, int32_t device_id, const uint8_t* hmac_key,
                     const std::vector<FimEntry>& snapshot) {
    logger->log(AsyncLogger::INFO, "FIM: Scanned " + std::to_string(snapshot.size())
        + " files (" + std::to_string(fim_scanner->files_hashed()) + " hashed, "
        + std::to_string(fim_scanner->scan_errors()) + " errors)");
    if (const size_t left_out = fim_scanner->files_left_out()) {
        logger->log(AsyncLogger::WARN, "FIM: " + std::to_string(left_out)
            + " file(s) are not watched. A scan holds at most fim_max_files = "
            + std::to_string(fim_scanner->config().max_files) + " files and "
            + std::to_string(fim_scanner->config().max_report_bytes)
            + " bytes. Narrow fim_watch_paths or extend fim_exclude_ext in client.conf.");
    }

    // Check for changes if baseline exists
    std::vector<FimEntry> baseline;
    if (fim_scanner->get_baseline(baseline)) {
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

    // A report the server would refuse is skipped, not sent: the refusal
    // closes the session and the next one would send this snapshot first
    // again. The baseline stays as it was.
    const std::string too_big = report_frame_error(
        "FIM report (" + std::to_string(snapshot.size()) + " files)", payload.size(),
        "Lower fim_max_files or narrow fim_watch_paths in client.conf.");
    if (!too_big.empty()) {
        logger->log(AsyncLogger::ERROR_LOG, too_big);
        return true;
    }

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

    size_t with_cmdlines = 0;
    std::string data = serialize_process_report_to_fit(report, with_cmdlines);
    if (with_cmdlines > 0) {
        logger->log(AsyncLogger::WARN, "Process report (" + std::to_string(procs.size())
            + " processes): command lines left out, with them it has "
            + std::to_string(with_cmdlines) + " bytes and the server accepts "
            + std::to_string(seahorse::wire::kMaxPayloadBytes));
    }
    const std::string too_big = report_frame_error(
        "Process report (" + std::to_string(procs.size()) + " processes)", data.size(),
        "Command lines are already left out; process_monitor_enabled = false stops the scan.");
    if (!too_big.empty()) {
        logger->log(AsyncLogger::ERROR_LOG, too_big);
        return true;  // skipped; the baseline stays as it was
    }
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
    const std::string too_big = report_frame_error(
        "Connection report (" + std::to_string(conns.size()) + " connections)", data.size(),
        "No setting makes it smaller; connection_monitor_enabled = false stops the scan.");
    if (!too_big.empty()) {
        logger->log(AsyncLogger::ERROR_LOG, too_big);
        return true;  // skipped; the baseline stays as it was
    }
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
    const std::string too_big = report_frame_error(
        "Session report (" + std::to_string(sessions.size()) + " sessions)", data.size(),
        "No setting makes it smaller; session_tracker_enabled = false stops the scan.");
    if (!too_big.empty()) {
        logger->log(AsyncLogger::ERROR_LOG, too_big);
        return true;  // skipped
    }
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
    const std::string too_big = report_frame_error(
        "Software report (" + std::to_string(sw.size()) + " packages)", data.size(),
        "No setting makes it smaller; software_inventory_enabled = false stops the scan.");
    if (!too_big.empty()) {
        logger->log(AsyncLogger::ERROR_LOG, too_big);
        return true;  // skipped; the baseline stays as it was
    }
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
    const uint32_t seq = heartbeat_seq.fetch_add(1);
    ping.device_id = htonl(device_id);
    ping.seq       = htonl(seq);
    g_log_ledger.ping(seq);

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
    ignore_broken_pipe();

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
    g_ev_read_to = win_event_log::load_text_file(g_ev_bookmark_path);
#else
    g_log_tailer = std::make_unique<LogTailTracker>(state_dir + "/log_tail.state");
#endif
    if (g_auth_log_enabled) {
        logger->log(AsyncLogger::INFO, std::string("Auth log collection: ENABLED | state=") + state_dir);
    }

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

    ScanGuard scan_guard(
        [](const std::string& line) { logger->log(AsyncLogger::ERROR_LOG, line); },
        std::chrono::minutes(10));

    // Lives across sessions: a scan that is running when the connection drops
    // goes on, and its result is sent in the next session.
    std::unique_ptr<FimScanWorker> fim_worker;
    if (fim_scanner) fim_worker = std::make_unique<FimScanWorker>(*fim_scanner);

    // -------------------------------------------------------------------------
    // 3. Primary Connection Loop
    // -------------------------------------------------------------------------
    while (g_running) {
        SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
        set_socket_timeout(s, SO_RCVTIMEO, SOCKET_TIMEOUT_S);
        set_socket_timeout(s, SO_SNDTIMEO, SOCKET_TIMEOUT_S);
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
        set_socket_timeout(s, SO_RCVTIMEO, heartbeat_timeout);

        // Launch heartbeat receiver thread
        pong_received = true;
        heartbeat_seq = 0;
        auto now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        last_pong_time_ms = now_ms;

        std::atomic<bool> session_alive{true};
        std::thread hb_receiver;

        const bool heartbeats = hmac_active && heartbeat_interval > 0;

        if (heartbeats) {
            // Runs until end_session(), also after a stop request: the last
            // PONG confirms what was sent before it.
            hb_receiver = std::thread([ssl, &session_alive]() {
                while (session_alive) {
                    PacketHeaderV2 hdr;
                    if (!recv_exact_ssl(ssl, &hdr, sizeof(hdr))) {
                        session_alive = false;
                        break;
                    }

                    uint16_t version  = ntohs(hdr.version);
                    uint8_t  msg_type = hdr.msg_type;
                    uint32_t plen     = ntohl(hdr.payload_len);

                    if (version == 2 && msg_type == MSG_HEARTBEAT_PONG && plen <= 1024) {
                        std::vector<char> buf(plen);
                        if (plen > 0 && !recv_exact_ssl(ssl, buf.data(), static_cast<int>(plen))) {
                            session_alive = false;
                            break;
                        }
                        uint32_t seq = 0;
                        if (read_pong_seq(buf.data(), buf.size(), seq)) g_log_ledger.pong(seq);
                        pong_received = true;
                        auto now = std::chrono::system_clock::now();
                        last_pong_time_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                            now.time_since_epoch()).count();
                        logger->log(AsyncLogger::DEBUG, "Heartbeat PONG received");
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
        // Every session starts with a new FIM snapshot: the server keeps its
        // baseline in memory and may have been restarted.
        auto last_fim_scan  = std::chrono::steady_clock::now() -
                              std::chrono::seconds(fim_scan_interval);
        if (fim_worker) fim_worker->discard_finished();
        auto last_proc_scan = std::chrono::steady_clock::now() -
                              std::chrono::seconds(proc_interval);
        auto last_conn_scan = std::chrono::steady_clock::now() -
                              std::chrono::seconds(conn_interval);
        auto last_sess_scan = std::chrono::steady_clock::now() -
                              std::chrono::seconds(sess_interval);
        auto last_sw_scan   = std::chrono::steady_clock::now() -
                              std::chrono::seconds(sw_interval);  // Trigger immediately on first iteration

        // Scan and send one report. False only when the connection is gone: a
        // scanner that throws is logged and tried again at its next interval.
        auto guarded_send = [&](const char* scanner,
                                bool (*send_report)(SSL*, int32_t, const uint8_t*)) {
            bool connected = true;
            scan_guard.run(scanner, [&] { connected = send_report(ssl, my_id, hmac_key); });
            return connected;
        };

        bool between_messages = false;  // no message was cut off by a failed write
        for (;;) {
            if (!g_running || !session_alive) {
                between_messages = true;
                break;
            }
            // --- Gather telemetry ---
            RawTelemetry r{};
            r.struct_version = 1;
            r.device_id = my_id;
            auto now = std::chrono::system_clock::now();
            r.timestamp_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                now.time_since_epoch()).count();

            scan_guard.run("Telemetry collection", [&r] {
                get_machine_info(r);
                get_raw_cpu(r);
                get_raw_memory(r);
                get_raw_disk(r);
                get_raw_network(r);
            });
            // One cycle of log text at a time: the next waits until the server
            // has confirmed the last one, so a slow server is not buried and a
            // lost connection repeats little.
            const bool collect_logs = !heartbeats || !g_log_ledger.unconfirmed();
            if (collect_logs && !scan_guard.run("Log collection", [&r] { scrape_logs(r); }))
                auth_log_reset_pending();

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
            if (hmac_active && !send_log_batches(ssl, my_id, hmac_key, heartbeats)) break;
            log_records_sent(heartbeats);
            save_confirmed_log_positions();

            // --- Heartbeat ping (if interval elapsed, or to have log records confirmed) ---
            if (heartbeats) {
                auto since_hb = std::chrono::steady_clock::now() - last_heartbeat;
                if (since_hb >= std::chrono::seconds(heartbeat_interval) || g_log_ledger.unpinged()) {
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

            // --- FIM scan (if interval elapsed) ---
            // The scan can take minutes, so it runs on its own thread while this
            // loop goes on sending telemetry and PINGs. The interval counts from
            // the end of one scan to the start of the next.
            if (fim_worker && hmac_active && fim_scan_interval > 0) {
                bool connected = true;
                scan_guard.run("FIM scan", [&] {
                    if (fim_worker->finished()) {
                        last_fim_scan = std::chrono::steady_clock::now();
                        connected = send_fim_report(ssl, my_id, hmac_key, fim_worker->take());
                    } else if (!fim_worker->running() && std::chrono::steady_clock::now() - last_fim_scan
                                   >= std::chrono::seconds(fim_scan_interval)) {
                        last_fim_scan = std::chrono::steady_clock::now();
                        fim_worker->start();
                    }
                });
                if (!connected) break;
            }

            // --- Phase 11: Process scan ---
            if (proc_scanner && hmac_active) {
                auto since = std::chrono::steady_clock::now() - last_proc_scan;
                if (since >= std::chrono::seconds(proc_interval)) {
                    if (!guarded_send("Process scan", send_process_report)) break;
                    last_proc_scan = std::chrono::steady_clock::now();
                }
            }

            // --- Phase 12: Connection scan ---
            if (conn_scanner && hmac_active) {
                auto since = std::chrono::steady_clock::now() - last_conn_scan;
                if (since >= std::chrono::seconds(conn_interval)) {
                    if (!guarded_send("Connection scan", send_connection_report)) break;
                    last_conn_scan = std::chrono::steady_clock::now();
                }
            }

            // --- Phase 13: Session scan ---
            if (sess_scanner && hmac_active) {
                auto since = std::chrono::steady_clock::now() - last_sess_scan;
                if (since >= std::chrono::seconds(sess_interval)) {
                    if (!guarded_send("Session scan", send_session_report)) break;
                    last_sess_scan = std::chrono::steady_clock::now();
                }
            }

            // --- Phase 14: Software scan ---
            if (sw_scanner && hmac_active) {
                auto since = std::chrono::steady_clock::now() - last_sw_scan;
                if (since >= std::chrono::seconds(sw_interval)) {
                    if (!guarded_send("Software scan", send_software_report)) break;
                    last_sw_scan = std::chrono::steady_clock::now();
                }
            }

            std::this_thread::sleep_for(std::chrono::milliseconds(CLIENT_SLEEP_MS));
        }

        // --- Session teardown ---
        // A normal stop asks the server to confirm what it has not confirmed
        // yet, or the next start would send those log records again.
        if (between_messages && session_alive && heartbeats && g_log_ledger.unconfirmed()) {
            const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
            set_socket_timeout(s, SO_SNDTIMEO, 2);
            if (send_heartbeat_ping(ssl, my_id, hmac_key)) g_log_ledger.wait_until_confirmed(deadline);
        }
        logger->log(AsyncLogger::INFO, "Closing connection. Will reconnect with backoff.");
        end_session(ssl, s, session_alive, hb_receiver);
        rewind_log_collection();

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

    fim_worker.reset();  // ends a scan that is still running

    logger->log(AsyncLogger::INFO, "=== Graceful exit ===");
    logger.reset();
    SSL_CTX_free(ctx);
    cleanup_openssl();
#ifdef _WIN32
    WSACleanup();
#endif
    return 0;
}
