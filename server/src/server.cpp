#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef NOMINMAX
#define NOMINMAX   // Prevent Windows.h from defining min/max macros
#endif

// Platform-specific socket definitions (must come BEFORE other includes)
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "libssl.lib")
#pragma comment(lib, "libcrypto.lib")
#pragma comment(lib, "libpq.lib")
typedef int socklen_t;
#else
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#define INVALID_SOCKET -1
#define closesocket close
using SOCKET = int;
#endif

#include <iostream>
#include <fstream>
#include <string>
#include <vector>
#include <thread>
#include <mutex>
#include <map>
#include <sstream>
#include <iomanip>
#include <cstring>
#include <queue>
#include <functional>
#include <condition_variable>
#include <memory> 
#include <chrono> 
#include <algorithm>
#include <climits>
#include <csignal>   
#include <atomic>    

// --- OPENSSL INCLUDES ---
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <filesystem>

// Version is injected by CMake from the top-level VERSION file; fall back for
// ad-hoc single-file builds.
#ifndef SEAHORSE_VERSION
#define SEAHORSE_VERSION "6.0.0"
#endif

// --- Phase 1 + 2 + 3 + 4 + 5 + 6 + 7 + 8 + 9 + 10 Headers ---
#include "server_protocol.h" 
#include "crypto_utils.h"         // Phase 3: HMAC, CRL, OCSP, heartbeat
#include "wire_auth.h"            // v2 HMAC coverage and v1 acceptance policy
#include "wire_auth_log.h"        // peer / cert / device_id on auth-failure lines
#include "regex_engine.h"         // Phase 2: Regex-based log analysis
#include "alert_engine.h"         // Phase 2: Log-based threshold alerting
#include "db_layer.h"             // Phase 2+4+5+6+7: PostgreSQL persistence
#include "traffic_classifier.h"   // Phase 4: Traffic classification + MITRE
#include "threat_intel.h"         // Phase 5: Threat intelligence feeds
#include "fim_common.h"           // Phase 6: FIM data structures
#include "fim_monitor.h"          // Phase 6: Server-side FIM monitor
#include "rest_server.h"          // Phase 7: REST API server
#include "socket_io.h"            // SIGPIPE / MSG_NOSIGNAL
#include "mtls_identity.h"        // Cert CN/SAN -> device_id
#include "mtls_peer.h"            // Read the verified peer certificate
#include "rate_limiter.h"          // Login brute-force throttle
#include "dashboard_html.h"       // Phase 7: Embedded web dashboard
#include "blocklist_wire.h"
#include "feed_rules.h"
#include "incident_response.h"    // Phase 8: Incident response automation
#include "fleet_manager.h"        // Phase 9: Agent fleet management
#include "network_inspector.h"    // Phase 10: Network deep inspection
#include "process_monitor.h"      // Phase 11: Process report handling
#include "connection_inventory.h" // Phase 12: Connection report handling
#include "session_tracker.h"      // Phase 13: Session report handling
#include "software_inventory.h"   // Phase 14: Software report handling
#include "correlation_engine.h"   // Phase 15: Cross-device correlation
#include "log_batch.h"            // MSG_LOG_BATCH (0x0C)
#include "tls_metadata.h"         // HAN-189: passive TLS handshake metadata
#include "brute_force_tracker.h"    // Failed logins per source address
#include "auth_log_ingest.h"      // Parse forwarded auth logs into alerts / correlation
#include "rbac.h"                 // Phase 20/31: RBAC, JWT auth, PBKDF2, tenants
#include "hunt_query.h"           // Phase 23/33: Hunt DSL -> parameterised SQL
#include "ml_anomaly.h"           // Phase 24/34: isolation forest + beaconing
#include "sigma_ingest.h"         // v5.2 groundwork: Sigma YAML subset on ingest
#include "chimera_ingest.h"       // v5.2: Chimera deception events (off by default)
#include "syslog_ingestor.h"      // TLS syslog listener (TCP 6514, off by default)

// =============================================================================
// GLOBAL CONTROL
// =============================================================================
std::atomic<bool> g_running(true);

void handle_signal(int sig) {
    (void)sig;
    g_running = false;
}

// =============================================================================
// GLOBAL SERVICES
// =============================================================================
static std::unique_ptr<AsyncLogger>        logger;
static std::unique_ptr<PgStore>            pg_store;        // Phase 2
static std::unique_ptr<RegexEngine>        regex_engine;    // Phase 2
static std::unique_ptr<AlertEngine>        alert_engine;    // Phase 2
static std::unique_ptr<TrafficClassifier>  classifier;      // Phase 4
static std::unique_ptr<ThreatIntelEngine>  threat_intel;     // Phase 5
static std::unique_ptr<FimMonitor>         fim_monitor;      // Phase 6
static std::unique_ptr<RestServer>         rest_server;      // Phase 7
static std::unique_ptr<IncidentResponseEngine> ir_engine;  // Phase 8
static seahorse::PkeyPtr                   blocklist_key;  // Phase 37, null = off
static std::unique_ptr<seahorse::FeedRules> feed_rules;    // Phase 38, null = off
static std::unique_ptr<FleetManager>       fleet_mgr;       // Phase 9
static std::unique_ptr<NetworkInspector>   net_inspector;   // Phase 10
static std::unique_ptr<CorrelationEngine>  correlator;     // Phase 15
static seahorse::BruteForceTracker         brute_force_tracker;
static std::unique_ptr<SessionScanner>     auth_log_scanner; // MSG_LOG_BATCH parsers
static std::unique_ptr<tlsmeta_srv::Detector> tls_detector;   // HAN-189
static bool tls_meta_enabled = true;
static std::unique_ptr<RbacManager>        rbac;           // Phase 20/31
static std::unique_ptr<MlAnomalyDetector>  ml;             // Phase 24/34
static std::unique_ptr<seahorse::sigma::SigmaPipeline> sigma_pipeline;
static bool g_chimera_enabled = false;
static std::unique_ptr<seahorse::chimera::Pipeline> chimera_pipeline;
static std::unique_ptr<seahorse::syslog::SyslogIngestor> g_syslog;
static SSL_CTX* g_syslog_ctx = nullptr;
static std::chrono::steady_clock::time_point server_start_time;

// Phase 3 config
static bool g_hmac_enabled       = true;
static bool g_allow_protocol_v1  = kAllowProtocolV1Default;
static int  g_connection_timeout = 120;

// mTLS device binding. Default enforce: a missing config key fails closed.
static MtlsBindMode g_mtls_bind_mode = MtlsBindMode::Enforce;

// One mTLS connection. device_id in payloads is checked against `cert`.
// peer_ip is getpeername, kept beside whatever address the agent reports.
struct AgentSession {
    std::string peer_ip = "unknown";
    std::string subject_cn;           // first CN, controls replaced for logs
    CertIdentity cert;
    MtlsBindMode bind_mode = MtlsBindMode::Enforce;
    bool noted_identity_gap = false;  // ambiguous/invalid logged once per connection
    bool recorded_mismatch = false;   // one security_events row per connection
    // Filled after the handshake. device_id stays unknown until an
    // authenticated message on this connection is accepted.
    WireAuthLogContext wire_log;
};

static int64_t wall_clock_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

static std::string mtls_claim_message(const char* what, const AgentSession& session,
                                      int32_t claimed, const ClaimDecision& d) {
    std::ostringstream o;
    o << "[MTLS] " << what
      << " action=" << claim_action_str(d.action)
      << " reason=" << d.reason
      << " claimed_device_id=" << claimed
      << " cert_device_id="
      << (session.cert.status == CertIdentityStatus::Bound
              ? std::to_string(session.cert.device_id) : std::string("-"))
      << " cert_source=" << (session.cert.source.empty() ? "-" : session.cert.source)
      << " peer_ip=" << session.peer_ip
      << " bind=" << mtls_bind_mode_str(session.bind_mode);
    return o.str();
}

// true => ingest under the claimed device_id. Reject drops the payload and
// does not rewrite it onto the certificate id. Mismatches are logged (and
// written to security_events) on every payload. In warn mode an unbound
// certificate is logged at WARN on every claim (CN, peer, claimed id),
// with no once-only suppression. Ambiguous or invalid certs are logged once
// per connection.
static bool gate_claimed_device(AgentSession& session, int32_t claimed, const char* what) {
    const ClaimDecision d = evaluate_device_claim(session.bind_mode, session.cert, claimed);
    // Only an accepted authenticated message supplies device_id. A rejected
    // claim is not stored, and a missing id (0) is not one.
    if (d.action != ClaimAction::Reject && claimed != 0)
        session.wire_log.remember_device(claimed);
    if (d.action == ClaimAction::Accept) return true;

    if (d.reason == "unbound" && session.bind_mode == MtlsBindMode::Warn) {
        if (logger) logger->log(AsyncLogger::WARN,
            format_unbound_warn_line(session.subject_cn, session.peer_ip, claimed));
    } else {
        const bool gap = (d.reason == "ambiguous" || d.reason == "invalid");
        if (!gap || !session.noted_identity_gap) {
            if (logger) logger->log(AsyncLogger::WARN, mtls_claim_message(what, session, claimed, d));
            if (gap) session.noted_identity_gap = true;
        }
    }
    if (d.reason == "mismatch" && !session.recorded_mismatch && pg_store
        && session.cert.status == CertIdentityStatus::Bound) {
        session.recorded_mismatch = true;
        const std::string detail =
            "claimed_device_id=" + std::to_string(claimed)
            + " cert_device_id=" + std::to_string(session.cert.device_id)
            + " peer_ip=" + session.peer_ip
            + " cn=" + session.subject_cn
            + " action=" + claim_action_str(d.action);
        pg_store->insert_security_event(
            session.cert.device_id, wall_clock_ms(), session.peer_ip.c_str(),
            "mtls_device_mismatch",
            d.action == ClaimAction::Reject ? "high" : "medium",
            "identity", detail);
    }
    return d.action != ClaimAction::Reject;
}

// Phase 4 stats
static std::atomic<size_t> g_total_threats{0};

// Phase 31: cryptographically-random password for the --create-admin bootstrap.
static std::string generate_strong_password(size_t len = 24) {
    static const char* alpha =
        "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789-_@#";
    const size_t n = std::strlen(alpha);
    std::vector<unsigned char> buf(len);
    if (RAND_bytes(buf.data(), static_cast<int>(len)) != 1) return "";  // no weak fallback
    std::string out; out.reserve(len);
    for (size_t i = 0; i < len; i++) out += alpha[buf[i] % n];
    return out;
}

// Phase 31: create the parent directory of a store file so first-run writes land.
static void ensure_parent_dir(const std::string& file_path) {
    try {
        auto parent = std::filesystem::path(file_path).parent_path();
        if (!parent.empty()) std::filesystem::create_directories(parent);
    } catch (...) { /* best effort */ }
}

// Phase 31: RBAC gate for a route. With RBAC disabled the legacy bearer-token
// check in RestServer already applies, so this returns true (no double gate).
static bool rbac_require(const HttpRequest& req, Role need);  // defined after globals

// Phase 30: minimal JSON string-field extractor for REST bodies (no JSON dep).
// Handles the escapes the dashboard/CLI actually send. Returns "" if absent.
static std::string json_field(const std::string& body, const std::string& key) {
    std::string needle = "\"" + key + "\"";
    size_t k = body.find(needle);
    if (k == std::string::npos) return "";
    size_t colon = body.find(':', k + needle.size());
    if (colon == std::string::npos) return "";
    size_t i = colon + 1;
    while (i < body.size() && (body[i]==' '||body[i]=='\t'||body[i]=='\n'||body[i]=='\r')) i++;
    if (i >= body.size() || body[i] != '"') return "";
    i++;
    std::string out;
    while (i < body.size() && body[i] != '"') {
        if (body[i] == '\\' && i + 1 < body.size()) {
            char n = body[i+1];
            if      (n=='"')  out += '"';
            else if (n=='\\') out += '\\';
            else if (n=='/')  out += '/';
            else if (n=='n')  out += '\n';
            else if (n=='t')  out += '\t';
            else if (n=='r')  out += '\r';
            else              out += n;
            i += 2;
        } else { out += body[i++]; }
    }
    return out;
}

// PgStore log bridge
void PgStore::log_msg(const std::string& msg, bool is_error) {
    if (logger_) logger_->log(is_error ? AsyncLogger::ERROR_LOG : AsyncLogger::INFO, "[DB] " + msg);
    else std::cerr << "[DB] " << msg << "\n";
}

// Phase 31: definition of the RBAC route gate (rbac global declared above).
static bool rbac_require(const HttpRequest& req, Role need) {
    if (!rbac) return true;   // RBAC off: RestServer's legacy token gate applies
    auto claims = rbac->verify_jwt(req.bearer_token());
    return claims.valid && rbac->allow(claims.role, need);
}

// =============================================================================
// LEGACY CSV WRITER
// =============================================================================
class CsvWriter {
    std::mutex csv_mutex;
    std::ofstream csv_file;
public:
    CsvWriter(const std::string& filename) {
        csv_file.open(filename, std::ios::app);
        if (!csv_file.is_open() && logger)
            logger->log(AsyncLogger::ERROR_LOG, "Could not open CSV file: " + filename);
    }
    void write(int64_t ts, int dev_id, float cpu, int fails) {
        std::lock_guard<std::mutex> lock(csv_mutex);
        if (csv_file.is_open()) {
            csv_file << ts << "," << dev_id << "," << std::fixed << std::setprecision(1) << cpu << "," << fails << "\n";
            csv_file.flush();
        }
    }
};

static std::unique_ptr<CsvWriter> csv_writer;

// =============================================================================
// STATE MANAGEMENT
// =============================================================================
struct DeviceState {
    std::mutex device_mutex;
    RawTelemetry last_report = {};
    bool has_history = false;
    int failed_login_count = 0;
};

std::mutex registry_mutex;
std::map<int, std::shared_ptr<DeviceState>> device_registry;

// =============================================================================
// NETWORK HELPERS
// =============================================================================
bool recv_exact_ssl(SSL* ssl, char* buf, int len) {
    int total = 0;
    while (total < len) {
        int b = SSL_read(ssl, buf + total, len - total);
        if (b <= 0) return false;
        total += b;
    }
    return true;
}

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

// =============================================================================
// OPENSSL HELPERS -- Phase 3
// =============================================================================
void init_openssl() {
    SSL_load_error_strings();
    OpenSSL_add_ssl_algorithms();
}

SSL_CTX* create_server_context(const AppConfig& conf) {
    const SSL_METHOD* method = TLS_server_method();
    SSL_CTX* ctx = SSL_CTX_new(method);
    if (!ctx) { logger->log(AsyncLogger::ERROR_LOG, "Unable to create SSL context"); exit(EXIT_FAILURE); }

    // Pin TLS 1.2+ and disable legacy/insecure protocols and renegotiation.
    // SSLv2, SSLv3, TLS 1.0, TLS 1.1 all have known weaknesses.
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_options(ctx, SSL_OP_NO_SSLv2 | SSL_OP_NO_SSLv3
                          | SSL_OP_NO_TLSv1 | SSL_OP_NO_TLSv1_1
                          | SSL_OP_NO_COMPRESSION
                          | SSL_OP_CIPHER_SERVER_PREFERENCE
                          | SSL_OP_NO_RENEGOTIATION);
    // Modern cipher suites only (TLS 1.2). TLS 1.3 ciphers are always on.
    SSL_CTX_set_cipher_list(ctx,
        "ECDHE-ECDSA-AES256-GCM-SHA384:"
        "ECDHE-RSA-AES256-GCM-SHA384:"
        "ECDHE-ECDSA-CHACHA20-POLY1305:"
        "ECDHE-RSA-CHACHA20-POLY1305:"
        "ECDHE-ECDSA-AES128-GCM-SHA256:"
        "ECDHE-RSA-AES128-GCM-SHA256");

    std::string ca_path   = conf.get("ca_path", "ca.crt");
    std::string cert_path = conf.get("server_crt", "server.crt");
    std::string key_path  = conf.get("server_key", "server.key");

    if (SSL_CTX_use_certificate_file(ctx, cert_path.c_str(), SSL_FILETYPE_PEM) <= 0 ||
        SSL_CTX_use_PrivateKey_file(ctx, key_path.c_str(), SSL_FILETYPE_PEM) <= 0) {
        logger->log(AsyncLogger::ERROR_LOG, "Failed to load server certificate or key.");
        ERR_print_errors_fp(stderr);
        exit(EXIT_FAILURE);
    }
    if (SSL_CTX_load_verify_locations(ctx, ca_path.c_str(), NULL) <= 0) {
        logger->log(AsyncLogger::ERROR_LOG, "Failed to load CA certificate.");
        exit(EXIT_FAILURE);
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);

    // CRL checking is off when crl_path is empty. A configured path must load.
    std::string crl_path = conf.get("crl_path", "");
    if (!crl_path.empty()) {
        if (!load_crl(ctx, crl_path)) {
            std::cerr << "[CRL] Refusing to start: crl_path is set but the CRL could not be loaded: "
                      << crl_path << "\n";
            logger->log(AsyncLogger::ERROR_LOG,
                "CRL load failed: " + crl_path + ". crl_path is set; refusing to start.");
            exit(EXIT_FAILURE);
        }
        logger->log(AsyncLogger::INFO, "CRL loaded: " + crl_path);
    }

    // Phase 3: OCSP
    if (conf.get_bool("ocsp_stapling", false)) {
        enable_ocsp_stapling_server(ctx);
        logger->log(AsyncLogger::INFO, "OCSP stapling: server support enabled.");
    }

    return ctx;
}

// =============================================================================
// PROCESSING LOGIC -- Phase 2 + 3 + 4
// =============================================================================
// Pipeline: Decode -> CPU calc -> Regex -> DB persist -> Alert eval
//           -> Traffic classify -> DB persist threats -> Log threats
// =============================================================================
void process_report(RawTelemetry& current, AgentSession& session) {
    // --- Byte Order Conversion ---
    current.device_id       = ntohl(current.device_id);
    current.timestamp_ms    = ntohll_custom(current.timestamp_ms);
    current.cpu_idle_ticks  = ntohll_custom(current.cpu_idle_ticks);
    current.cpu_kernel_ticks= ntohll_custom(current.cpu_kernel_ticks);
    current.cpu_user_ticks  = ntohll_custom(current.cpu_user_ticks);
    current.ram_total_bytes = ntohll_custom(current.ram_total_bytes);
    current.ram_avail_bytes = ntohll_custom(current.ram_avail_bytes);
    current.disk_total_bytes= ntohll_custom(current.disk_total_bytes);
    current.disk_free_bytes = ntohll_custom(current.disk_free_bytes);
    current.net_bytes_in    = ntohll_custom(current.net_bytes_in);
    current.net_bytes_out   = ntohll_custom(current.net_bytes_out);

    // Certificate identity wins over the payload. A rejected claim is not
    // registered and is not rewritten onto the cert's device_id.
    if (!gate_claimed_device(session, current.device_id, "TELEMETRY")) return;

    // --- Device Registration ---
    std::shared_ptr<DeviceState> state;
    {
        std::lock_guard<std::mutex> lock(registry_mutex);
        // RawTelemetry is packed, so device_id is not aligned. std::map binds
        // a const reference to the key and UBSan rejects that address.
        int32_t device_id = 0;
        std::memcpy(&device_id, &current.device_id, sizeof(device_id));
        if (device_registry.find(device_id) == device_registry.end()) {
            device_registry[device_id] = std::make_shared<DeviceState>();
            logger->log(AsyncLogger::INFO, "New Device Registered: " + std::to_string(device_id));
        }
        state = device_registry[device_id];
    }

    {
        std::lock_guard<std::mutex> dev_lock(state->device_mutex);
        if (state->has_history && current.timestamp_ms <= state->last_report.timestamp_ms) return;

        // =================================================================
        // PHASE 2 [REGEX ENGINE]: Analyze raw log chunk
        // =================================================================
        std::string raw_log(current.raw_log_chunk,
            strnlen(current.raw_log_chunk, sizeof(current.raw_log_chunk)));

        std::vector<SecurityEvent> sec_events;
        int new_fails = 0;
        if (regex_engine) {
            sec_events = regex_engine->analyze(raw_log);
            new_fails  = regex_engine->count_by_category(sec_events, "auth_failure");
        }
        state->failed_login_count += new_fails;

        // Phase 2: DB persistence -- security events
        if (pg_store) {
            for (const auto& ev : sec_events) {
                pg_store->insert_security_event(
                    current.device_id, current.timestamp_ms,
                    current.machine_ip,
                    ev.rule_name, ev.severity,
                    ev.category, ev.matched_text);
            }
        }

        // Phase 2: Alert evaluation
        if (alert_engine && !sec_events.empty()) {
            alert_engine->ingest(current.device_id, current.machine_ip, sec_events);
        }

        // Sigma subset (off unless sigma_enabled=true). Keyword-style rules
        // match the raw log chunk; field-map rules need structured fields
        // that this telemetry path does not populate. Logsource is left
        // empty so rules that name product/category/service still match.
        // Bad rules were skipped at load; evaluate errors are swallowed.
        if (sigma_pipeline && sigma_pipeline->enabled()) {
            auto sigma_hits = seahorse::sigma::evaluate_ingested_line(
                sigma_pipeline.get(), raw_log, current.device_id,
                current.machine_ip, alert_engine.get());
            if (pg_store) {
                for (const auto& h : sigma_hits) {
                    pg_store->insert_security_event(
                        current.device_id, current.timestamp_ms,
                        current.machine_ip,
                        h.rule_id, h.level, "sigma", h.title);
                }
            }
        }

        // --- Baseline check ---
        if (!state->has_history) {
            state->last_report = current;
            state->has_history = true;
            logger->log(AsyncLogger::INFO, "Device " + std::to_string(current.device_id) + " baseline established."
                + " reported_ip=" + current.machine_ip + " peer_ip=" + session.peer_ip);
            if (pg_store) {
                pg_store->insert_telemetry(
                    current.device_id, current.timestamp_ms,
                    current.machine_name, current.machine_ip, current.os_user,
                    0.0, current.ram_total_bytes, current.ram_avail_bytes,
                    current.disk_total_bytes, current.disk_free_bytes,
                    current.net_bytes_in, current.net_bytes_out,
                    session.peer_ip.c_str());
            }
            if (fleet_mgr) {
                fleet_mgr->update_telemetry(current.device_id,
                    current.machine_name, current.machine_ip,
                    "", current.timestamp_ms, session.peer_ip);
            }
            // Phase 4: Feed first sample to classifier (for baseline warmup)
            if (classifier) {
                classifier->classify(
                    current.device_id, current.timestamp_ms, current.machine_ip,
                    current.net_bytes_in, current.net_bytes_out,
                    0.0, 0.0, raw_log, sec_events);
            }
            return;
        }

        // --- CPU Delta Calculation ---
        const RawTelemetry& last = state->last_report;
        uint64_t prev_total = last.cpu_user_ticks + last.cpu_kernel_ticks + last.cpu_idle_ticks;
        uint64_t curr_total = current.cpu_user_ticks + current.cpu_kernel_ticks + current.cpu_idle_ticks;
        uint64_t total_delta = curr_total - prev_total;
        uint64_t idle_delta  = current.cpu_idle_ticks - last.cpu_idle_ticks;
        float cpu_usage = (total_delta > 0) ? 100.0f * (1.0f - ((float)idle_delta / (float)total_delta)) : 0.0f;

        // =================================================================
        // PHASE 34 [ML ANOMALY]: score this sample before last_report is
        // overwritten. interval_ms is the agent report gap and is only an
        // isolation-forest feature. It is not a C2 beacon interval.
        // =================================================================
        if (ml) {
            AnomalyFeatures feat;
            feat.cpu_pct        = cpu_usage;
            feat.ram_pct        = (current.ram_total_bytes > 0)
                ? 100.0 * (1.0 - (double)current.ram_avail_bytes / (double)current.ram_total_bytes)
                : 0.0;
            feat.net_in_rate    = static_cast<double>(current.net_bytes_in);
            feat.net_out_rate   = static_cast<double>(current.net_bytes_out);
            feat.event_rate     = static_cast<double>(sec_events.size());
            feat.auth_fail_rate = static_cast<double>(new_fails);
            feat.interval_ms    = static_cast<double>(current.timestamp_ms - last.timestamp_ms);

            auto ml_findings = ml->observe(current.device_id, current.timestamp_ms,
                                           current.machine_ip, feat);
            for (const auto& f : ml_findings) {
                g_total_threats++;
                if (pg_store) {
                    pg_store->insert_threat_detection(
                        f.device_id, f.timestamp_ms, f.machine_ip.c_str(),
                        "ml_anomaly", f.detector, f.severity, f.score,
                        f.mitre_id, f.mitre_tactic, f.mitre_tactic,
                        f.description, f.evidence);
                    pg_store->insert_alert(
                        f.device_id, f.timestamp_ms, f.machine_ip.c_str(),
                        "ml_anomaly", f.detector, f.severity, f.mitre_id, f.description);
                }
                if (correlator) {
                    CorrEvent ce;
                    ce.device_id = f.device_id; ce.timestamp_ms = f.timestamp_ms;
                    ce.source = "ml"; ce.category = "ml_anomaly";
                    ce.severity = f.severity; ce.machine_ip = f.machine_ip;
                    ce.detail = f.description;
                    correlator->ingest(ce);
                }
                logger->log(f.severity == "critical" ? AsyncLogger::ERROR_LOG : AsyncLogger::WARN,
                    "[ML] " + f.detector + " score=" + std::to_string(f.score)
                    + " dev=" + std::to_string(f.device_id) + " | " + f.description);
            }
        }

        state->last_report = current;

        // Phase 2: DB persistence -- telemetry
        if (pg_store) {
            pg_store->insert_telemetry(
                current.device_id, current.timestamp_ms,
                current.machine_name, current.machine_ip, current.os_user,
                static_cast<double>(cpu_usage),
                current.ram_total_bytes, current.ram_avail_bytes,
                current.disk_total_bytes, current.disk_free_bytes,
                current.net_bytes_in, current.net_bytes_out,
                session.peer_ip.c_str());
        }

        // Legacy CSV
        if (csv_writer)
            csv_writer->write(current.timestamp_ms, current.device_id, cpu_usage, new_fails);

        // =================================================================
        // PHASE 4 [TRAFFIC CLASSIFIER]: Classify traffic and detect exploits
        // =================================================================
        if (classifier) {
            double ram_pct = (current.ram_total_bytes > 0)
                ? 100.0 * (1.0 - (double)current.ram_avail_bytes / (double)current.ram_total_bytes)
                : 0.0;

            std::vector<ThreatDetection> threats = classifier->classify(
                current.device_id,
                current.timestamp_ms,
                current.machine_ip,
                current.net_bytes_in,
                current.net_bytes_out,
                static_cast<double>(cpu_usage),
                ram_pct,
                raw_log,
                sec_events);

            // Persist + log each threat. C2 repeats inside the cooldown window
            // are omitted here, so they are not inserted, correlated, or sent
            // to incident response. The classifier keeps the repeat count.
            for (const auto& t : threats) {
                g_total_threats++;

                // DB persistence
                if (pg_store) {
                    pg_store->insert_threat_detection(
                        t.device_id, t.timestamp_ms, t.machine_ip.c_str(),
                        t.category, t.sub_type, t.severity, t.confidence,
                        t.mitre_id, t.mitre_name, t.mitre_tactic,
                        t.description, t.evidence);
                    // Phase 30: mirror into the labeled alert-history substrate.
                    pg_store->insert_alert(
                        t.device_id, t.timestamp_ms, t.machine_ip.c_str(),
                        "traffic_classifier", t.category, t.severity,
                        t.mitre_id, t.description);
                }

                // Log to server log
                std::stringstream ss;
                ss << "\033[1;33m[THREAT]\033[0m "
                   << "device=" << t.device_id
                   << " ip=" << t.machine_ip
                   << " | " << t.category << "/" << t.sub_type
                   << " | " << t.severity
                   << " conf=" << std::fixed << std::setprecision(2) << t.confidence
                   << " | MITRE " << t.mitre_id << " (" << t.mitre_tactic << ")"
                   << " | " << t.description;

                // Route severity to appropriate log level
                if (t.severity == "critical") {
                    logger->log(AsyncLogger::ERROR_LOG, ss.str());
                } else if (t.severity == "high") {
                    logger->log(AsyncLogger::WARN, ss.str());
                } else {
                    logger->log(AsyncLogger::INFO, ss.str());
                }

                // Phase 8: Route to incident response
                if (ir_engine) {
                    Incident inc;
                    inc.device_id = t.device_id; inc.timestamp_ms = t.timestamp_ms;
                    inc.machine_ip = t.machine_ip; inc.source = "traffic_classifier";
                    inc.category = t.category; inc.severity = t.severity;
                    inc.mitre_id = t.mitre_id; inc.description = t.description;
                    ir_engine->report_incident(inc);
                }
                // Phase 9: Increment fleet counters
                if (fleet_mgr) fleet_mgr->increment_threats(t.device_id);
                // Phase 15: Feed to correlation engine
                if (correlator) {
                    CorrEvent ce;
                    ce.device_id = t.device_id; ce.timestamp_ms = t.timestamp_ms;
                    ce.source = "traffic"; ce.category = t.category;
                    ce.severity = t.severity; ce.machine_ip = t.machine_ip;
                    ce.detail = t.description;
                    correlator->ingest(ce);
                }
            }
        }

        // =================================================================
        // PHASE 5 [THREAT INTEL]: Match telemetry against IoC feeds
        // =================================================================
        if (threat_intel) {
            std::vector<IoCMatch> ioc_matches = threat_intel->match(
                current.machine_ip,
                current.machine_name,
                current.os_user,
                raw_log);

            for (const auto& m : ioc_matches) {
                threat_intel->total_matches++;

                // DB persistence
                if (pg_store) {
                    pg_store->insert_ioc_match(
                        current.device_id, current.timestamp_ms,
                        current.machine_ip,
                        ioc_type_str(m.ioc.type),
                        m.ioc.value,
                        m.ioc.severity,
                        m.ioc.feed_source,
                        m.matched_in,
                        m.ioc.mitre_id,
                        m.ioc.description,
                        m.ioc.tags);
                    // Phase 30: mirror into the labeled alert-history substrate.
                    pg_store->insert_alert(
                        current.device_id, current.timestamp_ms, current.machine_ip,
                        "threat_intel", "ioc_match", m.ioc.severity,
                        m.ioc.mitre_id, m.ioc.description);
                }

                // Log to server log
                std::stringstream iss;
                iss << "\033[1;31m[IoC HIT]\033[0m "
                    << "device=" << current.device_id
                    << " ip=" << current.machine_ip
                    << " | " << ioc_type_str(m.ioc.type) << "=" << m.ioc.value
                    << " | " << m.ioc.severity
                    << " | feed=" << m.ioc.feed_source
                    << " | found_in=" << m.matched_in;
                if (!m.ioc.mitre_id.empty())
                    iss << " | MITRE " << m.ioc.mitre_id;
                if (!m.ioc.description.empty())
                    iss << " | " << m.ioc.description;

                if (m.ioc.severity == "critical") {
                    logger->log(AsyncLogger::ERROR_LOG, iss.str());
                } else if (m.ioc.severity == "high") {
                    logger->log(AsyncLogger::WARN, iss.str());
                } else {
                    logger->log(AsyncLogger::INFO, iss.str());
                }

                // Phase 8: Route IoC to incident response
                if (ir_engine) {
                    Incident inc;
                    inc.device_id = current.device_id; inc.timestamp_ms = current.timestamp_ms;
                    inc.machine_ip = current.machine_ip; inc.source = "threat_intel";
                    inc.category = "ioc_match"; inc.severity = m.ioc.severity;
                    inc.mitre_id = m.ioc.mitre_id; inc.description = m.ioc.description;
                    inc.ioc_value = m.ioc.value;
                    ir_engine->report_incident(inc);
                }
                if (fleet_mgr) fleet_mgr->increment_ioc_hits(current.device_id);
            }
        }

        // =================================================================
        // PHASE 9 [FLEET MANAGER]: Update device inventory
        // =================================================================
        if (fleet_mgr) {
            fleet_mgr->update_telemetry(current.device_id,
                current.machine_name, current.machine_ip,
                "", current.timestamp_ms, session.peer_ip);
        }

        // =================================================================
        // PHASE 10 [NETWORK INSPECTOR]: Deep inspection of log content
        // =================================================================
        if (net_inspector && !raw_log.empty()) {
            auto net_findings = net_inspector->inspect(raw_log, current.device_id, current.machine_ip);
            // Also check connection patterns
            auto conn_findings = net_inspector->check_connections(current.device_id, current.machine_ip);
            net_findings.insert(net_findings.end(), conn_findings.begin(), conn_findings.end());

            for (const auto& nf : net_findings) {
                // DB persistence as threat detection
                if (pg_store) {
                    pg_store->insert_threat_detection(
                        nf.device_id, nf.timestamp_ms, nf.machine_ip.c_str(),
                        nf.category, nf.indicator, nf.severity, nf.confidence,
                        nf.mitre_id, "", "", nf.description, nf.raw_evidence);
                }
                g_total_threats++;

                if (fleet_mgr) fleet_mgr->increment_threats(nf.device_id);

                // Log
                logger->log(nf.severity == "high" || nf.severity == "critical"
                    ? AsyncLogger::WARN : AsyncLogger::INFO,
                    "[NET] " + nf.category + " | dev=" + std::to_string(nf.device_id)
                    + " | " + nf.severity + " | " + nf.description);

                // Route to incident response
                if (ir_engine) {
                    Incident inc;
                    inc.device_id = nf.device_id;
                    inc.timestamp_ms = nf.timestamp_ms;
                    inc.machine_ip = nf.machine_ip;
                    inc.source = "network_inspector";
                    inc.category = nf.category;
                    inc.severity = nf.severity;
                    inc.mitre_id = nf.mitre_id;
                    inc.description = nf.description;
                    inc.ioc_value = nf.indicator;
                    ir_engine->report_incident(inc);
                }
            }

            // Update connection tracker
            net_inspector->update_connections(current.device_id,
                0, 0, 0, current.timestamp_ms);
        }

        // =================================================================
        // PHASE 8 [INCIDENT RESPONSE]: Create incidents from detections
        // =================================================================
        // (Traffic classifier threats)
        if (ir_engine && classifier) {
            // Threats already processed above -- create incidents for high+ severity
            // This is handled inline in the threat loop via a helper
        }

        // Route alert engine events to incident response
        if (ir_engine && alert_engine) {
            for (const auto& ev : sec_events) {
                if (ev.severity == "high" || ev.severity == "critical") {
                    Incident inc;
                    inc.device_id = current.device_id;
                    inc.timestamp_ms = current.timestamp_ms;
                    inc.machine_ip = current.machine_ip;
                    inc.source = "alert_engine";
                    inc.category = ev.rule_name;
                    inc.severity = ev.severity;
                    inc.description = ev.matched_text;
                    ir_engine->report_incident(inc);
                }
            }
        }

        // --- Standard log line ---
        std::stringstream ss;
        ss << "Dev: " << current.device_id << " | CPU: " << std::fixed << std::setprecision(1) << cpu_usage
           << "% | Events: " << sec_events.size()
           << " | Fails: " << new_fails
           << " | reported_ip=" << current.machine_ip
           << " | peer_ip=" << session.peer_ip;
        logger->log(AsyncLogger::INFO, ss.str());
    }
}

// =============================================================================
// PHASE 6: PROCESS FIM REPORT
// =============================================================================
void process_fim_report(const char* payload_data, uint32_t payload_len,
                         AgentSession& session)
{
    if (!fim_monitor) return;

    std::string data(payload_data, payload_len);
    FimReport report;
    if (!FimReport::deserialize(data, report)) {
        logger->log(AsyncLogger::WARN, "FIM: Failed to deserialize report from peer " + session.peer_ip);
        return;
    }
    if (!gate_claimed_device(session, report.device_id, "FIM")) return;

    logger->log(AsyncLogger::INFO, "FIM: Report from device " + std::to_string(report.device_id)
        + " -- " + std::to_string(report.entries.size()) + " files"
        + " peer_ip=" + session.peer_ip);

    std::vector<FimAlert> alerts = fim_monitor->process(report, session.peer_ip);

    for (const auto& a : alerts) {
        // DB persistence
        if (pg_store) {
            pg_store->insert_fim_event(
                a.device_id, a.timestamp_ms, a.machine_ip.c_str(),
                fim_change_str(a.change_type), a.path,
                a.old_hash, a.new_hash,
                a.old_size, a.new_size,
                a.severity, a.mitre_id, a.description);
        }

        // Log output
        std::stringstream ss;
        ss << "\033[1;35m[FIM]\033[0m "
           << "device=" << a.device_id
           << " | " << fim_change_str(a.change_type)
           << " | " << a.severity
           << " | " << a.path;
        if (!a.mitre_id.empty()) ss << " | MITRE " << a.mitre_id;
        if (a.change_type == FimChangeType::FIM_MODIFIED)
            ss << " | hash=" << a.old_hash.substr(0, 12) << "->" << a.new_hash.substr(0, 12);

        if (a.severity == "critical") {
            logger->log(AsyncLogger::ERROR_LOG, ss.str());
        } else if (a.severity == "high") {
            logger->log(AsyncLogger::WARN, ss.str());
        } else {
            logger->log(AsyncLogger::INFO, ss.str());
        }

        // Phase 8: Route FIM to incident response
        if (ir_engine) {
            Incident inc;
            inc.device_id = a.device_id; inc.timestamp_ms = a.timestamp_ms;
            inc.machine_ip = a.machine_ip; inc.source = "fim";
            inc.category = "fim_" + fim_change_str(a.change_type);
            inc.severity = a.severity; inc.mitre_id = a.mitre_id;
            inc.description = a.description; inc.file_path = a.path;
            ir_engine->report_incident(inc);
        }
        // Phase 9: Increment fleet counters
        if (fleet_mgr) fleet_mgr->increment_fim_changes(a.device_id);
    }

    // Phase 9: Update FIM scan timestamp
    if (fleet_mgr) fleet_mgr->update_fim(report.device_id);
}

// =============================================================================
// PHASE 11: PROCESS PROCESS REPORT
// =============================================================================
void process_process_report(const char* data, uint32_t len, AgentSession& session) {
    std::string payload(data, len);
    ProcessReport report = deserialize_process_report(payload);
    if (!gate_claimed_device(session, report.device_id, "PROC")) return;
    if (report.device_id == 0) return;

    logger->log(AsyncLogger::INFO,
        "[PROC] device=" + std::to_string(report.device_id) + " processes=" + std::to_string(report.processes.size())
        + " changes=" + std::to_string(report.changes.size())
        + " peer_ip=" + session.peer_ip);

    // Feed suspicious processes to correlation engine
    for (const auto& c : report.changes) {
        if (c.type == ProcessChangeType::PROC_SUSPICIOUS) {
            logger->log(AsyncLogger::WARN,
                "[PROC] SUSPICIOUS: device=" + std::to_string(report.device_id)
                + " pid=" + std::to_string(c.process.pid)
                + " name=" + c.process.name + " | " + c.reason);

            if (correlator) {
                CorrEvent ce;
                ce.device_id = report.device_id; ce.timestamp_ms = report.timestamp_ms;
                ce.source = "process"; ce.category = "suspicious";
                ce.severity = "high"; ce.machine_ip = session.peer_ip;
                ce.indicator = c.process.name; ce.detail = c.reason;
                correlator->ingest(ce);
            }

            if (ir_engine) {
                Incident inc;
                inc.device_id = report.device_id; inc.timestamp_ms = report.timestamp_ms;
                inc.machine_ip = session.peer_ip; inc.source = "process_monitor";
                inc.category = "suspicious_process"; inc.severity = "high";
                inc.description = c.reason + ": " + c.process.name;
                ir_engine->report_incident(inc);
            }
        }
    }
    if (fleet_mgr) fleet_mgr->update_telemetry(report.device_id, "", session.peer_ip, "", report.timestamp_ms, session.peer_ip);
}

// =============================================================================
// PHASE 12: PROCESS CONNECTION REPORT
// =============================================================================
void process_connection_report(const char* data, uint32_t len, AgentSession& session) {
    std::string payload(data, len);
    ConnectionReport report = deserialize_connection_report(payload);
    if (!gate_claimed_device(session, report.device_id, "CONN")) return;
    if (report.device_id == 0) return;

    logger->log(AsyncLogger::INFO,
        "[CONN] device=" + std::to_string(report.device_id) + " connections=" + std::to_string(report.connections.size())
        + " changes=" + std::to_string(report.changes.size())
        + " peer_ip=" + session.peer_ip);

    for (const auto& ch : report.changes) {
        if (ch.type == ConnChangeType::CONN_SUSPICIOUS) {
            logger->log(AsyncLogger::WARN,
                "[CONN] SUSPICIOUS: device=" + std::to_string(report.device_id)
                + " remote=" + ch.conn.remote_addr + ":" + std::to_string(ch.conn.remote_port)
                + " | " + ch.reason);

            if (correlator) {
                CorrEvent ce;
                ce.device_id = report.device_id; ce.timestamp_ms = report.timestamp_ms;
                ce.source = "connection"; ce.category = "suspicious_connection";
                ce.severity = "medium"; ce.machine_ip = session.peer_ip;
                ce.indicator = ch.conn.remote_addr; ce.detail = ch.reason;
                correlator->ingest(ce);
            }
        }
    }
}

// =============================================================================
// PHASE 13: PROCESS SESSION REPORT
// =============================================================================
void process_session_report(const char* data, uint32_t len, AgentSession& session) {
    std::string payload(data, len);
    SessionReport report = deserialize_session_report(payload);
    if (!gate_claimed_device(session, report.device_id, "SESS")) return;
    if (report.device_id == 0) return;

    logger->log(AsyncLogger::INFO,
        "[SESS] device=" + std::to_string(report.device_id) + " sessions=" + std::to_string(report.active_sessions.size())
        + " auth_events=" + std::to_string(report.auth_events.size())
        + " failed=" + std::to_string(report.failed_logins)
        + " peer_ip=" + session.peer_ip);

    for (const auto& a : report.auth_events) {
        if (a.type == AuthEventType::AUTH_LOGIN_FAILED) {
            if (correlator) {
                CorrEvent ce;
                ce.device_id = report.device_id; ce.timestamp_ms = a.timestamp_ms;
                ce.source = "session"; ce.category = "login_failed";
                ce.severity = "medium"; ce.machine_ip = session.peer_ip;
                ce.target_user = a.username; ce.indicator = a.source_ip;
                ce.detail = a.detail;
                correlator->ingest(ce);
            }
        } else if (a.type == AuthEventType::AUTH_PRIVILEGE_ESCALATION) {
            logger->log(AsyncLogger::WARN,
                "[SESS] PRIV_ESC: device=" + std::to_string(report.device_id)
                + " user=" + a.username + " | " + a.detail);
            if (correlator) {
                CorrEvent ce;
                ce.device_id = report.device_id; ce.timestamp_ms = a.timestamp_ms;
                ce.source = "session"; ce.category = "priv_escalation";
                ce.severity = "high"; ce.machine_ip = session.peer_ip;
                ce.target_user = a.username; ce.detail = a.detail;
                correlator->ingest(ce);
            }
        }
    }
    if (fleet_mgr) fleet_mgr->increment_alerts(report.device_id, report.failed_logins);
}

// =============================================================================
// PHASE 14: PROCESS SOFTWARE REPORT
// =============================================================================
void process_log_batch(const char* data, uint32_t len, AgentSession& session) {
    LogBatch batch = deserialize_log_batch(std::string(data, len));
    if (!gate_claimed_device(session, batch.device_id, "LOG_BATCH")) return;
    if (batch.device_id == 0) {
        logger->log(AsyncLogger::WARN, "LOG_BATCH: parse failed or missing device_id from peer " + session.peer_ip);
        return;
    }
    // HAN-189: TLS metadata records are handled here and kept away from the
    // auth parsers.
    size_t tls_records = 0, tls_stored = 0, tls_alerts = 0;
    if (tls_meta_enabled) {
        LogBatch rest;
        rest.device_id = batch.device_id;
        rest.timestamp_ms = batch.timestamp_ms;
        const int64_t now_ms = wall_clock_ms();
        for (auto& rec : batch.records) {
            if (rec.source != "tls-metadata") { rest.records.push_back(std::move(rec)); continue; }
            ++tls_records;
            auto e = tlsmeta_srv::parse_tls_line(rec.text);
            if (!e.ok) continue;
            int64_t ts = e.ts_ms > 0 ? e.ts_ms : (rec.timestamp_ms ? rec.timestamp_ms : now_ms);
            if (pg_store) {
                pg_store->insert_security_event(batch.device_id, ts, session.peer_ip.c_str(),
                    "tls_metadata", "info", "tls_metadata", tlsmeta_srv::summarize(e));
                ++tls_stored;
            }
            if (!tls_detector) continue;
            for (const auto& d : tls_detector->evaluate(batch.device_id, e, now_ms)) {
                ++tls_alerts;
                if (pg_store) {
                    pg_store->insert_security_event(batch.device_id, ts, session.peer_ip.c_str(),
                        d.rule, d.severity, d.category, d.description);
                    pg_store->insert_threat_detection(batch.device_id, ts, session.peer_ip.c_str(),
                        "tls_metadata", d.sub_type, d.severity, d.confidence,
                        d.mitre_id, d.mitre_name, d.mitre_tactic, d.description,
                        tlsmeta_srv::summarize(e));
                }
                logger->log(AsyncLogger::WARN, "[TLS] " + d.rule + " device=" + std::to_string(batch.device_id));
            }
        }
        if (tls_records) {
            logger->log(AsyncLogger::INFO, "[TLS] device=" + std::to_string(batch.device_id)
                + " records=" + std::to_string(tls_records) + " stored=" + std::to_string(tls_stored)
                + " detections=" + std::to_string(tls_alerts));
        }
        batch.records = std::move(rest.records);
        if (batch.records.empty()) return;
    }
    if (!auth_log_scanner) {
        SessionScannerConfig cfg;
        cfg.enabled = true;
        cfg.track_auth_events = true;
        auth_log_scanner = std::make_unique<SessionScanner>(cfg);
    }
    AuthIngestHooks hooks;
    hooks.alerts = alert_engine.get();
    hooks.correlator = correlator.get();
    auto events = ingest_log_batch(*auth_log_scanner, batch, session.peer_ip, hooks);

    if (ir_engine) {
        const int64_t now_ms = wall_clock_ms();
        for (const auto& ip : brute_force_tracker.ingest(batch, now_ms)) {
            Incident inc;
            inc.device_id = batch.device_id; inc.timestamp_ms = now_ms;
            inc.machine_ip = session.peer_ip; inc.source = "auth_log";
            inc.category = "bruteforce"; inc.severity = "high"; inc.mitre_id = "T1110";
            inc.description = "Repeated failed logins from " + ip;
            inc.ioc_value = ip;
            ir_engine->report_incident(inc);
        }
    }

    int fails = 0;
    for (const auto& e : events)
        if (e.type == AuthEventType::AUTH_LOGIN_FAILED) ++fails;

    logger->log(AsyncLogger::INFO,
        "[AUTHLOG] device=" + std::to_string(batch.device_id)
        + " records=" + std::to_string(batch.records.size())
        + " auth_events=" + std::to_string(events.size())
        + " failed=" + std::to_string(fails)
        + " peer_ip=" + session.peer_ip);

    if (fleet_mgr) fleet_mgr->increment_alerts(batch.device_id, fails);
}

// Chimera 0x0D. Off unless chimera_ingest_enabled. Logs identifiers and
// counters only. Unsigned / unknown_key / retired_key / failed signatures
// stay in the pipeline result and are not passed to correlation.
// TODO(v5.2 item 3): cert-to-device binding, tenant on CorrEvent, repeat
// rules, and response playbooks. This path does not call the alert engine
// or the incident-response engine.
static std::string chimera_log_id(const std::string& s) {
    if (s.empty() || s.size() > 128) return "-";
    for (unsigned char c : s) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == ':';
        if (!ok) return "-";
    }
    return seahorse::json_escape(s);
}

void process_deception_batch(const char* data, uint32_t len, AgentSession& session) {
    try {
        seahorse::chimera::IngestResult result;
        if (!seahorse::chimera::apply_deception_batch(
                g_chimera_enabled,
                chimera_pipeline ? chimera_pipeline.get() : nullptr,
                correlator ? correlator.get() : nullptr,
                data, len, wall_clock_ms(), result)) {
            return;
        }
        if (!logger) return;
        if (!result.envelope_ok) {
            logger->log(AsyncLogger::WARN,
                "[CHIMERA] envelope reason=" + chimera_log_id(result.envelope_error) +
                " peer_ip=" + seahorse::json_escape(session.peer_ip));
            return;
        }
        if (result.device_id != 0)
            session.wire_log.remember_device(result.device_id);
        logger->log(AsyncLogger::INFO,
            "[CHIMERA] device_id=" + std::to_string(result.device_id) +
            " batch_seq=" + std::to_string(result.batch_seq) +
            " records=" + std::to_string(result.records) +
            " accepted=" + std::to_string(result.accepted) +
            " quarantined=" + std::to_string(result.quarantined) +
            " rejected=" + std::to_string(result.rejected) +
            " duplicates=" + std::to_string(result.duplicates) +
            " health=" + std::to_string(result.health_updates) +
            " health_suppressed=" + std::to_string(result.health_suppressed) +
            " gap=" + std::to_string(result.batch_seq_gap ? 1 : 0) +
            " reset=" + std::to_string(result.batch_seq_reset ? 1 : 0) +
            " peer_ip=" + seahorse::json_escape(session.peer_ip));
        for (const auto& rec : result.records_out) {
            if (rec.disposition == "accepted") continue;
            logger->log(AsyncLogger::WARN,
                "[CHIMERA] record device_id=" + std::to_string(result.device_id) +
                " disposition=" + chimera_log_id(rec.disposition) +
                " reason=" + chimera_log_id(rec.reason) +
                " event_id=" + chimera_log_id(rec.event_id) +
                " sensor_id=" + chimera_log_id(rec.sensor_id) +
                " tenant=" + chimera_log_id(rec.tenant));
        }
        // TODO(v5.2 item 3): correlation rules and response actions.
        for (const auto& note : result.notices) {
            logger->log(AsyncLogger::INFO,
                "[CHIMERA] notice=" + chimera_log_id(note.name) +
                " severity=" + chimera_log_id(note.severity) +
                " tenant=" + chimera_log_id(note.tenant) +
                " sensor_id=" + chimera_log_id(note.sensor_id) +
                " hassh=" + chimera_log_id(note.hassh));
        }
        // TODO(v5.2 item 3): HIGH-A/HIGH-B, tenant on CorrEvent, response playbooks.
        // for_correlation is handed to the correlator inside apply_deception_batch.
    } catch (...) {
        if (logger) logger->log(AsyncLogger::WARN, "[CHIMERA] ingest failed");
    }
}

void process_software_report(const char* data, uint32_t len, AgentSession& session) {
    std::string payload(data, len);
    SoftwareReport report = deserialize_software_report(payload);
    if (!gate_claimed_device(session, report.device_id, "SW")) return;
    if (report.device_id == 0) return;

    logger->log(AsyncLogger::INFO,
        "[SW] device=" + std::to_string(report.device_id) + " software=" + std::to_string(report.software.size())
        + " changes=" + std::to_string(report.changes.size())
        + " peer_ip=" + session.peer_ip);

    for (const auto& c : report.changes) {
        std::string type_str = "installed";
        if (c.type == SoftwareChangeType::SW_REMOVED) type_str = "removed";
        else if (c.type == SoftwareChangeType::SW_UPDATED) type_str = "updated";

        logger->log(AsyncLogger::INFO,
            "[SW] " + type_str + ": " + c.software.name + " " + c.software.version
            + (c.old_version.empty() ? "" : " (was " + c.old_version + ")")
            + " on device " + std::to_string(report.device_id));
    }
}

// =============================================================================
// PHASE 3: SEND HEARTBEAT PONG
// =============================================================================
bool send_heartbeat_pong(SSL* ssl, const HeartbeatPayload& ping, const uint8_t* hmac_key) {
    HeartbeatPayload pong = ping;
    PacketHeaderV2 hdr = build_v2_header(MSG_HEARTBEAT_PONG, sizeof(pong),
        reinterpret_cast<const uint8_t*>(&pong), hmac_key);
    if (!send_exact_ssl(ssl, &hdr, sizeof(hdr))) return false;
    if (!send_exact_ssl(ssl, &pong, sizeof(pong))) return false;
    return true;
}

// Phase 38: one line per feed, plus the entries that were held back.
static void log_feed_rules() {
    const auto sets = feed_rules->sets();
    for (const auto& s : *sets) {
        if (!s.error.empty()) {
            logger->log(AsyncLogger::ERROR_LOG, "Feed rules: " + s.name + " gives no rules: " + s.error);
            continue;
        }
        logger->log(AsyncLogger::INFO, "Feed rules: " + s.name + " | " + std::to_string(s.rules.size())
            + " rules, " + std::to_string(s.held.size()) + " held back, "
            + std::to_string(s.skipped) + " below the severity limit");
        if (feed_rules->stale(s))
            logger->log(AsyncLogger::WARN, "Feed rules: " + s.name + " is out of date and gives no rules");
        for (size_t i = 0; i < s.held.size() && i < 10; ++i)
            logger->log(AsyncLogger::WARN, "Feed rules: " + s.name + " held back "
                + s.held[i].value + ": " + s.held[i].reason);
    }
}

// Phase 37: answer an agent's request with the live blocks, signed. False only
// when the connection is gone.
static bool send_blocklist(SSL* ssl, int32_t device_id, const std::string& nonce,
                           const uint8_t* hmac_key) {
    std::vector<seahorse::BlocklistItem> items;
    bool complete = true;
    if (ir_engine) {
        const int64_t now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        for (const auto& b : ir_engine->get_blocklist())
            complete = seahorse::add_blocklist_item(items, b.ip, b.expires_at_ms, now_ms) && complete;

        // Phase 38: after the incident blocks, so those win if the list is full.
        // Dry run and the kill switch hold feed rules back like any other block.
        const auto g = ir_engine->guardrail_status();
        if (feed_rules && !g.dry_run && !g.kill_switch) {
            auto rules = feed_rules->active();
            for (const auto& i : items) rules.erase(i.ip);
            for (const auto& r : rules)
                complete = seahorse::add_blocklist_item(items, r.first,
                    now_ms + seahorse::kFeedRuleLeaseMs, now_ms) && complete;
        }
    }
    if (!complete)
        logger->log(AsyncLogger::ERROR_LOG, "Blocklist: more than "
            + std::to_string(seahorse::kBlocklistMaxEntries) + " blocks, agents get a partial list");

    const std::string body = seahorse::sign_blocklist(blocklist_key.get(),
        seahorse::blocklist_text(device_id, nonce, items));
    if (body.empty()) {
        logger->log(AsyncLogger::ERROR_LOG, "Blocklist: signing failed, nothing sent");
        return true;
    }
    PacketHeaderV2 hdr = build_v2_header(MSG_BLOCKLIST, static_cast<uint32_t>(body.size()),
        reinterpret_cast<const uint8_t*>(body.data()), hmac_key);
    return send_exact_ssl(ssl, &hdr, sizeof(hdr))
        && send_exact_ssl(ssl, body.data(), body.size());
}

// =============================================================================
// CLIENT HANDLER -- v2 HMAC required; v1 only when allow_protocol_v1 is set
// =============================================================================
static int64_t steady_clock_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
}

// One process-wide limit, keyed on the peer address. The message is appended
// as data. Key bytes, the MAC, and the payload are not written.
static void log_wire_auth_failure(AsyncLogger::Level level, const char* message,
                                  const WireAuthLogContext& ctx) {
    if (!logger || !message) return;
    static WireAuthFailureLogLimit limit;
    const WireAuthLogDecision decision = limit.observe(ctx.peer_address, steady_clock_ms());
    if (!decision.emit) return;
    logger->log(level, wire_auth_failure_line(message, ctx, decision));
}

void handle_client_ssl(SSL* ssl, SOCKET sock) {
    // TCP is already accepted, so the peer is known even when the handshake
    // does not finish. The address is getpeername, never a payload field.
    const SocketPeer peer = socket_peer(sock);
    const std::string peer_endpoint =
        format_peer_endpoint(peer.ok, peer.ipv6, peer.address, peer.port);
    const std::string peer_address =
        (peer.ok && !peer.address.empty()) ? peer.address : std::string("unknown");

    if (SSL_accept(ssl) <= 0) {
        log_wire_auth_failure(AsyncLogger::WARN,
            "TLS handshake failed (Mutual Auth required).",
            wire_auth_log_pre_handshake(peer_endpoint, peer_address));
        SSL_free(ssl);
        closesocket(sock);
        return;
    }

    logger->log(AsyncLogger::INFO, "TLS session established. Cipher: " + std::string(SSL_get_cipher(ssl)));

    // Identity comes from the certificate OpenSSL already verified, not from
    // the payload. peer_ip is the socket address, kept beside machine_ip.
    AgentSession session;
    session.bind_mode = g_mtls_bind_mode;
    session.peer_ip = peer_address;
    {
        CertNames peer_names = cert_names_from_ssl(ssl);
        session.cert = derive_device_identity(peer_names);
        const std::string raw_cn = peer_names.common_names.empty()
            ? std::string()
            : peer_names.common_names.front();
        std::string cn = raw_cn.empty() ? std::string("-") : raw_cn;
        for (char& c : cn) {
            if (c == '\0' || static_cast<unsigned char>(c) < 32) c = '?';
        }
        session.subject_cn = cn;
        session.wire_log = wire_auth_log_post_handshake(
            peer_endpoint, peer_address,
            peer_cert_sha256_fingerprint(ssl), raw_cn);
        const std::string peer_line =
            std::string("mTLS peer status=") + cert_identity_status_str(session.cert.status)
            + " device_id=" + (session.cert.status == CertIdentityStatus::Bound
                    ? std::to_string(session.cert.device_id) : std::string("-"))
            + " via=" + (session.cert.source.empty() ? "-" : session.cert.source)
            + " cn=" + cn
            + " peer_ip=" + session.peer_ip
            + " bind=" + mtls_bind_mode_str(session.bind_mode);
        // Not-bound certs are WARN immediately when binding is relaxed, so
        // the gap is visible before any payload arrives.
        const bool loud = mtls_peer_gap_is_loud(session.bind_mode, session.cert.status);
        logger->log(loud ? AsyncLogger::WARN : AsyncLogger::INFO, peer_line);
        if (loud && pg_store) {
            const char* rule = "mtls_device_unbound";
            if (session.cert.status == CertIdentityStatus::Ambiguous) rule = "mtls_device_ambiguous";
            else if (session.cert.status == CertIdentityStatus::Invalid) rule = "mtls_device_invalid";
            pg_store->insert_security_event(
                0, wall_clock_ms(), session.peer_ip.c_str(),
                rule, "high", "identity", peer_line);
        }
    }

    // Connection timeout (set before the derive check so a fail-closed
    // goto does not jump over this initialisation).
#ifdef _WIN32
    DWORD read_timeout = g_connection_timeout * 1000;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (char*)&read_timeout, sizeof(read_timeout));
#else
    struct timeval tv;
    tv.tv_sec = g_connection_timeout; tv.tv_usec = 0;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char*)&tv, sizeof(tv));
#endif

    // enforce + no usable device id: do not read payloads at all. warn/off
    // stay up and flag (or ignore) per message. Legacy CN=seahorse-client
    // lands here until the cert is reissued or mtls_device_bind is relaxed.
    // HMAC failure is independent: a missing session key still drops the
    // connection and is not turned into a CRC session.
    uint8_t hmac_key[HMAC_KEY_LEN] = {0};
    bool session_open = true;
    if (session.bind_mode == MtlsBindMode::Enforce
        && session.cert.status != CertIdentityStatus::Bound) {
        logger->log(AsyncLogger::WARN,
            "mTLS device bind enforce: closing session from peer " + session.peer_ip
            + " (cert " + cert_identity_status_str(session.cert.status)
            + "). Reissue the client cert as CN=device-<id> or DNS SAN "
              "device-<id>.agent.seahorse, or set mtls_device_bind=warn to migrate.");
        session_open = false;
    }

    bool derive_ok = false;
    if (g_hmac_enabled) {
        if (derive_hmac_key(ssl, hmac_key)) {
            derive_ok = true;
            logger->log(AsyncLogger::DEBUG, "HMAC session key derived.");
        }
    }
    const SessionAuth wire_auth = session_auth_after_derive(g_hmac_enabled, derive_ok);
    if (wire_auth == SessionAuth::DropConnection) {
        log_wire_auth_failure(AsyncLogger::ERROR_LOG,
            "HMAC key derivation failed. Dropping connection.",
            session.wire_log);
        session_open = false;
    }

    // --- Message loop: auto-detect v1 vs v2 ---
    while (g_running && session_open) {
        uint8_t prefix[6];
        if (!recv_exact_ssl(ssl, (char*)prefix, 6)) break;

        uint32_t magic; uint16_t version;
        std::memcpy(&magic, prefix, 4);
        std::memcpy(&version, prefix + 4, 2);
        magic = ntohl(magic); version = ntohs(version);

        if (magic != PROTOCOL_MAGIC) {
            logger->log(AsyncLogger::WARN, "Invalid magic. Dropping client.");
            break;
        }

        if (version == 2) {
            uint8_t rest[38];
            if (!recv_exact_ssl(ssl, (char*)rest, 38)) break;
            PacketHeaderV2 hdr{};
            // Copy wire bytes into aligned locals, then assign. PacketHeaderV2
            // is packed and non-trivial (default member initializers), so
            // memcpy onto the struct warns and would be a misaligned load.
            // Layout: magic(4) version(2) type(1) len(4) hmac(32) reserved(1).
            uint32_t magic_raw = 0;
            uint16_t version_raw = 0;
            uint32_t payload_len_raw = 0;
            std::memcpy(&magic_raw, prefix, 4);
            std::memcpy(&version_raw, prefix + 4, 2);
            std::memcpy(&payload_len_raw, rest + 1, 4);
            hdr.magic = magic_raw;
            hdr.version = version_raw;
            hdr.msg_type = rest[0];
            hdr.payload_len = payload_len_raw;
            std::memcpy(hdr.hmac, rest + 5, sizeof(hdr.hmac));
            hdr.reserved = rest[37];

            uint8_t msg_type = hdr.msg_type;
            uint32_t plen    = ntohl(hdr.payload_len);
            if (plen > 1048576) { logger->log(AsyncLogger::WARN, "V2 payload too large."); break; }

            const PacketAuth decision = authenticate_packet(
                wire_auth, g_allow_protocol_v1, version, plen);
            if (decision == PacketAuth::DropConnection) {
                log_wire_auth_failure(AsyncLogger::WARN,
                    "Protocol v2 requires a valid HMAC and no session key is available. Dropping connection.",
                    session.wire_log);
                break;
            }

            std::vector<char> payload(plen);
            if (plen > 0 && !recv_exact_ssl(ssl, payload.data(), plen)) break;

            // plen == 0 is still authenticated: MAC the 11-byte header prefix,
            // matching build_v2_header. A zero length is not a bypass.
            bool hmac_ok = false;
            if (decision == PacketAuth::VerifyHmacHeader) {
                uint8_t mac_input[V2_ZERO_PAYLOAD_HMAC_LEN];
                v2_zero_payload_hmac_input(
                    reinterpret_cast<const uint8_t*>(&hdr), sizeof(hdr), mac_input);
                hmac_ok = verify_hmac(hmac_key, HMAC_KEY_LEN,
                    mac_input, V2_ZERO_PAYLOAD_HMAC_LEN, hdr.hmac);
            } else if (decision == PacketAuth::VerifyHmacPayload) {
                hmac_ok = verify_hmac(hmac_key, HMAC_KEY_LEN,
                    reinterpret_cast<const uint8_t*>(payload.data()), plen, hdr.hmac);
            } else {
                logger->log(AsyncLogger::WARN, "Protocol v2 packet has no HMAC decision. Dropping connection.");
                break;
            }
            if (!v2_hmac_satisfied(decision, hmac_ok)) {
                // device_id is whatever an earlier accepted message stored.
                // This payload failed the MAC and is not parsed.
                log_wire_auth_failure(AsyncLogger::WARN,
                    "HMAC verification FAILED. Dropping packet.",
                    session.wire_log);
                continue;
            }

            switch (msg_type) {
                case MSG_TELEMETRY: {
                    if (plen != sizeof(RawTelemetry)) break;
                    RawTelemetry* r = reinterpret_cast<RawTelemetry*>(payload.data());
                    process_report(*r, session);
                    break;
                }
                case MSG_HEARTBEAT_PING: {
                    if (plen >= sizeof(HeartbeatPayload)) {
                        HeartbeatPayload* ping = reinterpret_cast<HeartbeatPayload*>(payload.data());
                        int32_t claimed = static_cast<int32_t>(ntohl(static_cast<uint32_t>(ping->device_id)));
                        if (!gate_claimed_device(session, claimed, "PING")) {
                            // Not acknowledged. The agent times out and reconnects.
                            break;
                        }
                        logger->log(AsyncLogger::DEBUG, "PING from device " + std::to_string(claimed)
                            + " peer_ip=" + session.peer_ip);
                        if (!send_heartbeat_pong(ssl, *ping, hmac_key)) goto session_end;
                    }
                    break;
                }
                case MSG_BLOCKLIST_REQ: {
                    int32_t claimed = 0;
                    std::string nonce;
                    if (!seahorse::parse_blocklist_request(
                            std::string(payload.begin(), payload.end()), claimed, nonce)) {
                        logger->log(AsyncLogger::WARN, "Malformed blocklist request from " + session.peer_ip);
                        break;
                    }
                    if (!gate_claimed_device(session, claimed, "BLOCKLIST")) break;
                    if (!blocklist_key) {
                        static std::atomic<bool> told{false};
                        if (!told.exchange(true))
                            logger->log(AsyncLogger::WARN, "An agent asked for the blocklist, but "
                                "blocklist_signing_key is not set. Not answering.");
                        break;
                    }
                    if (!send_blocklist(ssl, claimed, nonce, hmac_key)) goto session_end;
                    break;
                }
                case MSG_FIM_REPORT: {
                    // Phase 6: File Integrity Monitoring report
                    if (plen > 0) {
                        process_fim_report(payload.data(), plen, session);
                    }
                    break;
                }
                case MSG_PROCESS_REPORT: {
                    if (plen > 0) process_process_report(payload.data(), plen, session);
                    break;
                }
                case MSG_CONN_REPORT: {
                    if (plen > 0) process_connection_report(payload.data(), plen, session);
                    break;
                }
                case MSG_SESSION_REPORT: {
                    if (plen > 0) process_session_report(payload.data(), plen, session);
                    break;
                }
                case MSG_SOFTWARE_REPORT: {
                    if (plen > 0) process_software_report(payload.data(), plen, session);
                    break;
                }
                case MSG_LOG_BATCH: {
                    if (plen > 0) process_log_batch(payload.data(), plen, session);
                    break;
                }
                case MSG_DECEPTION: {
                    if (!g_chimera_enabled || !chimera_pipeline) {
                        logger->log(AsyncLogger::WARN,
                            "Unknown v2 msg_type: " + std::to_string(msg_type));
                        break;
                    }
                    if (plen > 0) process_deception_batch(payload.data(), plen, session);
                    break;
                }
                default:
                    logger->log(AsyncLogger::WARN, "Unknown v2 msg_type: " + std::to_string(msg_type));
                    break;
            }

        } else if (version == 1) {
            const PacketAuth decision = authenticate_packet(
                wire_auth, g_allow_protocol_v1, version, 0);
            if (decision != PacketAuth::AcceptV1) {
                // The v1 body is not read, so it cannot supply a device_id.
                log_wire_auth_failure(AsyncLogger::WARN,
                    "Protocol v1 (CRC-only) rejected. Set allow_protocol_v1 = true to accept legacy clients. Dropping connection.",
                    session.wire_log);
                break;
            }
            uint8_t rest[8];
            if (!recv_exact_ssl(ssl, (char*)rest, 8)) break;
            // Same as the v2 header: aligned locals, then assign.
            // Layout: magic(4) version(2) payload_len(4) checksum(4).
            PacketHeader h{};
            uint32_t magic_raw = 0;
            uint16_t version_raw = 0;
            uint32_t payload_len_raw = 0;
            uint32_t checksum_raw = 0;
            std::memcpy(&magic_raw, prefix, 4);
            std::memcpy(&version_raw, prefix + 4, 2);
            std::memcpy(&payload_len_raw, rest, 4);
            std::memcpy(&checksum_raw, rest + 4, 4);
            h.magic = magic_raw;
            h.version = version_raw;
            h.payload_len = payload_len_raw;
            h.checksum = checksum_raw;

            uint32_t payload_len = ntohl(h.payload_len);
            if (payload_len != sizeof(RawTelemetry)) break;

            std::vector<char> rx_buffer(payload_len);
            if (!recv_exact_ssl(ssl, rx_buffer.data(), payload_len)) break;

            uint32_t received_crc = ntohl(h.checksum);
            uint32_t computed_crc = calculate_crc32(reinterpret_cast<const uint8_t*>(rx_buffer.data()), payload_len);
            if (computed_crc != received_crc) { logger->log(AsyncLogger::WARN, "V1 CRC mismatch."); continue; }

            RawTelemetry* r = reinterpret_cast<RawTelemetry*>(rx_buffer.data());
            process_report(*r, session);
        } else {
            logger->log(AsyncLogger::WARN, "Unsupported protocol version: " + std::to_string(version));
            break;
        }
    }

session_end:
    OPENSSL_cleanse(hmac_key, HMAC_KEY_LEN);
    SSL_shutdown(ssl);
    SSL_free(ssl);
    closesocket(sock);
}

// =============================================================================
// MAIN -- Phase 4 Upgraded
// =============================================================================
int main(int argc, char* argv[]) {
    // A client RST mid-write must not terminate the process. SIGPIPE is
    // ignored for the whole process (covers SSL_write). POSIX send() also
    // passes MSG_NOSIGNAL; that call is a no-op on Windows.
    ignore_sigpipe();
    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);

    CliArgs cli = parse_server_cli(argc, argv);
    if (cli.show_help) { print_server_usage(argv[0]); return 0; }
    if (cli.show_version) { std::cout << "SecureSeaHorse Server v" SEAHORSE_VERSION "\n"; return 0; }

#ifdef _WIN32
    WSADATA w;
    if (WSAStartup(MAKEWORD(2, 2), &w) != 0) return 1;
#endif

    // -------------------------------------------------------------------------
    // 1. Load Configuration
    // -------------------------------------------------------------------------
    AppConfig conf = load_config(cli.config_path);
    cli.apply_overrides(conf);
    int port = conf.get_int("port", 65432);

    // Phase 3 config
    g_hmac_enabled       = conf.get_bool("hmac_enabled", true);
    g_allow_protocol_v1  = conf.get_bool("allow_protocol_v1", kAllowProtocolV1Default);
    g_connection_timeout = conf.get_int("connection_timeout_s", 120);

    // -------------------------------------------------------------------------
    // ASYNC LOGGER
    // -------------------------------------------------------------------------
    {
        std::string log_path = conf.get("log_file", "server.log");
        size_t max_log_size  = conf.get_size("log_max_bytes", 10 * 1024 * 1024);
        int max_log_files    = conf.get_int("log_max_files", 5);
        logger = std::make_unique<AsyncLogger>(log_path, max_log_size, max_log_files, true);
    }

    logger->log(AsyncLogger::INFO, "=== SecureSeaHorse Server v" SEAHORSE_VERSION " starting ===");
    logger->log(AsyncLogger::INFO, "Config loaded from: " + cli.config_path);
    logger->log(AsyncLogger::INFO,
        std::string("Wire auth: hmac_enabled=") + (g_hmac_enabled ? "true" : "false")
        + " allow_protocol_v1=" + (g_allow_protocol_v1 ? "true" : "false"));
    if (g_allow_protocol_v1) {
        logger->log(AsyncLogger::WARN,
            "allow_protocol_v1 is true: CRC-only v1 packets are accepted (downgrade).");
    }

    {
        // Missing key defaults to enforce (secure for a new install). An
        // upgraded fleet whose certs are still CN=seahorse-client must set
        // mtls_device_bind=warn (or off) or every agent session is closed.
        const std::string raw = conf.get("mtls_device_bind", kMtlsDeviceBindDefault);
        bool recognized = false;
        g_mtls_bind_mode = parse_mtls_bind_mode(raw, &recognized);
        if (!recognized) {
            logger->log(AsyncLogger::WARN,
                "mtls_device_bind=\"" + raw + "\" is not enforce, warn, or off; using enforce");
        }
        if (g_mtls_bind_mode == MtlsBindMode::Enforce) {
            logger->log(AsyncLogger::INFO,
                std::string("mTLS device bind: ") + mtls_bind_mode_str(g_mtls_bind_mode));
            logger->log(AsyncLogger::INFO,
                "Client certificates must carry device-<id> "
                "(CN=device-<id> or DNS SAN device-<id>.agent.seahorse). "
                "Set mtls_device_bind=warn until an existing fleet is reissued.");
        } else {
            logger->log(AsyncLogger::WARN, mtls_relaxed_bind_warning(g_mtls_bind_mode));
        }
    }

    // -------------------------------------------------------------------------
    // PHASE 20/31 [RBAC]: config, admin bootstrap, weak-secret refusal
    // -------------------------------------------------------------------------
    {
        RbacManager::Config rc;
        rc.enabled          = conf.get_bool("rbac_enabled", false);
        // Accept the shipped key name (rbac_jwt_secret) and the older rbac_secret.
        rc.secret           = conf.get("rbac_jwt_secret", conf.get("rbac_secret", ""));
        rc.users_file       = conf.get("rbac_users_db", "rbac/users.db");
        rc.tenants_file     = conf.get("rbac_tenants_db", "rbac/tenants.db");
        rc.audit_log        = conf.get("rbac_audit_log", "rbac/audit.log");
        rc.token_lifetime_s = conf.get_int("rbac_token_ttl_s", 28800);

        // --- Admin bootstrap: create the first admin and exit (review 4.5). ---
        if (!cli.create_admin_email.empty()) {
            ensure_parent_dir(rc.users_file);
            ensure_parent_dir(rc.tenants_file);
            ensure_parent_dir(rc.audit_log);
            rbac = std::make_unique<RbacManager>(rc);
            std::string tenant = conf.get("rbac_default_tenant", "default");
            rbac->create_tenant(tenant, "Default Tenant");   // no-op if it exists
            std::string pw = cli.admin_password;
            bool generated = false;
            if (pw.empty()) { pw = generate_strong_password(); generated = true; }
            if (pw.empty()) { std::cerr << "[ERROR] RNG unavailable; pass --admin-password.\n"; return 1; }
            bool ok = rbac->create_user(cli.create_admin_email, pw, tenant, Role::ADMIN);
            if (ok) {
                logger->log(AsyncLogger::INFO,
                    "Admin created: " + cli.create_admin_email + " (tenant=" + tenant + ")");
                std::cout << "\n[OK] Admin user created: " << cli.create_admin_email
                          << "  tenant=" << tenant << "\n";
                if (generated)
                    std::cout << "     Generated password (shown once -- store it now): " << pw << "\n";
                std::cout << "     Users DB: " << rc.users_file << "\n"
                          << "     Set rbac_enabled=true and a 32+ byte rbac_jwt_secret to use it.\n\n";
                return 0;
            }
            std::cerr << "[ERROR] Could not create admin (user already exists, "
                         "or the users/tenants store is not writable).\n";
            return 1;
        }

        // --- Normal runtime: stand up RBAC only when enabled AND secret strong. ---
        if (rc.enabled) {
            if (rc.secret.empty() || rc.secret.find("changeme") != std::string::npos
                                  || rc.secret.size() < 32) {
                logger->log(AsyncLogger::ERROR_LOG,
                    "RBAC: rbac_jwt_secret is unset, default, or too short (<32 bytes) -- "
                    "refusing to start. Set a long random value in server.conf.");
                return 1;
            }
            rbac = std::make_unique<RbacManager>(rc);
            logger->log(AsyncLogger::INFO,
                "RBAC: ENABLED | users=" + std::to_string(rbac->user_count())
                + " tenants=" + std::to_string(rbac->tenant_count())
                + " token_ttl=" + std::to_string(rc.token_lifetime_s) + "s");
            if (rbac->user_count() == 0)
                logger->log(AsyncLogger::WARN,
                    "RBAC: no users exist. Bootstrap one: SeaHorseServer --create-admin <email>");
        } else {
            logger->log(AsyncLogger::INFO, "RBAC: disabled (legacy bearer token).");
        }
    }

    // Legacy CSV
    std::string csv_path = conf.get("csv_output", "s_log.csv");
    if (!csv_path.empty() && csv_path != "none") {
        csv_writer = std::make_unique<CsvWriter>(csv_path);
    }

    // -------------------------------------------------------------------------
    // PHASE 2 [POSTGRESQL]
    // -------------------------------------------------------------------------
    {
        DbConfig db_cfg;
        db_cfg.enabled  = conf.get_bool("db_enabled", true);
        db_cfg.host     = conf.get("db_host", "127.0.0.1");
        db_cfg.port     = conf.get("db_port", "5432");
        db_cfg.dbname   = conf.get("db_name", "seahorse");
        db_cfg.user     = conf.get("db_user", "seahorse");
        db_cfg.password = conf.get("db_pass", "");
        pg_store = std::make_unique<PgStore>(db_cfg, logger.get());
        if (db_cfg.enabled)
            logger->log(AsyncLogger::INFO, pg_store->is_connected()
                ? "PostgreSQL: connected to " + db_cfg.host + ":" + db_cfg.port + "/" + db_cfg.dbname
                : "PostgreSQL: connection failed -- CSV fallback only.");
        else
            logger->log(AsyncLogger::INFO, "PostgreSQL: disabled.");
    }

    // -------------------------------------------------------------------------
    // PHASE 2 [REGEX ENGINE]
    // -------------------------------------------------------------------------
    {
        std::string rules_path = conf.get("rules_file", "rules.conf");
        regex_engine = std::make_unique<RegexEngine>(rules_path);
        logger->log(AsyncLogger::INFO, "Regex engine: "
            + std::to_string(regex_engine->builtin_count()) + " built-in, "
            + std::to_string(regex_engine->user_rules_loaded()) + " user rules");
    }

    // -------------------------------------------------------------------------
    // PHASE 2 [ALERT ENGINE]
    // -------------------------------------------------------------------------
    {
        AlertConfig alert_cfg;
        alert_cfg.enabled        = conf.get_bool("alert_enabled", true);
        alert_cfg.alert_log_path = conf.get("alert_log", "alerts.log");
        alert_cfg.load_defaults();
        for (auto& thresh : alert_cfg.thresholds) {
            std::string key = "alert_threshold_" + thresh.category;
            if (conf.data.count(key)) {
                std::istringstream iss(conf.get(key, ""));
                std::string tok; std::vector<int> vals;
                while (std::getline(iss, tok, ',')) { try { vals.push_back(std::stoi(tok)); } catch (...) {} }
                if (vals.size() >= 1) thresh.count = vals[0];
                if (vals.size() >= 2) thresh.window_sec = vals[1];
                if (vals.size() >= 3) thresh.cooldown_sec = vals[2];
            }
        }
        alert_engine = std::make_unique<AlertEngine>(alert_cfg);
        if (alert_cfg.enabled)
            logger->log(AsyncLogger::INFO, "Alert engine: " + alert_cfg.alert_log_path);
    }

    // -------------------------------------------------------------------------
    // SIGMA SUBSET (v5.2 groundwork): off by default.
    // -------------------------------------------------------------------------
    {
        seahorse::sigma::SigmaPipeline::Config sc;
        sc.enabled   = conf.get_bool("sigma_enabled", false);
        sc.rules_dir = conf.get("sigma_rules_dir", "sigma");
        sigma_pipeline = std::make_unique<seahorse::sigma::SigmaPipeline>();
        auto slog = [](const std::string& m) {
            if (!logger) return;
            const bool warn = m.find("skipped") != std::string::npos
                           || m.find("failed") != std::string::npos
                           || m.find("empty") != std::string::npos;
            logger->log(warn ? AsyncLogger::WARN : AsyncLogger::INFO, m);
        };
        sigma_pipeline->load(sc, slog);
    }

    // -------------------------------------------------------------------------
    // CHIMERA DECEPTION INGEST (v5.2): off by default.
    // TODO(v5.2 item 3): cert binding, tenant on CorrEvent, repeat rules.
    // -------------------------------------------------------------------------
    {
        g_chimera_enabled = conf.get_bool("chimera_ingest_enabled", false);
        const std::string enrol_path = conf.get("chimera_enrolment_file", "");
        const int missed_default = conf.get_int("chimera_heartbeat_missed_periods", 2);
        const std::string retired = conf.get("chimera_retired_sensors", "");
        if (g_chimera_enabled) {
            chimera_pipeline = std::make_unique<seahorse::chimera::Pipeline>();
            chimera_pipeline->set_missed_periods("", missed_default);
            for (const auto& kv : conf.data) {
                const std::string pfx = "chimera_heartbeat_missed_periods_";
                if (kv.first.rfind(pfx, 0) == 0 && kv.first.size() > pfx.size()) {
                    chimera_pipeline->set_missed_periods(
                        kv.first.substr(pfx.size()), conf.get_int(kv.first, missed_default));
                }
            }
            std::string tok;
            auto retire_tok = [&](std::string item) {
                while (!item.empty() && (item.front() == ' ' || item.front() == '\t')) item.erase(item.begin());
                while (!item.empty() && (item.back() == ' ' || item.back() == '\t')) item.pop_back();
                const auto slash = item.find('/');
                if (slash == std::string::npos || slash == 0 || slash + 1 >= item.size()) return;
                chimera_pipeline->retire_sensor(item.substr(0, slash), item.substr(slash + 1));
            };
            for (char c : retired) {
                if (c == ',') { retire_tok(tok); tok.clear(); }
                else tok.push_back(c);
            }
            retire_tok(tok);
            if (!enrol_path.empty()) {
                std::string err;
                const int loaded = chimera_pipeline->load_enrolment_file(enrol_path, err);
                logger->log(err.empty() ? AsyncLogger::INFO : AsyncLogger::WARN,
                    "[CHIMERA] enrolment loaded=" + std::to_string(loaded) +
                    (err.empty() ? "" : " reason=" + err));
            }
            logger->log(AsyncLogger::INFO, "Chimera deception ingest: enabled");
        } else {
            logger->log(AsyncLogger::INFO, "Chimera deception ingest: disabled");
        }
    }

    // -------------------------------------------------------------------------
    // PHASE 4 [TRAFFIC CLASSIFIER]: Initialize exploit detection engine
    // -------------------------------------------------------------------------
    {
        ClassifierConfig cls_cfg;
        cls_cfg.enabled = conf.get_bool("classifier_enabled", true);

        // Configurable threshold overrides from server.conf
        cls_cfg.ddos_inbound_z         = std::stod(conf.get("cls_ddos_inbound_z", "3.0"));
        cls_cfg.ddos_inbound_abs_bytes = std::stod(conf.get("cls_ddos_inbound_abs_bytes", "100000000"));
        cls_cfg.portscan_conn_refused_min = conf.get_int("cls_portscan_refused_min", 10);
        cls_cfg.brute_standard_min     = conf.get_int("cls_brute_min_failures", 5);
        cls_cfg.exfil_outbound_z       = std::stod(conf.get("cls_exfil_outbound_z", "3.0"));
        cls_cfg.exfil_outbound_abs_bytes = std::stod(conf.get("cls_exfil_outbound_abs_bytes", "50000000"));
        // cls_c2_jitter_max is intentionally not read. It thresholded the
        // agent's own report timer; a higher value flagged more healthy hosts.
        cls_cfg.c2_alert_cooldown_min = conf.get_int_clamped(
            "cls_c2_alert_cooldown_min", 30, 15, 60);

        BaselineTracker::Config bl_cfg;
        bl_cfg.alpha  = std::stod(conf.get("cls_baseline_alpha", "0.05"));
        bl_cfg.warmup = conf.get_int("cls_baseline_warmup", 20);
        bl_cfg.z_high   = std::stod(conf.get("cls_z_high", "3.0"));
        bl_cfg.z_medium = std::stod(conf.get("cls_z_medium", "2.5"));
        bl_cfg.z_low    = std::stod(conf.get("cls_z_low", "2.0"));

        classifier = std::make_unique<TrafficClassifier>(cls_cfg, bl_cfg);

        if (cls_cfg.enabled) {
            logger->log(AsyncLogger::INFO,
                "Traffic classifier: ENABLED | 6 attack categories | MITRE ATT&CK tagging"
                " | C2 log signatures, cooldown "
                + std::to_string(cls_cfg.c2_alert_cooldown_min) + " min"
                + " | baseline alpha=" + conf.get("cls_baseline_alpha", "0.05")
                + " warmup=" + std::to_string(bl_cfg.warmup) + " samples");
        } else {
            logger->log(AsyncLogger::INFO, "Traffic classifier: disabled.");
        }
    }

    // -------------------------------------------------------------------------
    // HAN-189: passive TLS metadata (SNI, JA3/JA4, certificates). No decryption.
    // -------------------------------------------------------------------------
    tls_meta_enabled = conf.get_bool("tls_meta_enabled", true);
    if (tls_meta_enabled) {
        tlsmeta_srv::DetectorConfig tc;
        tc.bad_list_file = conf.get("tls_bad_fingerprint_file", "feeds/sslbl_ja3.csv");
        tc.bad_cert      = conf.get_bool("tls_detect_bad_cert", true);
        tc.no_sni        = conf.get_bool("tls_detect_no_sni", true);
        tc.rare_sni      = conf.get_bool("tls_detect_rare_sni", true);
        tc.rare_warmup   = conf.get_int_clamped("tls_rare_sni_warmup", 200, 0, 1000000);
        tc.beacon        = conf.get_bool("tls_detect_beacon", true);
        tc.beacon_min_intervals = conf.get_int_clamped("tls_beacon_min_intervals", 6, 3, 50);
        tls_detector = std::make_unique<tlsmeta_srv::Detector>(tc);
        logger->log(AsyncLogger::INFO, "TLS metadata: ENABLED | known-bad fingerprints="
            + std::to_string(tls_detector->bad_list_size()) + " | no decryption");
    }

    // -------------------------------------------------------------------------
    // PHASE 5 [THREAT INTEL]: Initialize IoC feed engine
    // -------------------------------------------------------------------------
    {
        ThreatIntelEngine::Config ti_cfg;
        ti_cfg.enabled            = conf.get_bool("threat_intel_enabled", true);
        ti_cfg.feeds_dir          = conf.get("feeds_dir", "feeds");
        ti_cfg.reload_interval_s  = conf.get_int("feeds_reload_interval_s", 300);

        threat_intel = std::make_unique<ThreatIntelEngine>(ti_cfg);

        if (ti_cfg.enabled) {
            logger->log(AsyncLogger::INFO,
                "Threat Intel: ENABLED | " + std::to_string(threat_intel->feed_count()) + " feeds loaded"
                " | " + std::to_string(threat_intel->total_iocs()) + " IoCs"
                " (" + std::to_string(threat_intel->ip_count()) + " IPs, "
                + std::to_string(threat_intel->domain_count()) + " domains, "
                + std::to_string(threat_intel->hash_count()) + " hashes)"
                " | reload every " + std::to_string(ti_cfg.reload_interval_s) + "s"
                " | dir=" + ti_cfg.feeds_dir);
        } else {
            logger->log(AsyncLogger::INFO, "Threat Intel: disabled.");
        }
    }

    // -------------------------------------------------------------------------
    // PHASE 6 [FIM MONITOR]: Initialize file integrity monitor
    // -------------------------------------------------------------------------
    {
        FimMonitorConfig fim_cfg;
        fim_cfg.enabled = conf.get_bool("fim_enabled", true);
        fim_cfg.default_severity = conf.get("fim_default_severity", "medium");

        // Load user-defined critical paths from config
        std::string crit_paths = conf.get("fim_critical_paths", "");
        if (!crit_paths.empty()) {
            std::istringstream iss(crit_paths);
            std::string path;
            while (std::getline(iss, path, ',')) {
                path.erase(0, path.find_first_not_of(" \t"));
                path.erase(path.find_last_not_of(" \t") + 1);
                if (!path.empty()) fim_cfg.critical_paths.push_back(path);
            }
        }

        std::string high_paths = conf.get("fim_high_paths", "");
        if (!high_paths.empty()) {
            std::istringstream iss(high_paths);
            std::string path;
            while (std::getline(iss, path, ',')) {
                path.erase(0, path.find_first_not_of(" \t"));
                path.erase(path.find_last_not_of(" \t") + 1);
                if (!path.empty()) fim_cfg.high_paths.push_back(path);
            }
        }

        // These two keys were regular expressions before they became literal
        // path fragments; say so once per entry that still looks like one.
        auto warn_regex_syntax = [](const char* key, const std::vector<std::string>& entries) {
            for (const auto& e : entries) {
                if (fim_fragment_has_regex_syntax(e)) {
                    logger->log(AsyncLogger::WARN,
                        std::string("FIM Monitor: ") + key + " entry '" + e +
                        "' looks like a regular expression. Entries are matched as"
                        " literal path fragments (case-insensitive, '\\' and '/' alike);"
                        " if it was written as a pattern, rewrite it as a plain fragment.");
                }
            }
        };
        warn_regex_syntax("fim_critical_paths", fim_cfg.critical_paths);
        warn_regex_syntax("fim_high_paths", fim_cfg.high_paths);

        fim_monitor = std::make_unique<FimMonitor>(fim_cfg);

        if (fim_cfg.enabled) {
            logger->log(AsyncLogger::INFO,
                "FIM Monitor: ENABLED | severity_default=" + fim_cfg.default_severity);
        } else {
            logger->log(AsyncLogger::INFO, "FIM Monitor: disabled.");
        }
    }

    // -------------------------------------------------------------------------
    // PHASE 8 [INCIDENT RESPONSE]: Initialize automation engine
    // -------------------------------------------------------------------------
    {
        bool ir_enabled = conf.get_bool("ir_enabled", true);
        if (ir_enabled) {
            ir_engine = std::make_unique<IncidentResponseEngine>(
                [](int level, const std::string& msg) {
                    if (logger) logger->log(static_cast<AsyncLogger::Level>(level), msg);
                });
            ir_engine->set_webhook_url(conf.get("ir_webhook_url", ""));
            ir_engine->set_script_dir(conf.get("ir_script_dir", "scripts"));

            // Phase 36: nothing is blocked or quarantined unless ir_dry_run is
            // turned off AND the allowlist parses and is not empty.
            seahorse::IrGuardrailConfig guard;
            guard.dry_run           = conf.get_bool("ir_dry_run", true);
            guard.allowlist         = conf.get("ir_allowlist", "");
            guard.protected_devices = conf.get("ir_protected_devices", "");
            guard.max_actions       = conf.get_int_clamped("ir_max_actions", 20, 0, 1000);
            guard.window_s          = conf.get_int_clamped("ir_window_s", 600, 10, 86400);
            guard.max_block_s       = conf.get_int_clamped("ir_max_block_s", 86400, 60, 604800);
            guard.kill_switch_file  = conf.get("ir_kill_switch_file", "data/ir_kill_switch");
            ir_engine->set_guardrails(guard);

            ir_engine->start();
            const auto gs = ir_engine->guardrail_status();
            logger->log(AsyncLogger::INFO,
                "Incident Response: ENABLED | " + std::to_string(ir_engine->playbook_count()) + " playbooks loaded"
                + " | " + (gs.dry_run ? "DRY RUN (nothing is blocked)" : "LIVE")
                + " | cap=" + std::to_string(guard.max_actions) + "/" + std::to_string(guard.window_s) + "s"
                + " | allowlist=" + std::to_string(gs.allowlist)
                + (gs.kill_switch ? " | KILL SWITCH ENGAGED" : ""));
            for (const auto& p : gs.problems)
                logger->log(AsyncLogger::ERROR_LOG, "Incident Response: forced to dry run: " + p);
        } else {
            logger->log(AsyncLogger::INFO, "Incident Response: disabled.");
        }

        // Phase 38: feeds listed here become block rules for agents.
        seahorse::FeedRuleConfig fr;
        fr.dir          = conf.get("feeds_dir", "feeds");
        fr.sources      = conf.get("feed_block_sources", "");
        fr.min_severity = conf.get("feed_block_min_severity", "high");
        fr.max_entries  = static_cast<size_t>(conf.get_int_clamped("feed_block_max_entries", 5000, 1, 9000));
        fr.max_age_h    = conf.get_int_clamped("feed_block_max_age_h", 72, 1, 8760);
        fr.allowlist    = conf.get("ir_allowlist", "");
        if (!fr.sources.empty()) {
            if (ir_engine && threat_intel) {
                feed_rules = std::make_unique<seahorse::FeedRules>(fr);
                log_feed_rules();
                if (ir_engine->guardrail_status().dry_run)
                    logger->log(AsyncLogger::INFO, "Feed rules: DRY RUN, not handed to agents");
            } else {
                logger->log(AsyncLogger::ERROR_LOG,
                    "Feed rules: OFF, they need ir_enabled and threat_intel_enabled");
            }
        }

        // Phase 37: without a key the list is not handed out at all.
        const std::string key_path = conf.get("blocklist_signing_key", "");
        if (!key_path.empty()) {
            blocklist_key = seahorse::load_ed25519_pem(key_path, true);
            if (blocklist_key)
                logger->log(AsyncLogger::INFO, "Agent blocklist: ENABLED | signed with " + key_path);
            else
                logger->log(AsyncLogger::ERROR_LOG, "Agent blocklist: OFF, blocklist_signing_key is "
                    "not a readable, unencrypted Ed25519 private key: " + key_path);
        }
    }

    // -------------------------------------------------------------------------
    // PHASE 9 [FLEET MANAGER]: Initialize device inventory
    // -------------------------------------------------------------------------
    {
        FleetConfig fleet_cfg;
        fleet_cfg.enabled = conf.get_bool("fleet_enabled", true);
        fleet_cfg.stale_threshold_s = conf.get_int("fleet_stale_s", 300);
        fleet_cfg.offline_threshold_s = conf.get_int("fleet_offline_s", 900);

        if (fleet_cfg.enabled) {
            fleet_mgr = std::make_unique<FleetManager>(fleet_cfg);
            logger->log(AsyncLogger::INFO,
                "Fleet Manager: ENABLED | stale=" + std::to_string(fleet_cfg.stale_threshold_s)
                + "s offline=" + std::to_string(fleet_cfg.offline_threshold_s) + "s");
        } else {
            logger->log(AsyncLogger::INFO, "Fleet Manager: disabled.");
        }
    }

    // -------------------------------------------------------------------------
    // PHASE 10 [NETWORK INSPECTOR]: Initialize deep inspection
    // -------------------------------------------------------------------------
    {
        NetworkInspector::InspectorConfig ni_cfg;
        ni_cfg.dns_enabled = conf.get_bool("inspect_dns", true);
        ni_cfg.protocol_enabled = conf.get_bool("inspect_protocol", true);
        ni_cfg.connection_enabled = conf.get_bool("inspect_connections", true);
        ni_cfg.entropy_enabled = conf.get_bool("inspect_entropy", true);

        bool ni_enabled = conf.get_bool("inspector_enabled", true);
        if (ni_enabled) {
            net_inspector = std::make_unique<NetworkInspector>(ni_cfg);
            logger->log(AsyncLogger::INFO,
                "Network Inspector: ENABLED | dns=" + std::string(ni_cfg.dns_enabled ? "on" : "off")
                + " protocol=" + std::string(ni_cfg.protocol_enabled ? "on" : "off")
                + " entropy=" + std::string(ni_cfg.entropy_enabled ? "on" : "off"));
        } else {
            logger->log(AsyncLogger::INFO, "Network Inspector: disabled.");
        }
    }

    // -------------------------------------------------------------------------
    // PHASE 15 [CORRELATION ENGINE]: Initialize cross-device correlation
    // -------------------------------------------------------------------------
    {
        bool corr_enabled = conf.get_bool("correlation_enabled", true);
        if (corr_enabled) {
            correlator = std::make_unique<CorrelationEngine>(
                [](const CorrelatedIncident& inc) {
                    if (logger) {
                        logger->log(AsyncLogger::WARN,
                            "[CORR] INCIDENT #" + std::to_string(inc.incident_id)
                            + " | " + inc.rule_name + " | " + inc.severity
                            + " | devices=" + std::to_string(inc.device_ids.size())
                            + " | " + inc.description);
                    }
                    // Feed correlated incidents to IR engine
                    if (ir_engine) {
                        Incident ir_inc;
                        ir_inc.device_id = inc.device_ids.empty() ? 0 : inc.device_ids[0];
                        ir_inc.timestamp_ms = inc.first_seen_ms;
                        ir_inc.source = "correlation";
                        ir_inc.category = inc.rule_name;
                        ir_inc.severity = inc.severity;
                        ir_inc.mitre_id = inc.mitre_technique;
                        ir_inc.description = inc.description;
                        ir_engine->report_incident(ir_inc);
                    }
                });
            logger->log(AsyncLogger::INFO,
                "Correlation Engine: ENABLED | " + std::to_string(correlator->rule_count()) + " rules loaded");
        } else {
            logger->log(AsyncLogger::INFO, "Correlation Engine: disabled.");
        }
    }

    // -------------------------------------------------------------------------
    // PHASE 24/34 [ML ANOMALY]: isolation forest + beaconing on telemetry
    // -------------------------------------------------------------------------
    {
        if (conf.get_bool("ml_enabled", true)) {
            MlAnomalyDetector::Config mc;
            mc.enabled            = true;
            mc.window_size        = conf.get_size("ml_window_size", 2048);
            mc.warmup_samples     = conf.get_int("ml_warmup_samples", 128);
            mc.retrain_interval_s = conf.get_int("ml_retrain_interval_s", 300);
            mc.score_threshold    = std::stod(conf.get("ml_alert_score_min", "0.65"));
            mc.forest_config.num_trees = conf.get_int("ml_isoforest_trees", 100);
            mc.forest_config.subsample = conf.get_int("ml_isoforest_subsample", 256);
            ml = std::make_unique<MlAnomalyDetector>(mc);
            logger->log(AsyncLogger::INFO,
                "ML Anomaly: ENABLED | window=" + std::to_string(mc.window_size)
                + " warmup=" + std::to_string(mc.warmup_samples)
                + " score_min=" + conf.get("ml_alert_score_min", "0.65"));
        } else {
            logger->log(AsyncLogger::INFO, "ML Anomaly: disabled.");
        }
    }

    // -------------------------------------------------------------------------
    // 2. Security (Phase 3)
    // -------------------------------------------------------------------------
    init_openssl();
    SSL_CTX* ctx = create_server_context(conf);

    // -------------------------------------------------------------------------
    // 3. Network Setup
    // -------------------------------------------------------------------------
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == INVALID_SOCKET) { logger->log(AsyncLogger::ERROR_LOG, "Socket creation failed."); return 1; }
    int optval = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char*)&optval, sizeof(optval));

#ifdef _WIN32
    DWORD timeout = 1000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char*)&timeout, sizeof(timeout));
#else
    struct timeval ltv;
    ltv.tv_sec = 1; ltv.tv_usec = 0;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char*)&ltv, sizeof(ltv));
#endif

    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(static_cast<uint16_t>(port));
    a.sin_addr.s_addr = INADDR_ANY;
    if (bind(s, (sockaddr*)&a, sizeof(a)) < 0) {
        logger->log(AsyncLogger::ERROR_LOG, "Bind failed. Port " + std::to_string(port) + " in use.");
        return 1;
    }
    listen(s, 10);
    logger->log(AsyncLogger::INFO, "Secure mTLS Server started on Port " + std::to_string(port));

    server_start_time = std::chrono::steady_clock::now();

    // -------------------------------------------------------------------------
    // PHASE 7 [REST API]: Initialize and start HTTP API server
    // -------------------------------------------------------------------------
    {
        RestConfig rest_cfg;
        rest_cfg.enabled      = conf.get_bool("rest_enabled", true);
        rest_cfg.port         = conf.get_int("rest_port", 8080);
        rest_cfg.bind_address = conf.get("rest_bind", "127.0.0.1");
        rest_cfg.api_token    = conf.get("rest_api_token", "");
        rest_cfg.cors_origin  = conf.get("rest_cors_origin", "");

        rest_cfg.allow_unauthenticated = conf.get_bool("rest_allow_noauth", false);
        if (rbac) {
            // RBAC on: a valid tenant JWT is the ONLY accepted REST credential.
            // The static rest_api_token is ignored (it has no tenant and would
            // bypass tenant scoping). Per-route role checks still apply via rbac_require.
            rest_cfg.alt_auth = [](const HttpRequest& r) {
                return rbac && rbac->verify_jwt(r.bearer_token()).valid;
            };
        }

        // ---------------------------------------------------------------------
        // PHASE 28 (tightened): fail closed. The REST API only starts with a real
        // credential: a strong rest_api_token and/or RBAC. An empty token is no
        // longer accepted implicitly on loopback -- local development must opt in
        // with rest_allow_noauth = true. A shipped "changeme" token is refused on
        // any bind. The core TLS SIEM keeps ingesting regardless.
        // ---------------------------------------------------------------------
        {
            RestExposure ex = rest_exposure_decision(
                rest_cfg.enabled, rest_cfg.bind_address, rest_cfg.api_token,
                rbac != nullptr, rest_cfg.allow_unauthenticated);
            if (rest_cfg.enabled && !ex.enable) {
                logger->log(AsyncLogger::ERROR_LOG,
                    "REST API: refusing to start: " + ex.message +
                    " Core SIEM continues; the dashboard/API stays DOWN until this is fixed.");
                rest_cfg.enabled = false;
            } else if (ex.warn) {
                logger->log(AsyncLogger::WARN, "REST API: " + ex.message);
            }
            // RBAC on: drop the static token so it cannot be used even if a later
            // change forgets the rest_authorize() "ignore when alt_auth is set" rule.
            if (rest_cfg.enabled && rbac && !rest_cfg.api_token.empty())
                rest_cfg.api_token.clear();
        }

        if (rest_cfg.enabled) {
            rest_cfg.trusted_proxies = parse_trusted_proxies(
                conf.get("rest_trusted_proxies", ""));
            rest_server = std::make_unique<RestServer>(rest_cfg);

            // --- Dashboard ---
            rest_server->get("/", [](const HttpRequest&) {
                return HttpResponse::html(get_dashboard_html());
            }, false);  // No auth for dashboard page (auth is in-page)

            // --- Stats endpoint ---
            rest_server->get("/api/stats", [](const HttpRequest&) {
                auto uptime_s = std::chrono::duration_cast<std::chrono::seconds>(
                    std::chrono::steady_clock::now() - server_start_time).count();

                JsonBuilder j;
                j.begin_object();
                j.kv_int("uptime_hours", uptime_s / 3600);
                j.kv_int("uptime_seconds", uptime_s);
                if (pg_store) {
                    j.kv_int("devices_online", pg_store->count_online_devices());
                    j.kv_int("total_threats", pg_store->count_table("threat_detections"));
                    j.kv_int("total_events", pg_store->count_table("security_events"));
                    j.kv_int("total_ioc_hits", pg_store->count_table("ioc_matches"));
                    j.kv_int("total_fim_changes", pg_store->count_table("fim_events"));
                } else {
                    j.kv_int("devices_online", 0);
                    j.kv_int("total_threats", static_cast<int64_t>(g_total_threats.load()));
                    j.kv_int("total_events", 0);
                    j.kv_int("total_ioc_hits", 0);
                    j.kv_int("total_fim_changes", 0);
                }
                if (threat_intel) {
                    j.kv_int("iocs_loaded", static_cast<int64_t>(threat_intel->total_iocs()));
                    j.kv_int("feeds_loaded", static_cast<int64_t>(threat_intel->feed_count()));
                }
                if (fim_monitor) {
                    j.kv_int("fim_baselined_devices", static_cast<int64_t>(fim_monitor->baselined_devices()));
                }
                if (rest_server) {
                    j.kv_int("api_requests", static_cast<int64_t>(rest_server->total_requests()));
                }
                // Phase 8: Incident Response stats
                if (ir_engine) {
                    j.kv_int("ir_incidents", static_cast<int64_t>(ir_engine->total_incidents()));
                    j.kv_int("ir_actions_executed", static_cast<int64_t>(ir_engine->total_actions_executed()));
                    j.kv_int("ir_blocked_ips", static_cast<int64_t>(ir_engine->blocked_count()));
                    j.kv_int("ir_quarantined", static_cast<int64_t>(ir_engine->quarantined_count()));
                }
                // Phase 9: Fleet stats
                if (fleet_mgr) {
                    auto fs = fleet_mgr->get_summary();
                    j.kv_int("fleet_total", static_cast<int64_t>(fs.total));
                    j.kv_int("fleet_online", static_cast<int64_t>(fs.online));
                    j.kv_int("fleet_stale", static_cast<int64_t>(fs.stale));
                    j.kv_int("fleet_offline", static_cast<int64_t>(fs.offline));
                    j.kv_int("fleet_quarantined", static_cast<int64_t>(fs.quarantined));
                }
                // Phase 10: Network Inspector stats
                if (net_inspector) {
                    j.kv_int("net_findings", static_cast<int64_t>(net_inspector->total_findings()));
                    j.kv_int("net_inspections", static_cast<int64_t>(net_inspector->total_inspections()));
                }
                if (correlator) {
                    j.kv_int("corr_incidents", static_cast<int64_t>(correlator->total_incidents()));
                    j.kv_int("corr_active", static_cast<int64_t>(correlator->active_incidents()));
                    j.kv_int("corr_rules", static_cast<int64_t>(correlator->rule_count()));
                }
                {
                    seahorse::syslog::SyslogCounters sc;
                    if (g_syslog) sc = g_syslog->counters();
                    j.kv_int("syslog_accepted", static_cast<int64_t>(sc.accepted));
                    j.kv_int("syslog_rejected_handshake", static_cast<int64_t>(sc.rejected_handshake));
                    j.kv_int("syslog_frame_too_large", static_cast<int64_t>(sc.frame_too_large));
                    j.kv_int("syslog_frames_malformed", static_cast<int64_t>(sc.frames_malformed));
                    j.kv_int("syslog_rate_limited", static_cast<int64_t>(sc.rate_limited));
                    j.kv_int("syslog_parse_failures", static_cast<int64_t>(sc.parse_failures));
                    j.kv_int("syslog_refused_connections", static_cast<int64_t>(sc.refused_connections));
                }
                j.end_object();
                return HttpResponse::json(j.str());
            });

            // Helper lambda: clamp user-supplied limits to sane ranges
            auto clamp_limit = [](int v) {
                if (v < 1) return 1;
                if (v > 1000) return 1000;
                return v;
            };

            // --- Threats endpoint ---
            rest_server->get("/api/threats", [clamp_limit](const HttpRequest& req) {
                int limit = clamp_limit(req.get_param_int("limit", 50));
                int dev   = req.get_param_int("device_id", -1);
                if (pg_store) return HttpResponse::json(pg_store->query_threats(limit, dev));
                return HttpResponse::json("[]");
            });

            // --- IoC matches endpoint ---
            rest_server->get("/api/ioc", [clamp_limit](const HttpRequest& req) {
                int limit = clamp_limit(req.get_param_int("limit", 50));
                int dev   = req.get_param_int("device_id", -1);
                if (pg_store) return HttpResponse::json(pg_store->query_ioc_matches(limit, dev));
                return HttpResponse::json("[]");
            });

            // --- FIM events endpoint ---
            rest_server->get("/api/fim", [clamp_limit](const HttpRequest& req) {
                int limit = clamp_limit(req.get_param_int("limit", 50));
                int dev   = req.get_param_int("device_id", -1);
                if (pg_store) return HttpResponse::json(pg_store->query_fim_events(limit, dev));
                return HttpResponse::json("[]");
            });

            // --- Security events endpoint ---
            rest_server->get("/api/events", [clamp_limit](const HttpRequest& req) {
                int limit = clamp_limit(req.get_param_int("limit", 50));
                int dev   = req.get_param_int("device_id", -1);
                if (pg_store) return HttpResponse::json(pg_store->query_security_events(limit, dev));
                return HttpResponse::json("[]");
            });

            // --- Phase 9: Fleet/devices endpoint ---
            rest_server->get("/api/devices", [](const HttpRequest& req) {
                if (!fleet_mgr) return HttpResponse::json("[]");
                int dev = req.get_param_int("device_id", -1);
                if (dev >= 0) return HttpResponse::json("[" + fleet_mgr->device_to_json(dev) + "]");
                return HttpResponse::json(fleet_mgr->to_json());
            });

            // --- Phase 8: Incident response endpoints ---
            rest_server->get("/api/ir/actions", [](const HttpRequest&) {
                if (!ir_engine) return HttpResponse::json("[]");
                auto actions = ir_engine->get_recent_actions(100);
                std::string json = "[";
                for (size_t i = 0; i < actions.size(); i++) {
                    if (i > 0) json += ",";
                    const auto& a = actions[i];
                    json += "{\"timestamp_ms\":" + std::to_string(a.timestamp_ms)
                        + ",\"device_id\":" + std::to_string(a.device_id)
                        + ",\"source\":\"" + HttpResponse::json_escape(a.incident_source) + "\""
                        + ",\"category\":\"" + HttpResponse::json_escape(a.incident_category) + "\""
                        + ",\"severity\":\"" + HttpResponse::json_escape(a.severity) + "\""
                        + ",\"action\":\"" + HttpResponse::json_escape(action_type_str(a.action_type)) + "\""
                        + ",\"target\":\"" + HttpResponse::json_escape(a.target) + "\""
                        + ",\"success\":" + (a.success ? "true" : "false")
                        + ",\"outcome\":\"" + HttpResponse::json_escape(a.outcome) + "\""
                        + ",\"detail\":\"" + HttpResponse::json_escape(a.detail) + "\"}";
                }
                json += "]";
                return HttpResponse::json(json);
            });

            rest_server->get("/api/ir/blocklist", [](const HttpRequest&) {
                if (!ir_engine) return HttpResponse::json("[]");
                auto blocks = ir_engine->get_blocklist();
                std::string json = "[";
                for (size_t i = 0; i < blocks.size(); i++) {
                    if (i > 0) json += ",";
                    const auto& b = blocks[i];
                    json += "{\"ip\":\"" + HttpResponse::json_escape(b.ip) + "\""
                        + ",\"blocked_at_ms\":" + std::to_string(b.blocked_at_ms)
                        + ",\"expires_at_ms\":" + std::to_string(b.expires_at_ms)
                        + ",\"reason\":\"" + HttpResponse::json_escape(b.reason) + "\""
                        + ",\"device_id\":" + std::to_string(b.device_id) + "}";
                }
                json += "]";
                return HttpResponse::json(json);
            });

            rest_server->get("/api/ir/quarantined", [](const HttpRequest&) {
                if (!ir_engine) return HttpResponse::json("[]");
                auto q = ir_engine->get_quarantined();
                std::string json = "[";
                bool first = true;
                for (int32_t dev : q) {
                    if (!first) json += ",";
                    first = false;
                    json += std::to_string(dev);
                }
                json += "]";
                return HttpResponse::json(json);
            });

            // --- Phase 36: Guardrails, analyst release, kill switch ---
            rest_server->get("/api/ir/guardrails", [](const HttpRequest&) {
                if (!ir_engine) return HttpResponse::error(503, "Incident response disabled");
                const auto g = ir_engine->guardrail_status();
                std::string json = std::string("{\"dry_run\":") + (g.dry_run ? "true" : "false")
                    + ",\"kill_switch\":" + (g.kill_switch ? "true" : "false")
                    + ",\"window_actions\":" + std::to_string(g.slots_used)
                    + ",\"window_max\":" + std::to_string(g.slots_max)
                    + ",\"refused_total\":" + std::to_string(g.refused)
                    + ",\"allowlist_entries\":" + std::to_string(g.allowlist)
                    + ",\"config_problems\":[";
                for (size_t i = 0; i < g.problems.size(); i++)
                    json += (i ? ",\"" : "\"") + HttpResponse::json_escape(g.problems[i]) + "\"";
                return HttpResponse::json(json + "]}");
            });

            // --- Phase 38: block rules compiled from feeds ---
            rest_server->get("/api/ir/feed-rules", [](const HttpRequest&) {
                std::string json = "[";
                if (feed_rules) {
                    const auto sets = feed_rules->sets();
                    for (const auto& s : *sets) {
                        json += std::string(json.size() > 1 ? "," : "")
                            + "{\"feed\":\"" + HttpResponse::json_escape(s.name) + "\""
                            + ",\"error\":\"" + HttpResponse::json_escape(s.error) + "\""
                            + ",\"stale\":" + (feed_rules->stale(s) ? "true" : "false")
                            + ",\"rules\":" + std::to_string(s.rules.size())
                            + ",\"below_severity\":" + std::to_string(s.skipped)
                            + ",\"held_total\":" + std::to_string(s.held.size()) + ",\"held\":[";
                        for (size_t i = 0; i < s.held.size() && i < 100; ++i)
                            json += std::string(i ? "," : "") + "{\"value\":\""
                                + HttpResponse::json_escape(s.held[i].value) + "\",\"reason\":\""
                                + HttpResponse::json_escape(s.held[i].reason) + "\"}";
                        json += "]}";
                    }
                }
                return HttpResponse::json(json + "]");
            });

            auto ir_actor = [](const HttpRequest& req) -> std::string {
                if (!rbac) return "api-token";
                return rbac->verify_jwt(req.bearer_token()).username;
            };

            // Body: {"ip":"203.0.113.5"} or {"device_id":7001}
            rest_server->post("/api/ir/release", [ir_actor](const HttpRequest& req) {
                if (!ir_engine) return HttpResponse::error(503, "Incident response disabled");
                if (!rbac_require(req, Role::ANALYST))
                    return HttpResponse::error(403, "analyst role required");
                const std::string ip  = json_field(req.body, "ip");
                const std::string dev = seahorse::json_number_field(req.body, "device_id");
                if (ip.empty() == dev.empty())
                    return HttpResponse::error(400, "exactly one of ip or device_id required");
                bool ok = false;
                if (!ip.empty()) {
                    ok = ir_engine->release_ip(ip, ir_actor(req));
                } else {
                    try { ok = ir_engine->release_device(std::stoi(dev), ir_actor(req)); }
                    catch (...) { return HttpResponse::error(400, "device_id is not valid"); }
                }
                if (!ok) return HttpResponse::error(404, "nothing to release");
                return HttpResponse::json("{\"ok\":true}");
            });

            // Body: {"action":"engage"} or {"action":"release"}. Stopping the
            // automation takes an analyst; letting it act again takes an admin.
            // rbac_require passes everyone when RBAC is off, and the shared API
            // token does not say who is calling, so release then needs access to
            // the server itself: delete the file.
            rest_server->post("/api/ir/kill-switch", [ir_actor](const HttpRequest& req) {
                if (!ir_engine) return HttpResponse::error(503, "Incident response disabled");
                const std::string action = json_field(req.body, "action");
                if (action == "engage") {
                    if (!rbac_require(req, Role::ANALYST))
                        return HttpResponse::error(403, "analyst role required");
                    const bool saved = ir_engine->engage_kill_switch(ir_actor(req));
                    return HttpResponse::json(std::string("{\"kill_switch\":true,\"survives_restart\":")
                        + (saved ? "true" : "false") + "}");
                }
                if (action == "release") {
                    if (!rbac)
                        return HttpResponse::error(403,
                            "release needs an admin login; with RBAC off, delete ir_kill_switch_file on the server");
                    if (!rbac_require(req, Role::ADMIN))
                        return HttpResponse::error(403, "admin role required");
                    if (!ir_engine->release_kill_switch(ir_actor(req)))
                        return HttpResponse::error(500, "could not remove the kill switch file; still engaged");
                    return HttpResponse::json("{\"kill_switch\":false}");
                }
                return HttpResponse::error(400, "action must be engage or release");
            });

            // --- Phase 15: Correlated incidents endpoint ---
            rest_server->get("/api/correlations", [clamp_limit](const HttpRequest& req) {
                if (!correlator) return HttpResponse::json("[]");
                int limit = clamp_limit(req.get_param_int("limit", 50));
                return HttpResponse::json(correlator->incidents_to_json(limit));
            });

            // --- Phase 30: labeled alert history (substrate for supervised ML) ---
            // List alerts, optionally filtered by disposition, for the labeling UI.
            rest_server->get("/api/alerts", [clamp_limit](const HttpRequest& req) {
                if (!pg_store) return HttpResponse::json("[]");
                int limit = clamp_limit(req.get_param_int("limit", 50));
                std::string disp = req.get_param("disposition", "");
                return HttpResponse::json(pg_store->query_alerts(limit, disp));
            });

            // Record an analyst's disposition (the label). Body:
            //   {"id":"123","disposition":"true_positive","analyst":"alice"}
            // `id` may also be a JSON number. GET /api/alerts emits id as a
            // number, and echoing that number back still labels the row.
            rest_server->post("/api/alerts/disposition", [](const HttpRequest& req) {
                if (!pg_store) return HttpResponse::error(503, "DB disabled");
                // Phase 31: labeling requires analyst+ when RBAC is enabled.
                if (!rbac_require(req, Role::ANALYST))
                    return HttpResponse::error(403, "analyst role required");
                std::string id      = json_field(req.body, "id");
                if (id.empty()) id = seahorse::json_number_field(req.body, "id");
                std::string disp    = json_field(req.body, "disposition");
                std::string analyst = json_field(req.body, "analyst");
                if (id.empty() || disp.empty())
                    return HttpResponse::error(400, "id and disposition required");
                if (!PgStore::is_valid_disposition(disp))
                    return HttpResponse::error(400,
                        "disposition must be one of: unset, true_positive, false_positive, benign");
                if (!pg_store->set_alert_disposition(id, disp, analyst))
                    return HttpResponse::error(404, "alert not found or update failed");
                return HttpResponse::json("{\"ok\":true}");
            });

            // --- Phase 24/34: ML anomalies (filtered threat_detections) ---
            rest_server->get("/api/anomalies", [clamp_limit](const HttpRequest& req) {
                if (!pg_store) return HttpResponse::json("[]");
                int limit = clamp_limit(req.get_param_int("limit", 50));
                int dev   = req.get_param_int("device_id", -1);
                if (pg_store->is_connected()) {
                    std::string sql =
                        "SELECT device_id, timestamp_ms, machine_ip, sub_type AS detector, "
                        "confidence AS score, severity, mitre_id, description, evidence "
                        "FROM threat_detections WHERE category = 'ml_anomaly'";
                    std::string dev_str; const char* params[1] = { nullptr }; int n = 0;
                    if (dev >= 0) { sql += " AND device_id = $1"; dev_str = std::to_string(dev);
                                    params[0] = dev_str.c_str(); n = 1; }
                    sql += " ORDER BY received_at DESC";
                    std::string j = pg_store->query_json(sql.c_str(), n, n ? params : nullptr, limit);
                    if (!j.empty()) return HttpResponse::json(j);
                }
                return HttpResponse::json("[]");
            });

            // --- Phase 23/33: Hunt DSL ---
            // Compiles the one-line DSL to a parameterised SQL plan (field
            // allowlist + $N binds enforced in hunt_query.h -- no user SQL is
            // ever concatenated) and executes it. analyst+ when RBAC is enabled.
            rest_server->post("/api/hunt", [clamp_limit](const HttpRequest& req) {
                if (!rbac_require(req, Role::ANALYST))
                    return HttpResponse::error(403, "analyst role required");
                std::string q = json_field(req.body, "query");
                if (q.empty()) return HttpResponse::error(400, "query required");
                int limit = clamp_limit(req.get_param_int("limit", 100));

                HuntResult r = compile_hunt(q);
                if (!r.ok) return HttpResponse::error(400, r.error.c_str());

                // Execute the compiled plan with bound parameters.
                if (pg_store && pg_store->is_connected()) {
                    std::vector<const char*> pc;
                    pc.reserve(r.compiled.params.size());
                    for (const auto& p : r.compiled.params) pc.push_back(p.c_str());
                    std::string exec_json = pg_store->query_json(
                        r.compiled.sql.c_str(),
                        static_cast<int>(r.compiled.params.size()),
                        pc.empty() ? nullptr : pc.data(),
                        limit);
                    if (!exec_json.empty()) return HttpResponse::json(exec_json);
                }

                // DB offline / empty: return the compiled SQL + params as a
                // preview so the analyst still sees what was planned.
                std::string params_json = "[";
                for (size_t i = 0; i < r.compiled.params.size(); i++) {
                    if (i) params_json += ",";
                    params_json += "\"" + HttpResponse::json_escape(r.compiled.params[i]) + "\"";
                }
                params_json += "]";
                return HttpResponse::json(
                    std::string("{\"ok\":true,\"executed\":false,\"sql\":\"")
                    + HttpResponse::json_escape(r.compiled.sql)
                    + "\",\"params\":" + params_json + "}");
            });

            // --- Phase 20/31: authentication endpoints ---
            // Brute-force protection: failed logins are throttled per normalised
            // username AND per peer IP. The lock is checked BEFORE the PBKDF2
            // hash so a locked client cannot burn server CPU. 429 + Retry-After.
            // Behind an unlisted reverse proxy the peer IP is the proxy's, hence
            // the higher per-IP threshold. Set rest_trusted_proxies to honour XFF.
            FailureThrottle::Config tu;
            tu.max_failures = static_cast<size_t>((std::max)(0, conf.get_int("login_max_failures", 5)));
            tu.window_ms    = static_cast<int64_t>((std::max)(1, conf.get_int("login_window_s", 300))) * 1000;
            tu.lockout_ms   = static_cast<int64_t>((std::max)(1, conf.get_int("login_lockout_s", 300))) * 1000;
            FailureThrottle::Config ti = tu;
            ti.max_failures = static_cast<size_t>((std::max)(0, conf.get_int("login_ip_max_failures", 30)));
            auto login_user_throttle = std::make_shared<FailureThrottle>(tu);
            auto login_ip_throttle   = std::make_shared<FailureThrottle>(ti);

            rest_server->post("/api/auth/login", [login_user_throttle, login_ip_throttle](const HttpRequest& req) {
                if (!rbac) return HttpResponse::error(503, "RBAC disabled");
                std::string u = json_field(req.body, "username");
                std::string p = json_field(req.body, "password");
                if (u.empty() || p.empty())
                    return HttpResponse::error(400, "username+password required");

                // client_ip honours X-Forwarded-For only when the direct peer is
                // in rest_trusted_proxies; otherwise it is the socket peer.
                const std::string ip = req.client_ip.empty()
                    ? (req.remote_addr.empty() ? std::string("unknown") : req.remote_addr)
                    : req.client_ip;
                const std::string ukey = FailureThrottle::normalize_key(u);
                const int64_t now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now().time_since_epoch()).count();
                const int64_t wait_ms = (std::max)(login_ip_throttle->retry_after_ms(ip, now_ms),
                                                   login_user_throttle->retry_after_ms(ukey, now_ms));
                if (wait_ms > 0) {
                    HttpResponse r = HttpResponse::error(429, "too many failed logins; try again later");
                    r.headers["Retry-After"] = std::to_string((wait_ms + 999) / 1000);
                    return r;
                }

                auto res = rbac->login(u, p, ip);
                if (!res.success) {
                    login_ip_throttle->record_failure(ip, now_ms);
                    login_user_throttle->record_failure(ukey, now_ms);
                    return HttpResponse::error(401, "invalid credentials");
                }
                login_user_throttle->record_success(ukey);
                return HttpResponse::json(
                    std::string("{\"token\":\"") + HttpResponse::json_escape(res.jwt)
                    + "\",\"role\":\""   + HttpResponse::json_escape(role_to_str(res.role))
                    + "\",\"tenant\":\"" + HttpResponse::json_escape(res.tenant_id) + "\"}");
            }, false);

            rest_server->post("/api/auth/me", [](const HttpRequest& req) {
                if (!rbac) return HttpResponse::error(503, "RBAC disabled");
                std::string t = json_field(req.body, "token");
                if (t.empty()) t = req.bearer_token();
                auto c = rbac->verify_jwt(t);
                if (!c.valid) return HttpResponse::error(401, "Invalid token");
                return HttpResponse::json(
                    std::string("{\"username\":\"") + HttpResponse::json_escape(c.username)
                    + "\",\"role\":\""   + HttpResponse::json_escape(role_to_str(c.role))
                    + "\",\"tenant\":\"" + HttpResponse::json_escape(c.tenant_id)
                    + "\",\"exp_ms\":"   + std::to_string(c.exp_ms) + "}");
            }, false);

            if (rest_server->start()) {
                logger->log(AsyncLogger::INFO,
                    "REST API: ENABLED on port " + std::to_string(rest_cfg.port)
                    + " | auth=" + (rest_cfg.api_token.empty() ? (rbac ? "rbac" : "none") : (rbac ? "token+rbac" : "token"))
                    + " | dashboard at http://localhost:" + std::to_string(rest_cfg.port) + "/");
            } else {
                logger->log(AsyncLogger::ERROR_LOG,
                    "REST API: FAILED to start on port " + std::to_string(rest_cfg.port));
            }
        } else {
            logger->log(AsyncLogger::INFO, "REST API: disabled.");
        }
    }

    // -------------------------------------------------------------------------
    // DYNAMIC THREAD POOL
    // -------------------------------------------------------------------------
    DynamicThreadPool::Config pool_cfg;
    pool_cfg.min_threads          = conf.get_size("pool_min", 2);
    pool_cfg.max_threads          = conf.get_size("pool_max", 32);
    pool_cfg.idle_timeout_seconds = conf.get_int("pool_idle_timeout_s", 30);
    logger->log(AsyncLogger::INFO, "Thread pool: min=" + std::to_string(pool_cfg.min_threads)
                 + " max=" + std::to_string(pool_cfg.max_threads));

    // -------------------------------------------------------------------------
    // 4. Execution Loop
    // -------------------------------------------------------------------------
    {
        DynamicThreadPool pool(pool_cfg);

        std::thread diagnostics([&pool]() {
            while (g_running) {
                std::this_thread::sleep_for(std::chrono::seconds(30));
                if (!g_running) break;

                // Phase 5: Check for feed file updates
                if (g_chimera_enabled && chimera_pipeline && logger) {
                    for (const auto& note : chimera_pipeline->poll_silence(wall_clock_ms())) {
                        logger->log(AsyncLogger::INFO,
                            "[CHIMERA] notice=" + chimera_log_id(note.name) +
                            " severity=" + chimera_log_id(note.severity) +
                            " tenant=" + chimera_log_id(note.tenant) +
                            " sensor_id=" + chimera_log_id(note.sensor_id));
                    }
                }
                if (threat_intel) {
                    if (threat_intel->check_and_reload()) {
                        logger->log(AsyncLogger::INFO,
                            "Threat Intel: feeds reloaded -- " + std::to_string(threat_intel->total_iocs()) + " IoCs");
                        if (feed_rules) { feed_rules->compile(); log_feed_rules(); }
                    }
                }

                std::stringstream ss;
                ss << "Pool: active=" << pool.active_count()
                   << " total=" << pool.total_count()
                   << " pending=" << pool.pending_count();
                if (alert_engine) ss << " | Alerts: " << alert_engine->total_alerts_fired();
                if (classifier)  ss << " | Threats: " << g_total_threats.load()
                                    << " (devices baselined: " << classifier->baselined_devices() << ")";
                if (threat_intel) ss << " | IoC: " << threat_intel->total_iocs()
                                     << " loaded, " << threat_intel->total_matches.load() << " hits";
                if (fim_monitor) ss << " | FIM: " << fim_monitor->baselined_devices()
                                    << " devices, " << fim_monitor->total_changes() << " changes";
                if (rest_server) ss << " | API: " << rest_server->total_requests() << " requests";
                if (ir_engine) ss << " | IR: " << ir_engine->total_incidents() << " incidents, "
                                  << ir_engine->blocked_count() << " blocked";
                if (fleet_mgr) {
                    fleet_mgr->refresh_health();
                    auto fs = fleet_mgr->get_summary();
                    ss << " | Fleet: " << fs.online << "/" << fs.total << " online";
                }
                if (net_inspector) ss << " | NetInsp: " << net_inspector->total_findings() << " findings";
                if (correlator) ss << " | Corr: " << correlator->active_incidents() << " active, "
                                   << correlator->total_incidents() << " total";
                if (pg_store) ss << " | DB: " << (pg_store->is_connected() ? "up" : "down");
                logger->log(AsyncLogger::INFO, ss.str());
            }
        });

        // TLS syslog (TCP 6514). Off unless syslog_listener_enabled. The
        // keys are read either way so a later "true" is not ignored.
        {
            const bool syslog_on = conf.get_bool("syslog_listener_enabled", false);
            const int syslog_port = conf.get_int("syslog_tcp_tls_port", 6514);
            const std::string syslog_bind = conf.get("syslog_bind", "127.0.0.1");
            const bool syslog_remote = conf.get_bool("syslog_allow_remote", false);
            const std::string syslog_cert = conf.get("syslog_tls_cert", "");
            const std::string syslog_key = conf.get("syslog_tls_key", "");
            const int syslog_max_conn = conf.get_int("syslog_max_connections", 16);
            const int syslog_eps = conf.get_int("syslog_max_events_per_sec", 500);
            const int syslog_dev = conf.get_int("syslog_device_id", 9000);
            if (syslog_on) {
                if (syslog_cert.empty() || syslog_key.empty()) {
                    logger->log(AsyncLogger::ERROR_LOG,
                        "syslog: enabled but syslog_tls_cert or syslog_tls_key is empty; listener not started");
                } else {
                    g_syslog_ctx = seahorse::syslog::create_syslog_tls_context(
                        syslog_cert, syslog_key, conf.get("ca_path", "ca.crt"));
                    if (!g_syslog_ctx) {
                        logger->log(AsyncLogger::ERROR_LOG,
                            "syslog: failed to load the listener certificate; listener not started");
                    } else {
                        g_syslog = std::make_unique<seahorse::syslog::SyslogIngestor>(
                            [](const seahorse::syslog::SyslogEvent& ev) {
                                const bool sigma_on = sigma_pipeline && sigma_pipeline->enabled();
                                if (!regex_engine && !sigma_on) return;
                                const std::string& raw = ev.raw.empty() ? ev.message : ev.raw;
                                const int64_t now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                    std::chrono::system_clock::now().time_since_epoch()).count();
                                const char* ip = ev.peer_ip.c_str();
                                if (regex_engine) {
                                    auto sec_events = regex_engine->analyze(raw);
                                    for (const auto& sec : sec_events) {
                                        if (pg_store) {
                                            pg_store->insert_security_event(
                                                ev.device_id, now_ms, ip,
                                                sec.rule_name, sec.severity,
                                                sec.category, sec.matched_text);
                                        }
                                        if (correlator) {
                                            CorrEvent ce;
                                            ce.device_id = ev.device_id;
                                            ce.timestamp_ms = now_ms;
                                            ce.source = "syslog";
                                            ce.category = sec.category;
                                            ce.severity = sec.severity;
                                            ce.machine_ip = ev.peer_ip;
                                            ce.detail = ev.hostname;
                                            ce.indicator = ev.appname;
                                            correlator->ingest(ce);
                                        }
                                    }
                                }
                                // Same hook as process_report. No invented logsource:
                                // appname is not a Sigma service.
                                if (sigma_on) {
                                    auto sigma_hits = seahorse::sigma::evaluate_ingested_line(
                                        sigma_pipeline.get(), raw, ev.device_id, ev.peer_ip,
                                        alert_engine.get());
                                    if (pg_store) {
                                        for (const auto& h : sigma_hits) {
                                            pg_store->insert_security_event(
                                                ev.device_id, now_ms, ip,
                                                h.rule_id, h.level, "sigma", h.title);
                                        }
                                    }
                                }
                            });
                        g_syslog->set_logger([](const std::string& line) {
                            if (logger) logger->log(AsyncLogger::WARN, line);
                        });
                        seahorse::syslog::SyslogIngestor::ListenerConfig lcfg;
                        lcfg.transport = seahorse::syslog::Transport::TcpTls;
                        lcfg.port = syslog_port;
                        lcfg.bind = syslog_bind;
                        lcfg.allow_remote = syslog_remote;
                        lcfg.max_connections = syslog_max_conn;
                        lcfg.max_events_per_sec = syslog_eps;
                        lcfg.device_id = syslog_dev;
                        lcfg.tls_ctx = g_syslog_ctx;
                        g_syslog->add_listener(lcfg);
                        if (!seahorse::syslog::start_syslog_listener(*g_syslog, syslog_on)) {
                            logger->log(AsyncLogger::ERROR_LOG, "syslog: listener did not start");
                            g_syslog->stop();
                            g_syslog.reset();
                            SSL_CTX_free(g_syslog_ctx);
                            g_syslog_ctx = nullptr;
                        } else {
                            logger->log(AsyncLogger::INFO,
                                "syslog: TLS listener on " + syslog_bind + ":"
                                + std::to_string(g_syslog->bound_port()));
                        }
                    }
                }
            }
        }

        while (g_running) {
            SOCKET c = accept(s, 0, 0);
            if (c != INVALID_SOCKET) {
                pool.enqueue([c, ctx] {
                    SSL* ssl = SSL_new(ctx);
                    SSL_set_fd(ssl, (int)c);
                    handle_client_ssl(ssl, c);
                });
            }
        }

        logger->log(AsyncLogger::INFO, "Shutdown signal received.");
        g_running = false;
        if (g_syslog) g_syslog->stop();
        if (diagnostics.joinable()) diagnostics.join();
    }

    // -------------------------------------------------------------------------
    // 5. Cleanup
    // -------------------------------------------------------------------------
    logger->log(AsyncLogger::INFO, "=== Server exiting gracefully ===");
    if (rest_server) rest_server->stop();
    if (ir_engine) ir_engine->stop();
    rest_server.reset();
    ir_engine.reset();
    fleet_mgr.reset();
    net_inspector.reset();
    correlator.reset();
    ml.reset();
    rbac.reset();
    fim_monitor.reset();
    threat_intel.reset();
    classifier.reset();
    alert_engine.reset();
    sigma_pipeline.reset();
    pg_store.reset();
    regex_engine.reset();
    csv_writer.reset();
    logger.reset();
    closesocket(s);
    SSL_CTX_free(ctx);
#ifdef _WIN32
    WSACleanup();
#endif
    return 0;
}
