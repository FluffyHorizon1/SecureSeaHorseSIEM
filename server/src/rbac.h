#ifndef RBAC_H
#define RBAC_H

#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "ascii_tolower.h"

// =============================================================================
// SecureSeaHorse SIEM -- Phase 20: Multi-Tenancy, RBAC, JWT Auth
// =============================================================================
// Replaces the simple shared bearer token in the REST server with a proper
// user model:
//   - Tenants isolate device inventories and stored data
//   - Users belong to exactly one tenant and have a single role
//   - 4 roles: admin > analyst > operator > viewer
//   - Authentication via signed JWT (HS256, so no external CA needed)
//   - Audit log captures every authenticated request and role check
//
// Integrates with rest_server.h by wrapping handlers in require_role().
// The underlying fleet / threat stores remain unchanged -- the gate is
// applied at the HTTP layer (and optionally at query time via tenant_id).
// =============================================================================

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <deque>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <mutex>
#include <random>
#include <sstream>
#include <string>
#include <system_error>
#include <vector>

#ifndef _WIN32
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#endif

#include <iomanip>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/sha.h>
#include <openssl/crypto.h>   // CRYPTO_memcmp (constant-time compare)

// =============================================================================
// ROLES
// =============================================================================
enum class Role : int { VIEWER = 1, OPERATOR = 2, ANALYST = 3, ADMIN = 4 };

inline std::string role_to_str(Role r) {
    switch (r) {
        case Role::ADMIN:    return "admin";
        case Role::ANALYST:  return "analyst";
        case Role::OPERATOR: return "operator";
        case Role::VIEWER:   return "viewer";
    }
    return "viewer";
}

inline Role role_from_str(const std::string& s) {
    std::string l = s;
    std::transform(l.begin(), l.end(), l.begin(), seahorse_ascii_tolower);
    if (l == "admin") return Role::ADMIN;
    if (l == "analyst") return Role::ANALYST;
    if (l == "operator") return Role::OPERATOR;
    return Role::VIEWER;
}

// =============================================================================
// USER
// =============================================================================
struct User {
    std::string username;
    std::string tenant_id;
    Role        role = Role::VIEWER;
    std::string pw_salt;          // hex
    std::string pw_hash;          // SHA-256(salt || password) as hex
    bool        disabled = false;
    int64_t     created_ms = 0;
    int64_t     last_login_ms = 0;
};

// =============================================================================
// TENANT
// =============================================================================
struct Tenant {
    std::string id;               // short slug like "acme"
    std::string display_name;
    int64_t     created_ms = 0;
    bool        enabled = true;
    size_t      device_limit = 0; // 0 = unlimited
};

// =============================================================================
// AUDIT LOG ENTRY
// =============================================================================
struct AuditEntry {
    int64_t     timestamp_ms = 0;
    std::string username;
    std::string tenant_id;
    std::string action;           // "login", "api_request", "role_denied", ...
    std::string detail;
    std::string source_ip;
    bool        success = false;
};

// Longest audit.log field, and the longest username POST /api/auth/login
// passes on (an e-mail address is at most 254 bytes).
constexpr size_t kRbacFieldMax = 256;

// One audit.log field. A record is one line of '|'-separated fields, and the
// username comes from an unauthenticated request, so the separator and every
// control byte (CR and LF included) become '?', and the value is cut at
// kRbacFieldMax bytes: one event always writes exactly one record.
inline std::string rbac_audit_field(const std::string& s) {
    std::string out = s.substr(0, kRbacFieldMax);
    for (char& c : out) {
        const unsigned char b = static_cast<unsigned char>(c);
        if (b < 0x20 || b == 0x7F || c == '|') c = '?';
    }
    return out;
}

// Usernames the login endpoint hands to RbacManager::login(): 1 to
// kRbacFieldMax bytes, no control bytes. Anything else is answered 400.
inline bool rbac_username_acceptable(const std::string& u) {
    if (u.empty() || u.size() > kRbacFieldMax) return false;
    for (char c : u) {
        const unsigned char b = static_cast<unsigned char>(c);
        if (b < 0x20 || b == 0x7F) return false;
    }
    return true;
}

// =============================================================================
// JWT UTILITIES (HS256 only, hand-rolled so we don't pull in an external lib)
// =============================================================================
namespace jwt_internal {

inline std::string b64url_encode(const uint8_t* data, size_t len) {
    static const char tab[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string out;
    out.reserve(((len + 2) / 3) * 4);
    for (size_t i = 0; i < len; i += 3) {
        uint32_t n = (uint32_t)data[i] << 16;
        if (i + 1 < len) n |= (uint32_t)data[i + 1] << 8;
        if (i + 2 < len) n |= data[i + 2];
        out += tab[(n >> 18) & 63];
        out += tab[(n >> 12) & 63];
        if (i + 1 < len) out += tab[(n >> 6) & 63];
        if (i + 2 < len) out += tab[n & 63];
    }
    return out;
}
inline std::string b64url_encode(const std::string& s) {
    return b64url_encode(reinterpret_cast<const uint8_t*>(s.data()), s.size());
}
inline std::string b64url_decode(const std::string& in) {
    static int8_t tbl[256];
    static bool init = false;
    if (!init) {
        for (int i = 0; i < 256; i++) tbl[i] = -1;
        const char t[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        for (int i = 0; i < 64; i++) tbl[(unsigned char)t[i]] = (int8_t)i;
        init = true;
    }
    std::string out;
    int val = 0, bits = -8;
    for (unsigned char c : in) {
        if (c == '=' || c == '\n' || c == '\r') continue;
        int v = tbl[c];
        if (v < 0) continue;
        val = (val << 6) | v;
        bits += 6;
        if (bits >= 0) {
            out.push_back(static_cast<char>((val >> bits) & 0xFF));
            bits -= 8;
        }
    }
    return out;
}

} // namespace jwt_internal

// =============================================================================
// STORE FILES
// =============================================================================
namespace rbac_store {

// Replace `path` with `content`. The content goes to `tmp` (a new file in the
// same directory), which is renamed over `path` only when every write -- and
// on POSIX the fsync -- succeeded, so a reader sees the old file or the new
// one, never a truncated mix. On POSIX the new file is 0600 whatever the
// umask (users.db holds every password hash) and keeps the owner of the file
// it replaces. Returns false, with `path` untouched and `tmp` removed, if any
// step fails.
inline bool replace_file(const std::string& path, const std::string& tmp,
                         const std::string& content) {
    bool ok = true;
#ifdef _WIN32
    {
        std::ofstream f(tmp, std::ios::out | std::ios::trunc);
        if (!f.is_open()) return false;
        f << content;
        f.close();
        ok = !f.fail();
    }
#else
    struct stat old_st {};
    const bool had_old = ::stat(path.c_str(), &old_st) == 0;
    const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) return false;
    // Only root can give a file to another owner (--create-admin run as root
    // on a store the service account owns); otherwise keep ours.
    if (had_old && ::fchown(fd, old_st.st_uid, old_st.st_gid) != 0) { /* not root */ }
    ok = ::fchmod(fd, 0600) == 0;                 // exactly 0600: the umask may have cut more
    size_t done = 0;
    while (ok && done < content.size()) {
        const ssize_t n = ::write(fd, content.data() + done, content.size() - done);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { ok = false; break; }
        done += static_cast<size_t>(n);
    }
    if (ok && ::fsync(fd) != 0) ok = false;
    if (::close(fd) != 0) ok = false;
#endif
    std::error_code ec;
    if (ok) {
        std::filesystem::rename(tmp, path, ec);
        ok = !ec;
    }
    if (!ok) std::filesystem::remove(tmp, ec);
    return ok;
}

// POSIX: make sure `path` exists as 0600 before a stream appends to it, so
// the audit log is never created readable by others and one an earlier
// version left world-readable is tightened. No-op on Windows.
inline void make_private(const std::string& path) {
#ifndef _WIN32
    const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    if (fd < 0) return;                           // the append below fails the same way
    ::fchmod(fd, 0600);                           // fails only on another owner's file
    ::close(fd);
#else
    (void)path;
#endif
}

} // namespace rbac_store

// Create the directory that will hold an RBAC store file. On POSIX every
// directory created here is 0700 whatever the umask; one that already exists
// keeps its mode. Windows creates it as before, with create_directories(),
// which starts below the root name (a drive or \\server\share root cannot
// itself be created). Returns false if the directory is still missing.
inline bool rbac_ensure_parent_dir(const std::string& file_path) {
    std::error_code ec;
    const std::filesystem::path parent = std::filesystem::path(file_path).parent_path();
    if (parent.empty() || std::filesystem::is_directory(parent, ec)) return true;
#ifdef _WIN32
    std::filesystem::create_directories(parent, ec);
    return std::filesystem::is_directory(parent, ec);
#else
    std::filesystem::path cur;
    for (const auto& part : parent) {
        cur /= part;
        if (std::filesystem::is_directory(cur, ec)) continue;
        const bool made = ::mkdir(cur.c_str(), 0700) == 0;
        if (made) ::chmod(cur.c_str(), 0700);   // the umask may have cut owner bits
        if (!made && !std::filesystem::is_directory(cur, ec)) return false;
    }
    return true;
#endif
}

// =============================================================================
// RBAC MANAGER
// =============================================================================
class RbacManager {
public:
    struct Config {
        bool enabled = true;
        std::string secret;            // HS256 signing key (minimum 32 bytes)
        int token_lifetime_s = 3600;   // 1 hour default
        std::string users_file = "users.db";    // Line-based store
        std::string tenants_file = "tenants.db";
        std::string audit_log = "audit.log";
        size_t audit_ring_max = 5000;
    };

    explicit RbacManager(const Config& cfg) : config_(cfg) {
        load();
    }

    // -------------------------------------------------------------------------
    // USER / TENANT MANAGEMENT
    // Each change is kept only if it reached the disk: when the store cannot
    // be written the change is undone and false returned, so --create-admin
    // reports the failure instead of an account that will not exist.
    // -------------------------------------------------------------------------
    bool create_tenant(const std::string& id, const std::string& display) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (tenants_.count(id)) return false;
        Tenant t;
        t.id = id; t.display_name = display;
        t.created_ms = now_ms();
        tenants_[id] = t;
        if (!save_tenants_locked()) {
            tenants_.erase(id);
            return false;
        }
        return true;
    }

    bool create_user(const std::string& username, const std::string& password,
                     const std::string& tenant_id, Role role)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (users_.count(username)) return false;
        if (!tenants_.count(tenant_id)) return false;
        User u;
        u.username = username;
        u.tenant_id = tenant_id;
        u.role = role;
        u.pw_salt = random_hex(16);
        u.pw_hash = hash_password(u.pw_salt, password);
        u.created_ms = now_ms();
        users_[username] = u;
        if (!save_users_locked()) {
            users_.erase(username);
            return false;
        }
        return true;
    }

    bool set_password(const std::string& username, const std::string& new_password) {
        std::lock_guard<std::mutex> lock(mutex_);
        auto it = users_.find(username);
        if (it == users_.end()) return false;
        const User before = it->second;
        it->second.pw_salt = random_hex(16);
        it->second.pw_hash = hash_password(it->second.pw_salt, new_password);
        if (!save_users_locked()) {
            it->second = before;
            return false;
        }
        return true;
    }

    bool disable_user(const std::string& username) {
        std::lock_guard<std::mutex> lock(mutex_);
        auto it = users_.find(username);
        if (it == users_.end()) return false;
        const bool was_disabled = it->second.disabled;
        it->second.disabled = true;
        if (!save_users_locked()) {
            it->second.disabled = was_disabled;
            return false;
        }
        return true;
    }

    // -------------------------------------------------------------------------
    // AUTHENTICATION
    // -------------------------------------------------------------------------
    struct LoginResult {
        bool success = false;
        std::string jwt;
        std::string reason;
        std::string tenant_id;
        Role role = Role::VIEWER;
    };

    LoginResult login(const std::string& username, const std::string& password,
                      const std::string& source_ip)
    {
        LoginResult r;
        std::unique_lock<std::mutex> lock(mutex_);
        auto it = users_.find(username);
        const bool usable = it != users_.end() && !it->second.disabled;
        // Hash on every path, under the same lock: refusing an unknown or
        // disabled account takes as long as a wrong password for a real one,
        // so the answer time does not tell a client which usernames exist.
        static const std::string no_account_salt(32, '0');
        const std::string attempt =
            hash_password(usable ? it->second.pw_salt : no_account_salt, password);
        if (!usable) {
            lock.unlock();
            audit_locked("login", username, "", source_ip, false, "unknown user or disabled");
            r.reason = "invalid credentials";
            return r;
        }
        // Phase 31 (review 4.6): constant-time comparison. std::string::operator!=
        // short-circuits on the first differing byte and is timing-observable.
        const std::string& stored = it->second.pw_hash;
        bool pw_ok = !attempt.empty()
            && attempt.size() == stored.size()
            && CRYPTO_memcmp(attempt.data(), stored.data(), attempt.size()) == 0;
        if (!pw_ok) {
            lock.unlock();
            audit_locked("login", username, it->second.tenant_id, source_ip, false, "bad password");
            r.reason = "invalid credentials";
            return r;
        }
        it->second.last_login_ms = now_ms();
        r.success = true;
        r.tenant_id = it->second.tenant_id;
        r.role = it->second.role;
        r.jwt = issue_token_locked(it->second);
        // users.db is not written here. This process read it at start-up, and
        // rewriting it from that copy deleted accounts created since
        // (--create-admin) and re-enabled accounts disabled on disk. The login
        // is recorded in the audit log below.
        lock.unlock();
        audit_locked("login", username, r.tenant_id, source_ip, true, "token issued");
        return r;
    }

    struct Claims {
        std::string username;
        std::string tenant_id;
        Role role = Role::VIEWER;
        int64_t exp_ms = 0;
        bool valid = false;
    };

    Claims verify_jwt(const std::string& jwt) const {
        Claims c;
        size_t d1 = jwt.find('.');
        size_t d2 = jwt.find('.', d1 + 1);
        if (d1 == std::string::npos || d2 == std::string::npos) return c;
        std::string signing = jwt.substr(0, d2);
        std::string sig_b64 = jwt.substr(d2 + 1);

        std::string expected = hs256(signing);
        std::string expected_b64 = jwt_internal::b64url_encode(
            reinterpret_cast<const uint8_t*>(expected.data()), expected.size());
        // Phase 31 (review 4.6): constant-time signature comparison.
        if (expected_b64.size() != sig_b64.size()
            || CRYPTO_memcmp(expected_b64.data(), sig_b64.data(), expected_b64.size()) != 0)
            return c;

        std::string payload = jwt_internal::b64url_decode(jwt.substr(d1 + 1, d2 - d1 - 1));
        // Very small JSON parser for: {"sub":"...","tid":"...","role":"...","exp":N}
        c.username  = extract_json_str(payload, "sub");
        c.tenant_id = extract_json_str(payload, "tid");
        c.role      = role_from_str(extract_json_str(payload, "role"));
        c.exp_ms    = extract_json_num(payload, "exp");
        if (c.exp_ms > 0 && c.exp_ms < now_ms()) return c;
        c.valid = true;
        return c;
    }

    // -------------------------------------------------------------------------
    // AUTHORISATION
    // -------------------------------------------------------------------------
    bool allow(Role user_role, Role required) const {
        return static_cast<int>(user_role) >= static_cast<int>(required);
    }

    // -------------------------------------------------------------------------
    // AUDIT LOG
    // -------------------------------------------------------------------------
    void audit(const std::string& action, const std::string& user,
               const std::string& tenant, const std::string& ip,
               bool success, const std::string& detail)
    {
        audit_locked(action, user, tenant, ip, success, detail);
    }

    std::vector<AuditEntry> recent_audit(size_t limit = 100) const {
        std::lock_guard<std::mutex> lock(mutex_);
        size_t start = audit_ring_.size() > limit ? audit_ring_.size() - limit : 0;
        return std::vector<AuditEntry>(audit_ring_.begin() + static_cast<long>(start),
                                       audit_ring_.end());
    }

    size_t user_count() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return users_.size();
    }
    size_t tenant_count() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return tenants_.size();
    }
    // True when users.db or tenants.db exists but could not be read at
    // start-up. Its accounts are not loaded and nothing is written while
    // this holds (see load()).
    bool store_unreadable() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return store_unreadable_;
    }

private:
    Config config_;
    mutable std::mutex mutex_;
    std::map<std::string, User>   users_;
    std::map<std::string, Tenant> tenants_;
    bool store_unreadable_ = false;   // set by load(); blocks every store write
    std::deque<AuditEntry>        audit_ring_;

    static int64_t now_ms() {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
    }

    std::string random_hex(size_t n) const {
        static thread_local std::mt19937_64 rng(
            static_cast<uint64_t>(std::chrono::steady_clock::now().time_since_epoch().count()));
        std::uniform_int_distribution<uint32_t> dist(0, 15);
        static const char hex[] = "0123456789abcdef";
        std::string s; s.reserve(n * 2);
        for (size_t i = 0; i < n * 2; i++) s += hex[dist(rng)];
        return s;
    }

    // Phase 31 (review 4.4): key-stretched password hashing. The prior scheme
    // was a single-pass SHA-256(salt||pw) -- salted but not stretched, so a
    // leaked users.db was brute-forceable at GPU speed. Use PBKDF2-HMAC-SHA256.
    // Changing kPbkdf2Iters invalidates existing hashes; this is greenfield
    // (no users exist until --create-admin), so that is acceptable.
    static constexpr int kPbkdf2Iters = 600000;
    static std::string hash_password(const std::string& salt, const std::string& pw) {
        unsigned char out[32];
        // PBKDF2 over the password with the per-user salt (the salt is the
        // random hex string stored alongside; its bytes are the PBKDF2 salt).
        if (PKCS5_PBKDF2_HMAC(pw.data(), static_cast<int>(pw.size()),
                reinterpret_cast<const unsigned char*>(salt.data()),
                static_cast<int>(salt.size()),
                kPbkdf2Iters, EVP_sha256(),
                static_cast<int>(sizeof(out)), out) != 1) {
            return "";  // hashing failure -> empty, never matches a stored hash
        }
        std::ostringstream hex;
        hex << std::hex << std::setfill('0');
        for (unsigned char c : out) hex << std::setw(2) << (int)c;
        return hex.str();
    }

    std::string hs256(const std::string& data) const {
        unsigned int len = 0;
        unsigned char out[EVP_MAX_MD_SIZE];
        HMAC(EVP_sha256(),
             config_.secret.data(), static_cast<int>(config_.secret.size()),
             reinterpret_cast<const unsigned char*>(data.data()), data.size(),
             out, &len);
        return std::string(reinterpret_cast<const char*>(out), len);
    }

    std::string issue_token_locked(const User& u) const {
        int64_t exp = now_ms() + config_.token_lifetime_s * 1000LL;
        std::string header_json  = "{\"alg\":\"HS256\",\"typ\":\"JWT\"}";
        std::string payload_json = "{\"sub\":\"" + u.username + "\",\"tid\":\""
            + u.tenant_id + "\",\"role\":\"" + role_to_str(u.role)
            + "\",\"exp\":" + std::to_string(exp) + "}";
        std::string h_b64 = jwt_internal::b64url_encode(header_json);
        std::string p_b64 = jwt_internal::b64url_encode(payload_json);
        std::string sig = hs256(h_b64 + "." + p_b64);
        std::string s_b64 = jwt_internal::b64url_encode(
            reinterpret_cast<const uint8_t*>(sig.data()), sig.size());
        return h_b64 + "." + p_b64 + "." + s_b64;
    }

    static std::string extract_json_str(const std::string& json, const std::string& key) {
        std::string needle = "\"" + key + "\":\"";
        auto p = json.find(needle);
        if (p == std::string::npos) return "";
        p += needle.size();
        auto e = json.find('"', p);
        if (e == std::string::npos) return "";
        return json.substr(p, e - p);
    }

    static int64_t extract_json_num(const std::string& json, const std::string& key) {
        std::string needle = "\"" + key + "\":";
        auto p = json.find(needle);
        if (p == std::string::npos) return 0;
        p += needle.size();
        std::string num;
        while (p < json.size() && (std::isdigit(static_cast<unsigned char>(json[p])) || json[p] == '-'))
            num += json[p++];
        try { return std::stoll(num); } catch (...) { return 0; }
    }

    void audit_locked(const std::string& action, const std::string& user,
                      const std::string& tenant, const std::string& ip,
                      bool success, const std::string& detail)
    {
        // Filtered before use, in the ring as in the file (rbac_audit_field).
        AuditEntry e;
        e.timestamp_ms = now_ms();
        e.username = rbac_audit_field(user); e.tenant_id = rbac_audit_field(tenant);
        e.action = rbac_audit_field(action); e.source_ip = rbac_audit_field(ip);
        e.success = success; e.detail = rbac_audit_field(detail);

        std::lock_guard<std::mutex> lock(mutex_);
        audit_ring_.push_back(e);
        while (audit_ring_.size() > config_.audit_ring_max) audit_ring_.pop_front();

        // Append to file (0600 on POSIX: see rbac_store::make_private)
        rbac_store::make_private(config_.audit_log);
        std::ofstream f(config_.audit_log, std::ios::app);
        if (f.is_open()) {
            f << e.timestamp_ms << "|" << e.username << "|" << e.tenant_id
              << "|" << e.action << "|" << (success ? "ok" : "fail")
              << "|" << e.source_ip << "|" << e.detail << "\n";
        }
    }

    // Both stores are replaced whole through rbac_store::replace_file(); false
    // means the file on disk is unchanged. Nothing is written while a store
    // file exists that load() could not read: the replace is a rename, which
    // needs only the directory, and would swap every account in that file for
    // the ones this process knows.
    bool save_users_locked() {
        if (store_unreadable_) return false;
        std::ostringstream f;
        f << "# username|tenant|role|salt|hash|disabled|created|last_login\n";
        for (const auto& kv : users_) {
            const User& u = kv.second;
            f << u.username << "|" << u.tenant_id << "|" << role_to_str(u.role)
              << "|" << u.pw_salt << "|" << u.pw_hash
              << "|" << (u.disabled ? 1 : 0) << "|" << u.created_ms
              << "|" << u.last_login_ms << "\n";
        }
        return rbac_store::replace_file(config_.users_file, temp_path(config_.users_file), f.str());
    }
    bool save_tenants_locked() {
        if (store_unreadable_) return false;
        std::ostringstream f;
        f << "# id|display|created|enabled|device_limit\n";
        for (const auto& kv : tenants_) {
            const Tenant& t = kv.second;
            f << t.id << "|" << t.display_name << "|" << t.created_ms
              << "|" << (t.enabled ? 1 : 0) << "|" << t.device_limit << "\n";
        }
        return rbac_store::replace_file(config_.tenants_file, temp_path(config_.tenants_file), f.str());
    }
    // A fresh name per write, in the directory of the file it will replace.
    std::string temp_path(const std::string& path) const {
        return path + ".tmp-" + random_hex(8);
    }

    // Feed every record line of one store file to on_line. Returns false when
    // the file exists but could not be opened or read to its end (ownership,
    // mode, an I/O error). A file that does not exist is an empty store.
    template <typename OnLine>
    static bool read_store(const std::string& path, OnLine&& on_line) {
        std::error_code ec;
        if (std::filesystem::is_directory(path, ec)) return false;
        std::ifstream f(path);
        if (!f.is_open()) {
            const bool exists = std::filesystem::exists(path, ec);
            return !exists && !ec;
        }
        std::string line;
        while (std::getline(f, line)) {
            if (line.empty() || line[0] == '#') continue;
            on_line(line);
        }
        return !f.bad();
    }

    void load() {
        std::lock_guard<std::mutex> lock(mutex_);
        const bool tenants_read = read_store(config_.tenants_file, [this](const std::string& line) {
            std::istringstream iss(line);
            std::string t;
            Tenant tn;
            if (std::getline(iss, t, '|')) tn.id = t;
            if (std::getline(iss, t, '|')) tn.display_name = t;
            if (std::getline(iss, t, '|')) { try { tn.created_ms = std::stoll(t); } catch (...) {} }
            if (std::getline(iss, t, '|')) tn.enabled = (t == "1");
            if (std::getline(iss, t, '|')) { try { tn.device_limit = std::stoull(t); } catch (...) {} }
            if (!tn.id.empty()) tenants_[tn.id] = tn;
        });
        const bool users_read = read_store(config_.users_file, [this](const std::string& line) {
            std::istringstream iss(line);
            std::string t;
            User u;
            if (std::getline(iss, t, '|')) u.username = t;
            if (std::getline(iss, t, '|')) u.tenant_id = t;
            if (std::getline(iss, t, '|')) u.role = role_from_str(t);
            if (std::getline(iss, t, '|')) u.pw_salt = t;
            if (std::getline(iss, t, '|')) u.pw_hash = t;
            if (std::getline(iss, t, '|')) u.disabled = (t == "1");
            if (std::getline(iss, t, '|')) { try { u.created_ms = std::stoll(t); } catch (...) {} }
            if (std::getline(iss, t, '|')) { try { u.last_login_ms = std::stoll(t); } catch (...) {} }
            if (!u.username.empty()) users_[u.username] = u;
        });
        store_unreadable_ = !(tenants_read && users_read);
    }
};

#endif
