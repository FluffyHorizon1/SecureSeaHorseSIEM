#ifndef SESSION_TRACKER_H
#define SESSION_TRACKER_H

#include "ascii_tolower.h"
#include "wire_parse.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif

// =============================================================================
// SecureSeaHorse SIEM -- Phase 13: User Session & Auth Tracker (Client-Side)
// =============================================================================
// Provides:
//   - Active user session enumeration
//   - Login/logout event detection
//   - Failed authentication tracking with source IP
//   - Privilege escalation detection (sudo/runas)
//   - Windows: Security EventLog 4624/4625/4648, WTS sessions
//   - Linux: utmp/wtmp, /var/log/auth.log, /var/log/secure
// =============================================================================

#include <string>
#include <vector>
#include <set>
#include <mutex>
#include <sstream>
#include <chrono>
#include <cstdint>
#include <algorithm>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <wtsapi32.h>
#pragma comment(lib, "wtsapi32.lib")
#else
#include <utmp.h>
#include <fstream>
#include <cstring>
#endif

// =============================================================================
// SESSION ENTRY
// =============================================================================
struct SessionEntry {
    std::string username;
    std::string session_type;    // "console","rdp","ssh","tty"
    std::string source_ip;       // Remote IP for RDP/SSH (empty for local)
    std::string terminal;        // "pts/0", "Console", "RDP-Tcp#5"
    int64_t     login_time_ms = 0;
    bool        is_active     = true;
    bool        is_elevated   = false;  // Admin/root session
};

// =============================================================================
// AUTH EVENT
// =============================================================================
enum class AuthEventType {
    AUTH_LOGIN_SUCCESS,
    AUTH_LOGIN_FAILED,
    AUTH_LOGOUT,
    AUTH_PRIVILEGE_ESCALATION,
    AUTH_ACCOUNT_LOCKOUT
};

struct AuthEvent {
    AuthEventType type        = AuthEventType::AUTH_LOGIN_SUCCESS;
    int64_t     timestamp_ms  = 0;
    std::string username;
    std::string source_ip;
    std::string session_type;   // "rdp","ssh","console","su","sudo"
    std::string detail;         // Failure reason, escalation target, etc.
};

inline std::string auth_event_str(AuthEventType t) {
    switch (t) {
        case AuthEventType::AUTH_LOGIN_SUCCESS:        return "login_success";
        case AuthEventType::AUTH_LOGIN_FAILED:         return "login_failed";
        case AuthEventType::AUTH_LOGOUT:               return "logout";
        case AuthEventType::AUTH_PRIVILEGE_ESCALATION: return "priv_escalation";
        case AuthEventType::AUTH_ACCOUNT_LOCKOUT:      return "account_lockout";
        default: return "unknown";
    }
}

// =============================================================================
// SESSION REPORT
// =============================================================================
struct SessionReport {
    int32_t     device_id     = 0;
    int64_t     timestamp_ms  = 0;
    std::vector<SessionEntry> active_sessions;
    std::vector<AuthEvent>    auth_events;
    uint32_t    failed_logins = 0;  // Count in this period
};

// =============================================================================
// SERIALIZATION
// =============================================================================
inline std::string serialize_session_report(const SessionReport& r) {
    std::ostringstream oss;
    oss << "SESS|" << r.device_id << "|" << r.timestamp_ms << "|"
        << r.active_sessions.size() << "|" << r.auth_events.size() << "|"
        << r.failed_logins << "\n";

    for (const auto& s : r.active_sessions) {
        oss << s.username << "|" << s.session_type << "|" << s.source_ip << "|"
            << s.terminal << "|" << s.login_time_ms << "|"
            << (s.is_active ? 1 : 0) << "|" << (s.is_elevated ? 1 : 0) << "\n";
    }

    oss << "SESS_AUTH\n";
    for (const auto& a : r.auth_events) {
        oss << auth_event_str(a.type) << "|" << a.timestamp_ms << "|"
            << a.username << "|" << a.source_ip << "|" << a.session_type << "|";
        std::string safe_detail = a.detail;
        for (char& c : safe_detail) { if (c == '|' || c == '\n') c = ' '; }
        oss << safe_detail << "\n";
    }
    oss << "SESS_END\n";
    return oss.str();
}

// Row limits for deserialize_session_report(). The agent sends at most
// max_auth_events auth events (cap_pending(); this constant is its default).
// It does not cap sessions, so one frame (seahorse::wire::kMaxPayloadBytes)
// does: every session row it writes is at least 13 bytes (six separators, a
// session type of three or more letters, the login time, two flags and the
// newline). A report with more rows did not come from the agent and is
// rejected.
inline constexpr uint32_t kSessionReportMaxAuthEvents = 500;
inline constexpr uint32_t kSessionReportMaxSessions = seahorse::wire::kMaxPayloadBytes / 13;

inline SessionReport deserialize_session_report(const std::string& data) {
    SessionReport r;
    std::istringstream iss(data);
    std::string line;

    if (!std::getline(iss, line) || line.substr(0, 5) != "SESS|") return r;
    {
        std::istringstream hdr(line.substr(5));
        std::string tok;
        if (std::getline(hdr, tok, '|')) r.device_id = seahorse::wire::to_i32(tok);
        if (std::getline(hdr, tok, '|')) r.timestamp_ms = seahorse::wire::to_i64(tok);
        uint32_t sess_count = 0, auth_count = 0;
        if (std::getline(hdr, tok, '|')) sess_count = seahorse::wire::to_u32(tok);
        if (std::getline(hdr, tok, '|')) auth_count = seahorse::wire::to_u32(tok);
        if (std::getline(hdr, tok, '|')) r.failed_logins = seahorse::wire::to_u32(tok);
        (void)auth_count;
        if (sess_count > kSessionReportMaxSessions) return SessionReport{};

        // Empty and short lines use up a slot but add no row.
        for (uint32_t i = 0; i < sess_count && std::getline(iss, line); i++) {
            if (line == "SESS_AUTH") break;
            if (seahorse::wire::field_count(line) < 7) continue;
            SessionEntry s;
            std::istringstream row(line);
            std::string t;
            if (std::getline(row, t, '|')) s.username = t;
            if (std::getline(row, t, '|')) s.session_type = t;
            if (std::getline(row, t, '|')) s.source_ip = t;
            if (std::getline(row, t, '|')) s.terminal = t;
            if (std::getline(row, t, '|')) s.login_time_ms = seahorse::wire::to_i64(t);
            if (std::getline(row, t, '|')) s.is_active = (t == "1");
            if (std::getline(row, t, '|')) s.is_elevated = (t == "1");
            r.active_sessions.push_back(std::move(s));
        }
    }

    while (std::getline(iss, line)) {
        if (line == "SESS_END" || line == "SESS_AUTH") continue;
        if (seahorse::wire::field_count(line) < 6) continue;  // empty or short
        if (r.auth_events.size() >= kSessionReportMaxAuthEvents) return SessionReport{};
        AuthEvent a;
        std::istringstream row(line);
        std::string t;
        if (std::getline(row, t, '|')) {
            if (t == "login_success") a.type = AuthEventType::AUTH_LOGIN_SUCCESS;
            else if (t == "login_failed") a.type = AuthEventType::AUTH_LOGIN_FAILED;
            else if (t == "logout") a.type = AuthEventType::AUTH_LOGOUT;
            else if (t == "priv_escalation") a.type = AuthEventType::AUTH_PRIVILEGE_ESCALATION;
            else if (t == "account_lockout") a.type = AuthEventType::AUTH_ACCOUNT_LOCKOUT;
        }
        if (std::getline(row, t, '|')) a.timestamp_ms = seahorse::wire::to_i64(t);
        if (std::getline(row, t, '|')) a.username = t;
        if (std::getline(row, t, '|')) a.source_ip = t;
        if (std::getline(row, t, '|')) a.session_type = t;
        if (std::getline(row, t, '|')) a.detail = t;
        r.auth_events.push_back(std::move(a));
    }
    return r;
}

// =============================================================================
// SESSION SCANNER
// =============================================================================
struct SessionScannerConfig {
    bool enabled           = true;
    int  scan_interval_s   = 60;
    bool track_auth_events = true;
    int  max_auth_events   = static_cast<int>(kSessionReportMaxAuthEvents);  // Per scan period
};

class SessionScanner {
public:
    explicit SessionScanner(const SessionScannerConfig& cfg = {})
        : config_(cfg) {}

    // Enumerate current active sessions
    std::vector<SessionEntry> scan_sessions() {
        std::vector<SessionEntry> sessions;
#ifdef _WIN32
        scan_windows_sessions(sessions);
#else
        scan_linux_sessions(sessions);
#endif
        return sessions;
    }

    // Collect auth events since last call
    std::vector<AuthEvent> collect_auth_events() {
        std::lock_guard<std::mutex> lock(mutex_);
        auto events = std::move(pending_events_);
        pending_events_.clear();
        return events;
    }

    // Parse log lines for auth events (called from main log processing)
    void parse_log_for_auth(const std::string& log_text, int64_t timestamp_ms) {
        if (!config_.track_auth_events) return;
        std::lock_guard<std::mutex> lock(mutex_);
        std::string text = log_text;
        if (text.size() > 65536) text.resize(65536);

#ifdef _WIN32
        parse_windows_auth(text, timestamp_ms);
#else
        parse_linux_auth(text, timestamp_ms);
#endif
        cap_pending();
    }

    // OS-independent text parsers. The server must parse Windows Event XML
    // even when it itself is running on Linux (and vice versa). Tests call
    // these directly. parse_log_for_auth still dispatches by host OS for
    // any existing in-process callers.
    void parse_windows_auth_text(const std::string& log_text, int64_t timestamp_ms) {
        if (!config_.track_auth_events) return;
        std::lock_guard<std::mutex> lock(mutex_);
        parse_windows_auth(log_text, timestamp_ms);
        cap_pending();
    }
    void parse_linux_auth_text(const std::string& log_text, int64_t timestamp_ms) {
        if (!config_.track_auth_events) return;
        std::lock_guard<std::mutex> lock(mutex_);
        parse_linux_auth(log_text, timestamp_ms);
        cap_pending();
    }
    // Source tag from MSG_LOG_BATCH: "windows-*" -> Windows parser, else Linux.
    void parse_auth_record(const std::string& source, const std::string& log_text,
                           int64_t timestamp_ms) {
        if (source.rfind("windows", 0) == 0)
            parse_windows_auth_text(log_text, timestamp_ms);
        else
            parse_linux_auth_text(log_text, timestamp_ms);
    }

    size_t pending_count() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return pending_events_.size();
    }

    // Fields taken from an auth record are cut to these lengths, not
    // dropped, so the event still fires with the start of the value.
    static constexpr size_t kAuthFieldMaxBytes   = 256;  // user name, address
    static constexpr size_t kAuthCommandMaxBytes = 512;  // sudo command line

private:
    SessionScannerConfig config_;
    mutable std::mutex mutex_;
    std::vector<AuthEvent> pending_events_;

    void cap_pending() {
        if (pending_events_.size() > static_cast<size_t>(config_.max_auth_events))
            pending_events_.erase(pending_events_.begin(),
                pending_events_.begin() + static_cast<long>(pending_events_.size() - config_.max_auth_events));
    }

#ifdef _WIN32
    void scan_windows_sessions(std::vector<SessionEntry>& sessions) {
        WTS_SESSION_INFOW* pSessions = nullptr;
        DWORD count = 0;
        if (!WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &pSessions, &count))
            return;

        for (DWORD i = 0; i < count; i++) {
            if (pSessions[i].State != WTSActive && pSessions[i].State != WTSDisconnected)
                continue;

            SessionEntry s;

            // Session type
            char narrow_name[256] = {};
            WideCharToMultiByte(CP_UTF8, 0, pSessions[i].pWinStationName, -1, narrow_name, sizeof(narrow_name), NULL, NULL);
            s.terminal = narrow_name;

            if (s.terminal == "Console") s.session_type = "console";
            else if (s.terminal.find("RDP") != std::string::npos) s.session_type = "rdp";
            else s.session_type = "other";

            s.is_active = (pSessions[i].State == WTSActive);

            // Username
            LPWSTR pUser = nullptr;
            DWORD userLen = 0;
            if (WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE,
                    pSessions[i].SessionId, WTSUserName, &pUser, &userLen) && pUser) {
                char nu[256] = {};
                WideCharToMultiByte(CP_UTF8, 0, pUser, -1, nu, sizeof(nu), NULL, NULL);
                s.username = nu;
                WTSFreeMemory(pUser);
            }

            // Client IP (for RDP)
            LPWSTR pAddr = nullptr;
            DWORD addrLen = 0;
            if (WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE,
                    pSessions[i].SessionId, WTSClientAddress, &pAddr, &addrLen) && pAddr) {
                // WTS_CLIENT_ADDRESS struct
                WTS_CLIENT_ADDRESS* addr = reinterpret_cast<WTS_CLIENT_ADDRESS*>(pAddr);
                if (addr->AddressFamily == AF_INET && addrLen >= sizeof(WTS_CLIENT_ADDRESS)) {
                    char ip[46] = {};
                    snprintf(ip, sizeof(ip), "%d.%d.%d.%d",
                        addr->Address[2], addr->Address[3],
                        addr->Address[4], addr->Address[5]);
                    if (std::string(ip) != "0.0.0.0") s.source_ip = ip;
                }
                WTSFreeMemory(pAddr);
            }

            if (!s.username.empty())
                sessions.push_back(std::move(s));
        }
        WTSFreeMemory(pSessions);
    }

#else
    void scan_linux_sessions(std::vector<SessionEntry>& sessions) {
        // Read from utmp
        setutent();
        struct utmp* entry;
        while ((entry = getutent()) != nullptr) {
            if (entry->ut_type != USER_PROCESS) continue;
            SessionEntry s;
            s.username = entry->ut_user;
            s.terminal = entry->ut_line;
            s.login_time_ms = static_cast<int64_t>(entry->ut_tv.tv_sec) * 1000;
            s.is_active = true;

            // Determine session type
            if (std::string(entry->ut_line).find("pts/") == 0) {
                s.session_type = "ssh";
                s.source_ip = entry->ut_host;
            } else if (std::string(entry->ut_line).find("tty") == 0) {
                s.session_type = "tty";
            } else {
                s.session_type = "other";
            }

            // Root check
            s.is_elevated = (s.username == "root");

            sessions.push_back(std::move(s));
        }
        endutent();
    }
#endif

    // -------------------------------------------------------------------------
    // Text scanning for the auth parsers. Records are agent-controlled text
    // of up to 64 KiB, so the parsers find fixed literals with plain string
    // searches and cut tokens by hand. They used std::regex before, and
    // libstdc++'s matcher recurses once per character that \S+, .*, [^<]* or
    // \s* consumes: one long token overflowed a pool worker's stack. Every
    // scan below is a loop and each parse is linear in the record length.
    // -------------------------------------------------------------------------
    static bool is_space(char c) {  // \s for single-byte text
        return c == ' ' || c == '\t' || c == '\n' || c == '\v' || c == '\f' || c == '\r';
    }
    static bool is_word(char c) {   // \w, for the word-boundary checks
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
               (c >= 'A' && c <= 'Z') || c == '_';
    }
    static size_t skip_space(const std::string& s, size_t i) {
        while (i < s.size() && is_space(s[i])) ++i;
        return i;
    }
    static size_t token_end(const std::string& s, size_t i) {  // end of a \S+ run
        while (i < s.size() && !is_space(s[i])) ++i;
        return i;
    }
    // ASCII case-insensitive match of a lower-case literal at s[i].
    static bool iat(const std::string& s, size_t i, const char* lit) {
        for (; *lit; ++lit, ++i) {
            if (i >= s.size() ||
                seahorse_ascii_tolower(static_cast<unsigned char>(s[i])) != *lit)
                return false;
        }
        return true;
    }
    static size_t ifind(const std::string& s, const char* lit, size_t from) {
        for (size_t i = from; i < s.size(); ++i)
            if (iat(s, i, lit)) return i;
        return std::string::npos;
    }
    static std::string cut(const std::string& s, size_t begin, size_t end, size_t max) {
        return s.substr(begin, std::min(end - begin, max));
    }

    static bool auth_event_id_at(const std::string& s, size_t i) {
        static const char* const ids[] = {"4624", "4625", "4634", "4648", "4672", "4740"};
        if (i + 4 > s.size()) return false;
        for (const char* id : ids)
            if (s.compare(i, 4, id) == 0) return true;
        return false;
    }

    // <EventID>4625</EventID> or <EventID Qualifiers="0">4625</EventID>, any
    // case, whitespace allowed around the id. Returns where the match starts.
    static size_t find_xml_event_id(const std::string& s, std::string& id) {
        size_t gt = std::string::npos;      // first '>' after an attribute list
        size_t tried = std::string::npos;   // tag end already checked, no match
        for (size_t at = ifind(s, "<eventid", 0); at != std::string::npos;
             at = ifind(s, "<eventid", at + 1)) {
            size_t tag_end = at + 8;
            if (tag_end >= s.size()) break;
            if (is_space(s[tag_end])) {
                if (gt == std::string::npos || gt <= tag_end) gt = s.find('>', tag_end + 1);
                if (gt == std::string::npos) break;  // no later start tag ends either
                tag_end = gt;
            } else if (s[tag_end] != '>') {
                continue;
            }
            if (tag_end == tried) continue;       // same text after '>' as before
            tried = tag_end;
            const size_t p = skip_space(s, tag_end + 1);
            if (!auth_event_id_at(s, p) || !iat(s, skip_space(s, p + 4), "</eventid>"))
                continue;
            id = s.substr(p, 4);
            return at;
        }
        return std::string::npos;
    }

    // "Event ID: 4625", "EventID=4625", "event id 4625" (any case). The id
    // must stand alone: 46250 and x4625 do not count.
    static size_t find_text_event_id(const std::string& s, std::string& id) {
        for (size_t at = ifind(s, "event", 0); at != std::string::npos;
             at = ifind(s, "event", at + 1)) {
            size_t p = skip_space(s, at + 5);
            if (!iat(s, p, "id")) continue;
            p = skip_space(s, p + 2);
            if (p < s.size() && (s[p] == '=' || s[p] == ':')) p = skip_space(s, p + 1);
            if (is_word(s[p - 1]) || !auth_event_id_at(s, p)) continue;
            if (p + 4 < s.size() && is_word(s[p + 4])) continue;
            id = s.substr(p, 4);
            return at;
        }
        return std::string::npos;
    }

    // <Data Name="...">value</Data>; the value holds no '<'.
    // Windows itself writes Name='...', exporters often Name="...".
    static std::string xml_data(const std::string& s, const char* name) {
        for (const char quote : {'\'', '"'}) {
            const std::string open = std::string("<Data Name=") + quote + name + quote + ">";
            for (size_t at = s.find(open); at != std::string::npos; at = s.find(open, at + 1)) {
                const size_t begin = at + open.size();
                const size_t end = s.find('<', begin);
                if (end != std::string::npos && s.compare(end, 7, "</Data>") == 0)
                    return cut(s, begin, end, kAuthFieldMaxBytes);
            }
        }
        return {};
    }

    // sshd's "<user> from <addr>" at s[i]: two non-empty tokens around
    // " from " (any case). Leaves user and addr alone if the shape differs.
    static bool user_from_addr(const std::string& s, size_t i,
                               std::string& user, std::string& addr) {
        static const char kFrom[] = " from ";
        const size_t user_end = token_end(s, i);
        if (user_end == i || !iat(s, user_end, kFrom)) return false;
        const size_t addr_begin = user_end + sizeof(kFrom) - 1;
        const size_t addr_end = token_end(s, addr_begin);
        if (addr_end == addr_begin) return false;
        user = cut(s, i, user_end, kAuthFieldMaxBytes);
        addr = cut(s, addr_begin, addr_end, kAuthFieldMaxBytes);
        return true;
    }

    // sudo's line: "sudo:<ws><user><ws>:<...>COMMAND=<command>". The user is
    // the token after "sudo:" (up to its own ':' when no " :" follows); the
    // command is the rest of that line after its last "COMMAND=". Only the
    // first "sudo:" with that user-and-colon shape is read.
    static bool sudo_user_command(const std::string& s, std::string& user,
                                  std::string& command) {
        static const char kCommand[] = "COMMAND=";
        const size_t kCommandLen = sizeof(kCommand) - 1;
        for (size_t at = s.find("sudo:"); at != std::string::npos; at = s.find("sudo:", at + 1)) {
            const size_t name = skip_space(s, at + 5);
            if (name == at + 5 || name >= s.size()) continue;
            const size_t name_end = token_end(s, name);
            size_t user_end = name_end;
            size_t colon = skip_space(s, name_end);
            if (colon >= s.size() || s[colon] != ':') {
                colon = s.rfind(':', name_end - 1);
                if (colon == std::string::npos || colon <= name) continue;
                user_end = colon;
            }
            size_t line_end = s.find_first_of("\r\n", colon + 1);
            if (line_end == std::string::npos) line_end = s.size();
            if (line_end - colon <= kCommandLen + 1) return false;
            const size_t cmd = s.rfind(kCommand, line_end - kCommandLen - 1);
            if (cmd == std::string::npos || cmd <= colon) return false;
            user = cut(s, name, user_end, kAuthFieldMaxBytes);
            command = cut(s, cmd + kCommandLen, line_end, kAuthCommandMaxBytes);
            return true;
        }
        return false;
    }

    // Text parsers are OS-independent and always compiled so a Linux server
    // can parse forwarded Windows Event XML, and unit tests can cover both.
    void parse_windows_auth(const std::string& log_in, int64_t ts) {
        // EvtRender XML is often 2-6 KiB; keep a cap against pathological
        // input, but do not trim at 4 KiB or EventData (user/IP) at the end of
        // the document is lost.
        std::string log = log_in;
        if (log.size() > 65536) log.resize(65536);

        // Accept <EventID>4625</EventID> and <EventID Qualifiers="0">4625</EventID>
        // plus "Event ID: 4625" / "EventID=4625"; the earliest one in the
        // record wins. Do not match a bare "4625" or the word "failed" --
        // those were false-positive sources.
        std::string id, text_id;
        const size_t xml_at = find_xml_event_id(log, id);
        if (find_text_event_id(log, text_id) < xml_at) id = text_id;
        if (id.empty()) return;

        std::string user = xml_data(log, "TargetUserName");
        // Special privileges go to the account that logs on; there is no target.
        if (user.empty() && id == "4672") user = xml_data(log, "SubjectUserName");
        std::string ip   = xml_data(log, "IpAddress");
        if (ip == "-" || ip == "::1" || ip == "127.0.0.1") {
            // keep loopback IPs (they are real), only drop the Windows placeholder
            if (ip == "-") ip.clear();
        }

        AuthEvent e;
        e.timestamp_ms = ts;
        e.session_type = "windows";
        e.username = user;
        e.source_ip = ip;

        if (id == "4625") {
            e.type = AuthEventType::AUTH_LOGIN_FAILED;
            e.detail = "Failed authentication (EventID 4625)";
        } else if (id == "4624") {
            e.type = AuthEventType::AUTH_LOGIN_SUCCESS;
            e.detail = "Successful logon (EventID 4624)";
        } else if (id == "4634") {
            e.type = AuthEventType::AUTH_LOGOUT;
            e.detail = "Logoff (EventID 4634)";
        } else if (id == "4648") {
            e.type = AuthEventType::AUTH_LOGIN_SUCCESS;
            e.detail = "Explicit credentials (EventID 4648)";
        } else if (id == "4672") {
            e.type = AuthEventType::AUTH_PRIVILEGE_ESCALATION;
            e.detail = "Special privileges assigned (EventID 4672)";
        } else if (id == "4740") {
            e.type = AuthEventType::AUTH_ACCOUNT_LOCKOUT;
            e.detail = "Account locked out (EventID 4740)";
        } else {
            return;
        }
        pending_events_.push_back(std::move(e));
    }

    void parse_linux_auth(const std::string& log_in, int64_t ts) {
        std::string log = log_in;
        if (log.size() > 65536) log.resize(65536);

        if (log.find("Failed password") != std::string::npos) {
            AuthEvent e;
            e.type = AuthEventType::AUTH_LOGIN_FAILED;
            e.timestamp_ms = ts;
            e.session_type = "ssh";
            // "Failed password for [invalid user ]<user> from <addr>", any case.
            static const char kFailed[] = "failed password for ";
            static const char kInvalid[] = "invalid user ";
            for (size_t at = ifind(log, kFailed, 0); at != std::string::npos;
                 at = ifind(log, kFailed, at + 1)) {
                const size_t p = at + sizeof(kFailed) - 1;
                if ((iat(log, p, kInvalid) &&
                     user_from_addr(log, p + sizeof(kInvalid) - 1, e.username, e.source_ip)) ||
                    user_from_addr(log, p, e.username, e.source_ip))
                    break;
            }
            e.detail = "SSH failed password";
            pending_events_.push_back(std::move(e));
        }

        // Only emit success on the sshd "Accepted <method> for <user> from <addr>"
        // shape (any case).
        static const char kAccepted[] = "accepted ";
        static const char kFor[] = " for ";
        for (size_t at = ifind(log, kAccepted, 0); at != std::string::npos;
             at = ifind(log, kAccepted, at + 1)) {
            const size_t method = at + sizeof(kAccepted) - 1;
            const size_t method_end = token_end(log, method);
            AuthEvent e;
            if (method_end == method || !iat(log, method_end, kFor) ||
                !user_from_addr(log, method_end + sizeof(kFor) - 1, e.username, e.source_ip))
                continue;
            e.type = AuthEventType::AUTH_LOGIN_SUCCESS;
            e.timestamp_ms = ts;
            e.session_type = "ssh";
            e.detail = "SSH login accepted";
            pending_events_.push_back(std::move(e));
            break;
        }

        if (log.find("sudo") != std::string::npos && log.find("COMMAND") != std::string::npos) {
            AuthEvent e;
            e.type = AuthEventType::AUTH_PRIVILEGE_ESCALATION;
            e.timestamp_ms = ts;
            e.session_type = "sudo";
            // Capture the user after "sudo:", not the "sudo" token itself.
            std::string command;
            if (sudo_user_command(log, e.username, command)) {
                e.detail = "sudo: " + command;
            } else {
                e.detail = "sudo COMMAND";
            }
            pending_events_.push_back(std::move(e));
        }

        if (log.find("su[") != std::string::npos || log.find("su:") != std::string::npos) {
            if (log.find("Successful") != std::string::npos || log.find("session opened") != std::string::npos) {
                AuthEvent e;
                e.type = AuthEventType::AUTH_PRIVILEGE_ESCALATION;
                e.timestamp_ms = ts;
                e.session_type = "su";
                e.detail = "su session opened";
                pending_events_.push_back(std::move(e));
            }
        }
    }
};

#endif
