#ifndef REGEX_ENGINE_H
#define REGEX_ENGINE_H

#ifndef NOMINMAX
#define NOMINMAX
#endif

// =============================================================================
// SecureSeaHorse SIEM -- Phase 2: Regex-Based Log Analysis Engine
// =============================================================================
// Provides:
//   - Built-in default patterns for Linux syslog + Windows EventLog
//   - User-defined rules from external rules.conf file
//   - Structured SecurityEvent output per match
//   - Thread-safe (regex objects are read-only after init)
//   - Replaces the old count_failed_logins() basic string matching
// =============================================================================

#include <string>
#include <vector>
#include <regex>
#include <fstream>
#include <filesystem>
#include <sstream>
#include <algorithm>
#include <functional>
#include <iostream>

// =============================================================================
// SECURITY EVENT -- Output structure from the regex engine
// =============================================================================
struct SecurityEvent {
    std::string rule_name;     // e.g. "ssh_failed_password"
    std::string severity;      // "low", "medium", "high", "critical"
    std::string category;      // e.g. "auth_failure", "brute_force", "privilege_escalation"
    std::string matched_text;  // The log line or fragment that matched
};

// Every rule, built-in or from rules.conf, is compiled with these flags.
// Throws std::regex_error when the pattern does not compile.
inline std::regex compile_rule_pattern(const std::string& regex_str) {
    return std::regex(regex_str,
        std::regex_constants::ECMAScript |
        std::regex_constants::icase |
        std::regex_constants::optimize);
}

// =============================================================================
// DETECTION RULE -- One compiled regex with metadata
// =============================================================================
struct DetectionRule {
    std::string name;
    std::string severity;      // low | medium | high | critical
    std::string category;
    std::regex  pattern;
    bool        is_builtin;    // true = shipped default, false = user-defined

    DetectionRule() : is_builtin(false) {}

    DetectionRule(const std::string& n, const std::string& sev,
                  const std::string& cat, const std::string& regex_str,
                  bool builtin = false)
        : name(n), severity(sev), category(cat), is_builtin(builtin)
    {
        try {
            pattern = compile_rule_pattern(regex_str);
        }
        catch (const std::regex_error& e) {
            std::cerr << "[RegexEngine] Invalid pattern for rule '" << n
                      << "': " << e.what() << "\n";
            pattern = std::regex("(?!)"); // Never matches
        }
    }
};

// =============================================================================
// REGEX ENGINE
// =============================================================================
class RegexEngine {
public:
    /// Receives one message per rules.conf line that was not loaded.
    using LogFn = std::function<void(const std::string&)>;

    /// Initialize with built-in defaults, then optionally load user rules
    /// @param rules_file_path  Path to rules.conf (empty = skip user rules)
    /// @param log              Where rejected rules.conf lines are reported
    ///                         (server.cpp passes the server log; empty =
    ///                         stderr)
    RegexEngine(const std::string& rules_file_path = "", const LogFn& log = {}) {
        load_builtin_rules();

        if (!rules_file_path.empty()) {
            user_rules_loaded_ = load_rules_file(rules_file_path, log);
        }
    }

    /// Analyze a raw log chunk and return all matching security events
    std::vector<SecurityEvent> analyze(const std::string& raw_log) const {
        std::vector<SecurityEvent> events;
        if (raw_log.empty()) return events;

        // Split into lines for per-line matching
        std::istringstream stream(raw_log);
        std::string line;

        while (std::getline(stream, line)) {
            if (line.empty()) continue;

            // Trim trailing \r (Windows line endings in mixed content)
            if (!line.empty() && line.back() == '\r') {
                line.pop_back();
            }
            if (line.empty()) continue;

            // ReDoS mitigation: truncate very long lines before regex evaluation.
            // std::regex has no built-in timeout; pathological backtracking on a
            // multi-kilobyte line can lock a thread for minutes. 4KB is well
            // above any normal log line.
            if (line.size() > 4096) line.resize(4096);

            for (const auto& rule : rules_) {
                try {
                    if (std::regex_search(line, rule.pattern)) {
                        SecurityEvent ev;
                        ev.rule_name    = rule.name;
                        ev.severity     = rule.severity;
                        ev.category     = rule.category;
                        // Truncate matched text to 512 chars
                        ev.matched_text = line.substr(0, 512);
                        events.push_back(std::move(ev));
                        // Don't break -- a line can match multiple rules
                    }
                } catch (const std::regex_error&) {
                    // Malformed pattern or stack exhaustion from bad regex -- skip
                }
            }
        }

        return events;
    }

    /// Count total events matching a specific category (backward-compat helper)
    int count_by_category(const std::vector<SecurityEvent>& events,
                          const std::string& category) const {
        int count = 0;
        for (const auto& ev : events) {
            if (ev.category == category) count++;
        }
        return count;
    }

    /// Convenience: count failed logins (backward-compatible with Phase 1)
    int count_failed_logins(const std::string& raw_log) const {
        auto events = analyze(raw_log);
        return count_by_category(events, "auth_failure");
    }

    // --- Diagnostics ---
    size_t rule_count()        const { return rules_.size(); }
    size_t builtin_count()     const {
        size_t c = 0;
        for (const auto& r : rules_) if (r.is_builtin) c++;
        return c;
    }
    size_t user_rules_loaded() const { return user_rules_loaded_; }

    const std::vector<DetectionRule>& rules() const { return rules_; }

private:
    std::vector<DetectionRule> rules_;
    size_t user_rules_loaded_ = 0;

    // =========================================================================
    // BUILT-IN RULES -- Ship with the binary, always active
    // =========================================================================
    void load_builtin_rules() {
        // ----- Authentication Failures -----
        rules_.emplace_back(
            "ssh_failed_password", "high", "auth_failure",
            R"(failed password for\s+\S+\s+from\s+[\d.]+)", true);

        rules_.emplace_back(
            "pam_auth_failure", "high", "auth_failure",
            R"(pam_unix\(.*\):\s*authentication failure)", true);

        rules_.emplace_back(
            "sshd_invalid_user", "high", "auth_failure",
            R"(invalid user\s+\S+\s+from\s+[\d.]+)", true);

        rules_.emplace_back(
            "win_logon_failure_4625", "high", "auth_failure",
            R"((<EventID>4625</EventID>|event\s*id[:\s]*4625\b))", true);

        rules_.emplace_back(
            "win_logon_failure_generic", "medium", "auth_failure",
            R"(audit failure.*logon)", true);

        rules_.emplace_back(
            "su_failed", "high", "auth_failure",
            R"(su\[.*\]:\s*failed su for\s+\S+)", true);

        // ----- Privilege Escalation -----
        rules_.emplace_back(
            "sudo_failed", "critical", "privilege_escalation",
            R"(sudo:.*NOT in sudoers)", true);

        rules_.emplace_back(
            "sudo_session_open", "low", "privilege_escalation",
            R"(sudo:.*session opened for user root)", true);

        rules_.emplace_back(
            "win_priv_escalation_4672", "medium", "privilege_escalation",
            R"((<EventID>4672</EventID>|event\s*id[:\s]*4672\b))", true);

        // ----- Service / Daemon Events -----
        rules_.emplace_back(
            "service_start_failed", "medium", "service_failure",
            R"(systemd\[.*\]:\s*\S+\.service.*failed)", true);

        rules_.emplace_back(
            "oom_killer", "critical", "resource_exhaustion",
            R"(out of memory:?\s*kill process)", true);

        rules_.emplace_back(
            "segfault", "high", "crash",
            R"(segfault at\s+[0-9a-fA-F]+)", true);

        // ----- Brute Force Indicators -----
        rules_.emplace_back(
            "sshd_max_auth_exceeded", "critical", "brute_force",
            R"(error:\s*maximum authentication attempts exceeded)", true);

        rules_.emplace_back(
            "sshd_connection_reset", "medium", "brute_force",
            R"(connection (reset|closed) by\s+[\d.]+.*\[preauth\])", true);

        // ----- Account Management (Windows) -----
        rules_.emplace_back(
            "win_account_locked_4740", "high", "account_lockout",
            R"((<EventID>4740</EventID>|event\s*id[:\s]*4740\b))", true);

        rules_.emplace_back(
            "win_password_changed_4723", "low", "account_change",
            R"((<EventID>4723</EventID>|event\s*id[:\s]*4723\b))", true);

        // ----- Firewall / Network -----
        rules_.emplace_back(
            "iptables_drop", "medium", "firewall",
            R"(iptables.*DROP)", true);

        rules_.emplace_back(
            "ufw_block", "medium", "firewall",
            R"(\[UFW BLOCK\])", true);
    }

    static std::string trim_field(const std::string& s) {
        size_t b = s.find_first_not_of(" \t");
        if (b == std::string::npos) return "";
        size_t e = s.find_last_not_of(" \t");
        return s.substr(b, e - b + 1);
    }

    // =========================================================================
    // USER RULES FILE PARSER
    // =========================================================================
    // Format: one rule per line, pipe-delimited:
    //   name|severity|category|regex_pattern
    //
    // Only the first three '|' separate fields: the pattern is the rest of
    // the line, so it may use regex alternation such as (a|b).
    // Lines starting with # are comments. Empty lines are skipped.
    // User rules that share a name with a built-in rule OVERRIDE the built-in.
    // A line that is not loaded (bad field, pattern that does not compile)
    // is reported through `log`, is not counted, and leaves any existing
    // rule of the same name in place.
    // =========================================================================
    size_t load_rules_file(const std::string& path, const LogFn& log) {
        auto report = [&log](const std::string& msg) {
            if (log) log(msg);
            else std::cerr << msg << "\n";
        };
        std::ifstream file(path);
        if (!file.is_open()) {
            // The file is optional, but a configured path that leads nowhere
            // looks exactly like "no custom rules", so say it. The usual cause
            // is a relative path and an unexpected working directory.
            std::error_code ec;
            const auto full = std::filesystem::absolute(path, ec);
            report("[RegexEngine] rules_file not found or not readable: "
                   + (ec ? path : full.string())
                   + ". Only the built-in rules are active. Set rules_file to the right path,"
                     " or leave it empty if there are no custom rules.");
            return 0;
        }

        size_t loaded = 0;
        std::string line;
        int line_num = 0;
        auto reject = [&report, &line_num](const std::string& why) {
            report("[RegexEngine] rules.conf:" + std::to_string(line_num) + " -- " + why);
        };

        // Safety caps to protect against malformed or oversized rules.conf.
        // rules.conf is admin-controlled so an attack path is less likely
        // than with threat intel feeds, but defense in depth is cheap.
        const size_t MAX_RULES       = 10000;
        const size_t MAX_LINE_LEN    = 8192;
        // Name, severity, and category are not length-capped here. Truncating
        // fields before the pattern check used to hide oversized patterns
        // (the field was resized, then the pattern tested with `>`). The
        // pattern cap below is the ReDoS control; those three fields are
        // stored, not compiled.
        const size_t MAX_PATTERN_LEN = 4096;  // std::regex compilation cost grows with pattern size

        while (std::getline(file, line)) {
            line_num++;
            if (loaded >= MAX_RULES) {
                report("[RegexEngine] rules.conf: cap of " + std::to_string(MAX_RULES)
                       + " rules reached; remaining lines ignored.");
                break;
            }
            if (line.size() > MAX_LINE_LEN) {
                reject("line exceeds " + std::to_string(MAX_LINE_LEN) + " bytes. Skipping.");
                continue;
            }

            // Trim
            while (!line.empty() && (line.back() == '\r' || line.back() == '\n' ||
                    line.back() == ' '  || line.back() == '\t')) {
                line.pop_back();
            }
            size_t start = line.find_first_not_of(" \t");
            if (start == std::string::npos) continue;
            line = line.substr(start);

            // Skip comments and empty lines
            if (line.empty() || line[0] == '#') continue;

            // Parse: name|severity|category|pattern. The first three '|'
            // end the first three fields; everything after the third is the
            // pattern, '|' included.
            std::vector<std::string> fields;
            size_t field_start = 0;
            while (fields.size() < 3) {
                size_t bar = line.find('|', field_start);
                if (bar == std::string::npos) break;
                fields.push_back(trim_field(line.substr(field_start, bar - field_start)));
                field_start = bar + 1;
            }
            if (fields.size() < 3) {
                reject("expected name | severity | category | pattern. Skipping.");
                continue;
            }
            fields.push_back(trim_field(line.substr(field_start)));

            const std::string& name     = fields[0];
            const std::string& severity = fields[1];
            const std::string& category = fields[2];
            const std::string& pattern  = fields[3];

            if (name.empty() || pattern.empty()) {
                reject("empty name or pattern. Skipping.");
                continue;
            }
            if (pattern.size() > MAX_PATTERN_LEN) {
                reject("pattern exceeds " + std::to_string(MAX_PATTERN_LEN)
                       + " bytes (ReDoS risk). Skipping.");
                continue;
            }

            // Validate severity
            if (severity != "low" && severity != "medium" &&
                severity != "high" && severity != "critical") {
                reject("invalid severity '" + severity
                       + "'. Use: low|medium|high|critical. Skipping.");
                continue;
            }

            // Compile before touching rules_: a pattern that does not compile
            // must not replace (and so switch off) a working rule.
            DetectionRule rule;
            rule.name       = name;
            rule.severity   = severity;
            rule.category   = category;
            rule.is_builtin = false;
            try {
                rule.pattern = compile_rule_pattern(pattern);
            } catch (const std::regex_error& e) {
                const bool exists = std::any_of(rules_.begin(), rules_.end(),
                    [&name](const DetectionRule& r) { return r.name == name; });
                reject("rule '" + name + "': pattern does not compile ("
                       + e.what() + "). Skipping"
                       + (exists ? "; the existing rule of that name stays active." : "."));
                continue;
            }

            // Check for override: remove existing built-in with same name
            rules_.erase(
                std::remove_if(rules_.begin(), rules_.end(),
                    [&name](const DetectionRule& r) {
                        return r.name == name;
                    }),
                rules_.end()
            );

            // Add user rule
            rules_.push_back(std::move(rule));
            loaded++;
        }

        return loaded;
    }
};

#endif
