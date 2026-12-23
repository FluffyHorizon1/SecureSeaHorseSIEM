#ifndef FIM_MONITOR_H
#define FIM_MONITOR_H

#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "ascii_tolower.h"

// =============================================================================
// SecureSeaHorse SIEM -- Phase 6: Server-Side FIM Monitor
// =============================================================================
// Provides:
//   - Per-device baseline storage for file hashes
//   - Change detection: additions, modifications, deletions
//   - Severity classification based on file path criticality
//   - MITRE ATT&CK tagging for FIM changes
//   - Thread-safe: per-device mutexes
// =============================================================================

#include <string>
#include <vector>
#include <map>
#include <mutex>
#include <algorithm>
#include <atomic>
#include <cstdint>

#include "fim_common.h"
#include "fim_scanner.h"   // For FimScanner::diff()

// =============================================================================
// FIM ALERT -- Detection output
// =============================================================================
struct FimAlert {
    int32_t     device_id    = 0;
    int64_t     timestamp_ms = 0;
    std::string machine_ip;
    FimChangeType change_type = FimChangeType::FIM_ADDED;
    std::string path;
    std::string old_hash;
    std::string new_hash;
    uint64_t    old_size     = 0;
    uint64_t    new_size     = 0;
    std::string severity;       // "low", "medium", "high", "critical"
    std::string mitre_id;
    std::string mitre_tactic;
    std::string description;
};

// fim_critical_paths / fim_high_paths entries are matched as literal path
// fragments. They were regular expressions before, so an entry written with
// regex syntax ('.*', an escaped dot or backslash, a character class,
// alternation, anchors) no longer means what its author intended. The server
// warns about such entries at startup instead of letting them stop matching
// in silence.
inline bool fim_fragment_has_regex_syntax(const std::string& fragment) {
    if (fragment.empty()) return false;
    if (fragment.front() == '^' || fragment.back() == '$') return true;
    static const char* const markers[] = {
        ".*", ".+", "\\.", "\\\\", "[", "]", "|", "(?",
    };
    for (const char* m : markers) {
        if (fragment.find(m) != std::string::npos) return true;
    }
    return false;
}

// =============================================================================
// FIM MONITOR CONFIG
// =============================================================================
struct FimMonitorConfig {
    bool enabled = true;

    // Critical paths -- changes to these are always "critical" severity
    std::vector<std::string> critical_paths;

    // High-priority paths -- "high" severity
    std::vector<std::string> high_paths;

    // Default severity for changes not matching critical/high paths
    std::string default_severity = "medium";
};

// =============================================================================
// FIM MONITOR
// =============================================================================
class FimMonitor {
public:
    explicit FimMonitor(const FimMonitorConfig& cfg = {})
        : config_(cfg)
    {
        init_default_paths();
    }

    // =========================================================================
    // PROCESS: Receive a FIM report and detect changes
    // =========================================================================
    std::vector<FimAlert> process(const FimReport& report,
                                   const std::string& machine_ip)
    {
        std::vector<FimAlert> alerts;
        int32_t dev = report.device_id;

        // Get or create device baseline
        std::unique_lock<std::mutex> global_lock(registry_mutex_);
        auto& device = baselines_[dev];
        global_lock.unlock();

        std::lock_guard<std::mutex> dev_lock(device.mutex);

        if (!device.has_baseline) {
            // First report -- establish baseline, no alerts
            device.entries = report.entries;
            device.has_baseline = true;
            device.last_scan_ms = report.timestamp_ms;
            total_baselined_++;
            return alerts;
        }

        // Compute diff against stored baseline
        std::vector<FimChange> changes = FimScanner::diff(device.entries, report.entries);

        // Generate alerts for each change
        for (const auto& change : changes) {
            FimAlert alert;
            alert.device_id    = dev;
            alert.timestamp_ms = report.timestamp_ms;
            alert.machine_ip   = machine_ip;
            alert.change_type  = change.type;
            alert.path         = change.path;
            alert.old_hash     = change.old_hash;
            alert.new_hash     = change.new_hash;
            alert.old_size     = change.old_size;
            alert.new_size     = change.new_size;

            // Classify severity based on path
            alert.severity = classify_severity(change.path);

            // MITRE ATT&CK mapping
            assign_mitre(alert);

            // Human-readable description
            alert.description = build_description(alert);

            alerts.push_back(std::move(alert));
            total_alerts_++;
        }

        // Update baseline to current scan
        device.entries = report.entries;
        device.last_scan_ms = report.timestamp_ms;
        total_changes_ += static_cast<int>(changes.size());

        return alerts;
    }

    // --- Diagnostics ---
    size_t baselined_devices() const { return total_baselined_.load(); }
    size_t total_changes() const     { return total_changes_.load(); }
    size_t total_alerts() const      { return total_alerts_.load(); }

    const FimMonitorConfig& config() const { return config_; }

private:
    FimMonitorConfig config_;
    std::mutex registry_mutex_;

    struct DeviceBaseline {
        std::mutex mutex;
        std::vector<FimEntry> entries;
        bool has_baseline = false;
        int64_t last_scan_ms = 0;
    };

    std::map<int32_t, DeviceBaseline> baselines_;

    std::atomic<size_t> total_baselined_{0};
    std::atomic<size_t> total_changes_{0};
    std::atomic<size_t> total_alerts_{0};

    // Critical/high path patterns: path fragments in normalise_path() form,
    // matched as plain substrings of the normalised path. The path is
    // agent-supplied and unbounded; std::regex recursed once per character a
    // '.*' consumed, so one long path overflowed a pool worker's stack.
    std::vector<std::string> critical_patterns_;
    std::vector<std::string> high_patterns_;

    // Lower case, with '\' read as '/'. FimScanner::scan_file turns a Windows
    // agent's separators into '/' before sending, so the patterns are
    // written with '/' and either form of a path or fragment matches.
    static std::string normalise_path(std::string p) {
        std::transform(p.begin(), p.end(), p.begin(), seahorse_ascii_tolower);
        std::replace(p.begin(), p.end(), '\\', '/');
        return p;
    }

    void init_default_paths() {
        // Built-in critical patterns (OS core, auth, boot)
        std::vector<std::string> default_critical = {
            // Linux
            "/etc/passwd", "/etc/shadow", "/etc/sudoers",
            "/etc/ssh/sshd_config", "/etc/pam.d/",
            "/boot/", "/usr/sbin/",
            "/etc/crontab", "/etc/cron.d/",
            // Windows
            "system32/config/", "system32/drivers/",
            "/windows/system32/", "/windows/syswow64/",
            "/boot/bcd", "boot.ini",
        };

        // Built-in high patterns (config, services, web roots). The roaming
        // profile pair is in_roaming_profile().
        std::vector<std::string> default_high = {
            // Linux
            "/etc/nginx/", "/etc/apache2/", "/etc/httpd/",
            "/etc/systemd/", "/usr/lib/systemd/",
            "/var/www/", "/opt/",
            "/etc/hosts", "/etc/resolv.conf",
            // Windows
            "/inetpub/", "/program files/",
            "/programdata/",
        };

        // Merge user-configured paths with defaults. fim_critical_paths /
        // fim_high_paths entries are matched the same way: case-insensitive
        // substrings, either separator, not regular expressions.
        for (const auto& p : default_critical)       critical_patterns_.push_back(p);
        for (const auto& p : config_.critical_paths)  critical_patterns_.push_back(normalise_path(p));
        for (const auto& p : default_high)            high_patterns_.push_back(p);
        for (const auto& p : config_.high_paths)      high_patterns_.push_back(normalise_path(p));
    }

    // /users/<any depth>/appdata/roaming/ in a normalised path: two finds,
    // the second after the first.
    static bool in_roaming_profile(const std::string& lower) {
        static const std::string users = "/users/";
        const size_t u = lower.find(users);
        return u != std::string::npos &&
               lower.find("/appdata/roaming/", u + users.size()) != std::string::npos;
    }

    std::string classify_severity(const std::string& path) const {
        const std::string lower = normalise_path(path);

        for (const auto& pat : critical_patterns_) {
            if (lower.find(pat) != std::string::npos) return "critical";
        }
        for (const auto& pat : high_patterns_) {
            if (lower.find(pat) != std::string::npos) return "high";
        }
        if (in_roaming_profile(lower)) return "high";
        return config_.default_severity;
    }

    void assign_mitre(FimAlert& alert) const {
        switch (alert.change_type) {
            case FimChangeType::FIM_ADDED:
                if (alert.severity == "critical") {
                    alert.mitre_id    = "T1505.003";
                    alert.mitre_tactic = "Persistence";
                } else {
                    alert.mitre_id    = "T1074";
                    alert.mitre_tactic = "Collection";
                }
                break;

            case FimChangeType::FIM_MODIFIED:
                // Modification of system files = indicator of tampering
                if (alert.severity == "critical") {
                    alert.mitre_id    = "T1565.001";
                    alert.mitre_tactic = "Impact";
                } else {
                    alert.mitre_id    = "T1027";
                    alert.mitre_tactic = "Defense Evasion";
                }
                break;

            case FimChangeType::FIM_DELETED:
                alert.mitre_id    = "T1070.004";
                alert.mitre_tactic = "Defense Evasion";
                break;
        }
    }

    std::string build_description(const FimAlert& alert) const {
        std::string change_str = fim_change_str(alert.change_type);
        std::string desc = "File " + change_str + ": " + alert.path;

        if (alert.change_type == FimChangeType::FIM_MODIFIED) {
            desc += " (hash changed, size "
                + std::to_string(alert.old_size) + " -> "
                + std::to_string(alert.new_size) + ")";
        } else if (alert.change_type == FimChangeType::FIM_ADDED) {
            desc += " (new file, " + std::to_string(alert.new_size) + " bytes)";
        } else if (alert.change_type == FimChangeType::FIM_DELETED) {
            desc += " (was " + std::to_string(alert.old_size) + " bytes)";
        }

        return desc;
    }
};

#endif
