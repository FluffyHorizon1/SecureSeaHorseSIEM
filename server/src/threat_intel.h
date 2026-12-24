#ifndef THREAT_INTEL_H
#define THREAT_INTEL_H

#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "ascii_tolower.h"

// =============================================================================
// SecureSeaHorse SIEM -- Phase 5: Threat Intelligence Feed Engine
// =============================================================================
// Provides:
//   - Indicator of Compromise (IoC) matching: IPv4 addresses and ranges,
//     domains, hashes, URLs, email addresses
//   - CSV feed loading; lines the matcher cannot use are skipped and logged
//   - O(1) hash-map lookups per IoC type
//   - Auto-reload: detects file modification and reloads without restart
//   - MITRE ATT&CK tagging on every IoC match
//   - Thread-safe: read-write lock allows concurrent matching during reload
// =============================================================================

#include <string>
#include <vector>
#include <unordered_map>
#include <unordered_set>
#include <map>
#include <mutex>
#include <shared_mutex>
#include <fstream>
#include <sstream>
#include <algorithm>
#include <chrono>
#include <cstdint>
#include <regex>
#include <filesystem>
#include <functional>
#include <atomic>
#include <iostream>

namespace fs = std::filesystem;

// =============================================================================
// IoC TYPES
// =============================================================================
enum class IoCType {
    IoC_IP,     // IPv4 address (agents report IPv4; logs are searched for IPv4)
    IoC_DOMAIN,         // FQDN or subdomain
    IoC_HASH,      // MD5, SHA1, SHA256
    IoC_UA,     // HTTP user-agent string (not matched; rejected at load)
    IoC_URL,            // Full URL pattern
    IoC_EMAIL,          // Email address
    IoC_CIDR,           // IPv4 range (e.g. 10.0.0.0/8) -- matched via prefix
    IoC_UNKNOWN,        // Unrecognised type string (rejected at load)
};

inline std::string ioc_type_str(IoCType t) {
    switch (t) {
        case IoCType::IoC_IP: return "ip";
        case IoCType::IoC_DOMAIN:     return "domain";
        case IoCType::IoC_HASH:  return "hash";
        case IoCType::IoC_UA: return "useragent";
        case IoCType::IoC_URL:        return "url";
        case IoCType::IoC_EMAIL:      return "email";
        case IoCType::IoC_CIDR:       return "cidr";
        default:                  return "unknown";
    }
}

inline IoCType parse_ioc_type(const std::string& s) {
    std::string lower = s;
    std::transform(lower.begin(), lower.end(), lower.begin(), seahorse_ascii_tolower);
    if (lower == "ip" || lower == "ip_address" || lower == "ipv4" || lower == "ipv6") return IoCType::IoC_IP;
    if (lower == "domain" || lower == "fqdn" || lower == "hostname") return IoCType::IoC_DOMAIN;
    if (lower == "hash" || lower == "md5" || lower == "sha1" || lower == "sha256" || lower == "file_hash") return IoCType::IoC_HASH;
    if (lower == "useragent" || lower == "user_agent" || lower == "ua") return IoCType::IoC_UA;
    if (lower == "url") return IoCType::IoC_URL;
    if (lower == "email") return IoCType::IoC_EMAIL;
    if (lower == "cidr") return IoCType::IoC_CIDR;
    return IoCType::IoC_UNKNOWN;
}

// =============================================================================
// IoC ENTRY -- Single indicator record
// =============================================================================
struct IoCEntry {
    IoCType     type = IoCType::IoC_IP;
    std::string value;          // The indicator itself (normalized to lowercase)
    std::string severity;       // "low", "medium", "high", "critical"
    std::string feed_source;    // Name of the feed file it came from
    std::string description;    // Human-readable description
    std::string mitre_id;       // MITRE ATT&CK technique ID (optional)
    std::string tags;           // Comma-separated tags (e.g. "apt,ransomware")
    int64_t     first_seen = 0; // Unix timestamp when added to feed (0 = unknown)
    int64_t     last_seen = 0;  // Unix timestamp of last activity (0 = unknown)
};

// =============================================================================
// IoC MATCH -- Result from the matcher
// =============================================================================
struct IoCMatch {
    IoCEntry    ioc;            // The matched indicator
    std::string matched_in;     // Where it was found: "client_ip", "log_chunk", "machine_name"
    std::string context;        // Surrounding text or field value
};

// =============================================================================
// CIDR HELPER -- Check if an IP falls within a CIDR range
// =============================================================================
// Dotted-quad IPv4: four decimal octets 0-255 and nothing else.
inline bool parse_ipv4(const std::string& s, uint32_t& out) {
    uint32_t value = 0;
    size_t i = 0;
    for (int octet = 0; octet < 4; ++octet) {
        if (octet > 0) {
            if (i >= s.size() || s[i] != '.') return false;
            ++i;
        }
        uint32_t part = 0;
        size_t digits = 0;
        while (i < s.size() && s[i] >= '0' && s[i] <= '9') {
            if (++digits > 3) return false;
            part = part * 10 + static_cast<uint32_t>(s[i] - '0');
            ++i;
        }
        if (digits == 0 || part > 255) return false;
        value = (value << 8) | part;
    }
    if (i != s.size()) return false;
    out = value;
    return true;
}

// 0 when `ip` is not a dotted-quad IPv4 address.
inline uint32_t ip_to_uint32(const std::string& ip) {
    uint32_t result = 0;
    return parse_ipv4(ip, result) ? result : 0;
}

// "a.b.c.d/len" with len 0-32, or a bare "a.b.c.d" (a /32).
inline bool parse_ipv4_cidr(const std::string& s, uint32_t& network, uint32_t& mask) {
    const size_t slash = s.find('/');
    uint32_t net = 0;
    if (!parse_ipv4(s.substr(0, slash), net)) return false;
    int prefix_len = 32;
    if (slash != std::string::npos) {
        const std::string len = s.substr(slash + 1);
        if (len.empty() || len.size() > 2) return false;
        prefix_len = 0;
        for (char c : len) {
            if (c < '0' || c > '9') return false;
            prefix_len = prefix_len * 10 + (c - '0');
        }
        if (prefix_len > 32) return false;
    }
    network = net;
    mask = (prefix_len == 0) ? 0u : (~0u << (32 - prefix_len));
    return true;
}

struct CidrRange {
    uint32_t    network = 0;
    uint32_t    mask = 0;
    IoCEntry    entry;
};

inline bool ip_in_cidr(uint32_t ip, const CidrRange& cidr) {
    return (ip & cidr.mask) == (cidr.network & cidr.mask);
}

// False (and `out` untouched) when `cidr_str` is not an IPv4 range.
inline bool parse_cidr(const std::string& cidr_str, const IoCEntry& entry, CidrRange& out) {
    CidrRange range;
    range.entry = entry;
    if (!parse_ipv4_cidr(cidr_str, range.network, range.mask)) return false;
    out = range;
    return true;
}

// =============================================================================
// LOAD-TIME CHECK -- Entries that are not loaded
// =============================================================================
// Returns why `e` is not loaded ("" when it is). Such entries are not
// stored: load_feed() reports the line and skips it.
//   - user agents are not matched: the text checked against feeds is an
//     auth-log or syslog line or a Windows logon event, and the agents
//     collect no web or proxy logs, which is where user agents appear;
//   - ip / cidr: agents report IPv4 addresses and log text is searched for
//     IPv4 only, so anything that is not an IPv4 address or range is useless,
//     and a malformed range must not become one anchored at 0.0.0.0;
//   - the other types are exact keys compared with tokens that never contain
//     blanks, so a value with a space or tab cannot match (typically a
//     trailing "# note", which is no longer stripped).
// =============================================================================
inline std::string ioc_unusable_reason(const IoCEntry& e) {
    uint32_t network = 0, mask = 0;
    switch (e.type) {
        case IoCType::IoC_UNKNOWN:
            return "unknown indicator type (use ip, cidr, domain, hash, url or email)";
        case IoCType::IoC_UA:
            return "user-agent indicators are not matched (agents do not send web or proxy logs)";
        case IoCType::IoC_IP:
            if (parse_ipv4(e.value, network)) return "";
            if (e.value.find(':') != std::string::npos) return "IPv6 indicators are not matched (IPv4 only)";
            if (e.value.find('/') != std::string::npos) return "not an IPv4 address (use type cidr for a range)";
            return "not an IPv4 address";
        case IoCType::IoC_CIDR:
            if (parse_ipv4_cidr(e.value, network, mask)) return "";
            if (e.value.find(':') != std::string::npos) return "IPv6 ranges are not matched (IPv4 only)";
            return "not an IPv4 range a.b.c.d/0-32";
        case IoCType::IoC_DOMAIN:
        case IoCType::IoC_HASH:
        case IoCType::IoC_URL:
        case IoCType::IoC_EMAIL:
            break;
    }
    if (e.value.find_first_of(" \t") != std::string::npos)
        return "value contains a space or tab ('#' only starts a comment at the start of a line)";
    return "";
}

// Feed text quoted in a log line: printable ASCII only, at most 64 bytes.
inline std::string feed_log_text(const std::string& s) {
    std::string out;
    for (char c : s) {
        if (out.size() >= 64) { out += "..."; break; }
        out += (c >= 0x20 && c <= 0x7e) ? c : '?';
    }
    return out;
}

// =============================================================================
// DOMAIN MATCH KEYS -- The feed keys a host name can match
// =============================================================================
// A domain indicator matches that domain and every subdomain of it, so a
// lowercased host name can only match the name itself or one of its parent
// domains, most specific first:
//   "a.evil.com" -> "a.evil.com", "evil.com", "com"
// IoCStore::lookup_domain() probes exactly these keys: one hash lookup per
// label, however many domains are loaded.
// =============================================================================
inline std::vector<std::string> domain_match_keys(const std::string& name) {
    std::vector<std::string> keys;
    if (name.empty()) return keys;
    keys.push_back(name);
    for (size_t dot = name.find('.'); dot != std::string::npos; dot = name.find('.', dot + 1)) {
        if (dot + 1 < name.size()) keys.push_back(name.substr(dot + 1));
    }
    return keys;
}

// =============================================================================
// FEED FILE TRACKER -- Monitors file modification time for auto-reload
// =============================================================================
struct FeedFile {
    std::string path;
    std::string name;          // Human-readable feed name
    fs::file_time_type last_modified;
    size_t entry_count = 0;
};

// =============================================================================
// IoC STORE -- Thread-safe indicator database with O(1) lookups
// =============================================================================
class IoCStore {
public:
    /// Receives one message per feed line that was not loaded.
    using LogFn = std::function<void(const std::string&)>;

    IoCStore() = default;

    // -------------------------------------------------------------------------
    // LOAD: Parse a CSV feed file into the store
    // -------------------------------------------------------------------------
    // CSV format: type|value|severity|description|mitre_id|tags
    // Lines starting with # are comments ('#' anywhere else is data). Empty
    // lines are skipped. Pipe-delimited (same as rules.conf) for consistency.
    // A line that cannot be loaded (see ioc_unusable_reason) is reported
    // through `log` (empty = stderr) and skipped. The severity is stored in
    // lower case, which is what the playbooks and the dashboard compare with;
    // one that is not low, medium, high or critical is reported and loaded as
    // high, the default.
    // -------------------------------------------------------------------------
    size_t load_feed(const std::string& path, const std::string& feed_name,
                     const LogFn& log = {}) {
        std::ifstream file(path);
        if (!file.is_open()) return 0;

        size_t loaded = 0;
        size_t skipped = 0;
        size_t bad_severity = 0;
        size_t line_num = 0;
        std::string line;
        const std::string file_name = fs::path(path).filename().string();

        // Safety caps to prevent memory exhaustion from malformed or
        // malicious feed files.
        const size_t MAX_ENTRIES_PER_FEED = 5'000'000;
        const size_t MAX_LINE_LEN = 8192;
        const size_t MAX_FIELD_LEN = 2048;
        // Skipped lines (and, separately, bad severities) are listed up to
        // this many per file, then counted, so a broken feed cannot flood the
        // log on every reload.
        const size_t MAX_LISTED_SKIPS = 10;

        auto report = [&log](const std::string& msg) {
            if (log) log(msg);
            else std::cerr << msg << "\n";
        };
        auto skip = [&](const std::string& why) {
            if (++skipped <= MAX_LISTED_SKIPS)
                report("[ThreatIntel] " + file_name + ":" + std::to_string(line_num)
                       + " -- " + why + ". Skipping.");
        };

        while (std::getline(file, line)) {
            ++line_num;
            if (loaded >= MAX_ENTRIES_PER_FEED) {
                report("[ThreatIntel] " + file_name + ": cap of "
                       + std::to_string(MAX_ENTRIES_PER_FEED)
                       + " indicators reached; remaining lines ignored.");
                break;
            }
            if (line.size() > MAX_LINE_LEN) {
                skip("line exceeds " + std::to_string(MAX_LINE_LEN) + " bytes");
                continue;
            }

            // Strip whitespace; skip blank and comment lines. A '#' is a
            // comment only as the first character: elsewhere it is data (a
            // URL fragment, a description).
            size_t start = line.find_first_not_of(" \t\r\n");
            if (start == std::string::npos) continue;
            line.erase(0, start);
            size_t end = line.find_last_not_of(" \t\r\n");
            if (end != std::string::npos) line.resize(end + 1);
            if (line.empty() || line[0] == '#') continue;

            // Parse pipe-delimited fields
            std::vector<std::string> fields;
            std::istringstream iss(line);
            std::string field;
            while (std::getline(iss, field, '|')) {
                if (field.size() > MAX_FIELD_LEN) field.resize(MAX_FIELD_LEN);
                size_t fs = field.find_first_not_of(" \t");
                if (fs != std::string::npos) field.erase(0, fs);
                size_t fe = field.find_last_not_of(" \t");
                if (fe != std::string::npos) field.resize(fe + 1);
                else if (fs == std::string::npos) field.clear();
                fields.push_back(field);
                if (fields.size() > 16) break;  // Sanity cap on column count
            }

            if (fields.size() < 2) {  // Need at least type + value
                skip("expected type | value | severity | description | mitre_id | tags");
                continue;
            }
            if (fields[1].empty()) {
                skip("empty indicator value");
                continue;
            }

            IoCEntry entry;
            entry.type        = parse_ioc_type(fields[0]);
            entry.value       = fields[1];
            entry.severity    = (fields.size() > 2 && !fields[2].empty()) ? fields[2] : "high";
            entry.description = (fields.size() > 3) ? fields[3] : "";
            entry.mitre_id    = (fields.size() > 4) ? fields[4] : "";
            entry.tags        = (fields.size() > 5) ? fields[5] : "";
            entry.feed_source = feed_name;
            entry.first_seen  = 0;
            entry.last_seen   = 0;

            // Normalize value to lowercase for matching
            std::transform(entry.value.begin(), entry.value.end(),
                           entry.value.begin(), seahorse_ascii_tolower);

            const std::string why = ioc_unusable_reason(entry);
            if (!why.empty()) {
                skip(feed_log_text(fields[0]) + " '" + feed_log_text(entry.value) + "': " + why);
                continue;
            }
            std::transform(entry.severity.begin(), entry.severity.end(),
                           entry.severity.begin(), seahorse_ascii_tolower);
            if (entry.severity != "low" && entry.severity != "medium"
                && entry.severity != "high" && entry.severity != "critical") {
                if (++bad_severity <= MAX_LISTED_SKIPS)
                    report("[ThreatIntel] " + file_name + ":" + std::to_string(line_num)
                           + " -- unknown severity '" + feed_log_text(fields[2])
                           + "'. Use: low|medium|high|critical. Loaded as high.");
                entry.severity = "high";
            }
            add(entry);
            loaded++;
        }

        if (bad_severity > MAX_LISTED_SKIPS)
            report("[ThreatIntel] " + file_name + ": " + std::to_string(bad_severity)
                   + " line(s) with an unknown severity loaded as high (first "
                   + std::to_string(MAX_LISTED_SKIPS) + " listed).");

        if (skipped > 0) {
            report("[ThreatIntel] " + file_name + ": " + std::to_string(skipped) + " line(s) skipped"
                   + (skipped > MAX_LISTED_SKIPS
                          ? " (first " + std::to_string(MAX_LISTED_SKIPS) + " listed)" : std::string())
                   + ", " + std::to_string(loaded) + " indicator(s) loaded.");
        }
        return loaded;
    }

    // -------------------------------------------------------------------------
    // ADD: Insert a single IoC entry. Returns false, storing nothing, for an
    // entry that could never match (see ioc_unusable_reason).
    // -------------------------------------------------------------------------
    bool add(const IoCEntry& entry) {
        if (!ioc_unusable_reason(entry).empty()) return false;
        switch (entry.type) {
            case IoCType::IoC_IP:
                ip_map_[entry.value] = entry;
                break;
            case IoCType::IoC_DOMAIN:
                domain_map_[entry.value] = entry;
                break;
            case IoCType::IoC_HASH:
                hash_map_[entry.value] = entry;
                break;
            case IoCType::IoC_URL:
                url_map_[entry.value] = entry;
                break;
            case IoCType::IoC_EMAIL:
                email_map_[entry.value] = entry;
                break;
            case IoCType::IoC_CIDR: {
                CidrRange range;
                if (!parse_cidr(entry.value, entry, range)) return false;
                cidr_ranges_.push_back(range);
                break;
            }
            case IoCType::IoC_UA:
            case IoCType::IoC_UNKNOWN:
                return false;
        }
        return true;
    }

    // -------------------------------------------------------------------------
    // LOOKUP: Check if a specific value exists (O(1) for hash maps)
    // -------------------------------------------------------------------------
    bool lookup_ip(const std::string& ip, IoCEntry& out) const {
        std::string lower = ip;
        std::transform(lower.begin(), lower.end(), lower.begin(), seahorse_ascii_tolower);
        auto it = ip_map_.find(lower);
        if (it != ip_map_.end()) { out = it->second; return true; }

        // Check CIDR ranges (linear scan -- typically small)
        uint32_t ip_num = ip_to_uint32(lower);
        if (ip_num != 0) {
            for (const auto& cidr : cidr_ranges_) {
                if (ip_in_cidr(ip_num, cidr)) {
                    out = cidr.entry;
                    return true;
                }
            }
        }
        return false;
    }

    bool lookup_domain(const std::string& domain, IoCEntry& out) const {
        std::string lower = domain;
        std::transform(lower.begin(), lower.end(), lower.begin(), seahorse_ascii_tolower);
        // Exact match, then each parent domain (subdomain match). One hash
        // lookup per label; the domain map is never scanned.
        for (const auto& key : domain_match_keys(lower)) {
            auto it = domain_map_.find(key);
            if (it != domain_map_.end()) { out = it->second; return true; }
        }
        return false;
    }

    bool lookup_hash(const std::string& hash, IoCEntry& out) const {
        std::string lower = hash;
        std::transform(lower.begin(), lower.end(), lower.begin(), seahorse_ascii_tolower);
        auto it = hash_map_.find(lower);
        if (it != hash_map_.end()) { out = it->second; return true; }
        return false;
    }

    bool lookup_url(const std::string& url, IoCEntry& out) const {
        std::string lower = url;
        std::transform(lower.begin(), lower.end(), lower.begin(), seahorse_ascii_tolower);
        auto it = url_map_.find(lower);
        if (it != url_map_.end()) { out = it->second; return true; }
        return false;
    }

    bool lookup_email(const std::string& email, IoCEntry& out) const {
        std::string lower = email;
        std::transform(lower.begin(), lower.end(), lower.begin(), seahorse_ascii_tolower);
        auto it = email_map_.find(lower);
        if (it != email_map_.end()) { out = it->second; return true; }
        return false;
    }

    // -------------------------------------------------------------------------
    // CLEAR: Wipe the store (for reload)
    // -------------------------------------------------------------------------
    void clear() {
        ip_map_.clear();
        domain_map_.clear();
        hash_map_.clear();
        url_map_.clear();
        email_map_.clear();
        cidr_ranges_.clear();
    }

    // -------------------------------------------------------------------------
    // STATS
    // -------------------------------------------------------------------------
    size_t total_count() const {
        return ip_map_.size() + domain_map_.size() + hash_map_.size() +
               url_map_.size() + email_map_.size() +
               cidr_ranges_.size();
    }

    size_t ip_count() const      { return ip_map_.size() + cidr_ranges_.size(); }
    size_t domain_count() const  { return domain_map_.size(); }
    size_t hash_count() const    { return hash_map_.size(); }

private:
    std::unordered_map<std::string, IoCEntry> ip_map_;
    std::unordered_map<std::string, IoCEntry> domain_map_;
    std::unordered_map<std::string, IoCEntry> hash_map_;
    std::unordered_map<std::string, IoCEntry> url_map_;
    std::unordered_map<std::string, IoCEntry> email_map_;
    std::vector<CidrRange> cidr_ranges_;
};

// =============================================================================
// THREAT INTEL ENGINE -- Feed management + real-time matching
// =============================================================================
class ThreatIntelEngine {
public:
    struct Config {
        bool        enabled          = true;
        std::string feeds_dir        = "feeds";    // Directory containing feed CSVs
        int         reload_interval_s = 300;        // Check for feed updates every N seconds
    };

    using LogFn = IoCStore::LogFn;

    /// @param log  Where skipped feed lines are reported, on the first load
    ///             and on every reload (server.cpp passes the server log;
    ///             empty = stderr)
    explicit ThreatIntelEngine(const Config& cfg, LogFn log = {})
        : config_(cfg), log_(std::move(log)), last_reload_(std::chrono::steady_clock::now())
    {
        if (config_.enabled) {
            load_all_feeds();
        }
    }

    // =========================================================================
    // MATCH: Scan telemetry + log data against all loaded IoCs
    // =========================================================================
    // Returns all matches found in this report.
    // =========================================================================
    std::vector<IoCMatch> match(
        const std::string& client_ip,
        const std::string& machine_name,
        const std::string& os_user,
        const std::string& raw_log) const
    {
        (void)machine_name;  // reserved for future hostname-IoC matching
        (void)os_user;       // reserved for future user-IoC matching
        if (!config_.enabled) return {};

        std::shared_lock<std::shared_mutex> lock(rw_mutex_);
        std::vector<IoCMatch> matches;

        // --- Match client IP against blocklists ---
        IoCEntry entry;
        if (store_.lookup_ip(client_ip, entry)) {
            matches.push_back({entry, "client_ip", client_ip});
        }

        // --- Extract and match IPs from log chunk ---
        auto log_ips = extract_ips(raw_log);
        for (const auto& ip : log_ips) {
            if (store_.lookup_ip(ip, entry)) {
                matches.push_back({entry, "log_chunk_ip", ip});
            }
        }

        // --- Extract and match domains from log chunk ---
        auto log_domains = extract_domains(raw_log);
        for (const auto& domain : log_domains) {
            if (store_.lookup_domain(domain, entry)) {
                matches.push_back({entry, "log_chunk_domain", domain});
            }
        }

        // --- Extract and match hashes from log chunk ---
        auto log_hashes = extract_hashes(raw_log);
        for (const auto& hash : log_hashes) {
            if (store_.lookup_hash(hash, entry)) {
                matches.push_back({entry, "log_chunk_hash", hash});
            }
        }

        // --- Extract and match URLs from log chunk ---
        auto log_urls = extract_urls(raw_log);
        for (const auto& url : log_urls) {
            if (store_.lookup_url(url, entry)) {
                matches.push_back({entry, "log_chunk_url", url});
            }
        }

        // --- Extract and match emails from log chunk ---
        auto log_emails = extract_emails(raw_log);
        for (const auto& email : log_emails) {
            if (store_.lookup_email(email, entry)) {
                matches.push_back({entry, "log_chunk_email", email});
            }
        }

        return matches;
    }

    // =========================================================================
    // AUTO-RELOAD: Check if feed files have been modified and reload
    // =========================================================================
    // Call this periodically (e.g. every 30s from the diagnostics thread).
    // Uses file modification timestamps to detect changes.
    // =========================================================================
    bool check_and_reload() {
        if (!config_.enabled) return false;

        auto now = std::chrono::steady_clock::now();
        auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(now - last_reload_).count();
        if (elapsed < config_.reload_interval_s) return false;

        last_reload_ = now;

        // Check if any feed file has been modified
        bool needs_reload = false;
        for (auto& ff : feed_files_) {
            try {
                auto current_mtime = fs::last_write_time(ff.path);
                if (current_mtime != ff.last_modified) {
                    needs_reload = true;
                    break;
                }
            } catch (...) {
                // File may have been deleted -- trigger reload to clean up
                needs_reload = true;
                break;
            }
        }

        // Also check for new files in the feeds directory
        if (!needs_reload) {
            try {
                size_t current_file_count = 0;
                for (const auto& entry : fs::directory_iterator(config_.feeds_dir)) {
                    if (entry.path().extension() == ".csv") current_file_count++;
                }
                if (current_file_count != feed_files_.size()) needs_reload = true;
            } catch (...) {}
        }

        if (needs_reload) {
            load_all_feeds();
            return true;
        }
        return false;
    }

    // =========================================================================
    // MANUAL RELOAD: Force reload all feeds
    // =========================================================================
    void reload() {
        load_all_feeds();
    }

    // --- Diagnostics ---
    size_t total_iocs() const {
        std::shared_lock<std::shared_mutex> lock(rw_mutex_);
        return store_.total_count();
    }
    size_t feed_count() const { return feed_files_.size(); }
    size_t ip_count() const {
        std::shared_lock<std::shared_mutex> lock(rw_mutex_);
        return store_.ip_count();
    }
    size_t domain_count() const {
        std::shared_lock<std::shared_mutex> lock(rw_mutex_);
        return store_.domain_count();
    }
    size_t hash_count() const {
        std::shared_lock<std::shared_mutex> lock(rw_mutex_);
        return store_.hash_count();
    }

    std::atomic<size_t> total_matches{0};

    const Config& config() const { return config_; }

private:
    Config config_;
    LogFn log_;
    mutable std::shared_mutex rw_mutex_;  // Allows concurrent reads, exclusive writes
    IoCStore store_;
    std::vector<FeedFile> feed_files_;
    std::chrono::steady_clock::time_point last_reload_;

    // Compiled regex patterns for extracting indicators from log text
    struct Extractors {
        std::regex ip_pattern;
        std::regex domain_pattern;
        std::regex hash_pattern;
        std::regex url_pattern;
        std::regex email_pattern;
    };

    static const Extractors& extractors() {
        static Extractors ext = []() {
            Extractors e;
            try {
                // IPv4 addresses
                e.ip_pattern = std::regex(
                    R"(\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b)",
                    std::regex_constants::optimize);

                // Domain names (simplified -- captures FQDNs)
                e.domain_pattern = std::regex(
                    R"(\b([a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*\.[a-zA-Z]{2,})\b)",
                    std::regex_constants::optimize);

                // File hashes: MD5 (32 hex), SHA1 (40 hex), SHA256 (64 hex)
                e.hash_pattern = std::regex(
                    R"(\b([a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b)",
                    std::regex_constants::optimize);

                // URLs
                e.url_pattern = std::regex(
                    R"(https?://[^\s\"'<>]+)",
                    std::regex_constants::icase | std::regex_constants::optimize);

                // Email addresses
                e.email_pattern = std::regex(
                    R"(\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b)",
                    std::regex_constants::optimize);
            } catch (...) {}
            return e;
        }();
        return ext;
    }

    // --- Extraction helpers ---
    static std::vector<std::string> extract_ips(const std::string& text) {
        std::vector<std::string> results;
        if (text.empty()) return results;
        const auto& ext = extractors();
        auto begin = std::sregex_iterator(text.begin(), text.end(), ext.ip_pattern);
        auto end   = std::sregex_iterator();
        std::unordered_set<std::string> seen;
        for (auto it = begin; it != end; ++it) {
            std::string ip = (*it)[1].str();
            // Skip common non-routable/local IPs to reduce noise
            if (ip.substr(0, 4) == "127." || ip == "0.0.0.0" || ip == "255.255.255.255") continue;
            if (seen.insert(ip).second) results.push_back(ip);
        }
        return results;
    }

    static std::vector<std::string> extract_domains(const std::string& text) {
        std::vector<std::string> results;
        if (text.empty()) return results;
        const auto& ext = extractors();
        auto begin = std::sregex_iterator(text.begin(), text.end(), ext.domain_pattern);
        auto end   = std::sregex_iterator();
        std::unordered_set<std::string> seen;
        for (auto it = begin; it != end; ++it) {
            std::string domain = (*it)[1].str();
            std::transform(domain.begin(), domain.end(), domain.begin(), seahorse_ascii_tolower);
            // Skip IPs that look like domains (all numeric octets)
            bool all_digits = true;
            for (char c : domain) { if (!isdigit(c) && c != '.') { all_digits = false; break; } }
            if (all_digits) continue;
            if (seen.insert(domain).second) results.push_back(domain);
        }
        return results;
    }

    static std::vector<std::string> extract_hashes(const std::string& text) {
        std::vector<std::string> results;
        if (text.empty()) return results;
        const auto& ext = extractors();
        auto begin = std::sregex_iterator(text.begin(), text.end(), ext.hash_pattern);
        auto end   = std::sregex_iterator();
        std::unordered_set<std::string> seen;
        for (auto it = begin; it != end; ++it) {
            std::string hash = (*it)[1].str();
            std::transform(hash.begin(), hash.end(), hash.begin(), seahorse_ascii_tolower);
            if (seen.insert(hash).second) results.push_back(hash);
        }
        return results;
    }

    static std::vector<std::string> extract_urls(const std::string& text) {
        std::vector<std::string> results;
        if (text.empty()) return results;
        const auto& ext = extractors();
        auto begin = std::sregex_iterator(text.begin(), text.end(), ext.url_pattern);
        auto end   = std::sregex_iterator();
        std::unordered_set<std::string> seen;
        for (auto it = begin; it != end; ++it) {
            std::string url = (*it)[0].str();
            std::transform(url.begin(), url.end(), url.begin(), seahorse_ascii_tolower);
            if (seen.insert(url).second) results.push_back(url);
        }
        return results;
    }

    static std::vector<std::string> extract_emails(const std::string& text) {
        std::vector<std::string> results;
        if (text.empty()) return results;
        const auto& ext = extractors();
        auto begin = std::sregex_iterator(text.begin(), text.end(), ext.email_pattern);
        auto end   = std::sregex_iterator();
        std::unordered_set<std::string> seen;
        for (auto it = begin; it != end; ++it) {
            std::string email = (*it)[0].str();
            std::transform(email.begin(), email.end(), email.begin(), seahorse_ascii_tolower);
            if (seen.insert(email).second) results.push_back(email);
        }
        return results;
    }

    // =========================================================================
    // LOAD ALL FEEDS: Scan feeds directory and load every .csv file
    // =========================================================================
    void load_all_feeds() {
        // Build a new store, then swap under write lock
        IoCStore new_store;
        std::vector<FeedFile> new_files;

        try {
            // The directory is not created here: an empty one in the wrong
            // place would hide a wrong path from the next start.
            std::error_code ec;
            const bool found = fs::is_directory(config_.feeds_dir, ec);
            if (!found) {
                const std::string msg = "[ThreatIntel] feeds_dir not found: "
                    + fs::absolute(config_.feeds_dir).string()
                    + ". No indicators are loaded. Set feeds_dir to the right path, or create"
                      " the directory; it is looked for again at every reload check.";
                if (log_) log_(msg);
                else std::cerr << msg << "\n";
            }

            for (const auto& entry : found ? fs::directory_iterator(config_.feeds_dir)
                                           : fs::directory_iterator()) {
                if (!entry.is_regular_file()) continue;
                std::string ext = entry.path().extension().string();
                std::transform(ext.begin(), ext.end(), ext.begin(), seahorse_ascii_tolower);
                if (ext != ".csv") continue;

                std::string path = entry.path().string();
                std::string name = entry.path().stem().string();

                size_t loaded = new_store.load_feed(path, name, log_);

                FeedFile ff;
                ff.path = path;
                ff.name = name;
                ff.entry_count = loaded;
                try { ff.last_modified = fs::last_write_time(path); } catch (...) {}

                new_files.push_back(ff);
            }
        } catch (...) {
            // Directory scan failed -- keep existing store
            return;
        }

        // Swap under exclusive write lock
        {
            std::unique_lock<std::shared_mutex> lock(rw_mutex_);
            store_ = std::move(new_store);
            feed_files_ = std::move(new_files);
        }
    }
};

#endif
