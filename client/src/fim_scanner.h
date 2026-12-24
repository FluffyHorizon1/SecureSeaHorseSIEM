#ifndef FIM_SCANNER_H
#define FIM_SCANNER_H

#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "ascii_tolower.h"

// =============================================================================
// SecureSeaHorse SIEM -- Phase 6: Client-Side FIM Scanner
// =============================================================================
// Provides:
//   - Recursive directory scanning with configurable watch paths
//   - SHA-256 file hashing via OpenSSL (from fim_common.h)
//   - Snapshot comparison: detects adds, modifies, deletes
//   - Configurable exclusion patterns (by extension, path prefix)
//   - Max file size limit: a larger file is reported without a hash
//   - Thread-safe: snapshot stored with mutex for periodic scan thread
// =============================================================================

#include <string>
#include <vector>
#include <deque>
#include <map>
#include <mutex>
#include <set>
#include <chrono>
#include <filesystem>
#include <algorithm>
#include <atomic>

#include "fim_common.h"
#include "wire_parse.h"   // the most one message can hold

namespace fs = std::filesystem;

// =============================================================================
// FIM SCANNER CONFIG
// =============================================================================
struct FimScannerConfig {
    bool enabled = true;

    // Watch paths -- directories and individual files to monitor
    std::vector<std::string> watch_paths;

    // Exclusion patterns
    std::vector<std::string> exclude_extensions;  // e.g. ".tmp", ".log", ".swp"
    std::vector<std::string> exclude_prefixes;    // e.g. "/tmp/", "/proc/"

    // Limits
    uint64_t max_file_size    = 100 * 1024 * 1024;  // 100MB -- larger files are not hashed
    int      max_files        = 50000;                // Safety limit per scan
    size_t   max_report_bytes = seahorse::wire::kMaxPayloadBytes;  // a snapshot goes out as one message
    int      max_depth        = 20;                   // Max directory recursion depth
    int      scan_interval_s  = 300;                  // Seconds between full scans
};

// =============================================================================
// FIM SCANNER
// =============================================================================
class FimScanner {
public:
    explicit FimScanner(const FimScannerConfig& cfg = {})
        : config_(cfg) {}

    // =========================================================================
    // SCAN: Perform a full scan of all watch paths
    // =========================================================================
    // Returns a snapshot of all monitored files with their current hashes.
    // Setting `stop` from another thread ends the scan between files and
    // between read blocks; the snapshot is then incomplete and must not be
    // used.
    // =========================================================================
    std::vector<FimEntry> scan(const std::atomic<bool>* stop = nullptr) {
        stop_ = stop;
        files_scanned_  = 0;
        files_hashed_   = 0;
        scan_errors_    = 0;
        files_left_out_ = 0;

        // Find the files first, then hash the chosen ones.
        Selection sel;
        sel.limit = static_cast<size_t>(std::max(config_.max_files, 0));
        {
            std::lock_guard<std::mutex> lock(mutex_);
            for (const auto& e : baseline_) sel.previous[e.path] = false;
        }
        for (const auto& watch_path : config_.watch_paths) {
            if (stopped()) break;
            try {
                fs::path p(watch_path);
                if (!fs::exists(p)) continue;

                if (fs::is_regular_file(p)) {
                    // Single file watch
                    select_file(p, sel);
                } else if (fs::is_directory(p)) {
                    // Recursive directory scan
                    select_directory(p, sel, 0);
                }
            } catch (const std::exception&) {
                scan_errors_++;
            }
        }
        // Dot directories come last and level by level. A cache or .git can hold
        // more files than everything else together, and must not take the place
        // of other files, nor of ~/.ssh.
        while (!sel.dot_dirs.empty() && !stopped()) {
            const auto next = std::move(sel.dot_dirs.front());
            sel.dot_dirs.pop_front();
            select_directory(next.first, sel, next.second, true);
        }

        // A file that was in the previous snapshot keeps its place. Were the
        // first max_files of the walk taken instead, new files would push
        // watched ones out, and those would be reported as deleted.
        std::vector<std::string> chosen = std::move(sel.known);
        if (chosen.size() > sel.limit) chosen.resize(sel.limit);
        const size_t known = chosen.size();
        for (const auto& path : sel.added) {
            if (chosen.size() < sel.limit) chosen.push_back(path);
            else ++sel.left_out;
        }

        // The message to the server is limited as well. New files leave a little
        // room, so that known ones keep their place when an entry gets longer.
        const size_t room = config_.max_report_bytes - std::min(config_.max_report_bytes, kReportFrameBytes);
        size_t used = 0;
        std::vector<FimEntry> snapshot;
        for (size_t i = 0; i < chosen.size() && !stopped(); ++i) {
            FimEntry entry;
            if (!scan_file(chosen[i], entry)) continue;
            const size_t bytes = report_bytes(entry);
            if (used + bytes > (i < known ? room : room - room / 32)) {
                sel.left_out += chosen.size() - i;
                break;
            }
            used += bytes;
            snapshot.push_back(std::move(entry));
        }
        files_left_out_ = sel.left_out;

        files_scanned_ = static_cast<int>(snapshot.size());
        return snapshot;
    }

    // =========================================================================
    // DIFF: Compare current scan against previous baseline
    // =========================================================================
    // Returns list of changes (additions, modifications, deletions).
    // =========================================================================
    static std::vector<FimChange> diff(const std::vector<FimEntry>& baseline,
                                        const std::vector<FimEntry>& current)
    {
        std::vector<FimChange> changes;

        // Build maps for O(1) lookup
        std::map<std::string, const FimEntry*> base_map;
        std::map<std::string, const FimEntry*> curr_map;

        for (const auto& e : baseline) base_map[e.path] = &e;
        for (const auto& e : current)  curr_map[e.path] = &e;

        // Check for additions and modifications
        for (const auto& [path, curr_entry] : curr_map) {
            auto it = base_map.find(path);
            if (it == base_map.end()) {
                // New file -- ADDED
                FimChange c;
                c.type      = FimChangeType::FIM_ADDED;
                c.path      = path;
                c.new_hash  = curr_entry->sha256;
                c.new_size  = curr_entry->size_bytes;
                c.new_mtime = curr_entry->mtime_epoch;
                c.old_size  = 0;
                c.old_mtime = 0;
                changes.push_back(std::move(c));
            } else {
                // Exists in both -- check if modified
                const FimEntry* base_entry = it->second;
                if (base_entry->sha256 != curr_entry->sha256) {
                    FimChange c;
                    c.type      = FimChangeType::FIM_MODIFIED;
                    c.path      = path;
                    c.old_hash  = base_entry->sha256;
                    c.new_hash  = curr_entry->sha256;
                    c.old_size  = base_entry->size_bytes;
                    c.new_size  = curr_entry->size_bytes;
                    c.old_mtime = base_entry->mtime_epoch;
                    c.new_mtime = curr_entry->mtime_epoch;
                    changes.push_back(std::move(c));
                }
            }
        }

        // Check for deletions
        for (const auto& [path, base_entry] : base_map) {
            if (curr_map.find(path) == curr_map.end()) {
                FimChange c;
                c.type      = FimChangeType::FIM_DELETED;
                c.path      = path;
                c.old_hash  = base_entry->sha256;
                c.old_size  = base_entry->size_bytes;
                c.old_mtime = base_entry->mtime_epoch;
                c.new_size  = 0;
                c.new_mtime = 0;
                changes.push_back(std::move(c));
            }
        }

        return changes;
    }

    // =========================================================================
    // SNAPSHOT MANAGEMENT -- Thread-safe baseline storage
    // =========================================================================
    void update_baseline(const std::vector<FimEntry>& snapshot) {
        std::lock_guard<std::mutex> lock(mutex_);
        baseline_ = snapshot;
        has_baseline_ = true;
    }

    bool get_baseline(std::vector<FimEntry>& out) const {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!has_baseline_) return false;
        out = baseline_;
        return true;
    }

    bool has_baseline() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return has_baseline_;
    }

    // --- Diagnostics ---
    int files_scanned() const { return files_scanned_; }
    int files_hashed() const  { return files_hashed_; }
    int scan_errors() const   { return scan_errors_; }
    // Files found but not in the snapshot, because it reached max_files or
    // max_report_bytes.
    size_t files_left_out() const { return files_left_out_; }
    const FimScannerConfig& config() const { return config_; }

    // What an entry takes up in FimReport::serialize().
    static size_t report_bytes(const FimEntry& e) {
        return e.path.size() + e.sha256.size() + std::to_string(e.size_bytes).size()
             + std::to_string(e.mtime_epoch).size() + 4;
    }

private:
    // More than the first and the last line of a report need.
    static constexpr size_t kReportFrameBytes = 100;

    bool stopped() const { return stop_ && *stop_; }

    FimScannerConfig config_;
    const std::atomic<bool>* stop_ = nullptr;
    mutable std::mutex mutex_;
    std::vector<FimEntry> baseline_;
    bool has_baseline_ = false;

    std::atomic<int> files_scanned_{0};
    std::atomic<int> files_hashed_{0};
    std::atomic<int> scan_errors_{0};
    std::atomic<size_t> files_left_out_{0};

    // Files found by the walk. Paths are absolute, with '/' as separator.
    struct Selection {
        size_t limit = 0;
        std::map<std::string, bool> previous;  // last snapshot; true once found again
        std::vector<std::string> known;        // found again
        std::vector<std::string> added;        // new, at most `limit`
        std::set<std::string> added_paths;     // the same: watch paths can overlap
        std::deque<std::pair<fs::path, int>> dot_dirs;  // still to walk, with their depth
        size_t left_out = 0;
    };

    // -------------------------------------------------------------------------
    // SELECT A SINGLE FILE
    // -------------------------------------------------------------------------
    void select_file(const fs::path& filepath, Selection& sel) {
        // Check exclusions
        std::string ext = filepath.extension().string();
        std::transform(ext.begin(), ext.end(), ext.begin(), seahorse_ascii_tolower);
        for (const auto& excl : config_.exclude_extensions) {
            if (ext == excl) return;
        }

        std::string abs_path = fs::absolute(filepath).string();
        // Normalize path separators
        std::replace(abs_path.begin(), abs_path.end(), '\\', '/');

        for (const auto& prefix : config_.exclude_prefixes) {
            if (abs_path.find(prefix) == 0) return;
        }

        const auto prev = sel.previous.find(abs_path);
        if (prev != sel.previous.end()) {
            if (!prev->second) sel.known.push_back(abs_path);
            prev->second = true;
        } else if (sel.added_paths.count(abs_path) == 0) {
            if (sel.added.size() < sel.limit) {
                sel.added_paths.insert(abs_path);
                sel.added.push_back(std::move(abs_path));
            } else {
                ++sel.left_out;
            }
        }
    }

    // -------------------------------------------------------------------------
    // SCAN A SINGLE FILE. False when there is nothing to report.
    // -------------------------------------------------------------------------
    bool scan_file(const std::string& path, FimEntry& entry) {
        try {
            const fs::path filepath(path);
            if (!fs::is_regular_file(filepath)) return false;

            // Get modification time (one stat call before hashing)
            auto ftime = fs::last_write_time(filepath);
            auto duration = ftime.time_since_epoch();
            auto seconds = std::chrono::duration_cast<std::chrono::seconds>(duration);

            entry.path        = path;
            entry.mtime_epoch = seconds.count();

            // A file above max_file_size is reported without a hash. Left out,
            // one that has grown past the limit would look deleted.
            entry.size_bytes = fs::file_size(filepath);
            if (entry.size_bytes <= config_.max_file_size) {
                // Hash + measure in a single pass.
                uint64_t actual_size = 0;
                entry.sha256 = sha256_file(path, config_.max_file_size, &actual_size, stop_);
                if (!entry.sha256.empty()) {
                    files_hashed_++;
                    entry.size_bytes = actual_size;  // Use actually-read size, not pre-flight
                } else {
                    // Unreadable or gone, unless it outgrew the limit meanwhile.
                    entry.size_bytes = fs::file_size(filepath);
                    if (entry.size_bytes <= config_.max_file_size) {
                        scan_errors_++;
                        return false;
                    }
                }
            }
            return true;

        } catch (...) {
            scan_errors_++;
            return false;
        }
    }

    // -------------------------------------------------------------------------
    // WALK A DIRECTORY RECURSIVELY. Dot directories, and everything below one,
    // are put off.
    // -------------------------------------------------------------------------
    void select_directory(const fs::path& dir, Selection& sel, int depth, bool in_dot_dir = false) {
        if (depth >= config_.max_depth) return;

        try {
            for (const auto& entry : fs::directory_iterator(dir,
                    fs::directory_options::skip_permission_denied)) {
                if (stopped()) return;

                try {
                    if (entry.is_regular_file()) {
                        select_file(entry.path(), sel);
                    } else if (entry.is_directory()) {
                        // Skip symlinks to prevent infinite loops
                        if (entry.is_symlink()) continue;

                        if (in_dot_dir || entry.path().filename().string().front() == '.')
                            sel.dot_dirs.emplace_back(entry.path(), depth + 1);
                        else
                            select_directory(entry.path(), sel, depth + 1);
                    }
                } catch (...) {
                    scan_errors_++;
                }
            }
        } catch (...) {
            scan_errors_++;
        }
    }
};

#endif
