#ifndef FIM_COMMON_H
#define FIM_COMMON_H

#ifndef NOMINMAX
#define NOMINMAX
#endif

// =============================================================================
// SecureSeaHorse SIEM -- Phase 6: File Integrity Monitoring -- Common Types
// =============================================================================
// Shared by client (scanner) and server (monitor).
// Provides:
//   - FimEntry: hash record for a single file
//   - FimReport: collection of entries + device metadata
//   - Serialization/deserialization (text-based, pipe-delimited)
//   - SHA-256 file hashing via OpenSSL
// =============================================================================

#include <string>
#include <vector>
#include <sstream>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <algorithm>
#include <iomanip>
#include <atomic>

#include <openssl/evp.h>

#ifndef _WIN32
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

// =============================================================================
// FIM ENTRY -- Hash record for a single file
// =============================================================================
struct FimEntry {
    std::string path;          // Absolute file path
    std::string sha256;        // Hex-encoded SHA-256 hash (64 chars); empty when too large to hash
    uint64_t    size_bytes  = 0;  // File size in bytes
    int64_t     mtime_epoch = 0;  // Last modification time (Unix epoch seconds)

    bool operator==(const FimEntry& o) const {
        return path == o.path && sha256 == o.sha256 &&
               size_bytes == o.size_bytes && mtime_epoch == o.mtime_epoch;
    }
    bool operator!=(const FimEntry& o) const { return !(*this == o); }
};

// =============================================================================
// FIM CHANGE -- Detected change between baseline and current scan
// =============================================================================
enum class FimChangeType {
    FIM_ADDED,       // New file not in baseline
    FIM_MODIFIED,    // File exists but hash changed
    FIM_DELETED,     // File in baseline but missing from current scan
};

inline std::string fim_change_str(FimChangeType t) {
    switch (t) {
        case FimChangeType::FIM_ADDED:    return "added";
        case FimChangeType::FIM_MODIFIED: return "modified";
        case FimChangeType::FIM_DELETED:  return "deleted";
        default:                          return "unknown";
    }
}

struct FimChange {
    FimChangeType type      = FimChangeType::FIM_ADDED;
    std::string   path;
    std::string   old_hash;     // Empty for FIM_ADDED
    std::string   new_hash;     // Empty for FIM_DELETED
    uint64_t      old_size   = 0;
    uint64_t      new_size   = 0;
    int64_t       old_mtime  = 0;
    int64_t       new_mtime  = 0;
};

// =============================================================================
// FIM REPORT -- Serializable snapshot from client to server
// =============================================================================
// Wire format (text, one line per entry):
//   Header line:  FIM|<device_id>|<timestamp_ms>|<entry_count>
//   Entry lines:  <path>|<sha256>|<size_bytes>|<mtime_epoch>
//   Terminator:   FIM_END
// =============================================================================
// Entry limit for FimReport::deserialize(): the agent's default fim_max_files
// (client.conf). Nearly every entry carries a 64-character hash (a file above
// fim_max_file_size has an empty one), so a snapshot of that many files does
// not fit in one frame anyway; a report with more entries is rejected.
inline constexpr size_t kFimReportMaxEntries = 50000;

struct FimReport {
    int32_t device_id    = 0;
    int64_t timestamp_ms = 0;
    std::vector<FimEntry> entries;

    // Serialize to text for v2 message payload
    std::string serialize() const {
        std::ostringstream oss;
        oss << "FIM|" << device_id << "|" << timestamp_ms << "|" << entries.size() << "\n";
        for (const auto& e : entries) {
            oss << e.path << "|" << e.sha256 << "|" << e.size_bytes << "|" << e.mtime_epoch << "\n";
        }
        oss << "FIM_END\n";
        return oss.str();
    }

    // Deserialize from text
    static bool deserialize(const std::string& data, FimReport& out) {
        std::istringstream iss(data);
        std::string line;

        // Parse header
        if (!std::getline(iss, line)) return false;
        std::vector<std::string> header = split(line, '|');
        if (header.size() < 4 || header[0] != "FIM") return false;

        try {
            out.device_id    = std::stoi(header[1]);
            out.timestamp_ms = std::stoll(header[2]);
            size_t count     = std::stoull(header[3]);
            out.entries.clear();
            // count is only a reserve hint. The shortest stored entry is
            // "||0|0\n" (empty path and hash, one digit each for size and
            // mtime). Reserving more slots than the body can hold is how a
            // hostile count becomes a multi-gigabyte allocation.
            constexpr size_t kFimEntryMinBytes = 6;
            const size_t cap = data.size() / kFimEntryMinBytes;
            if (count > cap) count = cap;
            if (count > kFimReportMaxEntries) count = kFimReportMaxEntries;
            out.entries.reserve(count);
        } catch (...) {
            return false;
        }

        // Parse entries
        while (std::getline(iss, line)) {
            if (line == "FIM_END") break;
            if (line.empty()) continue;

            std::vector<std::string> fields = split(line, '|');
            if (fields.size() < 4) continue;

            FimEntry entry;
            entry.path       = fields[0];
            entry.sha256     = fields[1];
            try {
                entry.size_bytes  = std::stoull(fields[2]);
                entry.mtime_epoch = std::stoll(fields[3]);
            } catch (...) {
                continue;
            }
            if (out.entries.size() >= kFimReportMaxEntries) return false;
            out.entries.push_back(std::move(entry));
        }

        return true;
    }

private:
    static std::vector<std::string> split(const std::string& s, char delim) {
        std::vector<std::string> parts;
        std::istringstream iss(s);
        std::string part;
        while (std::getline(iss, part, delim)) {
            parts.push_back(part);
        }
        return parts;
    }
};

// =============================================================================
// SHA-256 FILE HASHING -- Using OpenSSL EVP API
// Single-open design: caller passes in an upper size bound. We open the file
// once, verify the size as we stream, and abort the hash (returning "") if
// the file grew beyond the bound. This eliminates the TOCTOU race where a
// fs::file_size() check and a subsequent open() could observe different files.
// On success, actual_size_out receives the exact streamed byte count.
//
// Only regular files are hashed. The caller has checked that, but whoever can
// write to the directory can put a FIFO or a device there before the open, and
// a plain open of a FIFO waits for a writer that never comes. O_NONBLOCK
// opens it at once and fstat() then turns it away.
//
// Setting `stop` from another thread ends the hash at the next block; the
// result is "".
// =============================================================================
inline std::string sha256_file(const std::string& filepath,
                               uint64_t max_bytes = 0,
                               uint64_t* actual_size_out = nullptr,
                               const std::atomic<bool>* stop = nullptr) {
#ifdef _WIN32
    std::ifstream file(filepath, std::ios::binary);
    if (!file.is_open()) return "";
    // Bytes read, 0 at the end, negative on an error.
    auto read_block = [&file](char* out, size_t size) -> long long {
        file.read(out, static_cast<std::streamsize>(size));
        if (file.bad()) return -1;
        return static_cast<long long>(file.gcount());
    };
#else
    struct Descriptor {
        int fd;
        ~Descriptor() { if (fd >= 0) close(fd); }
    };
    const Descriptor file{ open(filepath.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC) };
    struct stat st {};
    if (file.fd < 0 || fstat(file.fd, &st) != 0 || !S_ISREG(st.st_mode)) return "";
    auto read_block = [&file](char* out, size_t size) -> long long {
        ssize_t n = 0;
        do { n = read(file.fd, out, size); } while (n < 0 && errno == EINTR);
        return static_cast<long long>(n);
    };
#endif

    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) return "";

    if (EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) != 1) {
        EVP_MD_CTX_free(ctx);
        return "";
    }

    char buf[8192];
    uint64_t total = 0;
    for (;;) {
        const long long got = read_block(buf, sizeof(buf));
        if (got == 0) break;
        if (got < 0 || (stop && *stop)) {
            EVP_MD_CTX_free(ctx);
            return "";
        }
        const size_t chunk = static_cast<size_t>(got);
        total += chunk;
        // Enforce size bound on the fly so we never hash a file that was
        // enlarged between probe and hash.
        if (max_bytes > 0 && total > max_bytes) {
            EVP_MD_CTX_free(ctx);
            return "";
        }
        if (EVP_DigestUpdate(ctx, buf, chunk) != 1) {
            EVP_MD_CTX_free(ctx);
            return "";
        }
    }

    unsigned char hash[EVP_MAX_MD_SIZE];
    unsigned int hash_len = 0;
    if (EVP_DigestFinal_ex(ctx, hash, &hash_len) != 1) {
        EVP_MD_CTX_free(ctx);
        return "";
    }
    EVP_MD_CTX_free(ctx);

    if (actual_size_out) *actual_size_out = total;

    // Convert to hex string
    std::ostringstream hex;
    hex << std::hex << std::setfill('0');
    for (unsigned int i = 0; i < hash_len; i++) {
        hex << std::setw(2) << static_cast<int>(hash[i]);
    }
    return hex.str();
}

#endif
