#ifndef PROCESS_MONITOR_H
#define PROCESS_MONITOR_H

#include "wire_parse.h"
#include "ascii_tolower.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif

// =============================================================================
// SecureSeaHorse SIEM -- Phase 11: Process Monitor (Client-Side)
// =============================================================================
// Provides:
//   - Process enumeration (PID, name, path, user, parent PID, CPU, memory)
//   - Snapshot comparison: detect new/terminated processes between scans
//   - Suspicious process detection: unsigned, high privilege, known bad names
//   - Text serialization for wire protocol (MSG_PROCESS_REPORT)
//   - Windows: CreateToolhelp32Snapshot / Linux: /proc filesystem
// =============================================================================

#include <string>
#include <vector>
#include <map>
#include <set>
#include <mutex>
#include <chrono>
#include <sstream>
#include <algorithm>
#include <cstdint>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#pragma comment(lib, "psapi.lib")
#else
#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>
#include <fstream>
#include <cstring>
#endif

// =============================================================================
// PROCESS ENTRY
// =============================================================================
struct ProcessEntry {
    uint32_t    pid          = 0;
    uint32_t    ppid         = 0;     // Parent PID
    std::string name;                  // "svchost.exe", "sshd"
    std::string path;                  // Full executable path
    std::string user;                  // Owner username
    std::string cmdline;               // Command line arguments
    uint64_t    memory_bytes = 0;      // Working set / RSS
    double      cpu_percent  = 0.0;    // Approximate CPU usage
    int64_t     start_time   = 0;      // Process start timestamp (epoch ms)
    bool        is_elevated  = false;  // Running as admin/root
};

// =============================================================================
// PROCESS CHANGE
// =============================================================================
enum class ProcessChangeType {
    PROC_NEW,          // New process since last scan
    PROC_TERMINATED,   // Process ended since last scan
    PROC_SUSPICIOUS    // Flagged as suspicious
};

struct ProcessChange {
    ProcessChangeType type = ProcessChangeType::PROC_NEW;
    ProcessEntry      process;
    std::string       reason;   // Why flagged (for suspicious)
};

// =============================================================================
// PROCESS REPORT -- Sent over the wire
// =============================================================================
struct ProcessReport {
    int32_t     device_id     = 0;
    int64_t     timestamp_ms  = 0;
    uint32_t    total_count   = 0;
    std::vector<ProcessEntry> processes;
    std::vector<ProcessChange> changes;
};

// =============================================================================
// PROCESS MONITOR CONFIG
// =============================================================================
// Row limits for deserialize_process_report(). The agent's scan() returns at
// most max_processes entries (this constant), and diff() emits at most one
// "new" and one "suspicious" change per current process and one "terminated"
// change per process of the previous scan. A report with more rows did not
// come from the agent and is rejected.
inline constexpr uint32_t kProcessReportMaxEntries = 5000;
inline constexpr uint32_t kProcessReportMaxChanges = 3 * kProcessReportMaxEntries;

struct ProcessMonitorConfig {
    bool     enabled          = true;
    int      scan_interval_s  = 60;       // How often to scan (seconds)
    uint32_t max_processes    = kProcessReportMaxEntries;  // Safety cap
    bool     track_cmdline    = true;      // Capture command line args
    bool     detect_suspicious = true;     // Enable heuristic detection
    std::vector<std::string> suspicious_names;   // Names to flag
    std::vector<std::string> watched_paths;      // Paths to watch closely
};

// =============================================================================
// SERIALIZATION: ProcessReport -> text for wire protocol
// =============================================================================
// Format:
//   PROC|<device_id>|<timestamp_ms>|<count>
//   <pid>|<ppid>|<name>|<path>|<user>|<memory>|<elevated>|<cmdline_b64>
//   ...
//   PROC_CHANGES|<change_count>
//   <type>|<pid>|<name>|<reason>
//   ...
//   PROC_END
// =============================================================================
// Names, paths and command lines are chosen by whoever starts the process.
// The report is one row per line with '|' between fields, so a newline or a
// '|' in one of them would break or forge a row; other control characters
// would reach the server's log.
inline std::string clean_process_field(std::string v) {
    for (char& c : v) {
        const unsigned char u = static_cast<unsigned char>(c);
        if (u < 0x20 || u == 0x7f || c == '|') c = ' ';
    }
    return v;
}

inline std::string serialize_process_report(const ProcessReport& r) {
    std::ostringstream oss;
    oss << "PROC|" << r.device_id << "|" << r.timestamp_ms << "|" << r.processes.size() << "\n";

    for (const auto& p : r.processes) {
        oss << p.pid << "|" << p.ppid << "|" << clean_process_field(p.name) << "|"
            << clean_process_field(p.path) << "|" << clean_process_field(p.user) << "|"
            << p.memory_bytes << "|" << (p.is_elevated ? 1 : 0) << "|"
            << clean_process_field(p.cmdline) << "\n";
    }

    oss << "PROC_CHANGES|" << r.changes.size() << "\n";
    for (const auto& c : r.changes) {
        std::string type_str;
        switch (c.type) {
            case ProcessChangeType::PROC_NEW:        type_str = "new"; break;
            case ProcessChangeType::PROC_TERMINATED: type_str = "terminated"; break;
            case ProcessChangeType::PROC_SUSPICIOUS: type_str = "suspicious"; break;
        }
        oss << type_str << "|" << c.process.pid << "|" << clean_process_field(c.process.name)
            << "|" << clean_process_field(c.reason) << "\n";
    }
    oss << "PROC_END\n";
    return oss.str();
}

inline ProcessReport deserialize_process_report(const std::string& data) {
    ProcessReport r;
    std::istringstream iss(data);
    std::string line;

    // Header: PROC|device_id|timestamp|count
    if (!std::getline(iss, line)) return r;
    if (line.substr(0, 5) != "PROC|") return r;
    {
        std::istringstream hdr(line.substr(5));
        std::string tok;
        if (std::getline(hdr, tok, '|')) r.device_id = seahorse::wire::to_i32(tok);
        if (std::getline(hdr, tok, '|')) r.timestamp_ms = seahorse::wire::to_i64(tok);
        if (std::getline(hdr, tok, '|')) r.total_count = seahorse::wire::to_u32(tok);
    }
    if (r.total_count > kProcessReportMaxEntries) return ProcessReport{};

    // Process entries. Empty and short lines use up a slot but add no row.
    for (uint32_t i = 0; i < r.total_count && std::getline(iss, line); i++) {
        if (line.substr(0, 12) == "PROC_CHANGES") break;
        if (seahorse::wire::field_count(line) < 8) continue;
        ProcessEntry p;
        std::istringstream row(line);
        std::string tok;
        if (std::getline(row, tok, '|')) p.pid = seahorse::wire::to_u32(tok);
        if (std::getline(row, tok, '|')) p.ppid = seahorse::wire::to_u32(tok);
        if (std::getline(row, tok, '|')) p.name = tok;
        if (std::getline(row, tok, '|')) p.path = tok;
        if (std::getline(row, tok, '|')) p.user = tok;
        if (std::getline(row, tok, '|')) p.memory_bytes = seahorse::wire::to_u64(tok);
        if (std::getline(row, tok, '|')) p.is_elevated = (tok == "1");
        if (std::getline(row, tok, '|')) p.cmdline = tok;
        r.processes.push_back(std::move(p));
    }

    // Changes
    if (std::getline(iss, line)) {
        if (line.substr(0, 12) == "PROC_CHANGES") {
            uint32_t change_count = 0;
            auto bar = line.find('|');
            if (bar != std::string::npos)
                change_count = seahorse::wire::to_u32(line.substr(bar + 1));
            if (change_count > kProcessReportMaxChanges) return ProcessReport{};
            for (uint32_t i = 0; i < change_count && std::getline(iss, line); i++) {
                if (line == "PROC_END") break;
                if (seahorse::wire::field_count(line) < 4) continue;
                ProcessChange c;
                std::istringstream crow(line);
                std::string tok;
                if (std::getline(crow, tok, '|')) {
                    if (tok == "new") c.type = ProcessChangeType::PROC_NEW;
                    else if (tok == "terminated") c.type = ProcessChangeType::PROC_TERMINATED;
                    else c.type = ProcessChangeType::PROC_SUSPICIOUS;
                }
                if (std::getline(crow, tok, '|')) c.process.pid = seahorse::wire::to_u32(tok);
                if (std::getline(crow, tok, '|')) c.process.name = tok;
                if (std::getline(crow, tok, '|')) c.reason = tok;
                r.changes.push_back(std::move(c));
            }
        }
    }

    return r;
}

#ifndef _WIN32
// How much of a command line is kept. A process can carry megabytes of
// arguments, and one of them used to push the whole report over the frame
// limit. Both ends are kept because padding can hide either one.
inline constexpr size_t kCmdlineHeadBytes = 3072;
inline constexpr size_t kCmdlineTailBytes = 1024;

// Up to `want` bytes at `offset`; fewer at the end of the file or on an error.
inline std::string read_file_at(int fd, size_t offset, size_t want) {
    std::string out(want, '\0');
    size_t got = 0;
    while (got < want) {
        const ssize_t n = pread(fd, &out[got], want - got, static_cast<off_t>(offset + got));
        if (n <= 0) break;
        got += static_cast<size_t>(n);
    }
    out.resize(got);
    return out;
}

// /proc/<pid>/cmdline with spaces for the NULs between arguments. Anything
// longer than the two limits together is cut in the middle, with a mark that
// says how much is missing. The same command line always gives the same text.
inline std::string read_proc_cmdline(const std::string& path) {
    const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return std::string();
    std::string out = read_file_at(fd, 0, kCmdlineHeadBytes + kCmdlineTailBytes + 1);
    if (out.size() > kCmdlineHeadBytes + kCmdlineTailBytes) {
        // procfs gives no size, so probe single bytes for the end instead of
        // reading everything a process put there.
        size_t least = out.size();
        size_t most = 2 * least;
        while (most < (size_t{1} << 30) && read_file_at(fd, most, 1).size() == 1) {
            least = most + 1;
            most *= 2;
        }
        while (least < most) {
            const size_t mid = least + (most - least) / 2;
            if (read_file_at(fd, mid, 1).size() == 1) least = mid + 1;
            else most = mid;
        }
        const std::string tail = read_file_at(fd, least - kCmdlineTailBytes, kCmdlineTailBytes);
        out.resize(kCmdlineHeadBytes);
        out += " [... " + std::to_string(least - kCmdlineHeadBytes - kCmdlineTailBytes)
             + " bytes left out ...] " + tail;
    }
    close(fd);
    std::replace(out.begin(), out.end(), '\0', ' ');
    return out;
}
#endif

// =============================================================================
// PROCESS SCANNER -- Platform-specific enumeration
// =============================================================================
class ProcessScanner {
public:
    explicit ProcessScanner(const ProcessMonitorConfig& cfg = {})
        : config_(cfg)
    {
        if (config_.suspicious_names.empty()) {
            config_.suspicious_names = {
                "mimikatz", "lazagne", "procdump", "psexec",
                "nc.exe", "ncat", "netcat", "nmap",
                "powershell_ise", "wscript", "cscript", "mshta",
                "certutil", "bitsadmin", "regsvr32", "rundll32",
                "whoami", "systeminfo", "tasklist", "net.exe",
                "cryptominer", "xmrig", "minerd", "cgminer"
            };
        }
    }

    // =========================================================================
    // SCAN: Enumerate all running processes
    // =========================================================================
    std::vector<ProcessEntry> scan() {
        std::vector<ProcessEntry> procs;

#ifdef _WIN32
        scan_windows(procs);
#else
        scan_linux(procs);
#endif

        // Safety cap
        if (procs.size() > config_.max_processes)
            procs.resize(config_.max_processes);

        return procs;
    }

    // =========================================================================
    // DIFF: Compare current scan to baseline, return changes
    // =========================================================================
    std::vector<ProcessChange> diff(const std::vector<ProcessEntry>& current) {
        std::lock_guard<std::mutex> lock(mutex_);
        std::vector<ProcessChange> changes;

        // Build current PID set
        std::map<uint32_t, const ProcessEntry*> current_map;
        for (const auto& p : current) current_map[p.pid] = &p;

        // Detect new processes
        for (const auto& p : current) {
            if (baseline_pids_.find(p.pid) == baseline_pids_.end()) {
                ProcessChange c;
                c.type = ProcessChangeType::PROC_NEW;
                c.process = p;
                c.reason = "New process started";
                changes.push_back(std::move(c));
            }
        }

        // Detect terminated processes
        for (const auto& kv : baseline_) {
            if (current_map.find(kv.first) == current_map.end()) {
                ProcessChange c;
                c.type = ProcessChangeType::PROC_TERMINATED;
                c.process = kv.second;
                c.reason = "Process terminated";
                changes.push_back(std::move(c));
            }
        }

        // Detect suspicious processes
        if (config_.detect_suspicious) {
            for (const auto& p : current) {
                std::string lower_name = p.name;
                std::transform(lower_name.begin(), lower_name.end(), lower_name.begin(), seahorse_ascii_tolower);

                for (const auto& bad : config_.suspicious_names) {
                    std::string lower_bad = bad;
                    std::transform(lower_bad.begin(), lower_bad.end(), lower_bad.begin(), seahorse_ascii_tolower);
                    if (lower_name.find(lower_bad) != std::string::npos) {
                        ProcessChange c;
                        c.type = ProcessChangeType::PROC_SUSPICIOUS;
                        c.process = p;
                        c.reason = "Matches suspicious name: " + bad;
                        changes.push_back(std::move(c));
                        break;
                    }
                }
            }
        }

        return changes;
    }

    // =========================================================================
    // UPDATE BASELINE
    // =========================================================================
    void update_baseline(const std::vector<ProcessEntry>& procs) {
        std::lock_guard<std::mutex> lock(mutex_);
        baseline_.clear();
        baseline_pids_.clear();
        for (const auto& p : procs) {
            baseline_[p.pid] = p;
            baseline_pids_.insert(p.pid);
        }
    }

    size_t baseline_count() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return baseline_.size();
    }

    // Name and parent PID from the text of /proc/<pid>/stat:
    //   pid (comm) state ppid ...
    // comm is any text the process chose, ')' and newlines included, so it
    // ends at the last ')'. False when the text is not a stat line.
    static bool parse_proc_stat(const std::string& stat, std::string& name, uint32_t& ppid) {
        const auto lp = stat.find('(');
        const auto rp = stat.rfind(')');
        if (lp == std::string::npos || rp == std::string::npos || rp < lp) return false;
        name = stat.substr(lp + 1, rp - lp - 1);
        std::istringstream rest(stat.substr(rp + 1));
        std::string state;
        rest >> state >> ppid;
        return true;
    }

private:
    ProcessMonitorConfig config_;
    mutable std::mutex mutex_;
    std::map<uint32_t, ProcessEntry> baseline_;
    std::set<uint32_t> baseline_pids_;

#ifdef _WIN32
    void scan_windows(std::vector<ProcessEntry>& procs) {
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap == INVALID_HANDLE_VALUE) return;

        PROCESSENTRY32W pe;
        pe.dwSize = sizeof(pe);

        if (Process32FirstW(snap, &pe)) {
            do {
                ProcessEntry p;
                p.pid = pe.th32ProcessID;
                p.ppid = pe.th32ParentProcessID;

                // Convert wide name to narrow
                char narrow[260] = {};
                WideCharToMultiByte(CP_UTF8, 0, pe.szExeFile, -1, narrow, sizeof(narrow), NULL, NULL);
                p.name = narrow;

                // Get full path and memory info
                HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, FALSE, pe.th32ProcessID);
                if (hProc) {
                    // Full path
                    wchar_t wpath[MAX_PATH] = {};
                    DWORD pathLen = MAX_PATH;
                    if (QueryFullProcessImageNameW(hProc, 0, wpath, &pathLen)) {
                        char np[MAX_PATH] = {};
                        WideCharToMultiByte(CP_UTF8, 0, wpath, -1, np, sizeof(np), NULL, NULL);
                        p.path = np;
                    }

                    // Memory
                    PROCESS_MEMORY_COUNTERS pmc;
                    if (GetProcessMemoryInfo(hProc, &pmc, sizeof(pmc))) {
                        p.memory_bytes = pmc.WorkingSetSize;
                    }

                    // Elevation check
                    HANDLE hToken = NULL;
                    if (OpenProcessToken(hProc, TOKEN_QUERY, &hToken)) {
                        TOKEN_ELEVATION elev;
                        DWORD sz = sizeof(elev);
                        if (GetTokenInformation(hToken, TokenElevation, &elev, sizeof(elev), &sz)) {
                            p.is_elevated = (elev.TokenIsElevated != 0);
                        }
                        CloseHandle(hToken);
                    }

                    CloseHandle(hProc);
                }

                procs.push_back(std::move(p));
            } while (Process32NextW(snap, &pe));
        }

        CloseHandle(snap);
    }
#else
    void scan_linux(std::vector<ProcessEntry>& procs) {
        DIR* dir = opendir("/proc");
        if (!dir) return;

        struct dirent* entry;
        while ((entry = readdir(dir)) != nullptr) {
            // Only numeric directories (PIDs)
            bool is_pid = true;
            for (const char* c = entry->d_name; *c; c++) {
                if (*c < '0' || *c > '9') { is_pid = false; break; }
            }
            if (!is_pid) continue;

            uint32_t pid = seahorse::wire::to_u32(entry->d_name);
            ProcessEntry p;
            p.pid = pid;

            std::string proc_dir = "/proc/" + std::string(entry->d_name);

            // Name and PPID from /proc/[pid]/stat
            {
                std::ifstream f(proc_dir + "/stat");
                if (f.is_open()) {
                    std::string stat;
                    std::getline(f, stat, '\0');  // all of it: the name can hold a newline
                    parse_proc_stat(stat, p.name, p.ppid);
                }
            }

            // Exe path from /proc/[pid]/exe symlink
            {
                char link[4096] = {};
                ssize_t len = readlink((proc_dir + "/exe").c_str(), link, sizeof(link) - 1);
                if (len > 0) {
                    link[len] = '\0';
                    p.path = link;
                }
            }

            // Cmdline from /proc/[pid]/cmdline
            if (config_.track_cmdline) p.cmdline = read_proc_cmdline(proc_dir + "/cmdline");

            // Memory from /proc/[pid]/status (VmRSS)
            {
                std::ifstream f(proc_dir + "/status");
                std::string line;
                while (std::getline(f, line)) {
                    if (line.substr(0, 6) == "VmRSS:") {
                        std::istringstream vs(line.substr(6));
                        uint64_t kb = 0;
                        vs >> kb;
                        p.memory_bytes = kb * 1024;
                        break;
                    }
                    if (line.substr(0, 4) == "Uid:") {
                        std::istringstream us(line.substr(4));
                        uint32_t uid = 0;
                        us >> uid;
                        p.is_elevated = (uid == 0);
                    }
                }
            }

            procs.push_back(std::move(p));
        }
        closedir(dir);
    }
#endif
};

#endif
