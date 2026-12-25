#ifndef BRUTE_FORCE_TRACKER_H
#define BRUTE_FORCE_TRACKER_H

// Counts failed logins per device and source address in forwarded auth logs, so
// that a brute force incident names the address to block.
//
// The result can block an address, and an attacker chooses the username in the
// log line. So the address is only taken from the place where sshd or Windows
// writes it, and a line in any other shape is ignored.

#include "ir_guardrails.h"
#include "log_batch.h"

#include <cstdint>
#include <deque>
#include <functional>
#include <iterator>
#include <map>
#include <mutex>
#include <regex>
#include <string>
#include <utility>
#include <vector>

namespace seahorse {

// The remote address of a failed login, or "" if the record is something else.
inline std::string failed_login_source(const LogRecord& rec) {
    std::string ip;
    std::smatch m;
    if (rec.source.rfind("windows", 0) == 0) {
        // Windows escapes < and > in values, so a username cannot forge a tag.
        static const std::regex id_rx(R"(<EventID(?:\s[^>]{0,64})?>\s*4625\s*</EventID>)");
        static const std::regex ip_rx(R"(<Data Name=["']IpAddress["']>([0-9A-Fa-f:.]{2,45})</Data>)");
        if (rec.text.size() > 65536 || !std::regex_search(rec.text, id_rx)
            || !std::regex_search(rec.text, m, ip_rx)) return "";
        ip = m[1].str();
    } else {
        // The username may contain " from 192.0.2.1 port 1 ssh2". The greedy .*
        // and the anchors take the last address, which is the one sshd added.
        static const std::regex ssh_rx(
            R"(^(?:[A-Z][a-z]{2} +\d{1,2} [\d:]{8}|\d{4}-\d\d-\d\dT\S{8,24}) \S+ )"
            R"(sshd(?:-session)?\[\d+\]: Failed password for .* from ([0-9A-Fa-f:.]{2,45}) port \d{1,5}(?: ssh2)?\s*$)");
        if (rec.text.size() > 1024 || !std::regex_match(rec.text, m, ssh_rx)) return "";
        ip = m[1].str();
    }
    IpAddr a;
    return parse_ip(ip, a) ? a.str() : "";
}

class BruteForceTracker {
public:
    static constexpr size_t  kFailures = 5;            // same as the auth_failure alert
    static constexpr int64_t kWindowMs = 300 * 1000;
    static constexpr size_t  kMaxSources = 10000;

    // Addresses that reached the limit with this batch. now_ms is the server's
    // clock; the agent's timestamps are not trusted.
    std::vector<std::string> ingest(const LogBatch& batch, int64_t now_ms) {
        std::vector<std::string> hits;
        std::lock_guard<std::mutex> lock(mutex_);
        for (const LogRecord& rec : batch.records) {
            const std::string ip = failed_login_source(rec);
            if (ip.empty()) continue;
            const auto key = std::make_pair(batch.device_id, ip);
            if (!seen_.count(key) && seen_.size() >= kMaxSources) {
                prune(now_ms);
                if (seen_.size() >= kMaxSources) continue;
            }
            auto& fails = seen_[key];
            drop_old(fails, now_ms);
            // Hosts often write the same line to auth.log and syslog.
            const size_t h = std::hash<std::string>{}(rec.text);
            bool repeat = false;
            for (const auto& f : fails) repeat = repeat || f.second == h;
            if (repeat) continue;
            fails.emplace_back(now_ms, h);
            if (fails.size() >= kFailures) {
                hits.push_back(ip);
                seen_.erase(key);
            }
        }
        return hits;
    }

private:
    using Fails = std::deque<std::pair<int64_t, size_t>>;   // time, hash of the line

    static void drop_old(Fails& f, int64_t now_ms) {
        while (!f.empty() && now_ms - f.front().first >= kWindowMs) f.pop_front();
    }
    void prune(int64_t now_ms) {
        for (auto it = seen_.begin(); it != seen_.end();) {
            drop_old(it->second, now_ms);
            it = it->second.empty() ? seen_.erase(it) : std::next(it);
        }
    }

    std::mutex mutex_;
    std::map<std::pair<int32_t, std::string>, Fails> seen_;
};

} // namespace seahorse

#endif
