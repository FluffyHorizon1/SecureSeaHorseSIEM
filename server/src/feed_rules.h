#ifndef FEED_RULES_H
#define FEED_RULES_H

// =============================================================================
// SecureSeaHorse SIEM -- Phase 38: block rules from threat intelligence feeds
// =============================================================================
// Turns the IP and CIDR entries of chosen feeds into block rules for agents.
//
// A feed is written by somebody else, so it is not trusted:
//   - only feeds named in feed_block_sources are used; matching is separate
//   - an entry that touches a reserved or internal range, ir_allowlist, or that
//     is too wide is held back and reported, never trimmed to fit
//   - a feed with too many entries, or covering too much address space, is
//     refused as a whole, since that is what a broken or poisoned feed looks like
//   - a feed file that has not been updated for a while gives no rules
//
// Domains, URLs and hashes are not compiled: agents have nothing to block them
// with.
// =============================================================================

#include "ip_addr.h"
#include "threat_intel.h"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <filesystem>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

namespace seahorse {

using FeedTime = std::filesystem::file_time_type;

// How long one answer to an agent keeps a feed rule alive. Agents poll far more
// often, so this only matters when the server is unreachable.
constexpr int64_t kFeedRuleLeaseMs = 3600 * 1000;

struct FeedRuleConfig {
    std::string dir = "feeds";
    std::string sources;                 // comma-separated feed names, no .csv
    std::string min_severity = "high";
    std::string allowlist;               // ir_allowlist
    size_t      max_entries = 5000;      // per feed
    int         max_age_h   = 72;
};

struct FeedRuleSet {
    struct Held { std::string value, reason; };

    std::string              name;
    FeedTime                 updated{};
    std::vector<std::string> rules;      // canonical, none inside another
    std::vector<Held>        held;
    size_t                   skipped = 0;   // below min_severity
    std::string              error;         // not empty: the feed gives no rules
};

inline int feed_severity(const std::string& s) {
    if (s == "critical") return 4;
    if (s == "high")     return 3;
    if (s == "medium")   return 2;
    if (s == "low")      return 1;
    return 0;
}

inline FeedRuleSet compile_feed(const FeedRuleConfig& cfg, const std::string& name) {
    FeedRuleSet out;
    out.name = name;
    const std::string path = (std::filesystem::path(cfg.dir) / (name + ".csv")).string();
    if (feed_severity(cfg.min_severity) == 0) {
        out.error = "feed_block_min_severity is not low, medium, high or critical";
        return out;
    }
    std::error_code ec;
    out.updated = std::filesystem::last_write_time(path, ec);
    if (ec) { out.error = "cannot read " + path; return out; }

    std::vector<IpRange> allow;
    for (const std::string& e : ir_split(cfg.allowlist)) {
        IpRange r;
        if (parse_ip_range(e, r)) allow.push_back(r);
    }

    IoCStore store;
    store.load_feed(path, name);
    std::vector<IpRange> ranges;
    store.for_each_network([&](const IoCEntry& e) {
        if (feed_severity(e.severity) < feed_severity(cfg.min_severity)) { ++out.skipped; return; }
        IpRange r;
        std::string why;
        if (!parse_ip_range(e.value, r)) why = "not an IP address or range";
        else why = range_refusal(r);
        if (why.empty() && overlaps_any(r, private_ranges())) why = "internal address";
        if (why.empty() && overlaps_any(r, allow)) why = "touches ir_allowlist";
        if (why.empty()) ranges.push_back(r.canonical());
        else out.held.push_back({e.value, why});
    });

    if (ranges.size() > cfg.max_entries) {
        out.error = std::to_string(ranges.size()) + " entries, more than feed_block_max_entries";
        return out;
    }

    // Widest first, so an entry inside another one is always seen after it.
    std::sort(ranges.begin(), ranges.end(), [](const IpRange& a, const IpRange& b) {
        return a.prefix != b.prefix ? a.prefix < b.prefix : a.base.bytes < b.base.bytes;
    });
    std::vector<IpRange> kept;
    double v4 = 0, v6 = 0;               // share of each address space
    for (const IpRange& r : ranges) {
        if (overlaps_any(r, kept)) continue;
        kept.push_back(r);
        if (r.is_v4()) v4 += std::ldexp(1.0, 96 - r.prefix);
        else           v6 += std::ldexp(1.0, -r.prefix);
    }
    if (v4 > 1.0 / 64 || v6 > 1.0 / 512) {
        out.error = "covers too much of the internet";
        return out;
    }
    for (const IpRange& r : kept) out.rules.push_back(r.str());
    return out;
}

class FeedRules {
public:
    explicit FeedRules(FeedRuleConfig cfg) : cfg_(std::move(cfg)) { compile(); }

    void compile() {
        auto next = std::make_shared<std::vector<FeedRuleSet>>();
        for (const std::string& name : ir_split(cfg_.sources)) next->push_back(compile_feed(cfg_, name));
        std::lock_guard<std::mutex> lock(mutex_);
        sets_ = std::move(next);
    }

    std::shared_ptr<const std::vector<FeedRuleSet>> sets() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return sets_;
    }

    // A time in the future is a wrong clock, not a fresh feed.
    bool stale(const FeedRuleSet& s, FeedTime now = FeedTime::clock::now()) const {
        const auto age = now - s.updated;
        return age > std::chrono::hours(cfg_.max_age_h) || age < -std::chrono::hours(1);
    }

    // Rule -> feed name, from every feed that is healthy right now.
    std::map<std::string, std::string> active(FeedTime now = FeedTime::clock::now()) const {
        std::map<std::string, std::string> out;
        const auto all = sets();
        for (const FeedRuleSet& s : *all) {
            if (!s.error.empty() || stale(s, now)) continue;
            for (const std::string& r : s.rules) out.emplace(r, s.name);
        }
        return out;
    }

private:
    FeedRuleConfig     cfg_;
    mutable std::mutex mutex_;
    std::shared_ptr<const std::vector<FeedRuleSet>> sets_;
};

} // namespace seahorse

#endif
