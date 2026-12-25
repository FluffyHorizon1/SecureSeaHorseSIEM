#ifndef IR_GUARDRAILS_H
#define IR_GUARDRAILS_H

#ifndef NOMINMAX
#define NOMINMAX
#endif

// =============================================================================
// SecureSeaHorse SIEM -- Phase 36: Incident response guardrails
// =============================================================================
// Decides whether an automatic response action may take effect. It never acts.
//   - Allowlist: listed addresses and devices are never blocked or quarantined
//   - Built-in protected ranges (loopback, link-local, multicast, ...)
//   - A device is never blocked on the strength of its own report
//   - Blast-radius cap: at most N new actions per window
//   - Every block expires; the longest lifetime is capped
//   - Dry run: evaluate and audit, change nothing (the default)
//
// Fail-safe rule: anything that cannot be parsed or is missing leads to "do not
// act", never to "act anyway".
//
// Not thread-safe. IncidentResponseEngine calls it with its own mutex held.
// =============================================================================

#include "ip_addr.h"

#include <algorithm>
#include <cstdint>
#include <deque>
#include <set>
#include <string>
#include <vector>

namespace seahorse {

struct IrGuardrailConfig {
    bool        dry_run          = true;
    std::string allowlist;                 // comma-separated IPs and CIDRs
    std::string protected_devices;         // comma-separated device ids
    int         max_actions      = 20;     // new blocks + quarantines per window
    int         window_s         = 600;
    int         max_block_s      = 86400;
    std::string kill_switch_file;          // empty = in-memory only
};

struct IrDecision {
    bool        allowed = false;
    std::string target;           // canonical address
    std::string reason;           // set when refused
};

class IrGuardrails {
public:
    explicit IrGuardrails(const IrGuardrailConfig& cfg = {}) : cfg_(cfg) {
        cfg_.max_actions = std::max(0, cfg_.max_actions);
        cfg_.window_s    = std::max(1, cfg_.window_s);
        cfg_.max_block_s = std::max(1, cfg_.max_block_s);

        for (const std::string& e : ir_split(cfg_.allowlist)) {
            IpRange r;
            if (parse_ip_range(e, r)) allow_.push_back(r);
            else problems_.push_back("ir_allowlist entry is not an IP or CIDR: " + e);
        }
        for (const std::string& e : ir_split(cfg_.protected_devices)) {
            if (e.size() <= 9 && e.find_first_not_of("0123456789") == std::string::npos)
                devices_.insert(static_cast<int32_t>(std::stol(e)));
            else
                problems_.push_back("ir_protected_devices entry is not a device id: " + e);
        }
        if (!cfg_.dry_run && allow_.empty())
            problems_.push_back("ir_allowlist is empty; list the gateway, DNS, this server "
                                "and management addresses before turning ir_dry_run off");
    }

    // A config problem means an address the operator meant to protect may not
    // be protected, so nothing takes effect until it is fixed.
    bool dry_run() const { return cfg_.dry_run || !problems_.empty(); }
    const std::vector<std::string>& problems() const { return problems_; }
    void add_problem(const std::string& p) { problems_.push_back(p); }
    const IrGuardrailConfig& config() const { return cfg_; }
    size_t allowlist_size() const { return allow_.size(); }

    IrDecision check_block(const std::string& target, const std::string& reporter_ip) const {
        IrDecision d;
        const std::string t = ir_trim(target);
        if (t.empty()) { d.reason = "no remote address in the incident"; return d; }
        IpAddr a;
        if (!parse_ip(t, a)) { d.reason = "target is not a single IP address"; return d; }
        d.target = a.str();

        IpAddr self;
        if (parse_ip(ir_trim(reporter_ip), self) && self == a) {
            d.reason = "target is the reporting device's own address"; return d;
        }
        for (const IpRange& r : reserved_ranges()) {
            if (r.contains(a)) { d.reason = "target is in a protected system range"; return d; }
        }
        for (const IpRange& r : allow_) {
            if (r.contains(a)) { d.reason = "target is on ir_allowlist"; return d; }
        }
        d.allowed = true;
        return d;
    }

    IrDecision check_quarantine(int32_t device_id) const {
        IrDecision d;
        d.target = std::to_string(device_id);
        if (device_id <= 0) { d.reason = "no device in the incident"; return d; }
        if (devices_.count(device_id)) { d.reason = "device is in ir_protected_devices"; return d; }
        d.allowed = true;
        return d;
    }

    // Reserve one slot in the sliding window. False = cap reached.
    bool take_slot(int64_t now_ms) {
        prune(now_ms);
        if (recent_.size() >= static_cast<size_t>(cfg_.max_actions)) return false;
        recent_.push_back(now_ms);
        return true;
    }

    size_t slots_used(int64_t now_ms) { prune(now_ms); return recent_.size(); }

    int64_t block_lifetime_ms(int requested_s) const {
        const int s = (requested_s <= 0 || requested_s > cfg_.max_block_s)
                    ? cfg_.max_block_s : requested_s;
        return s * 1000LL;
    }

private:
    IrGuardrailConfig        cfg_;
    std::vector<IpRange>     allow_;
    std::set<int32_t>        devices_;
    std::vector<std::string> problems_;
    std::deque<int64_t>      recent_;

    void prune(int64_t now_ms) {
        // If the wall clock was set back, count old entries from now instead
        // of leaving them in the future, where they would never expire.
        for (int64_t& t : recent_) t = std::min(t, now_ms);
        while (!recent_.empty() && now_ms - recent_.front() >= cfg_.window_s * 1000LL)
            recent_.pop_front();
    }
};

} // namespace seahorse

#endif
