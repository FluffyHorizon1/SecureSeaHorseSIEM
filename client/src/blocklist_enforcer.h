#ifndef BLOCKLIST_ENFORCER_H
#define BLOCKLIST_ENFORCER_H

// =============================================================================
// SecureSeaHorse SIEM -- Phase 37: endpoint blocklist enforcer (dry run only)
// =============================================================================
// Holds the blocks this agent would apply. There is no firewall code here: it
// decides and logs, and that is all.
//
// The server's list is not trusted blindly. The agent keeps its own allowlist
// and never accepts a block on a reserved range, the SIEM server or one of its
// own addresses, so a mistaken or hostile list cannot cut the host off.
// Blocks lapse on the agent's own monotonic clock if the server goes away.
// =============================================================================

#include "blocklist_wire.h"

#include <algorithm>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <vector>

namespace seahorse {

class BlocklistEnforcer {
public:
    using Log = std::function<void(bool warn, const std::string&)>;

    // server_key: the public half of the server's blocklist signing key.
    BlocklistEnforcer(PkeyPtr server_key, const std::string& allowlist, Log log)
        : key_(std::move(server_key)), log_(std::move(log)) {
        if (!key_) problems_.push_back("enforcer_pubkey is not a readable Ed25519 public key");
        for (const std::string& e : ir_split(allowlist)) {
            IpRange r;
            if (parse_ip_range(e, r)) allow_.push_back(r);
            else problems_.push_back("enforcer_allowlist entry is not an IP or CIDR: " + e);
        }
    }

    // Not empty: the caller must not start the enforcer.
    const std::vector<std::string>& problems() const { return problems_; }

    // The SIEM server and this host's own addresses. Set on every connection,
    // since they can change while the agent runs. Applies to live blocks too.
    void set_keep_open(const std::vector<std::string>& addrs) {
        std::lock_guard<std::mutex> lock(mutex_);
        keep_.clear();
        for (const std::string& s : addrs) {
            IpAddr a;
            if (parse_ip(s, a)) keep_.push_back(a.str());
        }
        for (auto it = active_.begin(); it != active_.end();) {
            if (refusal(it->first).empty()) { ++it; continue; }
            log_(false, "DRY RUN: would unblock " + it->first + " (now a keep-open address)");
            it = active_.erase(it);
        }
    }

    // Payload for MSG_BLOCKLIST_REQ. Empty if no nonce could be made.
    std::string request(int32_t device_id) {
        std::lock_guard<std::mutex> lock(mutex_);
        device_id_ = device_id;
        nonce_ = blocklist_nonce();
        return nonce_.empty() ? "" : build_blocklist_request(device_id, nonce_);
    }

    // Payload of MSG_BLOCKLIST. A rejected list changes nothing: current blocks
    // stay until they lapse.
    bool on_reply(const std::string& payload, int64_t now_ms) {
        std::lock_guard<std::mutex> lock(mutex_);
        std::vector<BlocklistItem> items;
        const std::string why = open_blocklist(key_.get(), payload, device_id_, nonce_, items);
        if (!why.empty()) {
            if (why != last_reject_) log_(true, "Blocklist rejected: " + why);
            last_reject_ = why;
            return false;
        }
        nonce_.clear();   // one answer per request
        last_reject_.clear();
        apply_locked(items, now_ms);
        return true;
    }

    // Drop lapsed blocks. Call often, connected or not.
    void expire(int64_t now_ms) {
        std::lock_guard<std::mutex> lock(mutex_);
        for (auto it = active_.begin(); it != active_.end();) {
            if (now_ms < it->second) { ++it; continue; }
            log_(false, "DRY RUN: would unblock " + it->first + " (expired)");
            it = active_.erase(it);
        }
    }

    bool active(const std::string& ip) const {
        std::lock_guard<std::mutex> lock(mutex_);
        return active_.count(ip) > 0;
    }
    size_t size() const { std::lock_guard<std::mutex> lock(mutex_); return active_.size(); }

private:
    mutable std::mutex             mutex_;
    PkeyPtr                        key_;
    Log                            log_;
    std::vector<IpRange>           allow_;
    std::vector<std::string>       keep_;      // canonical addresses
    std::vector<std::string>       problems_;
    std::map<std::string, int64_t> active_;    // address -> monotonic deadline
    std::set<std::string>          refused_;
    int32_t                        device_id_ = 0;
    std::string                    nonce_;     // of the outstanding request
    std::string                    last_reject_;

    // Replace the current set with a verified snapshot.
    void apply_locked(const std::vector<BlocklistItem>& items, int64_t now_ms) {
        std::map<std::string, int64_t> next;
        for (const auto& i : items) {
            const std::string why = refusal(i.ip);
            if (!why.empty()) {
                // Once per address, not once per poll.
                if (refused_.insert(i.ip).second)
                    log_(true, "Refused to block " + i.ip + ": " + why);
                continue;
            }
            next[i.ip] = now_ms + i.seconds * 1000;
        }
        // Forget refusals the server no longer asks for.
        for (auto it = refused_.begin(); it != refused_.end();) {
            const bool still = std::any_of(items.begin(), items.end(),
                [&](const BlocklistItem& i) { return i.ip == *it; });
            it = still ? std::next(it) : refused_.erase(it);
        }
        for (const auto& kv : active_)
            if (!next.count(kv.first)) log_(false, "DRY RUN: would unblock " + kv.first);
        for (const auto& kv : next)
            if (!active_.count(kv.first)) log_(true, "DRY RUN: would block " + kv.first);
        active_ = std::move(next);
    }

    std::string refusal(const std::string& ip) const {
        IpAddr a;
        if (!parse_ip(ip, a)) return "not an IP address";
        for (const IpRange& r : reserved_ranges())
            if (r.contains(a)) return "protected system range";
        for (const IpRange& r : allow_)
            if (r.contains(a)) return "on enforcer_allowlist";
        if (std::find(keep_.begin(), keep_.end(), a.str()) != keep_.end())
            return "the SIEM server or this host";
        return "";
    }
};

} // namespace seahorse

#endif
