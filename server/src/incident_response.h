#ifndef INCIDENT_RESPONSE_H
#define INCIDENT_RESPONSE_H

#ifndef NOMINMAX
#define NOMINMAX
#endif

// =============================================================================
// SecureSeaHorse SIEM -- Phase 8: Incident Response Automation
// =============================================================================
// Provides:
//   - Response actions: log, block IP, quarantine device, webhook, script
//   - Playbook engine: maps severity+category to action chains
//   - Cooldown/dedup: prevents action storms from repeated triggers
//   - IP blocklist with expiry, device quarantine set
//   - Audit trail: every action recorded with timestamp and outcome
//   - Thread-safe action queue processed by background worker
//   - Phase 36: guardrails (ir_guardrails.h) and a kill switch in front of
//     every action that is meant to change something
// =============================================================================

#include <string>
#include <vector>
#include <map>
#include <set>
#include <queue>
#include <mutex>
#include <thread>
#include <atomic>
#include <chrono>
#include <functional>
#include <sstream>
#include <algorithm>
#include <cstdint>
#include <condition_variable>
#include <filesystem>
#include <fstream>

#include "ir_guardrails.h"

// =============================================================================
// RESPONSE ACTION TYPES
// =============================================================================
enum class ActionType {
    ACT_LOG,           // Log to incident log
    ACT_BLOCK_IP,      // Add IP to blocklist
    ACT_QUARANTINE,    // Mark device as quarantined
    ACT_WEBHOOK,       // Fire HTTP webhook notification
    ACT_SCRIPT,        // Execute local response script
    ACT_RATE_LIMIT,    // Apply rate limiting to source
    ACT_DISABLE_USER,  // Flag user account for disable
};

inline std::string action_type_str(ActionType t) {
    switch (t) {
        case ActionType::ACT_LOG:          return "log";
        case ActionType::ACT_BLOCK_IP:     return "block_ip";
        case ActionType::ACT_QUARANTINE:   return "quarantine";
        case ActionType::ACT_WEBHOOK:      return "webhook";
        case ActionType::ACT_SCRIPT:       return "script";
        case ActionType::ACT_RATE_LIMIT:   return "rate_limit";
        case ActionType::ACT_DISABLE_USER: return "disable_user";
        default:                           return "unknown";
    }
}

// =============================================================================
// INCIDENT -- Trigger event that invokes response actions
// =============================================================================
struct Incident {
    int32_t     device_id    = 0;
    int64_t     timestamp_ms = 0;
    std::string machine_ip;
    std::string source;        // "traffic_classifier","threat_intel","fim","alert_engine"
    std::string category;      // "bruteforce","c2_beaconing","ioc_match","fim_modified"
    std::string severity;      // "low","medium","high","critical"
    std::string mitre_id;
    std::string description;
    std::string ioc_value;     // Relevant IoC if applicable
    std::string file_path;     // Relevant file path for FIM incidents
};

// =============================================================================
// RESPONSE ACTION -- Single action to execute
// =============================================================================
struct ResponseAction {
    ActionType  type         = ActionType::ACT_LOG;
    std::string target;        // IP to block, webhook URL, script name
    std::string params;        // Extra parameters
    int         duration_s   = 0; // Duration for temp actions (0 = the ir_max_block_s limit)
};

// =============================================================================
// ACTION RESULT -- Audit record
// =============================================================================
struct ActionResult {
    int64_t     timestamp_ms       = 0;
    int32_t     device_id          = 0;
    std::string incident_source;
    std::string incident_category;
    std::string severity;
    ActionType  action_type        = ActionType::ACT_LOG;
    std::string target;
    bool        success            = false;
    std::string outcome;       // "done","dry_run","refused","failed"
    std::string detail;
};

// =============================================================================
// PLAYBOOK RULE
// =============================================================================
struct PlaybookRule {
    std::string name;
    std::string match_source;     // Empty = match any
    std::string match_category;   // Empty = match any
    std::string min_severity;     // Minimum severity to trigger
    std::vector<ResponseAction> actions;
    int cooldown_seconds = 300;
    bool per_indicator = false;   // One cooldown per ioc_value, not per device
    bool enabled = true;
};

// =============================================================================
// IP BLOCKLIST ENTRY
// =============================================================================
struct BlockEntry {
    std::string ip;
    int64_t     blocked_at_ms = 0;
    int64_t     expires_at_ms = 0;  // Always set; no block is permanent
    std::string reason;
    int32_t     device_id     = 0;
};

// =============================================================================
// INCIDENT RESPONSE ENGINE
// =============================================================================
class IncidentResponseEngine {
public:
    using LogCallback = std::function<void(int level, const std::string& msg)>;

    explicit IncidentResponseEngine(LogCallback log_cb = nullptr)
        : log_cb_(std::move(log_cb)) { init_default_playbooks(); }
    ~IncidentResponseEngine() { stop(); }

    void add_rule(const PlaybookRule& rule) {
        std::lock_guard<std::mutex> lock(mutex_);
        playbooks_.push_back(rule);
    }

    void set_webhook_url(const std::string& url) { webhook_url_ = url; }
    void set_script_dir(const std::string& dir)   { script_dir_ = dir; }

    // Call before start().
    void set_guardrails(const seahorse::IrGuardrailConfig& cfg) {
        std::lock_guard<std::mutex> lock(mutex_);
        guard_ = seahorse::IrGuardrails(cfg);
        // A switch that would be forgotten at the next restart is not one to
        // go live with.
        if (!cfg.kill_switch_file.empty() && !kill_switch_dir_writable(cfg.kill_switch_file))
            guard_.add_problem("ir_kill_switch_file cannot be written: " + cfg.kill_switch_file);
    }
    // Test hook. Call before start().
    void set_clock(std::function<int64_t()> clock) { clock_ = std::move(clock); }

    void start() {
        poll_kill_switch();
        running_ = true;
        worker_ = std::thread([this]() { process_loop(); });
    }

    void stop() {
        running_ = false;
        cv_.notify_all();
        if (worker_.joinable()) worker_.join();
    }

    // =========================================================================
    // REPORT INCIDENT -- Evaluate playbooks and queue matching actions
    // =========================================================================
    void report_incident(const Incident& incident) {
        std::lock_guard<std::mutex> lock(mutex_);
        total_incidents_++;
        int sev = severity_level(incident.severity);

        for (const auto& rule : playbooks_) {
            if (!rule.enabled) continue;
            if (!rule.match_source.empty() && rule.match_source != incident.source) continue;
            if (!rule.match_category.empty() && rule.match_category != incident.category) continue;
            if (sev < severity_level(rule.min_severity)) continue;

            // Cooldown check
            std::string ckey = std::to_string(incident.device_id) + ":" + incident.category + ":" + rule.name;
            if (rule.per_indicator) ckey += ":" + incident.ioc_value;
            const int64_t now_ms = clock_();
            if (cooldown_map_.size() > 10000) prune_cooldowns_locked(now_ms);
            auto it = cooldown_map_.find(ckey);
            if (it != cooldown_map_.end() && (now_ms - it->second) < (rule.cooldown_seconds * 1000LL))
                continue;
            cooldown_map_[ckey] = now_ms;

            for (const auto& action : rule.actions) {
                QueuedAction qa;
                qa.incident = incident;
                qa.action = action;
                qa.rule_name = rule.name;
                if (qa.action.target.empty()) {
                    if (qa.action.type == ActionType::ACT_BLOCK_IP)
                        // machine_ip is the device that reported the incident, i.e. the
                        // victim. Blocking it would cut off the wrong host.
                        qa.action.target = incident.ioc_value;
                    else if (qa.action.type == ActionType::ACT_QUARANTINE)
                        qa.action.target = std::to_string(incident.device_id);
                    else if (qa.action.type == ActionType::ACT_WEBHOOK)
                        qa.action.target = webhook_url_;
                }
                action_queue_.push(std::move(qa));
                total_actions_queued_++;
            }
        }
        cv_.notify_one();
    }

    // =========================================================================
    // BLOCKLIST / QUARANTINE ACCESS
    // =========================================================================
    bool is_ip_blocked(const std::string& ip) const {
        seahorse::IpAddr a;
        if (!seahorse::parse_ip(ip, a)) return false;
        std::lock_guard<std::mutex> lock(mutex_);
        auto it = blocklist_.find(a.str());
        return it != blocklist_.end() && clock_() < it->second.expires_at_ms;
    }

    // Live entries only.
    std::vector<BlockEntry> get_blocklist() const {
        std::lock_guard<std::mutex> lock(mutex_);
        const int64_t now_ms = clock_();
        std::vector<BlockEntry> r;
        for (const auto& kv : blocklist_)
            if (now_ms < kv.second.expires_at_ms) r.push_back(kv.second);
        return r;
    }

    // --- Analyst release ---
    bool release_ip(const std::string& ip, const std::string& by) {
        seahorse::IpAddr a;
        if (!seahorse::parse_ip(ip, a)) return false;
        std::lock_guard<std::mutex> lock(mutex_);
        // In dry run the entry is only in shadow_blocks_.
        if (blocklist_.erase(a.str()) + shadow_blocks_.erase(a.str()) == 0) return false;
        audit_operator_locked(ActionType::ACT_BLOCK_IP, a.str(), "Block released", by);
        return true;
    }

    bool release_device(int32_t dev, const std::string& by) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (quarantined_.erase(dev) + shadow_quarantined_.erase(dev) == 0) return false;
        audit_operator_locked(ActionType::ACT_QUARANTINE, std::to_string(dev),
                              "Quarantine released", by);
        return true;
    }

    // =========================================================================
    // KILL SWITCH -- flush every block and quarantine, refuse new ones
    // =========================================================================
    // The state is the presence of kill_switch_file, so it survives a restart
    // and can be thrown from a shell when the REST API is unreachable. Returns
    // false when the state could not be written to disk: engaging still holds in
    // memory, releasing does not happen.
    bool engage_kill_switch(const std::string& by) {
        std::lock_guard<std::mutex> lock(mutex_);
        const std::string& path = guard_.config().kill_switch_file;
        bool persisted = false;
        if (!path.empty()) {
            std::ofstream f(path, std::ios::app);
            f << "engaged\n";
            f.close();
            persisted = !f.fail();
        }
        kill_in_memory_ = !persisted;
        engage_locked(by);
        return persisted;
    }

    bool release_kill_switch(const std::string& by) {
        std::lock_guard<std::mutex> lock(mutex_);
        const std::string& path = guard_.config().kill_switch_file;
        if (!path.empty()) {
            std::error_code ec;
            std::filesystem::remove(path, ec);
            if (ec) return false;
        }
        kill_in_memory_ = false;
        disengage_locked(by);
        return true;
    }

    bool kill_switch_engaged() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return killed_;
    }

    struct GuardrailStatus {
        bool   dry_run = true, kill_switch = false;
        size_t slots_used = 0, slots_max = 0, refused = 0, allowlist = 0;
        std::vector<std::string> problems;
    };
    GuardrailStatus guardrail_status() {
        std::lock_guard<std::mutex> lock(mutex_);
        GuardrailStatus g;
        g.dry_run = guard_.dry_run();   g.kill_switch = killed_;
        g.slots_used = guard_.slots_used(clock_());
        g.slots_max = static_cast<size_t>(guard_.config().max_actions);
        g.refused = total_refused_;     g.allowlist = guard_.allowlist_size();
        g.problems = guard_.problems();
        return g;
    }

    bool is_device_quarantined(int32_t dev) const {
        std::lock_guard<std::mutex> lock(mutex_);
        return quarantined_.count(dev) > 0;
    }

    std::set<int32_t> get_quarantined() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return quarantined_;
    }

    std::vector<ActionResult> get_recent_actions(size_t limit = 50) const {
        std::lock_guard<std::mutex> lock(mutex_);
        size_t start = (audit_.size() > limit) ? audit_.size() - limit : 0;
        return std::vector<ActionResult>(audit_.begin() + static_cast<long>(start), audit_.end());
    }

    // --- Diagnostics ---
    size_t total_incidents() const       { return total_incidents_.load(); }
    size_t total_actions_queued() const  { return total_actions_queued_.load(); }
    size_t total_actions_executed() const { return total_actions_executed_.load(); }
    size_t blocked_count() const         { return get_blocklist().size(); }
    size_t quarantined_count() const     { std::lock_guard<std::mutex> lock(mutex_); return quarantined_.size(); }
    size_t playbook_count() const        { std::lock_guard<std::mutex> lock(mutex_); return playbooks_.size(); }

private:
    // AsyncLogger::Level values, which the server callback casts back.
    static constexpr int LOG_WARN_LEVEL  = 1;
    static constexpr int LOG_ERROR_LEVEL = 2;

    mutable std::mutex mutex_;
    std::condition_variable cv_;
    std::thread worker_;
    std::atomic<bool> running_{false};
    LogCallback log_cb_;
    std::string webhook_url_;
    std::string script_dir_ = "scripts";

    std::vector<PlaybookRule> playbooks_;
    std::map<std::string, int64_t> cooldown_map_;
    std::map<std::string, BlockEntry> blocklist_;
    std::set<int32_t> quarantined_;
    std::vector<ActionResult> audit_;

    // --- Guardrails (all under mutex_) ---
    seahorse::IrGuardrails guard_;
    std::function<int64_t()> clock_ = [] {
        return static_cast<int64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
    };
    bool   killed_         = false;
    bool   kill_in_memory_ = false;   // engaged, but the file could not be written
    bool   cap_announced_  = false;
    size_t total_refused_  = 0;
    // Dry-run stand-ins for blocklist_ / quarantined_, so repeats are counted
    // the way they would be with enforcement on.
    std::map<std::string, int64_t> shadow_blocks_;
    std::set<int32_t> shadow_quarantined_;

    struct QueuedAction {
        Incident incident;
        ResponseAction action;
        std::string rule_name;
    };
    std::queue<QueuedAction> action_queue_;

    std::atomic<size_t> total_incidents_{0};
    std::atomic<size_t> total_actions_queued_{0};
    std::atomic<size_t> total_actions_executed_{0};

    void process_loop() {
        while (running_) {
            poll_kill_switch();
            purge_expired();
            QueuedAction qa;
            {
                std::unique_lock<std::mutex> lock(mutex_);
                cv_.wait_for(lock, std::chrono::seconds(1),
                    [this]() { return !action_queue_.empty() || !running_; });
                if (action_queue_.empty()) continue;
                qa = std::move(action_queue_.front());
                action_queue_.pop();
            }
            execute_action(qa);
        }
        // Shutdown drain: pop actions under lock, execute them unlocked to avoid
        // deadlock since execute_action() reacquires mutex_ for ACT_BLOCK_IP / ACT_QUARANTINE.
        while (true) {
            QueuedAction qa;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                if (action_queue_.empty()) break;
                qa = std::move(action_queue_.front());
                action_queue_.pop();
            }
            execute_action(qa);
        }
    }

    void purge_expired() {
        std::lock_guard<std::mutex> lock(mutex_);
        const int64_t now_ms = clock_();
        for (auto it = blocklist_.begin(); it != blocklist_.end();)
            it = now_ms >= it->second.expires_at_ms ? blocklist_.erase(it) : std::next(it);
        for (auto it = shadow_blocks_.begin(); it != shadow_blocks_.end();)
            it = now_ms >= it->second ? shadow_blocks_.erase(it) : std::next(it);
    }

    // --- Kill switch internals -------------------------------------------------
    // Creates the parent directory if needed, then writes and removes a probe.
    static bool kill_switch_dir_writable(const std::string& path) {
        std::error_code ec;
        const std::filesystem::path dir = std::filesystem::path(path).parent_path();
        if (!dir.empty()) std::filesystem::create_directories(dir, ec);
        const std::string probe = path + ".probe";
        std::ofstream f(probe, std::ios::trunc);
        f << "probe\n";
        f.close();
        const bool ok = !f.fail();
        std::filesystem::remove(probe, ec);
        return ok;
    }

    void poll_kill_switch() {
        std::lock_guard<std::mutex> lock(mutex_);
        const std::string& path = guard_.config().kill_switch_file;
        if (path.empty()) return;
        std::error_code ec;
        const bool present = std::filesystem::exists(path, ec);
        // Unreadable state counts as engaged.
        const bool want = present || ec || kill_in_memory_;
        if (want && !killed_) engage_locked("file");
        else if (!want && killed_) disengage_locked("file");
    }

    void engage_locked(const std::string& by) {
        const std::string flushed = std::to_string(blocklist_.size()) + " blocks, "
            + std::to_string(quarantined_.size()) + " quarantines flushed";
        killed_ = true;
        blocklist_.clear();       quarantined_.clear();
        shadow_blocks_.clear();   shadow_quarantined_.clear();
        audit_operator_locked(ActionType::ACT_LOG, "kill_switch", "Kill switch ENGAGED, " + flushed, by);
    }

    void disengage_locked(const std::string& by) {
        killed_ = false;
        audit_operator_locked(ActionType::ACT_LOG, "kill_switch", "Kill switch released", by);
    }

    // --- Audit -----------------------------------------------------------------
    void push_audit_locked(ActionResult r) {
        audit_.push_back(std::move(r));
        if (audit_.size() > 10000)
            audit_.erase(audit_.begin(), audit_.begin() + static_cast<long>(audit_.size() - 5000));
    }

    void audit_operator_locked(ActionType type, const std::string& target,
                               const std::string& what, const std::string& by) {
        ActionResult r;
        r.timestamp_ms = clock_();
        r.incident_source = "operator";
        r.incident_category = "guardrail";
        r.action_type = type;   r.target = target;
        r.success = true;       r.outcome = "done";
        r.detail = what + " (by " + by + ")";
        if (log_cb_) log_cb_(LOG_WARN_LEVEL, "[IR] " + r.detail + " | target=" + target);
        push_audit_locked(std::move(r));
    }

    // --- Gate ------------------------------------------------------------------
    // Everything except log and webhook is meant to change something, so it goes
    // through the kill switch and dry run even where the action is still only
    // recorded. Returns true when the caller should apply the action.
    bool gate_locked(const QueuedAction& qa, int64_t now_ms, ActionResult& r) {
        auto refuse = [&](const std::string& why) {
            r.outcome = "refused";
            r.detail  = "Refused " + action_type_str(qa.action.type) + ": " + why;
            total_refused_++;
            return false;
        };
        if (killed_) return refuse("kill switch engaged");

        const bool dry = guard_.dry_run();
        const bool block = qa.action.type == ActionType::ACT_BLOCK_IP;
        const bool quarantine = qa.action.type == ActionType::ACT_QUARANTINE;

        if (block || quarantine) {
            seahorse::IrDecision d = block
                ? guard_.check_block(qa.action.target, qa.incident.machine_ip)
                : guard_.check_quarantine(qa.incident.device_id);
            if (!d.target.empty()) r.target = d.target;
            if (!d.allowed) return refuse(d.reason);

            bool live = false;
            if (block) {
                auto b = blocklist_.find(r.target);
                auto w = shadow_blocks_.find(r.target);
                live = dry ? (w != shadow_blocks_.end() && now_ms < w->second)
                           : (b != blocklist_.end() && now_ms < b->second.expires_at_ms);
            } else {
                live = (dry ? shadow_quarantined_ : quarantined_).count(qa.incident.device_id) > 0;
            }
            if (!live && !guard_.take_slot(now_ms)) {
                if (!cap_announced_ && log_cb_)
                    log_cb_(LOG_ERROR_LEVEL, "[IR] BLAST-RADIUS CAP reached: "
                        + std::to_string(guard_.config().max_actions) + " new actions in "
                        + std::to_string(guard_.config().window_s)
                        + "s. Alert-only until the window clears; an analyst should look now.");
                cap_announced_ = true;
                return refuse("blast-radius cap reached");
            }
            if (!live) cap_announced_ = false;
            if (dry && block) {
                int64_t& until = shadow_blocks_[r.target];
                until = std::max(until, now_ms + guard_.block_lifetime_ms(qa.action.duration_s));
            } else if (dry) {
                shadow_quarantined_.insert(qa.incident.device_id);
            }
        }
        if (dry) {
            r.outcome = "dry_run";
            r.detail  = "Dry run, would " + action_type_str(qa.action.type) + ": " + r.target;
            return false;
        }
        return true;
    }

    void execute_action(const QueuedAction& qa) {
        ActionResult r;
        // Checked per action, so throwing the switch stops a queued burst.
        poll_kill_switch();
        {
            std::lock_guard<std::mutex> lock(mutex_);
            const int64_t now_ms = clock_();
            r.timestamp_ms = now_ms;
            r.device_id = qa.incident.device_id;
            r.incident_source = qa.incident.source;
            r.incident_category = qa.incident.category;
            r.severity = qa.incident.severity;
            r.action_type = qa.action.type;
            r.target = qa.action.target;

            const bool notify_only = qa.action.type == ActionType::ACT_LOG
                                  || qa.action.type == ActionType::ACT_WEBHOOK
                                  || qa.action.type == ActionType::ACT_RATE_LIMIT;  // does nothing
            if (notify_only || gate_locked(qa, now_ms, r)) {
                apply_locked(qa, now_ms, r);
                r.outcome = r.success ? "done" : "failed";
            }
        }
        total_actions_executed_++;

        if (log_cb_) {
            const int level = r.outcome == "failed" ? LOG_ERROR_LEVEL : LOG_WARN_LEVEL;
            log_cb_(level, "[IR] " + action_type_str(qa.action.type)
                + " | rule=" + qa.rule_name + " | dev=" + std::to_string(qa.incident.device_id)
                + " | " + r.detail);
        }

        std::lock_guard<std::mutex> lock(mutex_);
        push_audit_locked(std::move(r));
    }

    void apply_locked(const QueuedAction& qa, int64_t now_ms, ActionResult& r) {
        switch (qa.action.type) {
            case ActionType::ACT_LOG:
                r.success = true;
                r.detail = "Incident logged: " + qa.incident.description;
                break;
            case ActionType::ACT_BLOCK_IP: {
                const int64_t until = now_ms + guard_.block_lifetime_ms(qa.action.duration_s);
                BlockEntry& be = blocklist_[r.target];
                // A shorter playbook must not cut a longer block short.
                if (until > be.expires_at_ms) {
                    be.ip = r.target;           be.blocked_at_ms = now_ms;
                    be.expires_at_ms = until;   be.reason = qa.incident.description;
                    be.device_id = qa.incident.device_id;
                }
                r.success = true;
                r.detail = "IP blocked: " + r.target;
                break;
            }
            case ActionType::ACT_QUARANTINE:
                quarantined_.insert(qa.incident.device_id);
                r.success = true;
                r.detail = "Device quarantined: " + std::to_string(qa.incident.device_id);
                break;
            case ActionType::ACT_WEBHOOK:
                r.success = !qa.action.target.empty();
                r.detail = r.success ? "Webhook queued: " + qa.action.target : "No webhook URL";
                break;
            case ActionType::ACT_SCRIPT:
                r.success = !qa.action.target.empty() && qa.action.target.find("..") == std::string::npos;
                r.detail = r.success ? "Script queued: " + qa.action.target : "Invalid script path";
                break;
            case ActionType::ACT_RATE_LIMIT:
                r.success = false;
                r.detail = "Rate limiting is not implemented; nothing was limited";
                break;
            case ActionType::ACT_DISABLE_USER:
                r.success = true;
                r.detail = "User flagged from device " + std::to_string(qa.incident.device_id);
                break;
        }
    }

    void prune_cooldowns_locked(int64_t now_ms) {
        int longest_s = 0;
        for (const auto& r : playbooks_) longest_s = std::max(longest_s, r.cooldown_seconds);
        for (auto it = cooldown_map_.begin(); it != cooldown_map_.end();)
            it = now_ms - it->second >= longest_s * 1000LL ? cooldown_map_.erase(it) : std::next(it);
    }

    // Categories must be the ones the detectors emit; test_ir_playbooks checks it.
    void init_default_playbooks() {
        // Critical threats -> log + block IP (1hr) + quarantine
        { PlaybookRule r; r.name="critical_response"; r.min_severity="critical"; r.cooldown_seconds=600;
          r.actions.push_back({ActionType::ACT_LOG,"","",0});
          r.actions.push_back({ActionType::ACT_BLOCK_IP,"","",3600});
          r.actions.push_back({ActionType::ACT_QUARANTINE,"","",0});
          playbooks_.push_back(std::move(r)); }
        // Brute force -> block IP 30min
        { PlaybookRule r; r.name="brute_force_block"; r.match_category="bruteforce"; r.min_severity="high"; r.cooldown_seconds=300;
          r.per_indicator=true;   // several attackers at once are each blocked
          r.actions.push_back({ActionType::ACT_LOG,"","",0});
          r.actions.push_back({ActionType::ACT_BLOCK_IP,"","",1800});
          playbooks_.push_back(std::move(r)); }
        // C2 -> block + quarantine
        { PlaybookRule r; r.name="c2_containment"; r.match_category="c2_beaconing"; r.min_severity="high"; r.cooldown_seconds=600;
          r.actions.push_back({ActionType::ACT_LOG,"","",0});
          r.actions.push_back({ActionType::ACT_BLOCK_IP,"","",7200});
          r.actions.push_back({ActionType::ACT_QUARANTINE,"","",0});
          playbooks_.push_back(std::move(r)); }
        // Exfiltration -> rate limit
        { PlaybookRule r; r.name="exfil_throttle"; r.match_category="exfiltration"; r.min_severity="high"; r.cooldown_seconds=300;
          r.actions.push_back({ActionType::ACT_LOG,"","",0});
          r.actions.push_back({ActionType::ACT_RATE_LIMIT,"","",1800});
          playbooks_.push_back(std::move(r)); }
        // IoC critical -> 24hr block
        { PlaybookRule r; r.name="ioc_critical_block"; r.match_source="threat_intel"; r.min_severity="critical"; r.cooldown_seconds=600;
          r.actions.push_back({ActionType::ACT_LOG,"","",0});
          r.actions.push_back({ActionType::ACT_BLOCK_IP,"","",86400});
          playbooks_.push_back(std::move(r)); }
        // FIM critical -> quarantine
        { PlaybookRule r; r.name="fim_critical_quarantine"; r.match_source="fim"; r.min_severity="critical"; r.cooldown_seconds=600;
          r.actions.push_back({ActionType::ACT_LOG,"","",0});
          r.actions.push_back({ActionType::ACT_QUARANTINE,"","",0});
          playbooks_.push_back(std::move(r)); }
        // General medium+ -> log
        { PlaybookRule r; r.name="general_log"; r.min_severity="medium"; r.cooldown_seconds=60;
          r.actions.push_back({ActionType::ACT_LOG,"","",0});
          playbooks_.push_back(std::move(r)); }
    }

    static int severity_level(const std::string& s) {
        if (s == "critical") return 4;
        if (s == "high") return 3;
        if (s == "medium") return 2;
        if (s == "low") return 1;
        return 0;
    }
};

#endif
