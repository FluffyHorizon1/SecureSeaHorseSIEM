#ifndef SEAHORSE_RATE_LIMITER_H
#define SEAHORSE_RATE_LIMITER_H
// =============================================================================
// FailureThrottle -- failed-attempt counter with temporary lockout.
//
// Used to stop online password guessing against /api/auth/login (and to stop a
// single peer from burning server CPU on PBKDF2). Keyed by an arbitrary string
// (peer IP, normalised username). Header-only, no dependencies, and the clock
// is injected (now_ms is a parameter) so the behaviour is unit-testable
// without sleeping. Thread-safe.
//
// Semantics:
//   * record_failure(): N failures inside `window_ms` => key locked for
//     `lockout_ms`. Failures while locked do not extend the lock.
//   * retry_after_ms(): 0 = not locked; >0 = ms until the lock expires.
//   * try_begin() / finish(): gate an expensive check (password hashing).
//     try_begin() tests the lock and reserves the attempt in one locked step;
//     a reserved attempt counts against max_failures until finish() records
//     it as a failure or releases it. Asking retry_after_ms() and recording
//     the failure after the check lets concurrent callers all pass the test
//     first -- use gated_attempt() below, which also handles two keys.
//   * record_success(): clears the key's failure history; attempts still in
//     progress keep their reservations.
//   * max_failures == 0 disables the throttle (always allowed).
//   * Memory is bounded by max_keys: expired entries are swept first, then the
//     least-recently-seen entry is evicted.
// =============================================================================
#include <algorithm>
#include <cstdint>
#include <cstddef>
#include <deque>
#include <mutex>
#include <string>
#include <unordered_map>

class FailureThrottle {
public:
    struct Config {
        size_t  max_failures = 5;          // failures within window that trigger a lock (0 = disabled)
        int64_t window_ms    = 300000;     // 5 min
        int64_t lockout_ms   = 300000;     // 5 min
        size_t  max_keys     = 10000;      // memory bound
    };

    FailureThrottle() = default;
    explicit FailureThrottle(const Config& c) : cfg_(c) {}

    // 0 => allowed. >0 => locked; value is ms remaining.
    int64_t retry_after_ms(const std::string& key, int64_t now_ms) {
        if (cfg_.max_failures == 0) return 0;
        std::lock_guard<std::mutex> g(m_);
        auto it = map_.find(key);
        if (it == map_.end()) return 0;
        if (it->second.locked_until > now_ms) return it->second.locked_until - now_ms;
        return 0;
    }

    void record_failure(const std::string& key, int64_t now_ms) {
        if (cfg_.max_failures == 0) return;
        std::lock_guard<std::mutex> g(m_);
        fail_locked(entry_locked(key, now_ms), now_ms);
    }

    // Refused while attempts in progress hold the whole budget; they finish
    // within one password hash, so the client may retry shortly.
    static constexpr int64_t kBusyRetryMs = 1000;

    // Admit one attempt at `key`, or refuse it. 0 = admitted: the attempt is
    // reserved in the same locked step as the lock test and counts against
    // max_failures until finish(). >0 = refused, nothing reserved; ms until a
    // retry can be admitted (the rest of the lock, or kBusyRetryMs).
    int64_t try_begin(const std::string& key, int64_t now_ms) {
        if (cfg_.max_failures == 0) return 0;
        std::lock_guard<std::mutex> g(m_);
        Entry& e = entry_locked(key, now_ms);
        e.last_seen = now_ms;
        if (e.locked_until > now_ms) return e.locked_until - now_ms;
        prune_locked(e, now_ms);
        if (e.fails.size() + e.pending >= cfg_.max_failures) return kBusyRetryMs;
        ++e.pending;
        return 0;
    }

    // End an attempt admitted by try_begin(). failed: record it as a failure
    // (which may lock the key). Otherwise just release the reservation.
    void finish(const std::string& key, int64_t now_ms, bool failed) {
        if (cfg_.max_failures == 0) return;
        std::lock_guard<std::mutex> g(m_);
        auto it = map_.find(key);
        if (it == map_.end()) {                       // evicted or cleared meanwhile
            if (failed) fail_locked(entry_locked(key, now_ms), now_ms);
            return;
        }
        if (it->second.pending > 0) --it->second.pending;
        if (failed) fail_locked(it->second, now_ms);
    }

    // A correct credential clears the key's failure history. Attempts that
    // are still in progress keep their reservations: dropping the entry
    // under them would admit a full new budget while they are still running.
    void record_success(const std::string& key) {
        std::lock_guard<std::mutex> g(m_);
        auto it = map_.find(key);
        if (it == map_.end()) return;
        if (it->second.pending == 0) { map_.erase(it); return; }
        it->second.fails.clear();
        it->second.locked_until = 0;
    }

    size_t tracked_keys() const {
        std::lock_guard<std::mutex> g(m_);
        return map_.size();
    }

    // Normalise a user-supplied identifier into a bounded, case-insensitive key.
    static std::string normalize_key(const std::string& s) {
        std::string k = s.substr(0, 128);
        for (auto& c : k) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        return k;
    }

private:
    struct Entry {
        std::deque<int64_t> fails;        // failure times, oldest first
        size_t  pending      = 0;         // attempts admitted by try_begin() and not finished
        int64_t locked_until = 0;
        int64_t last_seen    = 0;
    };

    bool is_dead(const Entry& e, int64_t now_ms) const {
        if (e.pending > 0) return false;
        if (e.locked_until > now_ms) return false;
        return e.fails.empty() || now_ms - e.fails.back() >= cfg_.window_ms;
    }

    Entry& entry_locked(const std::string& key, int64_t now_ms) {
        auto it = map_.find(key);
        if (it == map_.end()) {
            if (map_.size() >= cfg_.max_keys) make_room_locked(now_ms);
            it = map_.emplace(key, Entry{}).first;
        }
        return it->second;
    }

    void prune_locked(Entry& e, int64_t now_ms) const {
        while (!e.fails.empty() && now_ms - e.fails.front() >= cfg_.window_ms)
            e.fails.pop_front();
    }

    void fail_locked(Entry& e, int64_t now_ms) {
        e.last_seen = now_ms;
        if (e.locked_until > now_ms) return;          // already locked: do not extend
        prune_locked(e, now_ms);
        // An attempt that started earlier can finish later: keep time order.
        e.fails.insert(std::upper_bound(e.fails.begin(), e.fails.end(), now_ms), now_ms);
        if (e.fails.size() >= cfg_.max_failures) {
            e.locked_until = now_ms + cfg_.lockout_ms;
            e.fails.clear();
        }
    }

    void make_room_locked(int64_t now_ms) {
        for (auto it = map_.begin(); it != map_.end();) {
            if (is_dead(it->second, now_ms)) it = map_.erase(it); else ++it;
        }
        if (map_.size() < cfg_.max_keys) return;
        auto oldest = map_.begin();
        for (auto it = map_.begin(); it != map_.end(); ++it)
            if (it->second.last_seen < oldest->second.last_seen) oldest = it;
        if (oldest != map_.end()) map_.erase(oldest);
    }

    Config cfg_;
    mutable std::mutex m_;
    std::unordered_map<std::string, Entry> map_;
};

// =============================================================================
// gated_attempt -- run an expensive credential check under a per-address and
// a per-user throttle (the /api/auth/login sequence, kept here so tests can
// drive it from many threads).
//
// check() runs only when both throttles admit the attempt. Each admission is
// reserved before check() starts, so requests that arrive together cannot all
// pass the lock test. Afterwards:
//   * check() false (or throws): a failure for both keys
//   * check() true: the user key is cleared, the address's slot released
//   * refused by the user throttle: the address's slot is released unused
// =============================================================================
struct GatedAttempt {
    bool    admitted = false;      // false: refused, check() did not run (HTTP 429)
    int64_t retry_after_ms = 0;    // when refused: ms until a retry can be admitted
    bool    ok = false;            // when admitted: what check() returned
};

template <typename Check>
GatedAttempt gated_attempt(FailureThrottle& ip_throttle, const std::string& ip_key,
                           FailureThrottle& user_throttle, const std::string& user_key,
                           int64_t now_ms, Check&& check) {
    GatedAttempt r;
    const int64_t ip_wait = ip_throttle.try_begin(ip_key, now_ms);
    if (ip_wait > 0) {
        r.retry_after_ms = (std::max)(ip_wait, user_throttle.retry_after_ms(user_key, now_ms));
        return r;
    }
    const int64_t user_wait = user_throttle.try_begin(user_key, now_ms);
    if (user_wait > 0) {
        ip_throttle.finish(ip_key, now_ms, false);
        r.retry_after_ms = user_wait;
        return r;
    }
    r.admitted = true;
    try {
        r.ok = check();
    } catch (...) {
        ip_throttle.finish(ip_key, now_ms, true);
        user_throttle.finish(user_key, now_ms, true);
        throw;
    }
    if (r.ok) {
        ip_throttle.finish(ip_key, now_ms, false);
        user_throttle.finish(user_key, now_ms, false);   // release this attempt's slot first
        user_throttle.record_success(user_key);
    } else {
        ip_throttle.finish(ip_key, now_ms, true);
        user_throttle.finish(user_key, now_ms, true);
    }
    return r;
}

#endif
