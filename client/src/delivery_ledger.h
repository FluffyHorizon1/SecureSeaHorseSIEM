#ifndef SEAHORSE_DELIVERY_LEDGER_H
#define SEAHORSE_DELIVERY_LEDGER_H

// =============================================================================
// SecureSeaHorse Agent -- which log positions has the server confirmed?
// =============================================================================
// A successful write only puts bytes into the local socket buffer. On a link
// that has died without a reset, everything written until the agent notices is
// lost. The server handles the messages of a session in order and answers a
// PING by echoing its payload, so the PONG for a PING proves that everything
// sent before it has been handled.
//
// The main thread notes the positions it has sent and closes the note with
// each PING. The receiver thread reports the PONGs. Only positions that a PONG
// has confirmed are saved; the others are read and sent again after a
// reconnect.
//
// Position is whatever marks a place in one log: a file position on Linux, a
// bookmark on Windows.
// =============================================================================

#include "crypto_utils.h"  // HeartbeatPayload

#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <map>
#include <mutex>
#include <string>
#include <utility>

// Sequence number in a PONG. The server echoes the PING's payload unchanged,
// so it is the number the agent put there.
inline bool read_pong_seq(const char* payload, size_t len, uint32_t& seq) {
    if (len < sizeof(HeartbeatPayload)) return false;
    uint32_t wire = 0;
    std::memcpy(&wire, payload + offsetof(HeartbeatPayload, seq), sizeof(wire));
    seq = host_to_network32(wire);
    return true;
}

template <typename Position>
class DeliveryLedger {
public:
    using Positions = std::map<std::string, Position>;

    // Everything of `log` up to `position` has been written to the session.
    void sent(const std::string& log, const Position& position) {
        std::lock_guard<std::mutex> lock(mutex_);
        open_[log] = position;
    }

    // Call before the PING is written: its PONG can arrive at once.
    void ping(uint32_t seq) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (open_.empty()) return;
        waiting_.emplace_back(seq, std::move(open_));
        open_.clear();
    }

    // The sequence number starts at 0 in every session, and reset() is called
    // in between.
    void pong(uint32_t seq) {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            while (!waiting_.empty() && waiting_.front().first <= seq) {
                for (auto& p : waiting_.front().second) confirmed_[p.first] = std::move(p.second);
                waiting_.pop_front();
            }
        }
        changed_.notify_all();
    }

    // Positions confirmed since the last call.
    Positions take_confirmed() {
        std::lock_guard<std::mutex> lock(mutex_);
        Positions out = std::move(confirmed_);
        confirmed_.clear();
        return out;
    }

    // Sent, and no PING since.
    bool unpinged() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return !open_.empty();
    }

    bool unconfirmed() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return !open_.empty() || !waiting_.empty();
    }

    // True when everything has been confirmed before the deadline.
    bool wait_until_confirmed(std::chrono::steady_clock::time_point deadline) {
        std::unique_lock<std::mutex> lock(mutex_);
        return changed_.wait_until(lock, deadline, [this] { return open_.empty() && waiting_.empty(); });
    }

    // The session is over. What was not confirmed is forgotten here and stays
    // unsaved.
    void reset() {
        std::lock_guard<std::mutex> lock(mutex_);
        open_.clear();
        waiting_.clear();
        confirmed_.clear();
    }

private:
    mutable std::mutex mutex_;
    std::condition_variable changed_;
    Positions open_;                                       // sent since the last PING
    std::deque<std::pair<uint32_t, Positions>> waiting_;   // per PING without a PONG
    Positions confirmed_;
};

#endif
