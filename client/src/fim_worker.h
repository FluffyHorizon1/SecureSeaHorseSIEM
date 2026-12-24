#ifndef SEAHORSE_FIM_WORKER_H
#define SEAHORSE_FIM_WORKER_H

// =============================================================================
// SecureSeaHorse Agent -- the FIM scan on its own thread
// =============================================================================
// Hashing a large tree takes longer than the heartbeat timeout. On the main
// thread it stopped telemetry and PINGs, the session ended, and the next one
// started the same scan again. The worker runs one scan at a time; the main
// thread starts it, asks whether it is done and sends the result.
// =============================================================================

#include "fim_scanner.h"

#include <atomic>
#include <exception>
#include <stdexcept>
#include <thread>
#include <utility>
#include <vector>

// Every member function is called from the main thread.
class FimScanWorker {
public:
    explicit FimScanWorker(FimScanner& scanner) : scanner_(scanner) {}

    ~FimScanWorker() {
        stop_ = true;
        if (thread_.joinable()) thread_.join();
    }

    FimScanWorker(const FimScanWorker&) = delete;
    FimScanWorker& operator=(const FimScanWorker&) = delete;

    // Starts a scan. False, and no second scan, while one is running or its
    // result has not been taken.
    bool start() {
        if (thread_.joinable()) return false;
        done_ = false;
        error_ = nullptr;
        thread_ = std::thread([this] {
            try {
                snapshot_ = scanner_.scan(&stop_);
            } catch (...) {
                error_ = std::current_exception();
            }
            done_ = true;
        });
        return true;
    }

    bool running() const { return thread_.joinable() && !done_; }
    bool finished() const { return thread_.joinable() && done_; }

    // The finished snapshot. Throws what the scan threw.
    std::vector<FimEntry> take() {
        if (!finished()) throw std::logic_error("no finished scan");
        thread_.join();
        if (error_) std::rethrow_exception(std::exchange(error_, nullptr));
        return std::exchange(snapshot_, {});
    }

    // Forgets a result nobody has taken. A running scan goes on.
    void discard_finished() {
        if (!finished()) return;
        thread_.join();
        error_ = nullptr;
        snapshot_.clear();
    }

private:
    FimScanner& scanner_;
    std::thread thread_;
    std::atomic<bool> stop_{false};
    std::atomic<bool> done_{false};
    // Written by the scan before done_ is set, read by the main thread after.
    std::vector<FimEntry> snapshot_;
    std::exception_ptr error_;
};

#endif
