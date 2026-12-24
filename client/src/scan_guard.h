#ifndef SEAHORSE_SCAN_GUARD_H
#define SEAHORSE_SCAN_GUARD_H

// =============================================================================
// SecureSeaHorse Agent -- one failing scanner must not end the agent
// =============================================================================
// The scanners read data that any local user can shape: process names, file
// names, socket tables. An exception that leaves the main loop ends the agent,
// so every scan runs under this guard. A scan that throws costs its report;
// the error is logged with the scanner's name, and the other scanners and the
// session carry on. The next interval tries again.
// =============================================================================

#include <chrono>
#include <exception>
#include <functional>
#include <map>
#include <string>
#include <utility>

class ScanGuard {
public:
    // `quiet`: a scanner that keeps failing is logged once per this period.
    ScanGuard(std::function<void(const std::string&)> log_error,
              std::chrono::steady_clock::duration quiet)
        : log_error_(std::move(log_error)), quiet_(quiet) {}

    // Runs `step`; false when it threw.
    template <typename Step>
    bool run(const char* scanner, Step&& step) {
        try {
            step();
            return true;
        } catch (const std::exception& e) {
            report(scanner, e.what());
        } catch (...) {
            report(scanner, "unknown error");
        }
        return false;
    }

private:
    struct Failure {
        std::chrono::steady_clock::time_point logged_at;
        unsigned long unlogged = 0;
    };

    void report(const std::string& scanner, const std::string& what) {
        const auto now = std::chrono::steady_clock::now();
        const auto it = failures_.find(scanner);
        if (it != failures_.end() && now - it->second.logged_at < quiet_) {
            ++it->second.unlogged;
            return;
        }
        std::string line = scanner + " failed and was skipped: " + what;
        if (it != failures_.end() && it->second.unlogged > 0)
            line += " (" + std::to_string(it->second.unlogged) + " more failures since the last message)";
        Failure& f = failures_[scanner];
        f.logged_at = now;
        f.unlogged = 0;
        log_error_(line);
    }

    std::function<void(const std::string&)> log_error_;
    std::chrono::steady_clock::duration quiet_;
    std::map<std::string, Failure> failures_;
};

#endif
