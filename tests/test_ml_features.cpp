// ML anomaly features (Phase 34): what process_report feeds the isolation
// forest. net_in_rate and net_out_rate are bytes per second over the report
// interval, worked out from the agent's cumulative interface counters; they
// used to be the counters themselves, so the forest scored hosts on uptime
// and a burst of traffic barely moved the feature.
#include "test_util.h"
#include "ml_anomaly.h"

#include <cstdint>
#include <fstream>
#include <sstream>
#include <string>

#ifndef SEAHORSE_SOURCE_DIR
#define SEAHORSE_SOURCE_DIR "."
#endif

static std::string read_file(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    std::ostringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

// Every assignment to `field` in `src` must go through counter_rate_per_s().
static bool assigned_only_from_rates(const std::string& src, const std::string& field, int& seen) {
    seen = 0;
    bool ok = true;
    for (size_t pos = src.find(field); pos != std::string::npos; pos = src.find(field, pos + 1)) {
        size_t i = pos + field.size();
        while (i < src.size() && src[i] == ' ') ++i;
        if (i + 1 >= src.size() || src[i] != '=' || src[i + 1] == '=') continue;
        const size_t end = src.find(';', i);
        const std::string rhs = src.substr(i, end == std::string::npos ? std::string::npos : end - i);
        ++seen;
        if (rhs.find("counter_rate_per_s(") == std::string::npos) ok = false;
    }
    return ok;
}

int main() {
    std::printf("test_ml_features\n");

    // ---- rate from two readings of a cumulative counter ---------------------
    CHECK(counter_rate_per_s(1000000, 1200000, 2000.0) == 100000.0);       // 200 kB in 2 s
    CHECK(counter_rate_per_s(1000000, 1000000, 2000.0) == 0.0);
    // The first report after a 300 s gap at the same traffic: the same rate.
    CHECK(counter_rate_per_s(5000000000ULL, 5030000000ULL, 300000.0) == 100000.0);
    // A counter that went backwards (reboot, interface reset) gives no rate,
    // rather than a negative value or the counter since boot.
    CHECK(counter_rate_per_s(5000000000ULL, 40000, 2000.0) == 0.0);
    CHECK(counter_rate_per_s(1000, 2000, 0.0) == 0.0);
    CHECK(counter_rate_per_s(1000, 2000, -5.0) == 0.0);

    // ---- uptime does not leak into the features -----------------------------
    // Same traffic, an hour against a year of uptime: same feature. The
    // counters that used to be fed differ by more than 3e12.
    const uint64_t hour = 3600ULL * 100000ULL, year = 365ULL * 86400ULL * 100000ULL;
    CHECK(counter_rate_per_s(hour, hour + 200000, 2000.0) ==
          counter_rate_per_s(year, year + 200000, 2000.0));

    // ---- process_report feeds the forest rates, not counters ----------------
    const std::string server = read_file(std::string(SEAHORSE_SOURCE_DIR) + "/server/src/server.cpp");
    CHECK(!server.empty());
    for (const char* field : {"feat.net_in_rate", "feat.net_out_rate"}) {
        int seen = 0;
        const bool ok = assigned_only_from_rates(server, field, seen);
        std::printf("    %s: %d assignment(s) in server.cpp\n", field, seen);
        CHECK(seen >= 1);
        CHECK(ok);
    }

    TEST_MAIN_RETURN();
}
