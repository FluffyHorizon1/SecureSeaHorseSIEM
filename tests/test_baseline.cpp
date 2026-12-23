// BaselineTracker / EwmaMetric (Phase 4) tests: what reaches a device's
// baselines and how a report is scored against them. Shipped defaults
// (alpha 0.05, warm-up 20) unless a case says otherwise.
#include "test_util.h"
#include "baseline_tracker.h"

#include <cstdint>

namespace {

struct Counters {
    int64_t  ts  = 1800000000000LL;
    uint64_t in  = 5000000000ULL;   // bytes since boot, as the agent sends them
    uint64_t out = 2000000000ULL;
};

// Sixty normal reports on the agent's 2 s cadence with varying traffic.
void sixty_normal_reports(BaselineTracker& tr, Counters& c) {
    tr.update(1, c.ts, c.in, c.out, 5.0, 30.0, 0, 0);
    for (int i = 0; i < 60; ++i) {
        c.ts  += 2000 + (i % 3);
        c.in  += 150000 + static_cast<uint64_t>(i % 7) * 10000;
        c.out += 70000 + static_cast<uint64_t>(i % 5) * 9000;
        tr.update(1, c.ts, c.in, c.out, 5.0, 30.0, 0, 0);
    }
}

DeviceBaseline snapshot(const BaselineTracker& tr) {
    DeviceBaseline bl;
    CHECK(tr.get_baseline(1, bl));
    return bl;
}

bool same(const EwmaMetric& a, const EwmaMetric& b) {
    return a.samples == b.samples && a.mean == b.mean && a.variance == b.variance;
}

}  // namespace

// Normal reports feed exactly the counter differences, in order: the same
// values, and so the same baselines, as a plain EWMA of those deltas.
static void normal_reports_feed_counter_deltas() {
    BaselineTracker::Config cfg;
    BaselineTracker tr(cfg);
    EwmaMetric in(cfg.alpha, cfg.warmup), out(cfg.alpha, cfg.warmup);
    EwmaMetric ratio(cfg.alpha, cfg.warmup), dt(cfg.alpha, cfg.warmup);
    Counters c;
    tr.update(1, c.ts, c.in, c.out, 5.0, 30.0, 0, 0);
    for (int i = 0; i < 60; ++i) {
        const uint64_t din  = 150000 + static_cast<uint64_t>(i % 7) * 10000;
        const uint64_t dout = 70000 + static_cast<uint64_t>(i % 5) * 9000;
        const int64_t  dms  = 2000 + (i % 3);
        c.ts += dms; c.in += din; c.out += dout;
        tr.update(1, c.ts, c.in, c.out, 5.0, 30.0, 0, 0);
        in.update(static_cast<double>(din));
        out.update(static_cast<double>(dout));
        ratio.update(static_cast<double>(din) / static_cast<double>(dout));
        dt.update(static_cast<double>(dms));
    }
    DeviceBaseline bl = snapshot(tr);
    CHECK(same(bl.net_bytes_in_rate, in));
    CHECK(same(bl.net_bytes_out_rate, out));
    CHECK(same(bl.net_in_out_ratio, ratio));
    CHECK(same(bl.report_interval_ms, dt));

    // A report that is somewhat late (a slow scan cycle, +40%) is still a
    // normal report.
    c.ts += 2800; c.in += 160000; c.out += 75000;
    tr.update(1, c.ts, c.in, c.out, 5.0, 30.0, 0, 0);
    CHECK(snapshot(tr).net_bytes_in_rate.samples == in.samples + 1);
}

// The host reboots and its counters restart from a small value. The volume
// and ratio baselines must not be fed the zeros (or the 0.0 in/out ratio)
// this used to produce, and the next report is measured from the restarted
// counters.
static void counter_restart_leaves_volume_baselines_alone() {
    BaselineTracker::Config cfg;
    BaselineTracker tr(cfg);
    Counters c;
    sixty_normal_reports(tr, c);
    const DeviceBaseline before = snapshot(tr);

    c.ts += 2000; c.in = 40000; c.out = 20000;
    tr.update(1, c.ts, c.in, c.out, 5.0, 30.0, 0, 0);
    const DeviceBaseline after = snapshot(tr);
    std::printf("    counter restart: in samples %d -> %d, mean %.0f -> %.0f; ratio mean %.3f -> %.3f\n",
                before.net_bytes_in_rate.samples, after.net_bytes_in_rate.samples,
                before.net_bytes_in_rate.mean, after.net_bytes_in_rate.mean,
                before.net_in_out_ratio.mean, after.net_in_out_ratio.mean);
    CHECK(same(after.net_bytes_in_rate, before.net_bytes_in_rate));
    CHECK(same(after.net_bytes_out_rate, before.net_bytes_out_rate));
    CHECK(same(after.net_in_out_ratio, before.net_in_out_ratio));
    CHECK(after.cpu_usage.samples == before.cpu_usage.samples + 1);   // other metrics still fed

    c.ts += 2000; c.in += 150000; c.out += 70000;
    tr.update(1, c.ts, c.in, c.out, 5.0, 30.0, 0, 0);
    const DeviceBaseline next = snapshot(tr);
    CHECK(next.net_bytes_in_rate.samples == before.net_bytes_in_rate.samples + 1);
    CHECK(next.net_bytes_in_rate.last_value == 150000.0);
    CHECK(next.net_bytes_out_rate.last_value == 70000.0);
}

// A report that arrives long after the previous one (reconnect, outage)
// carries the whole gap's traffic. It is not fed to the volume and ratio
// baselines, and one long gap does not stretch the device's usual interval
// (which would let the next, shorter gap through).
static void reporting_gap_leaves_volume_baselines_alone() {
    BaselineTracker::Config cfg;
    BaselineTracker tr(cfg);
    Counters c;
    sixty_normal_reports(tr, c);
    const DeviceBaseline before = snapshot(tr);

    c.ts += 300000; c.in += 150ULL * 160000; c.out += 150ULL * 80000;
    tr.update(1, c.ts, c.in, c.out, 5.0, 30.0, 0, 0);
    const DeviceBaseline after = snapshot(tr);
    std::printf("    300 s gap: in samples %d -> %d, mean %.0f -> %.0f; usual interval %.0f -> %.0f ms\n",
                before.net_bytes_in_rate.samples, after.net_bytes_in_rate.samples,
                before.net_bytes_in_rate.mean, after.net_bytes_in_rate.mean,
                before.report_interval_ms.mean, after.report_interval_ms.mean);
    CHECK(same(after.net_bytes_in_rate, before.net_bytes_in_rate));
    CHECK(same(after.net_bytes_out_rate, before.net_bytes_out_rate));
    CHECK(same(after.net_in_out_ratio, before.net_in_out_ratio));
    CHECK(after.report_interval_ms.mean < 2.0 * before.report_interval_ms.mean);

    c.ts += 2000; c.in += 150000; c.out += 70000;
    tr.update(1, c.ts, c.in, c.out, 5.0, 30.0, 0, 0);
    const DeviceBaseline next = snapshot(tr);
    CHECK(next.net_bytes_in_rate.samples == before.net_bytes_in_rate.samples + 1);
    CHECK(next.net_bytes_in_rate.last_value == 150000.0);
}

int main() {
    std::printf("test_baseline\n");
    normal_reports_feed_counter_deltas();
    counter_restart_leaves_volume_baselines_alone();
    reporting_gap_leaves_volume_baselines_alone();
    TEST_MAIN_RETURN();
}
