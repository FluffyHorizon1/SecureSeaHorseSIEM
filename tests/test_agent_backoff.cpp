// The agent's reconnect delay (ExponentialBackoff, client_protocol.h). The
// product base << attempt was computed in int: a backoff_base_ms of 2048 or
// more overflowed after about 20 retries, and the negative bound made
// std::uniform_int_distribution recurse until the stack was gone.
#include "test_util.h"
#include "client_protocol.h"

#include <algorithm>
#include <climits>
#include <cstdio>

// Highest and lowest delay over a long outage.
static void outage(int base_ms, int max_ms, int& lowest, int& highest) {
    ExponentialBackoff b(base_ms, max_ms);
    lowest = INT_MAX;
    highest = INT_MIN;
    for (int i = 0; i < 2000; ++i) {
        const int d = b.next_delay_ms();
        lowest = std::min(lowest, d);
        highest = std::max(highest, d);
    }
}

int main() {
    std::printf("test_agent_backoff\n");
    int lo = 0;
    int hi = 0;

    // The shipped values: up to 60 s, and the cap is really used.
    outage(1000, 60000, lo, hi);
    std::printf("  base 1000: %d..%d ms\n", lo, hi);
    CHECK(lo >= 0);
    CHECK(hi <= 60000);
    CHECK(hi > 30000);

    // Values that used to end the process.
    for (int base : { 2047, 2048, 5000, 60000, INT_MAX }) {
        outage(base, 60000, lo, hi);
        std::printf("  base %d: %d..%d ms\n", base, lo, hi);
        CHECK(lo >= 0);
        CHECK(hi <= 60000);
    }

    // The first delay is still drawn from 0..base, the second from 0..2*base.
    {
        int first = 0;
        int second = 0;
        ExponentialBackoff b(1000, 60000);
        for (int i = 0; i < 2000; ++i) {
            b.reset();
            first = std::max(first, b.next_delay_ms());
            second = std::max(second, b.next_delay_ms());
        }
        CHECK(first > 500 && first <= 1000);
        CHECK(second > 1000 && second <= 2000);
        CHECK(b.attempt_count() == 2);
    }

    // Zero and negative settings neither crash nor turn into a busy loop.
    for (int bad : { 0, -1, INT_MIN }) {
        outage(bad, 60000, lo, hi);
        CHECK(lo >= 0);
        CHECK(hi > 1000 && hi <= 60000);
        outage(1000, bad, lo, hi);
        CHECK(lo >= 0);
        CHECK(hi > 500 && hi <= 1000);
    }

    // An absurd maximum cannot keep an agent away for weeks.
    outage(INT_MAX, INT_MAX, lo, hi);
    CHECK(lo >= 0);
    CHECK(hi <= 3600000);

    TEST_MAIN_RETURN();
}
