// MSG_LOG_BATCH from two agents at the same time. process_log_batch() runs on
// a pool worker per connection and calls ingest_log_batch(batch, peer_ip,
// hooks). Each batch must come back with exactly its own auth events, which
// are then reported under that batch's device id. With one SessionScanner
// shared by every connection, a batch could drain events parsed from another
// device's records and lose some of its own.
#include "test_util.h"
#include "log_batch.h"
#include "auth_log_ingest.h"

#include <atomic>
#include <cstdio>
#include <functional>
#include <string>
#include <thread>

static LogBatch wire_batch(int32_t device_id, const std::string& user) {
    LogBatch b;
    b.device_id = device_id;
    b.timestamp_ms = 1764000000000LL;
    for (int i = 0; i < 8; ++i) {
        b.records.push_back({kAuthSourceLinuxAuth, b.timestamp_ms + i,
            "Nov 27 09:01:00 box sshd[1]: Failed password for " + user +
            " from 192.0.2.10 port 22 ssh2"});
    }
    // As the server receives it.
    return deserialize_log_batch(serialize_log_batch(b));
}

struct Tally {
    std::atomic<int> events{0};
    std::atomic<int> foreign{0};       // events parsed from the other device's records
    std::atomic<int> short_or_long{0}; // batches that did not return exactly 8
};

int main() {
    std::printf("test_log_batch_concurrent\n");

    // Shared sinks, as in the server.
    AlertConfig ac;
    ac.enabled = true;
    ac.alert_log_path = "";
    ac.load_defaults();
    AlertEngine alerts(ac);
    CorrelationEngine corr;
    AuthIngestHooks hooks;
    hooks.alerts = &alerts;
    hooks.correlator = &corr;

    const int rounds = 300;
    Tally a, b;
    std::atomic<int> ready{0};
    auto agent = [&](int32_t device_id, const std::string& user,
                     const std::string& ip, Tally& t) {
        const LogBatch batch = wire_batch(device_id, user);
        ++ready;
        while (ready.load() < 2) std::this_thread::yield();
        for (int r = 0; r < rounds; ++r) {
            const auto events = ingest_log_batch(batch, ip, hooks);
            t.events += static_cast<int>(events.size());
            if (events.size() != 8) ++t.short_or_long;
            for (const auto& e : events)
                if (e.username != user) ++t.foreign;
        }
    };
    std::thread ta(agent, 7001, std::string("alice"), std::string("192.0.2.1"), std::ref(a));
    std::thread tb(agent, 7002, std::string("bob"), std::string("192.0.2.2"), std::ref(b));
    ta.join();
    tb.join();

    std::printf("  device 7001: %d events, %d from 7002's records, %d batches not 8\n",
                a.events.load(), a.foreign.load(), a.short_or_long.load());
    std::printf("  device 7002: %d events, %d from 7001's records, %d batches not 8\n",
                b.events.load(), b.foreign.load(), b.short_or_long.load());
    CHECK(a.foreign.load() == 0);
    CHECK(b.foreign.load() == 0);
    CHECK(a.short_or_long.load() == 0);
    CHECK(b.short_or_long.load() == 0);
    CHECK(a.events.load() == rounds * 8);
    CHECK(b.events.load() == rounds * 8);

    TEST_MAIN_RETURN();
}
