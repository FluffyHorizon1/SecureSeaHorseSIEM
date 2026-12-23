// DynamicThreadPool scale-down. A worker that leaves on the idle timeout has
// to be joined. An exited thread nobody joins is gone from /proc/self/task at
// once, but it keeps its stack (8 MiB of address space with glibc's default
// stack size) until it is joined, so a pool that only joined in its
// destructor grew by (max - min) stacks per burst of connections until
// thread creation failed and std::system_error ended the server.
//
// After every burst the pool has to be back at min_threads live workers, and
// repeated bursts must not add threads or address space.
#include "test_util.h"
#include "server_protocol.h"

#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <memory>
#include <mutex>
#include <thread>
#if defined(__linux__)
#include <filesystem>
#include <fstream>
#include <string>
#endif

namespace {

using Clock = std::chrono::steady_clock;

template <class Pred>
bool wait_until(Pred pred, std::chrono::seconds timeout) {
    const auto deadline = Clock::now() + timeout;
    while (!pred()) {
        if (Clock::now() >= deadline) return false;
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    return true;
}

struct Gate {
    std::mutex m;
    std::condition_variable cv;
    bool open = false;
};

// Occupy every worker the pool may have, then let it go idle again.
bool burst(DynamicThreadPool& pool, const DynamicThreadPool::Config& cfg) {
    auto gate = std::make_shared<Gate>();
    for (size_t i = 0; i < cfg.max_threads; ++i) {
        pool.enqueue([gate] {
            std::unique_lock<std::mutex> lk(gate->m);
            gate->cv.wait(lk, [&] { return gate->open; });
        });
    }
    const bool grew = wait_until(
        [&] { return pool.active_count() == cfg.max_threads; }, std::chrono::seconds(20));
    {
        std::lock_guard<std::mutex> lk(gate->m);
        gate->open = true;
    }
    gate->cv.notify_all();
    const bool idle = wait_until(
        [&] { return pool.active_count() == 0 && pool.pending_count() == 0; },
        std::chrono::seconds(20));
    const bool shrank = wait_until(
        [&] { return pool.total_count() == cfg.min_threads; }, std::chrono::seconds(20));
    // The monitor wakes every 500 ms; give it two turns to collect the
    // workers that just left.
    std::this_thread::sleep_for(std::chrono::milliseconds(1200));
    return grew && idle && shrank;
}

#if defined(__linux__)
size_t live_threads() {
    size_t n = 0;
    for (const auto& e : std::filesystem::directory_iterator("/proc/self/task")) {
        (void)e;
        ++n;
    }
    return n;
}

long vm_size_kb() {
    std::ifstream f("/proc/self/status");
    std::string key;
    long kb = 0;
    while (f >> key) {
        if (key == "VmSize:") { f >> kb; break; }
    }
    return kb;
}
#endif

} // namespace

int main() {
    std::printf("test_thread_pool\n");

    DynamicThreadPool::Config cfg;
    cfg.min_threads = 2;
    cfg.max_threads = 8;
    cfg.idle_timeout_seconds = 1;   // 30 s by default; shortened to keep this quick
    DynamicThreadPool pool(cfg);

    // Warm-up: the C library sets up its per-thread caches the first time
    // the pool reaches its maximum.
    CHECK(burst(pool, cfg));
    CHECK(pool.total_count() == cfg.min_threads);
#if defined(__linux__)
    const size_t threads_before = live_threads();
    const long vm_before = vm_size_kb();
#endif

    for (int i = 0; i < 3; ++i) {
        CHECK(burst(pool, cfg));
        CHECK(pool.total_count() == cfg.min_threads);
#if defined(__linux__)
        CHECK(live_threads() == threads_before);
#endif
    }

#if defined(__linux__)
    const long vm_after = vm_size_kb();
    std::printf("  live threads %zu -> %zu, VmSize %ld -> %ld kB over 3 bursts\n",
                threads_before, live_threads(), vm_before, vm_after);
    // Six workers left unjoined per burst would add 3 x 48 MiB. The slack
    // allows one new 64 MiB malloc arena.
    CHECK(vm_after <= vm_before + 64 * 1024);
#endif

    TEST_MAIN_RETURN();
}
