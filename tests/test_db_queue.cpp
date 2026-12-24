// RowQueue: which rows come out next, and which rows go when there is no room.
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <map>
#include <random>
#include <set>
#include <string>
#include <vector>

#include "test_util.h"
#include "db_queue.h"

using seahorse::QueuedRow;
using seahorse::RowQueue;
using Clock = RowQueue::Clock;

enum : size_t { kTelemetry, kEvents, kDetections, kTables };

static std::vector<RowQueue::Table> kinds() {
    std::vector<RowQueue::Table> k(kTables);
    k[kTelemetry].weight = 4;
    k[kEvents].weight = 2;
    k[kDetections].weight = 1;
    k[kDetections].first = true;
    k[kTelemetry].steady = true;
    return k;
}

// A row of exactly `bytes` bytes of text, so that its cost is known.
static std::string text(const std::string& label, size_t bytes = 64) {
    std::string s = label;
    s.resize(bytes, '.');
    return s + '\0';
}

static size_t cost_of(size_t bytes = 64) { return bytes + 1 + RowQueue::kRowOverhead; }

// What so many rows of so many devices take up.
static size_t held(size_t rows, size_t devices) { return rows * cost_of() + devices * RowQueue::kDeviceOverhead; }

static std::string label_of(const QueuedRow& row) {
    const std::string s = row.values();
    return s.substr(0, s.find('.'));
}

static std::string taken_labels(const RowQueue& q) {
    std::string s;
    for (const auto* r : q.taken()) s += (s.empty() ? "" : " ") + label_of(*r);
    return s;
}

// Takes up to `most` rows and counts them as stored: "a b c", or "" when there are none.
static std::string next(RowQueue& q, Clock::time_point now, size_t most = 1) {
    if (q.take(now, most, q.none()) == q.none()) return "";
    const std::string labels = taken_labels(q);
    q.finished();
    return labels;
}

static void detections_and_the_rest_take_turns() {
    std::printf(" order\n");
    RowQueue q(kinds(), 1 << 20);
    const auto t0 = Clock::now();
    CHECK(q.rows() == 0 && q.bytes() == 0);
    CHECK(next(q, t0) == "");

    CHECK(q.push(kEvents, 1, text("e1"), t0) == 0);
    CHECK(q.push(kTelemetry, 1, text("t1"), t0) == 0);
    CHECK(q.push(kDetections, 1, text("d1"), t0) == 0);
    CHECK(q.push(kEvents, 2, text("e2"), t0) == 0);
    CHECK(q.push(kDetections, 2, text("d2"), t0) == 0);
    CHECK(q.push(kTelemetry, 2, text("t2"), t0) == 0);
    CHECK(q.rows() == 6 && q.bytes() == held(6, 2));
    CHECK(q.bytes_of(1) == 3 * cost_of() && q.bytes_of(2) == 3 * cost_of() && q.bytes_of(3) == 0);
    CHECK(q.rows_in(kEvents) == 2 && q.rows_in(kTelemetry) == 2 && q.rows_in(kDetections) == 2);

    for (const char* expect : {"d1", "e1", "d2", "t1", "e2", "t2", ""}) CHECK(next(q, t0) == expect);
    CHECK(q.rows() == 0 && q.bytes() == 0 && q.bytes_of(1) == 0);

    // A detection does not wait behind a backlog, and detections without end do
    // not hold up the rest.
    for (int i = 0; i < 100; ++i) q.push(kTelemetry, 1, text("t"), t0);
    q.push(kDetections, 1, text("d"), t0);
    const std::string both = next(q, t0, 8) + next(q, t0, 8);
    CHECK(both.find('d') != std::string::npos);
    const size_t telemetry_left = q.rows_in(kTelemetry);
    for (int i = 0; i < 20; ++i) {
        q.push(kDetections, 1, text("d"), t0);
        next(q, t0);
    }
    CHECK(q.rows_in(kTelemetry) == telemetry_left - 10);
}

// Rows of one table that wait together are stored together.
static void rows_come_in_batches() {
    std::printf(" batches\n");
    RowQueue q(kinds(), 1 << 20);
    const auto t0 = Clock::now();
    for (int i = 1; i <= 11; ++i) q.push(kEvents, i % 3, text("e" + std::to_string(i)), t0);
    q.push(kTelemetry, 1, text("t1"), t0);
    // 1, 2, 4 or 8, so that the database sees four statements and not eight.
    CHECK(next(q, t0, 8) == "e1 e2 e3 e4 e5 e6 e7 e8");
    CHECK(next(q, t0, 8) == "e9 e10");
    CHECK(next(q, t0, 8) == "e11");
    CHECK(next(q, t0, 8) == "t1");
    CHECK(q.rows() == 0 && q.bytes() == 0);

    // A row that may be the reason for a failure goes alone.
    for (int i = 1; i <= 8; ++i) q.push(kEvents, i % 3, text("e" + std::to_string(i)), t0);
    CHECK(q.take(t0, 4, q.none()) == kEvents && taken_labels(q) == "e1 e2 e3 e4");
    for (auto* r : q.taken()) r->alone = true;
    q.put_back();
    CHECK(q.taken().empty() && q.rows() == 8 && q.rows_in(kEvents) == 8 && q.bytes() == held(8, 3));
    for (const char* expect : {"e1", "e2", "e3", "e4", "e5 e6 e7 e8", ""}) CHECK(next(q, t0, 8) == expect);
    CHECK(q.rows() == 0 && q.bytes() == 0);
    // One in the middle ends a batch before it.
    for (int i = 1; i <= 7; ++i) q.push(kEvents, 1, text("e" + std::to_string(i)), t0);
    CHECK(q.take(t0, 4, q.none()) == kEvents);
    q.taken()[2]->alone = true;
    q.put_back();
    for (const char* expect : {"e1 e2", "e3", "e4 e5 e6 e7", ""}) CHECK(next(q, t0, 8) == expect);
    // A table can have a limit of its own.
    q.limit(kEvents, 2);
    for (int i = 1; i <= 4; ++i) { q.push(kEvents, 1, text("e"), t0); q.push(kTelemetry, 1, text("t"), t0); }
    CHECK(next(q, t0, 8) == "e e" && next(q, t0, 8) == "t t t t" && next(q, t0, 8) == "e e");
}

// A table PostgreSQL cannot write to for a while must not hold up the others,
// and its rows must not overtake each other.
static void a_paused_table_waits_alone() {
    std::printf(" one table paused\n");
    RowQueue q(kinds(), 1 << 20);
    const auto t0 = Clock::now();
    const auto later = t0 + std::chrono::seconds(10);
    q.push(kEvents, 1, text("e1"), t0);
    q.push(kTelemetry, 1, text("t1"), t0);
    q.push(kEvents, 1, text("e2"), t0);
    q.push(kTelemetry, 1, text("t2"), t0);

    // e1 is tried and cannot be stored: it goes back to the front.
    CHECK(q.take(t0, 1, q.none()) == kEvents && taken_labels(q) == "e1");
    CHECK(q.rows() == 4 && q.bytes() == held(4, 1));         // it still counts
    CHECK(q.take(t0, 1, q.none()) == q.none());              // one statement at a time
    CHECK(taken_labels(q) == "e1");
    q.put_back();
    q.pause(kEvents, later);
    CHECK(q.rows() == 4 && q.bytes() == held(4, 1) && q.taken().empty());
    CHECK(q.paused(kEvents, t0) && !q.paused(kEvents, later) && !q.paused(kTelemetry, t0));
    CHECK(q.next_ready(t0) == later);

    CHECK(next(q, t0) == "t1");
    CHECK(next(q, t0) == "t2");
    CHECK(next(q, t0) == "");                             // only the paused table has rows
    CHECK(q.rows() == 2);

    // A row that arrives meanwhile goes behind them.
    q.push(kEvents, 1, text("e3"), t0);
    q.push(kTelemetry, 1, text("t3"), t0);
    CHECK(next(q, t0) == "t3");
    CHECK(next(q, later, 8) == "e1 e2");
    CHECK(next(q, later) == "e3");
    CHECK(q.next_ready(later) == Clock::time_point::max());

    q.push(kEvents, 1, text("e4"), t0);
    q.pause(kEvents, later);
    CHECK(next(q, t0) == "");
    q.resume_all();
    CHECK(next(q, t0) == "e4");

    // The table to avoid is only served when there is nothing else.
    q.push(kDetections, 1, text("d1"), t0);
    q.push(kTelemetry, 1, text("t4"), t0);
    CHECK(q.take(t0, 1, kDetections) == kTelemetry);
    q.finished();
    CHECK(q.take(t0, 1, kDetections) == kDetections);
    q.finished();
    CHECK(q.rows() == 0 && q.bytes() == 0);
}

// Within a device telemetry counts four times, an event twice, a detection once.
static void telemetry_goes_first() {
    std::printf(" no room left\n");
    const size_t one = cost_of();
    RowQueue q(kinds(), held(16, 1));
    const auto t0 = Clock::now();
    const auto push = [&](size_t table, const std::string& label, size_t bytes = 64) {
        return q.push(table, 7, text(label, bytes), t0);
    };
    for (int i = 0; i < 6; ++i) CHECK(push(kTelemetry, "t" + std::to_string(i)) == 0);
    for (int i = 0; i < 6; ++i) CHECK(push(kEvents, "e" + std::to_string(i)) == 0);
    for (int i = 0; i < 4; ++i) CHECK(push(kDetections, "d" + std::to_string(i)) == 0);
    CHECK(q.rows() == 16 && q.bytes() == q.budget());

    // 6 x 4 > 6 x 2 > 4 x 1: telemetry goes, oldest first, whatever the new row is.
    CHECK(push(kDetections, "d4") == 1);
    CHECK(push(kEvents, "e6") == 1);
    CHECK(push(kTelemetry, "t6") == 1);
    CHECK(q.rows_in(kTelemetry) == 4 && q.rows_in(kEvents) == 7 && q.rows_in(kDetections) == 5);
    // A flood of events: telemetry keeps a share, and the detections stay.
    for (int i = 10; i < 40; ++i) push(kEvents, "e" + std::to_string(i));
    CHECK(q.rows_in(kTelemetry) == 3 && q.rows_in(kEvents) == 8 && q.rows_in(kDetections) == 5);
    // A flood of detections takes room from the others, but not all of it.
    for (int i = 10; i < 60; ++i) push(kDetections, "d" + std::to_string(i));
    CHECK(q.rows_in(kTelemetry) >= 1 && q.rows_in(kEvents) >= 3 && q.rows_in(kDetections) >= 8);
    CHECK(q.rows() == 16 && q.bytes() == q.budget());

    // What comes out is the newest of each table, in order.
    std::map<size_t, std::string> last;
    for (size_t t = q.take(t0, 1, q.none()); t != q.none(); t = q.take(t0, 1, q.none())) {
        last[t] = taken_labels(q);
        q.finished();
    }
    CHECK(last[kEvents] == "e39" && last[kDetections] == "d59" && last[kTelemetry] == "t6");
    CHECK(q.rows() == 0 && q.bytes() == 0);

    // A row that needs the room of two.
    for (int i = 0; i < 16; ++i) push(kTelemetry, "t" + std::to_string(i));
    CHECK(push(kDetections, "big", 64 + one) == 2);
    CHECK(q.rows() == 15 && q.bytes() == q.budget() && q.rows_in(kDetections) == 1);
}

// One device that floods the queue pushes out its own rows and nobody else's,
// whenever the others' rows come and whatever table it floods.
static void a_flood_costs_nobody_else() {
    std::printf(" one device floods\n");
    const size_t one = cost_of();
    const auto t0 = Clock::now();
    for (size_t flooded : {kTelemetry, kEvents, kDetections}) {
        RowQueue q(kinds(), held(40, 4));
        CHECK(!q.crowded_by(7, flooded, t0));
        size_t given_up = 0;
        for (int round = 0; round < 5; ++round) {
            for (int32_t d = 1; d <= 3; ++d)
                for (size_t t = 0; t < kTables; ++t)
                    if (round < 2 || t == kEvents) given_up += q.push(t, d, text("other"), t0);
            for (int i = 0; i < 100; ++i)
                given_up += q.push(flooded, 7, text("f" + std::to_string(round * 100 + i)), t0);
        }
        CHECK(q.bytes_of(1) == 9 * one && q.bytes_of(2) == 9 * one && q.bytes_of(3) == 9 * one);
        CHECK(q.bytes_of(7) == 13 * one && given_up == 500 - 13);
        CHECK(q.bytes() == q.budget());
        CHECK(q.crowded_by(7, flooded, t0) && !q.crowded_by(8, flooded, t0));
        // It does not help to wait for rows of a table that is paused.
        q.pause(flooded, t0 + std::chrono::seconds(1));
        CHECK(!q.crowded_by(7, flooded, t0) && q.crowded_by(7, flooded, t0 + std::chrono::seconds(1)));
        q.resume_all();
        // Its own detections survive its own flood.
        CHECK(q.push(kDetections, 7, text("its"), t0) == 1);
        std::string its;
        for (std::string l = next(q, t0); !l.empty(); l = next(q, t0)) if (l == "its") its = l;
        CHECK(its == "its");
    }
}

// A device has to wait when it holds more than a quarter of the memory and the whole
// is more than half full, and not before.
static void when_a_device_has_to_wait() {
    std::printf(" when a device has to wait\n");
    const auto t0 = Clock::now();
    const size_t budget = 1000 * cost_of();
    const auto fill = [&](RowQueue& q, size_t its, size_t all) {
        while (q.bytes() < its) q.push(kEvents, 7, text("its"), t0);
        for (int32_t i = 0; q.bytes() < all; ++i) q.push(kEvents, 10 + i % 10, text("other"), t0);
    };
    RowQueue much(kinds(), budget);
    fill(much, budget / 5 * 2, budget / 20 * 9);
    CHECK(much.bytes_of(7) > budget / 3 && !much.crowded_by(7, kEvents, t0));     // there is room
    fill(much, 0, budget / 20 * 11);
    CHECK(much.crowded_by(7, kEvents, t0) && !much.crowded_by(10, kEvents, t0));
    RowQueue little(kinds(), budget);
    fill(little, budget / 5, budget / 20 * 11);
    CHECK(little.bytes_of(7) > budget / 6 && !little.crowded_by(7, kEvents, t0));
}

// Many devices send much at once. Together they fill the memory, although none has
// a quarter of it. They wait when three quarters are full; one that has sent
// nothing yet, and telemetry, do not.
static void many_devices_flood() {
    std::printf(" many devices flood\n");
    const auto t0 = Clock::now();
    const size_t budget = 4096 * cost_of();
    RowQueue q(kinds(), budget);
    int32_t waits = 0;
    size_t rows = 0;
    for (; !waits && rows < 4096; ++rows) {
        const int32_t device = static_cast<int32_t>(rows % 20);
        if (q.crowded_by(device, kEvents, t0)) waits = device + 1;
        else q.push(kEvents, device, text("e"), t0);
    }
    CHECK(waits && q.bytes() > budget / 4 * 3 && q.bytes() < budget / 5 * 4);
    CHECK(!q.crowded_by(waits - 1, kTelemetry, t0) && !q.crowded_by(waits - 1, kDetections, t0));
    CHECK(!q.crowded_by(100, kEvents, t0));
    q.push(kEvents, 100, text("e"), t0);
    CHECK(!q.crowded_by(100, kEvents, t0));
    q.pause(kEvents, t0 + std::chrono::seconds(1));
    CHECK(!q.crowded_by(waits - 1, kEvents, t0));
}

// After a long outage every device has the same share left, and one that needs
// less than its share has everything.
static void equal_shares() {
    std::printf(" a long outage\n");
    const size_t one = cost_of();
    const auto t0 = Clock::now();
    RowQueue q(kinds(), held(100, 5));
    for (int i = 0; i < 400; ++i) {
        for (int32_t d = 1; d <= 4; ++d) q.push(kTelemetry, d, text("t" + std::to_string(i)), t0);
        q.push(kEvents, 4, text("e"), t0);                              // twice as busy
        if (i % 40 == 0) q.push(kTelemetry, 5, text("q" + std::to_string(i)), t0);   // hardly anything
    }
    CHECK(q.bytes_of(5) == 10 * one);
    for (int32_t d = 1; d <= 4; ++d) CHECK(q.bytes_of(d) >= 22 * one && q.bytes_of(d) <= 23 * one);
    // The newest are left.
    std::string first_telemetry;
    for (size_t t = q.take(t0, 1, q.none()); t != q.none(); t = q.take(t0, 1, q.none())) {
        if (t == kTelemetry && first_telemetry.empty() && q.taken()[0]->device == 1) first_telemetry = taken_labels(q);
        q.finished();
    }
    CHECK(first_telemetry == "t377" || first_telemetry == "t378");
}

// A sender that invents a new device for every row gets no more memory than others.
static void devices_count_too() {
    std::printf(" many devices\n");
    const auto t0 = Clock::now();
    RowQueue q(kinds(), held(50, 50));
    size_t given_up = 0;
    for (int32_t d = 0; d < 1000; ++d) given_up += q.push(kTelemetry, d, text("t"), t0);
    CHECK(q.rows() == 50 && given_up == 950 && q.bytes() == q.budget());
    while (q.take(t0, 8, q.none()) != q.none()) q.finished();
    CHECK(q.rows() == 0 && q.bytes() == 0);
}

// Rows the writer is busy with are in no list. They must still count, and must
// not be given up behind the writer's back.
static void taken_rows_are_not_given_up() {
    std::printf(" rows being stored\n");
    const size_t one = cost_of();
    RowQueue q(kinds(), held(4, 1));
    const auto t0 = Clock::now();
    const auto t1 = t0 + std::chrono::seconds(1);
    q.push(kTelemetry, 1, text("t1"), t0);
    q.push(kTelemetry, 1, text("t2"), t0);
    CHECK(q.take(t0, 2, q.none()) == kTelemetry && taken_labels(q) == "t1 t2");
    CHECK(q.oldest() == t0);

    CHECK(q.push(kTelemetry, 1, text("t3"), t1) == 0);
    CHECK(q.push(kTelemetry, 1, text("t4"), t1) == 0);
    CHECK(q.bytes() == q.budget());
    CHECK(q.push(kTelemetry, 1, text("t5"), t1) == 1);    // t3 goes, t1 and t2 are out
    CHECK(q.rows() == 4 && q.rows_in(kTelemetry) == 2 && taken_labels(q) == "t1 t2");
    q.put_back();
    CHECK(q.rows() == 4 && q.bytes() == q.budget() && q.taken().empty());
    CHECK(next(q, t1, 2) == "t1 t2");
    CHECK(q.oldest() == t1);
    CHECK(next(q, t1, 2) == "t4 t5");

    // A row that can never fit is given up, and so is one for which rows that
    // are being stored would have to go.
    CHECK(q.push(kEvents, 1, text("huge", 5 * one), t1) == 1);
    CHECK(q.rows() == 0 && q.bytes() == 0);
    q.push(kEvents, 1, text("e1", 64 + 2 * one), t1);
    CHECK(q.take(t1, 1, q.none()) == kEvents);
    CHECK(q.push(kEvents, 1, text("e2", 64 + one), t1) == 1);
    CHECK(q.rows() == 1 && taken_labels(q) == "e1");
    q.finished();
    CHECK(q.rows() == 0 && q.bytes() == 0);

    q.push(kEvents, 1, text("e3"), t1);
    q.push(kTelemetry, 1, text("t6"), t1);
    CHECK(q.take(t1, 1, q.none()) == kEvents);
    CHECK(q.drop_all() == 1);                             // not the one that is taken
    CHECK(q.rows() == 1 && taken_labels(q) == "e3");
    q.finished();
    CHECK(q.rows() == 0 && q.bytes() == 0 && q.bytes_of(1) == 0);
    CHECK(q.drop_all() == 0);
    // What is left when the queue goes is its own business: no leak.
    q.push(kEvents, 1, text("e4"), t1);
    q.push(kEvents, 2, text("e5"), t1);
    q.take(t1, 1, q.none());
}

// A row is taken out of its turn: one of another device, and if there is none the
// next one.
static void another_row_can_be_tried() {
    std::printf(" a row out of its turn\n");
    RowQueue q(kinds(), 1 << 20);
    const auto t0 = Clock::now();
    CHECK(!q.take_another(kEvents, 1));
    q.push(kEvents, 1, text("a1"), t0);
    CHECK(!q.take_another(kEvents, 1));                   // only the first one is left
    q.push(kEvents, 1, text("a2"), t0);
    q.push(kEvents, 1, text("a3"), t0);
    CHECK(q.take_another(kEvents, 1) && taken_labels(q) == "a2");
    CHECK(!q.take_another(kEvents, 1) && q.take(t0, 1, q.none()) == q.none());    // one at a time
    q.finished();
    q.push(kEvents, 2, text("b1"), t0);
    q.push(kEvents, 3, text("c1"), t0);
    q.push(kEvents, 2, text("b2"), t0);
    q.push(kEvents, 1, text("a4"), t0);
    CHECK(q.take_another(kEvents, 1) && taken_labels(q) == "b1");     // the oldest of 2
    CHECK(q.bytes() == held(6, 3) && q.rows_in(kEvents) == 5);
    q.put_back();                                         // to its own place
    CHECK(q.take_another(kEvents, 1) && taken_labels(q) == "c1");     // now it is the turn of 3
    q.put_back();
    CHECK(q.take_another(kEvents, 2) && taken_labels(q) == "a1");
    q.finished();
    CHECK(q.take_another(kEvents, 1) && taken_labels(q) == "b1");
    q.put_back();
    CHECK(q.bytes_of(1) == 2 * cost_of() && q.bytes_of(2) == 2 * cost_of() && q.bytes_of(3) == cost_of());
    CHECK(next(q, t0, 8) == "a3 b1 c1 b2");
    CHECK(next(q, t0, 8) == "a4" && q.rows() == 0 && q.bytes() == 0);

    // The age of the oldest row does not change by this, whether the row goes back
    // to the middle, to the end, or behind the only other row of its device.
    const auto minute = std::chrono::minutes(1);
    q.push(kEvents, 1, text("a5"), t0);
    q.push(kEvents, 1, text("a6"), t0 + minute);
    CHECK(q.take_another(kEvents, 1) && taken_labels(q) == "a6");
    q.put_back();
    CHECK(q.oldest() == t0);
    q.push(kEvents, 2, text("b3"), t0 + 2 * minute);
    CHECK(q.take_another(kEvents, 1) && taken_labels(q) == "b3");
    q.put_back();
    CHECK(q.oldest() == t0 && next(q, t0, 4) == "a5 a6" && next(q, t0, 4) == "b3" && q.bytes() == 0);
}

// 200,000 random steps: the budget is never exceeded, nothing comes out twice
// or out of order, and every row and every byte is accounted for as stored,
// given up or still waiting. With `out_of_turn`, rows are also taken that way.
static void random_steps_keep_the_books(bool out_of_turn) {
    std::printf(out_of_turn ? " random steps, also out of turn\n" : " random steps\n");
    const size_t budget = 40 * cost_of();
    RowQueue q(kinds(), budget);
    std::mt19937 rng(20261224u);
    // mt19937 gives the same numbers everywhere; a distribution would not.
    const auto pick = [&rng](unsigned n) { return static_cast<unsigned>(rng() % n); };
    auto now = Clock::now();

    uint64_t pushed = 0, stored = 0, given_up = 0, batches = 0;
    std::set<uint64_t> seen;
    std::vector<uint64_t> last_out(kTables, 0);
    bool in_order = true, never_twice = true, within_budget = true, books_close = true;
    bool powers_of_two = true;

    const auto id_of = [](const QueuedRow& row) {
        return static_cast<uint64_t>(std::stoull(label_of(row)));
    };
    const auto store = [&](size_t table, bool in_turn = true) {
        for (const auto* row : q.taken()) {
            const uint64_t id = id_of(*row);
            never_twice = never_twice && seen.insert(id).second;
            in_order = in_order && (!in_turn || id > last_out[table]);
            if (in_turn) last_out[table] = id;
        }
        stored += q.taken().size();
        q.finished();
    };
    const auto push = [&](size_t table) {
        const std::string s = text(std::to_string(++pushed), 16 + pick(400));
        // One device sends seven rows in eight, twenty others the rest.
        const int32_t device = pick(8) ? 7 : static_cast<int32_t>(100 + pick(20));
        given_up += q.push(table, device, s, now);
    };

    for (int step = 0; step < 200000; ++step) {
        const unsigned what = pick(100);
        now += std::chrono::milliseconds(pick(5));
        if (what < 60) {
            push(pick(static_cast<unsigned>(kTables)));
        } else if (what < 95) {
            const size_t avoid = pick(5) ? q.none() : pick(static_cast<unsigned>(kTables));
            const size_t table = q.take(now, 8, avoid);
            if (table == q.none()) continue;
            const size_t n = q.taken().size();
            powers_of_two = powers_of_two && (n & (n - 1)) == 0 && n <= 8;
            batches += n > 1 ? 1u : 0u;
            // Rows arrive while others are being stored.
            for (unsigned k = pick(4); k; --k) push(pick(static_cast<unsigned>(kTables)));
            if (pick(4) == 0) {
                if (pick(2) == 0) for (auto* r : q.taken()) r->alone = true;
                const int32_t device = q.taken()[0]->device;
                q.put_back();
                if (out_of_turn && q.take_another(table, device)) {
                    if (pick(3)) store(table, false); else q.put_back();
                }
                if (pick(2) == 0) q.pause(table, now + std::chrono::milliseconds(pick(50)));
            } else {
                store(table);
            }
        } else {
            q.pause(pick(static_cast<unsigned>(kTables)), now + std::chrono::milliseconds(pick(30)));
        }
        within_budget = within_budget && q.bytes() <= budget;
        size_t in_lists = 0, by_device = 0;
        for (size_t t = 0; t < kTables; ++t) in_lists += q.rows_in(t);
        for (int32_t d = 0; d < 120; ++d)
            if (q.bytes_of(d)) by_device += q.bytes_of(d) + RowQueue::kDeviceOverhead;
        books_close = books_close && in_lists == q.rows() && by_device == q.bytes()
            && pushed == stored + given_up + q.rows();
    }
    CHECK(within_budget);
    CHECK(never_twice);
    CHECK(in_order);
    CHECK(books_close);
    CHECK(powers_of_two);
    CHECK(stored > 20000 && given_up > 1000 && batches > 1000);
    std::printf("   pushed %llu, stored %llu in batches %llu times, given up %llu, waiting %zu\n",
                static_cast<unsigned long long>(pushed), static_cast<unsigned long long>(stored),
                static_cast<unsigned long long>(batches), static_cast<unsigned long long>(given_up), q.rows());

    // Everything that is left comes out, in order, and the books close at zero.
    now += std::chrono::seconds(1);
    for (size_t t = q.take(now, 8, q.none()); t != q.none(); t = q.take(now, 8, q.none())) store(t);
    CHECK(never_twice && in_order);
    CHECK(pushed == stored + given_up);
    CHECK(q.rows() == 0 && q.bytes() == 0 && q.bytes_of(7) == 0);
}

int main() {
    std::printf("test_db_queue\n");
    detections_and_the_rest_take_turns();
    rows_come_in_batches();
    a_paused_table_waits_alone();
    telemetry_goes_first();
    a_flood_costs_nobody_else();
    when_a_device_has_to_wait();
    many_devices_flood();
    equal_shares();
    devices_count_too();
    taken_rows_are_not_given_up();
    another_row_can_be_tried();
    random_steps_keep_the_books(false);
    random_steps_keep_the_books(true);
    TEST_MAIN_RETURN();
}
