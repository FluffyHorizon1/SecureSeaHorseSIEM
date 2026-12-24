#ifndef DB_QUEUE_H
#define DB_QUEUE_H

// =============================================================================
// SecureSeaHorse SIEM -- rows that wait for the database
// =============================================================================
// PgStore puts every row here and one writer thread takes them out again. The
// rows are held in memory, up to a fixed number of bytes for all tables
// together. Each table has its own list, so a table PostgreSQL cannot write to
// for a while does not hold up the others, and its rows are in the order in which
// they came.
//
// When there is no room left, the device that takes up the most gives up its
// oldest rows. So one that floods the queue pushes out its own rows and nobody
// else's, and after a long outage every device has the same share left. Within
// a device the tables have a weight: telemetry counts for more than its size,
// because there is a row every two seconds and each one matters least; a
// detection counts for less than an event.
//
// Not thread-safe: PgStore holds one mutex around every call. The rows between
// take() and what follows it are the caller's to read and to mark; nothing else
// touches them meanwhile.
// =============================================================================

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <map>
#include <memory>
#include <new>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace seahorse {

// A row and its text are one block on the heap. Two would be more bytes, and the
// small one of them is of a size that glibc does not give back to the system.
struct QueuedRow {
    using Clock = std::chrono::steady_clock;

    Clock::time_point taken{};         // when the server took the row
    int32_t           device = 0;      // whose row it is
    uint8_t           breaks = 0;      // the connection ended while it was being stored
    uint8_t           doubts = 0;      // times it failed although its table took other rows
    bool              alone = false;   // not to be sent together with other rows
    uint64_t          failed_after = 0;    // rows its table had stored when it failed last, plus one

    // Every value, each followed by a NUL.
    const char* values() const { return reinterpret_cast<const char*>(this + 1); }

private:
    friend class RowQueue;
    QueuedRow() = default;

    struct Free { void operator()(QueuedRow* r) const { r->~QueuedRow(); ::operator delete(r); } };
    using Ptr = std::unique_ptr<QueuedRow, Free>;
    static Ptr make(const std::string& text) {
        void* const block = ::operator new(sizeof(QueuedRow) + text.size());
        std::memcpy(static_cast<char*>(block) + sizeof(QueuedRow), text.data(), text.size());
        return Ptr(new (block) QueuedRow);
    }

    uint64_t   seq = 0;                // order of arrival over all tables
    size_t     cost = 0;               // bytes it counts for
    QueuedRow* before = nullptr;       // in the list of its table
    QueuedRow* behind = nullptr;
    QueuedRow* next_of_device = nullptr;   // of the same device in the same table
};

class RowQueue {
public:
    using Clock = QueuedRow::Clock;
    using Rows = std::vector<QueuedRow*>;

    struct Table {
        unsigned weight = 1;      // its bytes count this many times when room is needed
        bool     first = false;   // detections: stored sooner, see take()
        bool     steady = false;  // a device has a row now and then, never many at once
    };

    // What a row needs besides its text: the row itself, and the header and the
    // rounding of its block. So the budget is what is really used.
    static constexpr size_t kRowOverhead = sizeof(QueuedRow) + 16;
    // And what a device needs that has a row here: with six tables, its place in
    // two containers and the ends of six lists.
    static constexpr size_t kDeviceOverhead = 320;

    RowQueue(const std::vector<Table>& tables, size_t budget_bytes) : budget_(budget_bytes) {
        for (const Table& t : tables) {
            lists_.emplace_back();
            lists_.back().kind = t;
        }
    }

    ~RowQueue() {
        const QueuedRow::Free free_row;
        for (QueuedRow* row : taken_) free_row(row);
        for (List& l : lists_)
            while (l.front) {
                QueuedRow* row = l.front;
                l.front = row->behind;
                free_row(row);
            }
    }
    RowQueue(const RowQueue&) = delete;
    RowQueue& operator=(const RowQueue&) = delete;

    // What take() returns when no row can be taken.
    size_t none() const { return lists_.size(); }

    // Adds a row at the end of its table and returns how many rows were given up
    // to make room. That can include the new row.
    size_t push(size_t table, int32_t device, const std::string& values, Clock::time_point now) {
        QueuedRow::Ptr row = QueuedRow::make(values);
        row->seq = next_seq_++;
        row->taken = now;
        row->cost = values.size() + kRowOverhead;
        row->device = device;
        Device& d = device_for(device);          // the last thing that can run out of memory

        QueuedRow* const r = row.release();
        List& l = lists_[table];
        r->before = l.back;
        (l.back ? l.back->behind : l.front) = r;
        l.back = r;
        ++l.rows;
        Chain& c = d.chains[table];
        (c.last ? c.last->next_of_device : c.first) = r;
        c.last = r;
        weigh(device, d, c, r->cost, true);
        bytes_ += r->cost;
        ++rows_;

        size_t given_up = 0;
        while (bytes_ > budget_ && drop_one()) ++given_up;
        return given_up;
    }

    // Takes out the oldest row of one table and, when more rows of that table
    // are waiting, the ones behind it: `most` at most, and a power of two, so
    // that the database sees few different statements. Returns the table. The
    // rows still count until finished() or put_back() is called.
    //
    // Detections and the other tables take turns, so that a detection does not
    // wait behind a backlog, and a flood of them does not hold up the rest.
    // Within each of the two the table comes next whose oldest row has waited
    // longest. A paused table is not served, and `avoid` only when there is
    // nothing else.
    size_t take(Clock::time_point now, size_t most, size_t avoid) {
        if (!taken_.empty()) return none();
        size_t from = none();
        for (size_t t = 0; t < lists_.size(); ++t)
            if (ready(t, now) && (from == none() || goes_before(t, from, avoid))) from = t;
        if (from == none()) return from;

        // How many rows behind each other may go together.
        most = (std::min)(most, lists_[from].most);
        size_t together = 1;
        for (const QueuedRow* r = lists_[from].front; !r->alone && together < most && r->behind
                                                      && !r->behind->alone; r = r->behind) ++together;
        size_t n = 1;
        while (2 * n <= together) n *= 2;
        taken_.reserve(n);
        for (size_t i = 0; i < n; ++i) take_out(from, lists_[from].front);
        first_next_ = !lists_[from].kind.first;
        return from;
    }

    // Takes a row of the same table out of its turn, to see whether the table takes
    // that one. It is the oldest one of another device than `device`; the others take
    // turns, because there can be more than one whose rows are refused. When there
    // is no other device, it is the second row. False when only one row is left.
    bool take_another(size_t table, int32_t device) {
        const List& l = lists_[table];
        if (!taken_.empty() || l.rows < 2) return false;
        QueuedRow* other = nullptr;
        auto d = devices_.upper_bound(tried_last_);
        for (size_t i = 0; i < devices_.size() && !other; ++i, ++d) {
            if (d == devices_.end()) d = devices_.begin();
            if (d->first != device) other = d->second.chains[table].first;
        }
        if (other) tried_last_ = other->device;
        taken_.reserve(1);
        take_out(table, other ? other : l.front->behind);
        return true;
    }

    // The rows that take() or take_another() took out.
    const Rows& taken() const { return taken_; }

    // They are stored, or given up for good.
    void finished() {
        for (QueuedRow* r : taken_) {
            bytes_ -= r->cost;
            --rows_;
            --devices_.find(r->device)->second.taken;
            forget_if_empty(r->device);
            QueuedRow::Free()(r);
        }
        taken_.clear();
    }

    // They could not be stored now, and go back to where they were: the front of
    // their table, or in between for one from take_another().
    void put_back() {
        for (; !taken_.empty(); taken_.pop_back()) {
            QueuedRow* const r = taken_.back();
            Device& d = devices_.find(r->device)->second;
            --d.taken;
            Chain& c = d.chains[taken_from_];
            QueuedRow* earlier = nullptr;
            QueuedRow* later = c.first;
            for (; later && later->seq < r->seq; later = later->next_of_device) earlier = later;
            (earlier ? earlier->next_of_device : c.first) = r;
            r->next_of_device = later;
            if (!later) c.last = r;

            List& l = lists_[taken_from_];
            if (l.front && r->seq < l.front->seq) later = l.front;
            // The next row of the same device is not far behind the place.
            QueuedRow* before = later ? later->before : l.back;
            while (before && before->seq > r->seq) { later = before; before = before->before; }
            r->before = before;
            r->behind = later;
            (before ? before->behind : l.front) = r;
            (later ? later->before : l.back) = r;
            ++l.rows;
            weigh(r->device, d, c, r->cost, true);
        }
    }

    // From now on so many rows of a table may go together, and not `most`.
    void limit(size_t table, size_t rows) { lists_[table].most = rows; }

    // Leave a table alone until `until`. The other tables go on.
    void pause(size_t table, Clock::time_point until) { lists_[table].paused_until = until; }
    void resume_all() { for (List& l : lists_) l.paused_until = Clock::time_point{}; }
    bool paused(size_t table, Clock::time_point now) const { return now < lists_[table].paused_until; }

    // When the first paused table that has rows may be tried again;
    // time_point::max() when no row is waiting for that.
    Clock::time_point next_ready(Clock::time_point now) const {
        Clock::time_point at = Clock::time_point::max();
        for (const List& l : lists_)
            if (l.front && now < l.paused_until && l.paused_until < at) at = l.paused_until;
        return at;
    }

    // Gives up every row that is not taken. Returns how many.
    size_t drop_all() {
        size_t dropped = 0;
        while (drop_one()) ++dropped;
        return dropped;
    }

    // True when a device sends faster than its rows are stored and its next row for
    // `table` should wait: it takes up more than a quarter of the memory, and the
    // whole is more than half full. Or many devices do that at once, as after an
    // update of the whole fleet: more than three quarters are full, and this one has
    // many rows in this table already. Rows of a paused table do not count: waiting
    // would not make them fewer.
    bool crowded_by(int32_t device, size_t table, Clock::time_point now) const {
        const auto d = devices_.find(device);
        if (d == devices_.end() || bytes_ <= budget_ / 2) return false;
        size_t moving = 0;
        for (size_t t = 0; t < lists_.size(); ++t)
            if (!paused(t, now)) moving += d->second.chains[t].bytes;
        return moving > budget_ / 4
            || (bytes_ > budget_ / 4 * 3 && !lists_[table].kind.steady && !paused(table, now)
                && d->second.chains[table].bytes > budget_ / 1024);
    }

    // Rows and bytes held, the rows that are taken included.
    size_t rows() const { return rows_; }
    size_t bytes() const { return bytes_; }
    size_t budget() const { return budget_; }
    // And these without them.
    size_t rows_in(size_t table) const { return lists_[table].rows; }
    size_t bytes_of(int32_t device) const {
        const auto d = devices_.find(device);
        return d == devices_.end() ? 0 : d->second.bytes;
    }

    // When the row that has waited longest was taken by the server. Only
    // meaningful while rows() is not 0.
    Clock::time_point oldest() const {
        Clock::time_point at = taken_.empty() ? Clock::time_point::max() : taken_.front()->taken;
        for (const List& l : lists_)
            if (l.front && l.front->taken < at) at = l.front->taken;
        return at;
    }

private:
    struct List {
        Table             kind;
        QueuedRow*        front = nullptr;
        QueuedRow*        back = nullptr;
        size_t            rows = 0;
        size_t            most = SIZE_MAX;
        Clock::time_point paused_until{};
    };

    // The rows of one device in one table, oldest first.
    struct Chain {
        QueuedRow* first = nullptr;
        QueuedRow* last = nullptr;
        size_t     bytes = 0;
    };

    struct Device {
        std::vector<Chain> chains;     // by table
        size_t             bytes = 0;
        size_t             taken = 0;  // rows between take() and what follows it
    };

    // When there is no memory for a new one, nothing has changed.
    Device& device_for(int32_t id) {
        const auto known = devices_.find(id);
        if (known != devices_.end()) return known->second;
        Device made;
        made.chains.resize(lists_.size());
        const auto place = by_bytes_.emplace(0, id).first;
        try {
            Device& d = devices_.emplace(id, std::move(made)).first->second;
            bytes_ += kDeviceOverhead;
            return d;
        } catch (...) {
            by_bytes_.erase(place);
            throw;
        }
    }

    void forget_if_empty(int32_t id) {
        const auto d = devices_.find(id);
        if (d->second.bytes || d->second.taken) return;
        by_bytes_.erase(std::make_pair(size_t{0}, id));
        devices_.erase(d);
        bytes_ -= kDeviceOverhead;
    }

    // A device has got a row, or lost one. Keeps the order in by_bytes_.
    void weigh(int32_t id, Device& d, Chain& c, size_t cost, bool more) {
        auto place = by_bytes_.extract(std::make_pair(d.bytes, id));
        d.bytes = more ? d.bytes + cost : d.bytes - cost;
        c.bytes = more ? c.bytes + cost : c.bytes - cost;
        place.value().first = d.bytes;
        by_bytes_.insert(std::move(place));
    }

    void take_out(size_t table, QueuedRow* r) {
        ++devices_.find(r->device)->second.taken;
        unlink(table, r);
        taken_.push_back(r);        // there is room for it
        taken_from_ = table;
    }

    // Takes a row out of both lists. It is the oldest of its device in its table, or
    // hardly younger: only take_another() can want the second one.
    void unlink(size_t table, QueuedRow* r) {
        List& l = lists_[table];
        (r->before ? r->before->behind : l.front) = r->behind;
        (r->behind ? r->behind->before : l.back) = r->before;
        --l.rows;
        Device& d = devices_.find(r->device)->second;
        Chain& c = d.chains[table];
        QueuedRow* earlier = nullptr;
        for (QueuedRow* e = c.first; e != r; e = e->next_of_device) earlier = e;
        (earlier ? earlier->next_of_device : c.first) = r->next_of_device;
        if (c.last == r) c.last = earlier;
        r->before = r->behind = r->next_of_device = nullptr;
        weigh(r->device, d, c, r->cost, false);
    }

    // The device that takes up the most gives up the oldest row of the table that
    // counts for the most. False when no row is left to give up.
    bool drop_one() {
        if (by_bytes_.empty() || by_bytes_.rbegin()->first == 0) return false;
        const Device& d = devices_.find(by_bytes_.rbegin()->second)->second;
        size_t table = 0, most = 0;
        for (size_t t = 0; t < lists_.size(); ++t) {
            const size_t counts_for = d.chains[t].bytes * lists_[t].kind.weight;
            if (counts_for > most) { most = counts_for; table = t; }
        }
        const QueuedRow::Ptr row(d.chains[table].first);
        unlink(table, row.get());
        bytes_ -= row->cost;
        --rows_;
        forget_if_empty(row->device);
        return true;
    }

    bool ready(size_t table, Clock::time_point now) const {
        return lists_[table].front && !paused(table, now);
    }

    bool goes_before(size_t a, size_t b, size_t avoid) const {
        if ((a == avoid) != (b == avoid)) return b == avoid;
        if (lists_[a].kind.first != lists_[b].kind.first) return lists_[a].kind.first == first_next_;
        return lists_[a].front->seq < lists_[b].front->seq;
    }

    std::vector<List>                    lists_;
    std::map<int32_t, Device>            devices_;
    std::set<std::pair<size_t, int32_t>> by_bytes_;    // every device once
    size_t                               budget_;
    size_t                               bytes_ = 0;
    size_t                               rows_ = 0;
    uint64_t                             next_seq_ = 1;
    bool                                 first_next_ = true;   // whose turn it is: see take()
    Rows                                 taken_;
    size_t                               taken_from_ = 0;
    int32_t                              tried_last_ = 0;      // see take_another()
};

} // namespace seahorse

#endif
