#ifndef SEAHORSE_LOG_COLLECT_H
#define SEAHORSE_LOG_COLLECT_H

// =============================================================================
// SecureSeaHorse Agent -- from new log text to MSG_LOG_BATCH messages
// =============================================================================
// Everything that was read is sent, in as many messages as it takes. One
// message holds at most auth_log_max_events_per_cycle records and
// kLogBatchMaxBytes of text.
// =============================================================================

#include "log_batch.h"
#ifndef _WIN32
#include "log_tail.h"
#endif

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

// The records in order, split into messages. A record the server would refuse
// for its length is cut into several.
inline std::vector<LogBatch> make_log_batches(const std::vector<LogRecord>& records,
                                              size_t max_records, int64_t timestamp_ms) {
    std::vector<LogBatch> batches;
    size_t text_bytes = 0;
    for (const LogRecord& r : records) {
        size_t at = 0;
        do {
            const size_t len = std::min(r.text.size() - at, kLogBatchMaxBytes);
            if (batches.empty() || batches.back().records.size() >= max_records ||
                text_bytes + len > kLogBatchMaxBytes) {
                batches.emplace_back();
                batches.back().timestamp_ms = timestamp_ms;
                text_bytes = 0;
            }
            batches.back().records.push_back({ r.source, r.timestamp_ms, r.text.substr(at, len) });
            text_bytes += len;
            at += len;
        } while (at < r.text.size());
    }
    return batches;
}

// The server answers a PING after it has handled everything sent before it.
// Behind hundreds of messages the answer could take longer than
// heartbeat_timeout_s; the agent would reconnect, send the same records again
// and never get past them. So a long cycle has PINGs in between.
constexpr size_t kLogBatchesPerPing = 32;

// False as soon as a write fails.
template <typename SendBatch, typename SendPing>
bool send_with_pings(std::vector<LogBatch>& batches, SendBatch&& send_batch, SendPing&& send_ping) {
    size_t since_ping = 0;
    for (LogBatch& batch : batches) {
        if (since_ping == kLogBatchesPerPing) {
            if (!send_ping()) return false;
            since_ping = 0;
        }
        if (!send_batch(batch)) return false;
        ++since_ping;
    }
    return true;
}

#ifndef _WIN32
struct LogSource {
    std::string path;
    const char* source;  // tag for the server's parser
};

struct CollectedLogs {
    std::vector<LogRecord>  records;
    std::vector<FileCursor> read_to;  // new position of every file that has moved on
};

// New lines of every file, up to `max_bytes` from each one, so a flood in one
// file does not hold back another.
inline CollectedLogs collect_new_log_lines(LogTailTracker& tail,
                                           const std::vector<LogSource>& sources,
                                           size_t max_bytes, int64_t now_ms) {
    CollectedLogs out;
    for (const LogSource& s : sources) {
        TailRead rd = tail.read_new(s.path, max_bytes);
        if (rd.baseline) {
            tail.commit(rd.cursor);  // first sight: start at the end, nothing to send
            continue;
        }
        for (std::string& line : split_log_lines(rd.data))
            out.records.push_back({ s.source, now_ms, std::move(line) });
        const FileCursor* before = tail.position_of(s.path);
        if (!before || before->inode != rd.cursor.inode || before->offset != rd.cursor.offset)
            out.read_to.push_back(std::move(rd.cursor));
    }
    return out;
}
#endif

#endif
