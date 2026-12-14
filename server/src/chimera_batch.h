#pragma once

// =============================================================================
// chimera_batch.h -- CHIMERA-DECEPTION/1 (agent message 0x0D) envelope
// =============================================================================
// Text header, one blank line, then JSONL records. LF only. Closed header key
// set: device_id, batch_seq, timestamp_ms, record_count, each exactly once.
// Numbers are plain decimal (0 or [1-9][0-9]*): no sign, no '+', no leading
// zeros. device_id is the Chimera derived range 2^30 .. 2^31-1. A broken
// envelope rejects the whole batch. This parser does not throw.
// =============================================================================

#include "chimera_json.h"

#include <cstdint>
#include <string>
#include <vector>

namespace seahorse::chimera {

inline constexpr size_t kDeceptionMaxBatch = 256u * 1024u;
inline constexpr int kDeceptionMaxRecords = 32;
inline constexpr size_t kDeceptionMaxRecord = 65536u;
inline constexpr int32_t kChimeraDeviceMin = 1073741824;          // 2^30
inline constexpr int32_t kChimeraDeviceMax = 2147483647;          // 2^31 - 1
inline constexpr int64_t kBatchSeqMax = 9223372036854775807LL;    // 2^63 - 1

struct DeceptionHeader {
    int32_t device_id = 0;
    int64_t batch_seq = 0;
    uint64_t timestamp_ms = 0;
    int record_count = 0;
};

struct DeceptionBatch {
    bool ok = false;
    std::string error; // stable token
    DeceptionHeader header;
    std::vector<std::string> records; // JSON lines, without the framing LF
};

namespace batch_detail {

inline bool parse_u64_decimal(const std::string& v, uint64_t& out) {
    if (v.empty()) return false;
    if (v[0] == '0') {
        if (v.size() != 1) return false;
        out = 0;
        return true;
    }
    if (v[0] < '1' || v[0] > '9') return false;
    uint64_t n = 0;
    for (unsigned char c : v) {
        if (c < '0' || c > '9') return false;
        const uint64_t d = static_cast<uint64_t>(c - '0');
        if (n > (UINT64_MAX - d) / 10ull) return false;
        n = n * 10ull + d;
    }
    out = n;
    return true;
}

inline DeceptionBatch parse_inner(const std::string& payload) {
    DeceptionBatch r;
    if (payload.size() > kDeceptionMaxBatch) { r.error = "size"; return r; }
    if (payload.find('\r') != std::string::npos) { r.error = "cr"; return r; }
    if (!payload_utf8(payload)) { r.error = "utf8"; return r; }
    if (payload.empty() || payload.back() != '\n') { r.error = "framing"; return r; }

    std::vector<std::string> lines;
    lines.reserve(8);
    size_t i = 0;
    while (i < payload.size()) {
        const size_t start = i;
        while (i < payload.size() && payload[i] != '\n') ++i;
        lines.emplace_back(payload, start, i - start);
        if (i < payload.size() && payload[i] == '\n') ++i;
    }
    // The trailing LF is the terminator of the last line, not an extra record.
    // An empty line is only the header/body separator (and a second one is a
    // framing error when it shows up as an empty record).
    if (lines.empty() || lines[0] != "CHIMERA-DECEPTION/1") { r.error = "magic"; return r; }

    size_t blank = 1;
    while (blank < lines.size() && !lines[blank].empty()) ++blank;
    if (blank >= lines.size()) { r.error = "framing"; return r; }

    bool saw_device = false, saw_seq = false, saw_ts = false, saw_count = false;
    for (size_t h = 1; h < blank; ++h) {
        const std::string& line = lines[h];
        const auto eq = line.find('=');
        if (eq == std::string::npos || eq == 0) { r.error = "framing"; return r; }
        const std::string key = line.substr(0, eq);
        const std::string val = line.substr(eq + 1);
        if (val.find(' ') != std::string::npos || val.find('\t') != std::string::npos) {
            r.error = "number";
            return r;
        }
        uint64_t n = 0;
        if (key == "device_id" || key == "batch_seq" || key == "timestamp_ms" ||
            key == "record_count") {
            if (!parse_u64_decimal(val, n)) { r.error = "number"; return r; }
        }
        if (key == "device_id") {
            if (saw_device) { r.error = "duplicate_key"; return r; }
            saw_device = true;
            if (n < static_cast<uint64_t>(kChimeraDeviceMin) ||
                n > static_cast<uint64_t>(kChimeraDeviceMax)) {
                r.error = "device_id";
                return r;
            }
            r.header.device_id = static_cast<int32_t>(n);
        } else if (key == "batch_seq") {
            if (saw_seq) { r.error = "duplicate_key"; return r; }
            saw_seq = true;
            if (n > static_cast<uint64_t>(kBatchSeqMax)) { r.error = "batch_seq"; return r; }
            r.header.batch_seq = static_cast<int64_t>(n);
        } else if (key == "timestamp_ms") {
            if (saw_ts) { r.error = "duplicate_key"; return r; }
            saw_ts = true;
            r.header.timestamp_ms = n;
        } else if (key == "record_count") {
            if (saw_count) { r.error = "duplicate_key"; return r; }
            saw_count = true;
            if (n < 1 || n > static_cast<uint64_t>(kDeceptionMaxRecords)) {
                r.error = "record_count";
                return r;
            }
            r.header.record_count = static_cast<int>(n);
        } else {
            r.error = "unknown_key";
            return r;
        }
    }
    if (!saw_device || !saw_seq || !saw_ts || !saw_count) { r.error = "missing_key"; return r; }

    const size_t rec_begin = blank + 1;
    if (lines.size() < rec_begin) { r.error = "framing"; return r; }
    const size_t nrec = lines.size() - rec_begin;
    if (nrec != static_cast<size_t>(r.header.record_count)) {
        r.error = "record_count";
        return r;
    }
    r.records.reserve(nrec);
    for (size_t k = rec_begin; k < lines.size(); ++k) {
        if (lines[k].empty()) { r.error = "framing"; return r; }
        if (lines[k].size() > kDeceptionMaxRecord) { r.error = "record_size"; return r; }
        r.records.push_back(std::move(lines[k]));
    }
    r.ok = true;
    return r;
}

} // namespace batch_detail

inline DeceptionBatch parse_deception_batch(const std::string& payload) {
    try {
        return batch_detail::parse_inner(payload);
    } catch (...) {
        DeceptionBatch r;
        r.error = "internal";
        return r;
    }
}

} // namespace seahorse::chimera
