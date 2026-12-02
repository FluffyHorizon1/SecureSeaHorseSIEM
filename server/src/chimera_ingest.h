#pragma once

// =============================================================================
// chimera_ingest.h -- 0x0D batch → quarantine or CorrEvent (off by default)
// =============================================================================
// Order for each record: strict parse, device_id check, Ed25519 verify on the
// received value, then strip, then dedup. Unsigned, unknown_key, retired_key
// and failed signatures are quarantined and never returned in for_correlation.
// Only environment=production with a verified signature is eligible, and
// sensor.health never is (it updates the health view only).
//
// TODO(v5.2 item 3): HIGH1/HIGH2/critical correlation, tenant on CorrEvent,
// the per-session correlation-feed collapse, response playbooks, and mTLS
// cert-to-device binding. batch_seq gaps are counted here and not alerted.
// =============================================================================

#include "chimera_event.h"

#include <cstdint>
#include <fstream>
#include <map>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

namespace seahorse::chimera {

inline constexpr int64_t kHealthMinIntervalMs = 60000;

struct HealthView {
    std::string tenant;
    std::string sensor_id;
    std::string environment;
    std::string session_id;
    bool have_session = false;
    uint32_t last_seq = 0;
    bool have_seq = false;
    uint64_t queue_full = 0;
    uint64_t daily_cap = 0;
    uint64_t error = 0;
    uint64_t oversized_unreported = 0;
    uint64_t budget = 0;
    bool saturated = false;
    uint64_t lost_reports = 0;
    uint64_t restarts = 0;
    uint64_t excess = 0;
    bool anomaly = false;
    int64_t last_stored_ms = 0;
    bool have_stored = false;
    std::vector<std::string> ignored_members;
};

struct RecordOut {
    std::string disposition; // accepted, duplicate, quarantined, rejected, health_suppressed
    std::string reason;
    std::string event_id;
    std::string sensor_id;
    std::string tenant;
    std::string stripped;
    bool has_event = false;
    bool feeds_correlation = false;
    CorrEvent event;
};

struct IngestResult {
    bool envelope_ok = false;
    std::string envelope_error;
    int32_t device_id = 0;
    int64_t batch_seq = 0;
    int records = 0;
    int accepted = 0;
    int quarantined = 0;
    int rejected = 0;
    int duplicates = 0;
    int health_updates = 0;
    int health_suppressed = 0;
    bool batch_seq_gap = false;
    bool batch_seq_reset = false;
    bool batch_seq_resend = false;
    std::vector<RecordOut> records_out;
    std::vector<CorrEvent> for_correlation;
};

class Pipeline {
public:
    EnrolError enrol(const std::string& tenant, const std::string& sensor_id,
                     const uint8_t pk[32], bool retired = false) {
        return store_.enrol(tenant, sensor_id, pk, retired);
    }

    EnrolError enrol_test_only_label(const std::string& tenant, const std::string& sensor_id,
                                     const std::string& key_id, const uint8_t pk[32],
                                     bool retired = false) {
        return store_.enrol_test_only_label(tenant, sensor_id, key_id, pk, retired);
    }

    // Lines: tenant sensor_id pubkey_hex [retired]
    // The published test key is refused. Returns the number of keys loaded.
    int load_enrolment_file(const std::string& path, std::string& err) {
        err.clear();
        if (path.empty()) return 0;
        try {
            std::ifstream in(path);
            if (!in) { err = "unreadable"; return 0; }
            int loaded = 0;
            std::string line;
            while (std::getline(in, line)) {
                const auto hash = line.find('#');
                if (hash != std::string::npos) line = line.substr(0, hash);
                std::vector<std::string> tok;
                std::string cur;
                for (char c : line) {
                    if (c == ' ' || c == '\t' || c == '\r') {
                        if (!cur.empty()) { tok.push_back(cur); cur.clear(); }
                    } else {
                        cur.push_back(c);
                    }
                }
                if (!cur.empty()) tok.push_back(cur);
                if (tok.empty()) continue;
                if (tok.size() != 3 && tok.size() != 4) { err = "line"; return loaded; }
                bool retired = false;
                if (tok.size() == 4) {
                    if (tok[3] != "retired") { err = "line"; return loaded; }
                    retired = true;
                }
                std::vector<uint8_t> pk;
                if (!from_hex(tok[2], pk) || pk.size() != 32) { err = "pubkey"; return loaded; }
                const EnrolError ee = store_.enrol(tok[0], tok[1], pk.data(), retired);
                if (ee != EnrolError::Ok) { err = enrol_error_name(ee); return loaded; }
                ++loaded;
            }
            return loaded;
        } catch (...) {
            err = "internal";
            return 0;
        }
    }

    IngestResult ingest(const std::string& payload, int64_t receive_ms) {
        try {
            return ingest_inner(payload, receive_ms);
        } catch (...) {
            IngestResult r;
            r.envelope_error = "internal";
            return r;
        }
    }

    bool health(const std::string& tenant, const std::string& sensor_id, HealthView& out) const {
        std::lock_guard<std::mutex> lock(mu_);
        const auto it = health_.find(health_key(tenant, sensor_id));
        if (it == health_.end()) return false;
        out = it->second;
        return true;
    }

    std::size_t enrolment_size() const { return store_.size(); }

private:
    EnrolmentStore store_;
    mutable std::mutex mu_;
    std::map<std::string, bool> seen_; // tenant + event_id
    std::map<int32_t, int64_t> last_batch_seq_;
    std::map<int32_t, bool> have_batch_seq_;
    std::map<std::string, HealthView> health_;

    static std::string dedup_key(const std::string& tenant, const std::string& event_id) {
        return tenant + "\n" + event_id;
    }
    static std::string health_key(const std::string& tenant, const std::string& sensor_id) {
        return tenant + "\n" + sensor_id;
    }

    IngestResult ingest_inner(const std::string& payload, int64_t receive_ms) {
        IngestResult result;
        const DeceptionBatch batch = parse_deception_batch(payload);
        if (!batch.ok) {
            result.envelope_error = batch.error.empty() ? "framing" : batch.error;
            return result;
        }
        result.envelope_ok = true;
        result.device_id = batch.header.device_id;
        result.batch_seq = batch.header.batch_seq;
        result.records = static_cast<int>(batch.records.size());
        note_batch_seq(result);

        for (const std::string& line : batch.records) {
            RecordOut rec;
            handle_record(line, batch.header.device_id, receive_ms, rec, result);
            if (rec.disposition == "accepted") ++result.accepted;
            else if (rec.disposition == "quarantined") ++result.quarantined;
            else if (rec.disposition == "duplicate") ++result.duplicates;
            else if (rec.disposition == "health_suppressed") ++result.health_suppressed;
            else ++result.rejected;
            if (rec.feeds_correlation) result.for_correlation.push_back(rec.event);
            result.records_out.push_back(std::move(rec));
        }
        return result;
    }

    void note_batch_seq(IngestResult& result) {
        std::lock_guard<std::mutex> lock(mu_);
        const auto it = have_batch_seq_.find(result.device_id);
        if (it == have_batch_seq_.end() || !it->second) {
            have_batch_seq_[result.device_id] = true;
            last_batch_seq_[result.device_id] = result.batch_seq;
            return;
        }
        const int64_t prev = last_batch_seq_[result.device_id];
        if (result.batch_seq == prev) {
            result.batch_seq_resend = true;
        } else if (prev < INT64_MAX && result.batch_seq == prev + 1) {
            last_batch_seq_[result.device_id] = result.batch_seq;
        } else if (result.batch_seq > prev) {
            result.batch_seq_gap = true;
            last_batch_seq_[result.device_id] = result.batch_seq;
        } else {
            result.batch_seq_reset = true;
            last_batch_seq_[result.device_id] = result.batch_seq;
        }
    }

    void handle_record(const std::string& line, int32_t device_id, int64_t receive_ms,
                       RecordOut& rec, IngestResult& result) {
        const JsonParse parsed = parse_json(line);
        if (!parsed.ok) {
            rec.disposition = "rejected";
            rec.reason = parsed.error.empty() ? "json" : parsed.error;
            return;
        }
        std::string sensor_id;
        if (sensor_id_of(parsed.value, sensor_id)) {
            rec.sensor_id = sensor_id;
            int32_t derived = 0;
            if (!device_id_from_sensor_id(sensor_id, derived) || derived != device_id) {
                rec.disposition = "rejected";
                rec.reason = "device_mismatch";
                return;
            }
        }
        const ValidateResult valid = validate_event(parsed.value);
        if (!valid.view.event_id.empty()) rec.event_id = valid.view.event_id;
        if (!valid.view.tenant.empty()) rec.tenant = valid.view.tenant;
        if (!valid.view.sensor_id.empty()) rec.sensor_id = valid.view.sensor_id;
        if (!valid.ok) {
            rec.disposition = "rejected";
            rec.reason = valid.error.empty() ? "schema" : valid.error;
            return;
        }

        const VerifyCode code = store_.verify(parsed.value, valid.view.tenant, valid.view.sensor_id);
        JVal stripped = parsed.value;
        strip_event(stripped);
        // Re-read the redacted target into a copy of the view used for mapping.
        EventView view = valid.view;
        if (view.kind == "http.request") {
            if (const JVal* data = j_get(stripped, "data")) {
                if (const JVal* target = j_get(*data, "target")) {
                    if (const JVal* text = j_get(*target, "text")) {
                        if (text->type == JType::String) view.target = text->str;
                    }
                }
            }
        }
        rec.stripped = jcs(stripped);
        rec.event_id = view.event_id;
        rec.sensor_id = view.sensor_id;
        rec.tenant = view.tenant;

        if (code != VerifyCode::Ok) {
            rec.disposition = "quarantined";
            rec.reason = verify_code_name(code);
            return;
        }

        {
            std::lock_guard<std::mutex> lock(mu_);
            const std::string dk = dedup_key(view.tenant, view.event_id);
            if (seen_.find(dk) != seen_.end()) {
                rec.disposition = "duplicate";
                rec.reason = "duplicate";
                return;
            }
            if (view.kind == "sensor.health") {
                HealthView& hv = health_[health_key(view.tenant, view.sensor_id)];
                hv.tenant = view.tenant;
                hv.sensor_id = view.sensor_id;
                if (hv.have_stored && receive_ms >= 0 &&
                    receive_ms - hv.last_stored_ms < kHealthMinIntervalMs) {
                    hv.excess += 1;
                    hv.anomaly = true;
                    seen_[dk] = true;
                    rec.disposition = "health_suppressed";
                    rec.reason = "health_rate";
                    return;
                }
                if (hv.have_session && hv.session_id != view.session_id) hv.restarts += 1;
                if (hv.have_session && hv.session_id == view.session_id && hv.have_seq &&
                    view.seq > hv.last_seq + 1) {
                    hv.lost_reports += static_cast<uint64_t>(view.seq - hv.last_seq - 1);
                }
                hv.session_id = view.session_id;
                hv.have_session = true;
                hv.last_seq = view.seq;
                hv.have_seq = true;
                hv.environment = view.environment;
                if (view.has_hq) hv.queue_full += view.hq;
                if (view.has_hd) hv.daily_cap += view.hd;
                if (view.has_he) hv.error += view.he;
                if (view.has_ho) hv.oversized_unreported += view.ho;
                if (view.has_hb) hv.budget += view.hb;
                if ((view.has_hq && view.hq == kU32Max) || (view.has_hd && view.hd == kU32Max) ||
                    (view.has_he && view.he == kU32Max) || (view.has_ho && view.ho == kU32Max) ||
                    (view.has_hb && view.hb == kU32Max)) {
                    hv.saturated = true;
                }
                for (const std::string& name : view.health_unknown) hv.ignored_members.push_back(name);
                hv.last_stored_ms = receive_ms;
                hv.have_stored = true;
                seen_[dk] = true;
                ++result.health_updates;
            } else {
                seen_[dk] = true;
            }
        }

        MappedEvent mapped = map_event(view, device_id, receive_ms);
        if (mapped.event.severity != "low" && mapped.event.severity != "medium") {
            rec.disposition = "rejected";
            rec.reason = "severity";
            return;
        }
        rec.has_event = true;
        rec.event = std::move(mapped.event);
        rec.disposition = "accepted";
        rec.reason = "ok";
        // TODO(v5.2 item 3): do not feed alerts or response from this path.
        rec.feeds_correlation = !mapped.health_only && view.environment == "production";
    }
};

} // namespace seahorse::chimera
