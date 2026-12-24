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

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <fstream>
#include <map>
#include <sstream>
#include <iomanip>
#include <mutex>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace seahorse::chimera {

inline constexpr int64_t kHealthMinIntervalMs = 60000;
inline constexpr int64_t kHasshWindowMs = 86400000;
inline constexpr int kHasshMinPrefixes = 10;
inline constexpr size_t kHasshCap = 4096;
inline constexpr int64_t kSilenceGraceMs = 300000;
inline constexpr size_t kRememberedPerSensor = 50000;    // event ids; docs/CHIMERA_INGEST.md quotes it
inline constexpr size_t kSessionsPerSensor = 10000;      // sessions that had their handshake
inline constexpr size_t kPrefixesPerHassh = 64;
inline constexpr size_t kIgnoredMembersKept = 32;
inline constexpr size_t kUnverifiedDevicesKept = 4096;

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
    uint32_t heartbeat_interval_secs = 0;
    bool heartbeat_known = false;
    bool retired = false;
    int64_t last_verified_ms = 0;
    bool have_verified = false;
    bool silence_open = false;
    int64_t last_heartbeat_ms = 0;
    bool have_heartbeat = false;
};

struct ChimeraNotice {
    std::string name;
    std::string severity;
    std::string tenant;
    std::string sensor_id;
    std::string hassh;
    bool feeds_correlation = false;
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
    std::vector<ChimeraNotice> notices;
};

// Remembers which records were handled, in bounded memory: of each sensor the last
// `limit` that arrived, and of all earlier ones only the stretches of signed time
// they fell into. An unknown record signed within such a stretch is refused, because
// the server can no longer tell whether it has seen it. One signed outside all of
// them cannot have been here, so nothing is taken twice.
//
// Neither the server's clock nor the order of the sensor's times matters. A backlog
// can come in any order, and a clock that was wrong and is set right locks nobody out.
class RememberedKeys {
public:
    enum class Status { New, Known, Forgotten };

    explicit RememberedKeys(size_t limit) : limit_(limit == 0 ? 1 : limit) {}

    bool contains(const std::string& key) const { return keys_.count(key) != 0; }

    Status check(const std::string& sensor, int64_t signed_ms, const std::string& key) const {
        if (contains(key)) return Status::Known;
        const auto mine = sensors_.find(sensor);
        if (mine == sensors_.end()) return Status::New;
        for (const Stretch& s : mine->second.forgotten)
            if (signed_ms >= s.first_ms && signed_ms <= s.last_ms) return Status::Forgotten;
        return Status::New;
    }

    // Adds nothing when the key is already there.
    void add(const std::string& sensor, int64_t signed_ms, const std::string& key) {
        const auto inserted = keys_.insert(key);
        if (!inserted.second) return;
        PerSensor& mine = sensors_[sensor];
        mine.by_arrival.emplace_back(signed_ms, inserted.first);
        while (mine.by_arrival.size() > limit_) {
            const auto oldest = mine.by_arrival.front();
            mine.by_arrival.pop_front();
            keys_.erase(oldest.second);
            forget(mine.forgotten, oldest.first);
        }
    }

    size_t size() const { return keys_.size(); }

private:
    static constexpr size_t kMaxStretches = 32;
    struct Stretch { int64_t first_ms; int64_t last_ms; };   // both ends included
    struct PerSensor {
        std::deque<std::pair<int64_t, std::set<std::string>::iterator>> by_arrival;
        std::vector<Stretch> forgotten;                      // in order, not overlapping
    };

    // Takes `at_ms` into the stretches. When there are too many, the two with the
    // smallest gap in between become one, so the widest gaps stay open.
    static void forget(std::vector<Stretch>& all, int64_t at_ms) {
        const auto next = std::lower_bound(all.begin(), all.end(), at_ms,
            [](const Stretch& s, int64_t t) { return s.last_ms < t; });
        if (next != all.end() && next->first_ms <= at_ms) return;
        all.insert(next, Stretch{at_ms, at_ms});
        if (all.size() <= kMaxStretches) return;
        const auto gap_before = [&all](size_t i) {
            return static_cast<uint64_t>(all[i].first_ms) - static_cast<uint64_t>(all[i - 1].last_ms);
        };
        size_t closest = 1;
        for (size_t i = 2; i < all.size(); ++i)
            if (gap_before(i) < gap_before(closest)) closest = i;
        all[closest - 1].last_ms = all[closest].last_ms;
        all.erase(all.begin() + static_cast<std::ptrdiff_t>(closest));
    }

    size_t limit_;
    std::set<std::string> keys_;
    std::map<std::string, PerSensor> sensors_;
};

class Pipeline {
public:
    explicit Pipeline(size_t remembered_per_sensor = kRememberedPerSensor,
                      size_t sessions_per_sensor = kSessionsPerSensor)
        : seen_(remembered_per_sensor), handshake_sessions_(sessions_per_sensor) {}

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

    void set_missed_periods(const std::string& tenant, int periods) {
        int n = periods;
        if (n < 2) n = 2;
        if (n > 24) n = 24;
        std::lock_guard<std::mutex> lock(mu_);
        if (tenant.empty()) missed_default_ = n;
        else missed_periods_[tenant] = n;
    }

    void retire_sensor(const std::string& tenant, const std::string& sensor_id) {
        std::lock_guard<std::mutex> lock(mu_);
        HealthView& hv = health_[health_key(tenant, sensor_id)];
        hv.tenant = tenant;
        hv.sensor_id = sensor_id;
        hv.retired = true;
        hv.silence_open = false;
    }

    std::vector<ChimeraNotice> poll_silence(int64_t now_ms) {
        std::lock_guard<std::mutex> lock(mu_);
        std::vector<ChimeraNotice> out;
        for (auto& kv : health_) {
            HealthView& hv = kv.second;
            if (!hv.heartbeat_known || hv.retired || hv.silence_open || !hv.have_verified) continue;
            if (hv.heartbeat_interval_secs == 0) continue;
            const int missed = missed_for_unlocked(hv.tenant);
            const int64_t window = static_cast<int64_t>(missed) *
                                       static_cast<int64_t>(hv.heartbeat_interval_secs) * 1000 +
                                   kSilenceGraceMs;
            if (now_ms - hv.last_verified_ms < window) continue;
            hv.silence_open = true;
            ChimeraNotice n;
            n.name = "deception.sensor.silent";
            n.severity = "low";
            n.tenant = hv.tenant;
            n.sensor_id = hv.sensor_id;
            n.feeds_correlation = false;
            out.push_back(std::move(n));
        }
        return out;
    }

    uint64_t hassh_overflow_count(const std::string& tenant) const {
        std::lock_guard<std::mutex> lock(mu_);
        const auto it = hassh_overflow_.find(tenant);
        return it == hassh_overflow_.end() ? 0 : it->second;
    }

    // What the pipeline holds, for diagnostics and tests.
    struct Footprint {
        size_t events = 0, sessions = 0, devices = 0;
        size_t fingerprints = 0;   // of all tenants
        size_t prefixes = 0;       // of the fingerprint with the most
    };
    Footprint footprint() const {
        std::lock_guard<std::mutex> lock(mu_);
        Footprint f;
        f.events = seen_.size();
        f.sessions = handshake_sessions_.size();
        f.devices = last_batch_seq_.size();
        for (const auto& tenant : hassh_) {
            f.fingerprints += tenant.second.size();
            for (const auto& entry : tenant.second) f.prefixes = std::max(f.prefixes, entry.second.prefix_ms.size());
        }
        return f;
    }

    // Fills the per-tenant hassh table up to `n` placeholder keys, last seen at
    // `seen_ms`, from one source or from one each, and with a notice at that time if
    // `noticed`, so tests can reach the 4096 cap without forging that many events.
    void prefill_hassh_slots(const std::string& tenant, size_t n, int64_t seen_ms, bool noticed,
                             bool one_source = true) {
        std::lock_guard<std::mutex> lock(mu_);
        auto& table = hassh_[tenant];
        for (size_t i = table.size(); i < n && i < kHasshCap; ++i) {
            std::ostringstream key;
            key << std::hex << std::setw(32) << std::setfill('0') << i;
            HasshObs filler;
            filler.prefix_ms[one_source ? "filler" : key.str()] = seen_ms;
            filler.newest_ms = seen_ms;
            filler.alerted = noticed;
            filler.last_alert_ms = noticed ? seen_ms : 0;
            table.emplace(key.str(), std::move(filler));
        }
    }

private:
    EnrolmentStore store_;
    mutable std::mutex mu_;
    RememberedKeys seen_; // tenant + event_id
    std::map<int32_t, int64_t> last_batch_seq_;
    std::map<std::string, HealthView> health_;
    std::map<std::string, int> missed_periods_;
    int missed_default_ = 2;
    RememberedKeys handshake_sessions_; // tenant + sensor + session_id
    struct HasshObs {
        std::map<std::string, int64_t> prefix_ms;   // source -> last seen
        int64_t newest_ms = 0;
        int64_t last_alert_ms = 0;
        bool alerted = false;
    };
    std::map<std::string, std::map<std::string, HasshObs>> hassh_;
    std::map<std::string, uint64_t> hassh_overflow_;

    // For a full table. Fingerprints not seen in the last 24 h go. When there are
    // none, a sixteenth of the table goes: first those seen only from sources that
    // have the most fingerprints in it, so that a client with ever new ones pushes
    // out its own, and of equal ones those not seen for longest. One with a notice in
    // the last 24 h stays, or its notice would come again, and so does what was seen
    // after the event that needs the room.
    static void make_room_unlocked(std::map<std::string, HasshObs>& table, int64_t event_ms) {
        const int64_t cutoff = event_ms - kHasshWindowMs;
        std::map<std::string, size_t> fingerprints_of;   // by source
        for (auto it = table.begin(); it != table.end();) {
            const HasshObs& obs = it->second;
            const bool noticed = obs.alerted && obs.last_alert_ms > cutoff;
            if (!noticed && obs.newest_ms <= cutoff) {
                it = table.erase(it);
                continue;
            }
            if (!noticed)
                for (const auto& source : obs.prefix_ms) ++fingerprints_of[source.first];
            ++it;
        }
        if (table.size() < kHasshCap) return;

        struct Candidate {
            size_t crowd;   // fingerprints of its least busy source
            int64_t newest_ms;
            std::map<std::string, HasshObs>::iterator at;
        };
        std::vector<Candidate> candidates;
        for (auto it = table.begin(); it != table.end(); ++it) {
            const HasshObs& obs = it->second;
            if ((obs.alerted && obs.last_alert_ms > cutoff) || obs.newest_ms > event_ms) continue;
            size_t crowd = kHasshCap;
            for (const auto& source : obs.prefix_ms)
                crowd = std::min(crowd, fingerprints_of[source.first]);
            candidates.push_back({crowd, obs.newest_ms, it});
        }
        const size_t to_drop = std::min(candidates.size(), kHasshCap / 16);
        std::partial_sort(candidates.begin(), candidates.begin() + static_cast<std::ptrdiff_t>(to_drop),
                          candidates.end(), [](const Candidate& a, const Candidate& b) {
                              return a.crowd != b.crowd ? a.crowd > b.crowd : a.newest_ms < b.newest_ms;
                          });
        for (size_t i = 0; i < to_drop; ++i) table.erase(candidates[i].at);
    }

    int missed_for_unlocked(const std::string& tenant) const {
        const auto it = missed_periods_.find(tenant);
        if (it == missed_periods_.end()) return missed_default_;
        return it->second;
    }

    static std::string source_prefix(const std::string& ip) {
        if (ip.find(':') == std::string::npos) return ip;
        int groups[8] = {};
        int n = 0;
        int compress = -1;
        size_t i = 0;
        while (i < ip.size() && n < 8) {
            if (ip[i] == ':') {
                if (compress >= 0) break;
                compress = n;
                if (i + 1 < ip.size() && ip[i + 1] == ':') i += 2;
                else ++i;
                continue;
            }
            int val = 0;
            int digits = 0;
            while (i < ip.size() && event_detail::hex_nib(ip[i]) >= 0 && digits < 4) {
                val = (val << 4) | event_detail::hex_nib(ip[i]);
                ++i;
                ++digits;
            }
            if (digits == 0) break;
            groups[n++] = val;
            if (i < ip.size() && ip[i] == ':') {
                if (i + 1 < ip.size() && ip[i + 1] == ':') continue;
                ++i;
            }
        }
        if (compress >= 0) {
            const int need = 8 - n;
            if (need > 0) {
                int tmp[8] = {};
                const int after = n - compress;
                for (int a = 0; a < compress; ++a) tmp[a] = groups[a];
                for (int a = 0; a < after; ++a) tmp[8 - after + a] = groups[compress + a];
                for (int a = 0; a < 8; ++a) groups[a] = tmp[a];
            }
        }
        std::ostringstream o;
        o << std::hex;
        for (int g = 0; g < 4; ++g) {
            if (g) o << ':';
            o << groups[g];
        }
        return o.str();
    }

    void touch_verified_unlocked(const EventView& view, int64_t receive_ms) {
        HealthView& hv = health_[health_key(view.tenant, view.sensor_id)];
        hv.tenant = view.tenant;
        hv.sensor_id = view.sensor_id;
        hv.last_verified_ms = receive_ms > 0 ? receive_ms : view.ts_ms;
        hv.have_verified = true;
        hv.silence_open = false;
    }

    bool observe_hassh_unlocked(const EventView& view, int64_t event_ms, ChimeraNotice& notice) {
        auto& by_tenant = hassh_[view.tenant];
        auto it = by_tenant.find(view.hassh);
        if (it == by_tenant.end()) {
            if (by_tenant.size() >= kHasshCap) make_room_unlocked(by_tenant, event_ms);
            if (by_tenant.size() >= kHasshCap) {
                hassh_overflow_[view.tenant] += 1;
                return false;
            }
            it = by_tenant.emplace(view.hassh, HasshObs{}).first;
            it->second.newest_ms = event_ms;
        }
        HasshObs& obs = it->second;
        // Records from several sensors, or from a backlog, do not arrive in order.
        // The 24 h end at the newest event, and a source counts from the last time
        // it was seen; anything older is dropped again below.
        obs.newest_ms = std::max(obs.newest_ms, event_ms);
        int64_t& last_seen = obs.prefix_ms.emplace(source_prefix(view.src_ip), event_ms).first->second;
        last_seen = std::max(last_seen, event_ms);
        for (auto pit = obs.prefix_ms.begin(); pit != obs.prefix_ms.end();) {
            if (pit->second <= obs.newest_ms - kHasshWindowMs) pit = obs.prefix_ms.erase(pit);
            else ++pit;
        }
        if (obs.prefix_ms.size() > kPrefixesPerHassh) {
            // The notice needs kHasshMinPrefixes of them; keeping the newest few
            // is enough, and every handshake walks this list.
            obs.prefix_ms.erase(std::min_element(obs.prefix_ms.begin(), obs.prefix_ms.end(),
                [](const auto& a, const auto& b) { return a.second < b.second; }));
        }
        if (static_cast<int>(obs.prefix_ms.size()) < kHasshMinPrefixes) return false;
        if (obs.alerted && obs.newest_ms - obs.last_alert_ms < kHasshWindowMs) return false;
        obs.alerted = true;
        obs.last_alert_ms = obs.newest_ms;
        notice.name = "deception.ssh.hassh";
        notice.severity = "medium";
        notice.tenant = view.tenant;
        notice.sensor_id = view.sensor_id;
        notice.hassh = view.hassh;
        notice.feeds_correlation = false;
        return true;
    }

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

        bool any_verified = false;
        for (const std::string& line : batch.records) {
            RecordOut rec;
            if (handle_record(line, batch.header.device_id, receive_ms, rec, result)) any_verified = true;
            if (rec.disposition == "accepted") ++result.accepted;
            else if (rec.disposition == "quarantined") ++result.quarantined;
            else if (rec.disposition == "duplicate") ++result.duplicates;
            else if (rec.disposition == "health_suppressed") ++result.health_suppressed;
            else ++result.rejected;
            if (rec.feeds_correlation) result.for_correlation.push_back(rec.event);
            result.records_out.push_back(std::move(rec));
        }
        if (any_verified) {
            // A device id with a signature behind it is remembered in any case.
            std::lock_guard<std::mutex> lock(mu_);
            last_batch_seq_.emplace(result.device_id, result.batch_seq);
        }
        for (auto& n : poll_silence(receive_ms)) result.notices.push_back(std::move(n));
        return result;
    }

    void note_batch_seq(IngestResult& result) {
        std::lock_guard<std::mutex> lock(mu_);
        const auto it = last_batch_seq_.find(result.device_id);
        if (it == last_batch_seq_.end()) {
            // The id in the header proves nothing by itself, so an unknown one
            // is remembered only while there is room.
            if (last_batch_seq_.size() < kUnverifiedDevicesKept)
                last_batch_seq_[result.device_id] = result.batch_seq;
            return;
        }
        const int64_t prev = it->second;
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

    // Fills in rec. Returns whether the record carried a valid signature.
    bool handle_record(const std::string& line, int32_t device_id, int64_t receive_ms,
                       RecordOut& rec, IngestResult& result) {
        const JsonParse parsed = parse_json(line);
        if (!parsed.ok) {
            rec.disposition = "rejected";
            rec.reason = parsed.error.empty() ? "json" : parsed.error;
            return false;
        }
        std::string sensor_id;
        if (sensor_id_of(parsed.value, sensor_id)) {
            rec.sensor_id = sensor_id;
            int32_t derived = 0;
            if (!device_id_from_sensor_id(sensor_id, derived) || derived != device_id) {
                rec.disposition = "rejected";
                rec.reason = "device_mismatch";
                return false;
            }
        }
        const ValidateResult valid = validate_event(parsed.value);
        if (!valid.view.event_id.empty()) rec.event_id = valid.view.event_id;
        if (!valid.view.tenant.empty()) rec.tenant = valid.view.tenant;
        if (!valid.view.sensor_id.empty()) rec.sensor_id = valid.view.sensor_id;
        if (!valid.ok) {
            rec.disposition = "rejected";
            rec.reason = valid.error.empty() ? "schema" : valid.error;
            return false;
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
        // The signed record keeps the sensor's spelling; rules and notices see one
        // spelling per address, the client's and the decoy's own.
        for (std::string* ip : {&view.src_ip, &view.dst_ip}) {
            const std::string v4 = event_detail::mapped_ipv4(*ip);
            if (!v4.empty()) *ip = v4;
        }
        rec.stripped = jcs(stripped);
        rec.event_id = view.event_id;
        rec.sensor_id = view.sensor_id;
        rec.tenant = view.tenant;

        if (code != VerifyCode::Ok) {
            rec.disposition = "quarantined";
            rec.reason = verify_code_name(code);
            return false;
        }

        const int64_t event_ms = [&]() {
            if (receive_ms > 0 && view.ts_ms > receive_ms) {
                const int64_t limit = (receive_ms > INT64_MAX - kClockSkewMs)
                                          ? INT64_MAX
                                          : receive_ms + kClockSkewMs;
                if (view.ts_ms > limit) return receive_ms;
            }
            return view.ts_ms;
        }();

        {
            std::lock_guard<std::mutex> lock(mu_);
            // First of all: a record that was here before says nothing about
            // the sensor now, whoever delivers it again, and is reported as a
            // duplicate whatever its kind.
            const std::string dk = dedup_key(view.tenant, view.event_id);
            const std::string sensor = health_key(view.tenant, view.sensor_id);
            const RememberedKeys::Status status = seen_.check(sensor, view.ts_ms, dk);
            if (status == RememberedKeys::Status::Known) {
                rec.disposition = "duplicate";
                rec.reason = "duplicate";
                return true;
            }
            if (status == RememberedKeys::Status::Forgotten) {
                rec.disposition = "rejected";
                rec.reason = "replay_window";
                return true;
            }
            touch_verified_unlocked(view, receive_ms > 0 ? receive_ms : event_ms);
            if (view.kind == "sensor.heartbeat") {
                HealthView& hv = health_[health_key(view.tenant, view.sensor_id)];
                if (hv.have_heartbeat && receive_ms >= 0 &&
                    receive_ms - hv.last_heartbeat_ms < kHealthMinIntervalMs) {
                    hv.excess += 1;
                    hv.anomaly = true;
                    seen_.add(sensor, view.ts_ms, dk);
                    rec.disposition = "health_suppressed";
                    rec.reason = "health_rate";
                    return true;
                }
                hv.heartbeat_known = true;
                hv.heartbeat_interval_secs = view.interval_secs;
                hv.last_heartbeat_ms = receive_ms > 0 ? receive_ms : event_ms;
                hv.have_heartbeat = true;
                hv.environment = view.environment;
                seen_.add(sensor, view.ts_ms, dk);
                ++result.health_updates;
                rec.disposition = "accepted";
                rec.reason = "heartbeat";
                rec.has_event = false;
                rec.feeds_correlation = false;
                return true;
            }
            if (view.kind == "ssh.handshake") {
                const std::string sk = view.tenant + "\n" + view.sensor_id + "\n" + view.session_id;
                if (handshake_sessions_.contains(sk)) {
                    // Delivered again, it is a duplicate like any other.
                    seen_.add(sensor, view.ts_ms, dk);
                    rec.disposition = "rejected";
                    rec.reason = "session_kind_repeat";
                    return true;
                }
                handshake_sessions_.add(sensor, view.ts_ms, sk);
            }
            if (view.kind == "sensor.health") {
                HealthView& hv = health_[health_key(view.tenant, view.sensor_id)];
                hv.tenant = view.tenant;
                hv.sensor_id = view.sensor_id;
                if (hv.have_stored && receive_ms >= 0 &&
                    receive_ms - hv.last_stored_ms < kHealthMinIntervalMs) {
                    hv.excess += 1;
                    hv.anomaly = true;
                    seen_.add(sensor, view.ts_ms, dk);
                    rec.disposition = "health_suppressed";
                    rec.reason = "health_rate";
                    return true;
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
                for (const std::string& name : view.health_unknown) {
                    auto& kept = hv.ignored_members;
                    if (kept.size() < kIgnoredMembersKept &&
                        std::find(kept.begin(), kept.end(), name) == kept.end())
                        kept.push_back(name);
                }
                hv.last_stored_ms = receive_ms;
                hv.have_stored = true;
                seen_.add(sensor, view.ts_ms, dk);
                ++result.health_updates;
            } else {
                seen_.add(sensor, view.ts_ms, dk);
            }
        }

        MappedEvent mapped = map_event(view, device_id, receive_ms);
        if (!mapped.mapped) {
            rec.disposition = "rejected";
            rec.reason = "unmapped_kind";
            return true;
        }
        if (mapped.event.severity != "low" && mapped.event.severity != "medium") {
            rec.disposition = "rejected";
            rec.reason = "severity";
            return true;
        }
        if (view.kind == "ssh.handshake" && view.environment == "production" && !view.hassh.empty()) {
            std::lock_guard<std::mutex> lock(mu_);
            ChimeraNotice notice;
            if (observe_hassh_unlocked(view, event_ms, notice)) result.notices.push_back(std::move(notice));
        }
        rec.has_event = true;
        rec.event = std::move(mapped.event);
        rec.disposition = "accepted";
        rec.reason = "ok";
        // TODO(v5.2 item 3): HIGH-A/HIGH-B repeat rules, tenant on CorrEvent,
        // response playbooks, and mTLS cert-to-device binding.
        rec.feeds_correlation = !mapped.health_only && view.environment == "production";
        return true;
    }
};

// Gate and correlator hand-off used by process_deception_batch. Returns false
// without calling the pipeline when ingest is off, the pipeline is missing,
// or the payload is empty. When it returns true, for_correlation has already
// been passed to correlator (when correlator is non-null).
inline bool apply_deception_batch(bool enabled, Pipeline* pipeline,
                                  CorrelationEngine* correlator,
                                  const char* data, uint32_t len,
                                  int64_t now_ms, IngestResult& result) {
    if (!enabled || pipeline == nullptr || data == nullptr || len == 0) return false;
    result = pipeline->ingest(std::string(data, data + len), now_ms);
    if (correlator != nullptr) {
        for (const auto& ev : result.for_correlation) correlator->ingest(ev);
    }
    return true;
}

} // namespace seahorse::chimera
