// Chimera deception ingest (v5.2, off by default): batch envelope, strict
// chimera.event/1, Ed25519 vectors, device_id, provisional fields, mapping.
#include "test_util.h"
#include "chimera_ingest.h"

#include <openssl/evp.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <random>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#ifndef SEAHORSE_SOURCE_DIR
#define SEAHORSE_SOURCE_DIR "."
#endif

using namespace seahorse::chimera;

static JVal jstr(const std::string& s) {
    JVal v;
    v.type = JType::String;
    v.str = s;
    return v;
}

static const JVal* at(const JVal& o, const char* k) { return j_get(o, k); }

static std::string batch_of(int32_t device, int64_t seq, uint64_t ts,
                            const std::vector<std::string>& recs) {
    std::ostringstream o;
    o << "CHIMERA-DECEPTION/1\n"
      << "device_id=" << device << "\n"
      << "batch_seq=" << seq << "\n"
      << "timestamp_ms=" << ts << "\n"
      << "record_count=" << recs.size() << "\n\n";
    for (const auto& r : recs) o << r << "\n";
    return o.str();
}

static bool load_fixture(JVal& root) {
    const std::string path = std::string(SEAHORSE_SOURCE_DIR) +
                             "/tests/fixtures/chimera.event.v1.sig.json";
    std::ifstream in(path);
    if (!in) return false;
    std::string data((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    JsonParse p = parse_json(data);
    if (!p.ok) {
        std::printf("fixture parse: %s\n", p.error.c_str());
        return false;
    }
    root = std::move(p.value);
    return true;
}

static bool sign_msg(const uint8_t seed[32], const std::string& msg, uint8_t sig[64]) {
    EVP_PKEY* pk = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, seed, 32);
    if (!pk) return false;
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) { EVP_PKEY_free(pk); return false; }
    size_t len = 64;
    int ok = 0;
    if (EVP_DigestSignInit(ctx, nullptr, nullptr, nullptr, pk) == 1) {
        ok = EVP_DigestSign(ctx, sig, &len,
                            reinterpret_cast<const unsigned char*>(msg.data()), msg.size());
    }
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pk);
    return ok == 1 && len == 64;
}

static std::string with_sig(JVal body, const std::string& key_id, const uint8_t sig[64]) {
    JVal s;
    s.type = JType::Object;
    s.obj.push_back({"alg", jstr("ed25519")});
    s.obj.push_back({"key_id", jstr(key_id)});
    s.obj.push_back({"value", jstr(b64url_encode(sig, 64))});
    body.obj.push_back({"sig", std::move(s)});
    return jcs(body);
}

static std::string minimal(const char* kind, const char* data, const char* env = "lab",
                           const char* decoy = "telnet", const char* profile = "generic-router",
                           const char* src = "203.0.113.7", int sport = 51234,
                           const char* dst = "198.51.100.2", int dport = 23) {
    std::ostringstream o;
    o << "{\"schema\":\"chimera.event/1\","
      << "\"event_id\":\"01a22379-f97e-70d0-aba1-66dd2431755d\","
      << "\"ts\":\"2026-11-28T18:45:26.014Z\","
      << "\"tenant\":\"scs\","
      << "\"sensor\":{\"sensor_id\":\"3f6c2a1e-8b4d-4e7a-9c15-2d8e6f0a7b93\","
      << "\"deployment_id\":\"scs-lab\",\"environment\":\"" << env << "\","
      << "\"decoy\":\"" << decoy << "\",\"profile\":\"" << profile << "\","
      << "\"software\":\"chimera-sensor 0.1.0\"},"
      << "\"session_id\":\"01a22379-f95c-710a-8918-45bbf10579c0\","
      << "\"seq\":0,"
      << "\"src\":{\"ip\":\"" << src << "\",\"port\":" << sport << "},"
      << "\"dst\":{\"ip\":\"" << dst << "\",\"port\":" << dport << "},"
      << "\"kind\":\"" << kind << "\",\"data\":" << data << "}";
    return o.str();
}

static ValidateResult must_parse(const std::string& line) {
    JsonParse p = parse_json(line);
    if (!p.ok) {
        ValidateResult r;
        r.error = p.error;
        return r;
    }
    return validate_event(p.value);
}

// A sensor that signs with the published test key.
struct TestSensor {
    static constexpr const char* kId = "3f6c2a1e-8b4d-4e7a-9c15-2d8e6f0a7b93";
    static constexpr int32_t kDevice = 1988090721;
    uint8_t seed[32] = {};

    TestSensor() {
        JVal fix;
        std::vector<uint8_t> bytes;
        CHECK(load_fixture(fix));
        const JVal* key = j_get(fix, "test_key");
        const JVal* hex = key ? j_get(*key, "seed_hex") : nullptr;
        CHECK(hex && from_hex(hex->str, bytes) && bytes.size() == 32);
        if (bytes.size() == 32) std::memcpy(seed, bytes.data(), 32);
    }

    static void enrol(Pipeline& pipe) {
        CHECK(pipe.enrol_test_only_label("scs", kId, "test-only-k1", kChimeraTestOnlyPubkey) ==
              EnrolError::Ok);
    }

    // `raw` comes from minimal(). Gives it its own event and session id, and a
    // time `ms` after 2026-11-28T18:00:00Z (less than an hour).
    std::string sign(std::string raw, unsigned event, unsigned session, unsigned ms = 2726014) const {
        char text[40];
        std::snprintf(text, sizeof text, "%012x", event);
        raw.replace(raw.find("66dd2431755d"), 12, text);
        std::snprintf(text, sizeof text, "%012x", session);
        raw.replace(raw.find("45bbf10579c0"), 12, text);
        std::snprintf(text, sizeof text, "18:%02u:%02u.%03uZ", (ms / 60000) % 60, (ms / 1000) % 60, ms % 1000);
        raw.replace(raw.find("18:45:26.014Z"), 13, text);
        JsonParse body = parse_json(raw);
        CHECK(body.ok);
        uint8_t sig[64] = {};
        if (body.ok) CHECK(sign_msg(seed, signing_input(body.value), sig));
        return body.ok ? with_sig(body.value, "test-only-k1", sig) : std::string();
    }

    IngestResult send(Pipeline& pipe, int64_t seq, int64_t now_ms,
                      const std::vector<std::string>& records) const {
        return pipe.ingest(batch_of(kDevice, seq, static_cast<uint64_t>(now_ms), records), now_ms);
    }
};

static std::string heartbeat_raw() {
    return minimal("sensor.heartbeat", "{\"interval_secs\":300}", "production", "sensor", "sensor",
                   "0.0.0.0", 0, "0.0.0.0", 0);
}

static std::string handshake_raw(const char* src = "203.0.113.7",
                                 const char* hassh = "0123456789abcdef0123456789abcdef") {
    const std::string data = std::string("{\"stage\":\"kexinit\",\"client_version\":\"SSH-2.0-x\",") +
        "\"hassh\":\"" + hassh + "\",\"hassh_algorithms\":\"curve25519;aes128-ctr;hmac-sha2;none\"}";
    return minimal("ssh.handshake", data.c_str(), "production", "ssh", "openssh", src, 22,
                   "198.51.100.2", 22);
}

static void test_duplicates(const TestSensor& sensor) {
    // Delivered twice, every kind of record is a duplicate, handshakes too.
    Pipeline pipe;
    TestSensor::enrol(pipe);
    const std::vector<std::string> records = {
        sensor.sign(heartbeat_raw(), 1, 1),
        sensor.sign(minimal("session.start", "{\"transport\":\"tcp\"}", "production"), 2, 2),
        sensor.sign(handshake_raw(), 3, 3),
        sensor.sign(handshake_raw(), 4, 3),   // a second one in the same session
    };
    const IngestResult once = sensor.send(pipe, 1, 1000000, records);
    CHECK(once.accepted == 3);
    CHECK(once.rejected == 1 && once.records_out[3].reason == "session_kind_repeat");
    const IngestResult again = sensor.send(pipe, 1, 1100000, records);
    CHECK(again.accepted == 0);
    CHECK(again.rejected == 0);
    CHECK(again.duplicates == 4);

    // The sensor stops. Its last batch keeps arriving, and it is still
    // reported silent: 2 x 300 s + 300 s after the last new record.
    size_t notices = again.notices.size();
    for (int64_t now = 1200000; now <= 1800000; now += 100000)
        notices += sensor.send(pipe, 1, now, records).notices.size();
    CHECK(notices == 0);
    const IngestResult late = sensor.send(pipe, 1, 1900000, records);
    CHECK(late.notices.size() == 1);
    CHECK(late.notices.size() == 1 && late.notices[0].name == "deception.sensor.silent");
}

// 2026-11-28T18:00:00Z, the hour that TestSensor::sign() counts from.
static int64_t signing_hour() {
    static const int64_t at_ms = must_parse(handshake_raw()).view.ts_ms - 2726014;
    return at_ms;
}

static void test_memory_is_bounded(const TestSensor& sensor) {
    const int64_t hour = signing_hour();
    const std::string start = minimal("session.start", "{\"transport\":\"tcp\"}", "production");
    CHECK(kRememberedPerSensor == 50000);   // docs/CHIMERA_INGEST.md says so
    CHECK(kSessionsPerSensor == 10000);
    {
        // Room for 50 records and 20 sessions. 200 records arrive, one per second,
        // every other one an SSH handshake.
        Pipeline pipe(50, 20);
        TestSensor::enrol(pipe);
        std::vector<std::string> sent;
        for (unsigned n = 1; n <= 200; ++n) {
            sent.push_back(n % 2 ? sensor.sign(start, n, n, n * 1000)
                                 : sensor.sign(handshake_raw(), n, n, n * 1000));
            CHECK(sensor.send(pipe, n, hour + n * 1000 + 40, {sent.back()}).accepted == 1);
        }
        CHECK(pipe.footprint().events == 50);
        CHECK(pipe.footprint().sessions == 20);

        // Played back, the remembered ones are duplicates and the forgotten
        // ones are refused. None is accepted a second time.
        int duplicates = 0, refused = 0, other = 0;
        for (const std::string& record : sent) {
            const IngestResult r = sensor.send(pipe, 201, hour + 300000, {record});
            if (r.duplicates == 1) ++duplicates;
            else if (r.rejected == 1 && r.records_out[0].reason == "replay_window") ++refused;
            else ++other;
        }
        CHECK(duplicates == 50);
        CHECK(refused == 150);
        CHECK(other == 0);

        // A record that arrives late, but was signed after the forgotten ones, is
        // taken.
        CHECK(sensor.send(pipe, 202, hour + 300000, {sensor.sign(start, 900, 900, 175500)}).accepted == 1);

        // A record that is refused is no sign of life either: 900 s after the last
        // new one the sensor is reported silent.
        CHECK(sensor.send(pipe, 203, hour + 300000, {sensor.sign(heartbeat_raw(), 901, 901, 300000)}).health_updates == 1);
        for (int64_t after = 100000; after <= 900000; after += 100000) {
            const IngestResult r = sensor.send(pipe, 204, hour + 300000 + after, {sent[0]});
            CHECK(r.records_out[0].reason == "replay_window");
            CHECK(r.notices.size() == (after == 900000 ? 1u : 0u));
        }
    }
    {
        // Age alone refuses nothing: an old backlog is taken, newest first too, and
        // so is one that was held up while many newer records arrived.
        Pipeline pipe(50);
        TestSensor::enrol(pipe);
        CHECK(sensor.send(pipe, 1, hour + 3500000, {sensor.sign(start, 1, 1, 3000000)}).accepted == 1);
        CHECK(sensor.send(pipe, 2, hour + 3500000, {sensor.sign(start, 2, 2, 5)}).accepted == 1);
        int taken = 0;
        for (unsigned n = 200; n > 0; --n)
            taken += sensor.send(pipe, 3, hour + 3500000, {sensor.sign(start, 10 + n, 10 + n, 2000000 + n * 1000)}).accepted;
        CHECK(taken == 200);
        taken = 0;
        for (unsigned n = 0; n < 10; ++n)   // from the minutes nothing has come from yet
            taken += sensor.send(pipe, 4, hour + 3500000, {sensor.sign(start, 300 + n, 300 + n, 1000000 + n * 1000)}).accepted;
        CHECK(taken == 10);
    }
    {
        // Two handshakes of one session count once, also for a session older than
        // all those that are remembered.
        Pipeline pipe(50, 5);
        TestSensor::enrol(pipe);
        for (unsigned n = 1; n <= 8; ++n)
            CHECK(sensor.send(pipe, n, hour + 3500000, {sensor.sign(handshake_raw(), n, n, 3000000 + n)}).accepted == 1);
        const IngestResult old = sensor.send(pipe, 9, hour + 3500000,
            {sensor.sign(handshake_raw(), 20, 20, 1000), sensor.sign(handshake_raw(), 21, 20, 1001)});
        CHECK(old.accepted == 1);
        CHECK(old.records_out[1].reason == "session_kind_repeat");
        CHECK(pipe.footprint().sessions == 5);
    }
    {
        // Device ids that no signature backs up are not collected without end.
        Pipeline pipe;
        for (int32_t n = 0; n < 5000; ++n) (void)pipe.ingest(batch_of((1 << 30) + n, 1, 1, {start}), 1);
        CHECK(pipe.footprint().devices == 4096);
        TestSensor::enrol(pipe);
        CHECK(sensor.send(pipe, 7, hour, {sensor.sign(start, 1, 1)}).accepted == 1);
        CHECK(pipe.footprint().devices == 4097);
        CHECK(sensor.send(pipe, 9, hour, {sensor.sign(start, 2, 2)}).batch_seq_gap);
    }
    {
        // One fingerprint seen from 300 addresses within the hour.
        Pipeline pipe;
        TestSensor::enrol(pipe);
        size_t notices = 0;
        for (unsigned n = 1; n <= 300; ++n) {
            const std::string ip = "198.51." + std::to_string(n / 200) + "." + std::to_string(n % 200);
            notices += sensor.send(pipe, n, hour + n * 1000, {sensor.sign(handshake_raw(ip.c_str()), n, n, n * 1000)})
                           .notices.size();
        }
        CHECK(notices == 1);
        CHECK(pipe.footprint().prefixes == 64);
    }
    {
        // Counters this version does not know: each name once, and not without end.
        Pipeline pipe;
        TestSensor::enrol(pipe);
        for (unsigned n = 1; n <= 60; ++n) {
            // Every name comes twice in a row, 30 of the 40 before the list is full.
            const std::string data = "{\"events_dropped_error\":1,\"future_" + std::to_string(n < 20 ? n / 2 : n) + "\":1}";
            const IngestResult r = sensor.send(pipe, n, hour + n * 60000,
                {sensor.sign(minimal("sensor.health", data.c_str(), "production", "sensor", "sensor",
                                     "0.0.0.0", 0, "0.0.0.0", 0), n, 1, (n % 60) * 60000 + n)});
            CHECK(r.health_updates == 1);
        }
        HealthView view;
        CHECK(pipe.health("scs", TestSensor::kId, view));
        CHECK(view.ignored_members.size() == 32);
        const std::set<std::string> names(view.ignored_members.begin(), view.ignored_members.end());
        CHECK(names.size() == view.ignored_members.size());
    }
}

static void test_clock_corrected(const TestSensor& sensor) {
    // For a while a clock is half an hour ahead: the sensor's alone, or the
    // server's as well, because both follow the same source. More records come in
    // that time than the pipeline remembers. Then the clock is set right.
    const int64_t hour = signing_hour();
    const int64_t minute = 60000;
    const std::string start = minimal("session.start", "{\"transport\":\"tcp\"}", "production");
    for (const bool server_too : {false, true}) {
        Pipeline pipe(50);
        TestSensor::enrol(pipe);
        std::vector<std::string> taken;
        unsigned id = 0;
        auto send = [&](unsigned count, unsigned from_ms, unsigned ahead_ms) {
            int accepted = 0;
            for (unsigned n = 0; n < count; ++n) {
                const unsigned at_ms = from_ms + n * 100;
                ++id;
                const std::string record = sensor.sign(start, id, id, at_ms + ahead_ms);
                const int64_t received = hour + at_ms + 40 + (server_too ? ahead_ms : 0);
                const IngestResult r = sensor.send(pipe, id, received, {record});
                accepted += r.accepted;
                if (r.accepted == 1) taken.push_back(record);
            }
            return accepted;
        };
        CHECK(send(20, 0, 0) == 20);
        CHECK(send(120, 10000, 30 * 60000) == 120);
        CHECK(send(100, 30000, 0) == 100);        // nothing is refused once it is right
        for (const int64_t now : {hour + minute, hour + 45 * minute}) {
            int again = 0;
            for (const std::string& record : taken) again += sensor.send(pipe, 1, now, {record}).accepted;
            CHECK(again == 0);                    // and nothing is taken twice
        }
        CHECK(pipe.footprint().events == 50);
        CHECK(send(10, 51 * 60000, 0) == 10);
    }
}

static void test_fingerprint_table(const TestSensor& sensor) {
    const int64_t hour = signing_hour();
    const int64_t day = 86400000;
    const char* fresh = "ffffffffffffffffffffffffffffffff";
    unsigned id = 0;
    int64_t now = hour + 3600000;
    // One handshake, signed `ms` after the hour. Returns the number of notices.
    auto seen = [&](Pipeline& pipe, const char* hassh, unsigned host, unsigned ms, const char* date = "2026-11-28") {
        ++id;
        std::string raw = handshake_raw(("203.0.113." + std::to_string(host)).c_str(), hassh);
        raw.replace(raw.find("2026-11-28"), 10, date);
        return sensor.send(pipe, id, now, {sensor.sign(raw, id, id, ms)}).notices.size();
    };
    auto from_twelve_hosts = [&](Pipeline& pipe) {
        size_t notices = 0;
        for (unsigned host = 1; host <= 12; ++host) notices += seen(pipe, fresh, host, host * 1000);
        return notices;
    };
    {
        // Full of fingerprints last seen a day ago: they make room.
        Pipeline pipe;
        TestSensor::enrol(pipe);
        pipe.prefill_hassh_slots("scs", 4096, hour - day, false);
        CHECK(from_twelve_hosts(pipe) == 1);
        CHECK(pipe.hassh_overflow_count("scs") == 0);
        CHECK(pipe.footprint().fingerprints == 1);
    }
    {
        // Full of fingerprints seen today: a sixteenth of them makes room.
        Pipeline pipe;
        TestSensor::enrol(pipe);
        pipe.prefill_hassh_slots("scs", 4096, hour - day / 2, false);
        CHECK(from_twelve_hosts(pipe) == 1);
        CHECK(pipe.hassh_overflow_count("scs") == 0);
        CHECK(pipe.footprint().fingerprints == 4096 - 256 + 1);
    }
    {
        // Full of fingerprints that had their notice today: they stay.
        Pipeline pipe;
        TestSensor::enrol(pipe);
        pipe.prefill_hassh_slots("scs", 4096, hour - day / 2, true);
        CHECK(from_twelve_hosts(pipe) == 0);
        CHECK(pipe.hassh_overflow_count("scs") == 12);
        CHECK(pipe.footprint().fingerprints == 4096);
    }
    {
        // One host with ever new fingerprints does not keep the others out.
        Pipeline pipe;
        TestSensor::enrol(pipe);
        pipe.prefill_hassh_slots("scs", 4096, hour, false);
        size_t notices = 0;
        for (unsigned host = 1; host <= 12; ++host) {
            for (unsigned n = 0; n < 100; ++n) {
                char hassh[40];
                std::snprintf(hassh, sizeof hassh, "e%031x", host * 1000 + n);
                notices += seen(pipe, hassh, 200, host * 100000 + n * 10);
            }
            notices += seen(pipe, fresh, host, host * 100000 + 5000);
        }
        CHECK(notices == 1);
    }
    for (const bool one_client : {true, false}) {
        // A fingerprint seen from nine hosts, then a table full of newer ones and
        // one more. When the newer ones come from one client, they make room. From
        // a client each, the one not seen for longest goes, which is the first.
        Pipeline pipe;
        TestSensor::enrol(pipe);
        for (unsigned host = 1; host <= 9; ++host) CHECK(seen(pipe, fresh, host, host * 1000) == 0);
        pipe.prefill_hassh_slots("scs", 4096, hour + 10000, false, one_client);
        CHECK(seen(pipe, "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", 200, 20000) == 0);
        CHECK(pipe.footprint().fingerprints == 4096 - 256 + 1);
        CHECK(seen(pipe, fresh, 10, 21000) == (one_client ? 1u : 0u));
    }
    {
        // A late record does not push out what was seen after it.
        Pipeline pipe;
        TestSensor::enrol(pipe);
        pipe.prefill_hassh_slots("scs", 4096, hour + 3000000, false);
        CHECK(seen(pipe, fresh, 1, 1000) == 0);
        CHECK(pipe.footprint().fingerprints == 4096);
        CHECK(pipe.hassh_overflow_count("scs") == 1);
    }
    {
        // One notice a day, also when the records arrive newest first.
        Pipeline pipe;
        TestSensor::enrol(pipe);
        size_t notices = 0;
        for (unsigned n = 40; n >= 1; --n) notices += seen(pipe, fresh, n, n * 60000);
        CHECK(notices == 1);
    }
    {
        // Nine sources today and one from a month ago are not ten in a day, and
        // the old record does not make the notice come twice.
        Pipeline pipe;
        TestSensor::enrol(pipe);
        size_t notices = 0;
        for (unsigned host = 1; host <= 9; ++host) notices += seen(pipe, fresh, host, host * 1000);
        notices += seen(pipe, fresh, 100, 5000, "2026-10-29");
        CHECK(notices == 0);
        CHECK(seen(pipe, fresh, 10, 11000) == 1);
        CHECK(seen(pipe, fresh, 101, 5000, "2026-10-29") == 0);
        CHECK(seen(pipe, fresh, 11, 12000) == 0);
    }
    now = hour + day + 3600000;
    {
        // A late record of a source does not make the source look older than it
        // is. Nine sources at 18:50, one of them once more from 18:00, and a
        // tenth just within 24 h of 18:50.
        Pipeline pipe;
        TestSensor::enrol(pipe);
        for (unsigned host = 1; host <= 9; ++host) CHECK(seen(pipe, fresh, host, 3000000 + host) == 0);
        CHECK(seen(pipe, fresh, 1, 100) == 0);
        CHECK(seen(pipe, fresh, 10, 60000, "2026-11-29") == 1);
    }
    {
        // Of many sources the newest are kept: 100 of them in five minutes, and
        // a day later the last twenty still count.
        Pipeline pipe;
        TestSensor::enrol(pipe);
        size_t notices = 0;
        for (unsigned host = 1; host <= 100; ++host) notices += seen(pipe, fresh, host, host * 3000);
        CHECK(notices == 1);
        CHECK(seen(pipe, fresh, 150, 240000, "2026-11-29") == 1);
    }
}

static void test_mapped_addresses(const TestSensor& sensor) {
    using event_detail::mapped_ipv4;
    CHECK(mapped_ipv4("::ffff:203.0.113.7") == "203.0.113.7");
    CHECK(mapped_ipv4("::FFFF:cb00:7107") == "203.0.113.7");
    CHECK(mapped_ipv4("0:0:0:0:0:ffff:203.0.113.7") == "203.0.113.7");
    CHECK(mapped_ipv4("0:0:0:0:0:ffff:1:2") == "0.1.0.2");
    for (const char* other : {"203.0.113.7", "2001:db8::1", "::1", "::", "::203.0.113.7", "::fffe:1:2",
                              "1::ffff:1:2", "64:ff9b::203.0.113.7", "ffff::", "::ffff:0:203.0.113.7",
                              "2001:db8:0:0:0:ffff:1:2"})
        CHECK(mapped_ipv4(other).empty());

    // Ten clients behind a dual-stack listener are ten sources, not one.
    Pipeline pipe;
    TestSensor::enrol(pipe);
    size_t notices = 0;
    std::string indicator, machine_ip;
    for (unsigned n = 1; n <= 10; ++n) {
        const std::string ip = "::ffff:203.0.113." + std::to_string(n);
        std::string raw = handshake_raw(ip.c_str());
        raw.replace(raw.find("198.51.100.2"), 12, "::ffff:198.51.100.2");
        const IngestResult r = sensor.send(pipe, n, 1000000, {sensor.sign(raw, n, n)});
        CHECK(r.accepted == 1);
        notices += r.notices.size();
        if (!r.for_correlation.empty()) {
            indicator = r.for_correlation[0].indicator;
            machine_ip = r.for_correlation[0].machine_ip;
        }
        CHECK(r.records_out[0].stripped.find(ip) != std::string::npos);
    }
    CHECK(notices == 1);
    CHECK(indicator == "203.0.113.10");
    CHECK(machine_ip == "198.51.100.2");
}

static void test_long_http_method() {
    // The correlation detail holds at most 1,024 bytes and is shortened one
    // character at a time, so whatever goes into it has to be short already.
    const std::string data = "{\"request\":1,\"method\":{\"text\":\"" + std::string(60000, 'M') +
        "\"},\"target\":{\"text\":\"/x\"},\"version\":{\"text\":\"HTTP/1.1\"},"
        "\"headers\":[],\"status\":404}";
    const ValidateResult vr = must_parse(minimal("http.request", data.c_str(), "production", "http", "nginx"));
    CHECK(vr.ok);
    if (!vr.ok) std::printf("    %s\n", vr.error.c_str());
    const MappedEvent m = map_event(vr.view, 1988090721, 0);
    CHECK(m.mapped);
    CHECK(m.event.detail.size() <= 1024);
    CHECK(m.event.detail.find("\"method\":\"" + std::string(128, 'M') + "\"") != std::string::npos);
    CHECK(m.event.detail.find("\"target\":\"/x\"") != std::string::npos);

    // A method cut inside a two-byte character ends before it.
    std::string umlauts;
    for (int n = 0; n < 100; ++n) umlauts += "\xC3\xA9";
    const std::string split = "{\"request\":1,\"method\":{\"text\":\"x" + umlauts +
        "\"},\"target\":{\"text\":\"/\"},\"version\":{\"text\":\"HTTP/1.1\"},\"headers\":[],\"status\":404}";
    const ValidateResult cut = must_parse(minimal("http.request", split.c_str(), "production", "http", "nginx"));
    CHECK(cut.ok);
    CHECK(cut.view.method.size() == 127);
}

static void test_session_end_ssh() {
    // docs/CHIMERA_INGEST.md: kexinit_bytes may be absent, but not 0.
    auto parse = [](const char* ssh) {
        const std::string data = std::string("{\"reason\":\"client_closed\",\"duration_ms\":1,\"bytes_in\":1,"
            "\"bytes_out\":1,\"auth_attempts\":0,\"raw_input\":{\"b64\":\"\",\"captured_bytes\":0,"
            "\"total_bytes\":0,\"sha256\":\"\"},\"ssh\":") + ssh + "}";
        return must_parse(minimal("session.end", data.c_str(), "production", "ssh", "openssh"));
    };
    for (const char* ssh : {"{}", "{\"publickey_offers\":2}"}) {
        const ValidateResult vr = parse(ssh);
        CHECK(vr.ok);
        CHECK(!vr.view.has_kexinit);
        CHECK(map_event(vr.view, 1988090721, 0).event.detail.find("kexinit") == std::string::npos);
    }
    const ValidateResult with = parse("{\"kexinit_bytes\":40}");
    CHECK(with.ok);
    CHECK(with.view.has_kexinit);
    CHECK(with.view.kexinit_bytes == 40);
    for (const char* ssh : {"{\"kexinit_bytes\":0}", "{\"kexinit_bytes\":\"40\"}", "{\"kexinit_bytes\":-1}",
                            "{\"kexinit_bytes\":4294967296}", "{\"other\":1}"})
        CHECK(!parse(ssh).ok);
}

static void test_url_credentials() {
    using event_detail::redact_params;
    using event_detail::restrip_one_url;
    using event_detail::restrip_urls_in_text;
    struct Row { const char* in; const char* out; };
    for (const Row& r : {
            Row{"wget http://u:pw@h/a?x=1#f -O-", "wget http://h/a -O-"},
            Row{"wget HTTP://u:pw@h/a?x=1", "wget HTTP://h/a"},
            Row{"curl Https://u:pw@h/a FTP://b:pw@i/c", "curl Https://h/a FTP://i/c"},
            Row{"ftp ftp://me@example.com:pw@h/a", "ftp ftp://h/a"},
            Row{"tftp://h/a@b?k", "tftp://h/a@b"},
            Row{"echo a@b no url", "echo a@b no url"},
            Row{"x http://a:p1@h1/x;http://b:p2@h2/y", "x http://h1/x;http://h2/y"},
            Row{"http://web/http://u:pw@h/a", "http://web/http://h/a"},
            Row{"http://h/a?next=http://u:pw@i/b tail", "http://h/a tail"},
            Row{"HTTP://", "HTTP://"},
        }) {
        const std::string got = restrip_urls_in_text(r.in);
        CHECK(got == r.out);
        if (got != r.out) std::printf("    %s -> %s\n", r.in, got.c_str());
    }
    CHECK(restrip_one_url("http://me@example.com:pw@h") == "http://h");
    CHECK(restrip_one_url("http://h/me@example.com") == "http://h/me@example.com");
    CHECK(redact_params("http://me@example.com:pw@h/a") == "http://REDACTED@h/a");
    CHECK(redact_params("http://u:pw@h/a@b") == "http://REDACTED@h/a@b");
    CHECK(redact_params("/a@b?x=1").find("REDACTED@") == std::string::npos);
    CHECK(redact_params("http://a:p1@h/x;http://b:p2@i/y") == "http://REDACTED@h/x;http://REDACTED@i/y");
    CHECK(redact_params("/go?u=HTTP://b:p2@i/y") == "/go?u=HTTP://REDACTED@i/y");
    CHECK(redact_params("//u:pw@h/a") == "//REDACTED@h/a");
    CHECK(redact_params("http://@h/a") == "http://@h/a");
    CHECK(redact_params("http://") == "http://");
    // The urls a decoy lists stay lower case only.
    CHECK(event_detail::absolute_decoy_url("http://h/a"));
    CHECK(!event_detail::absolute_decoy_url("HTTP://h/a"));
}

int main() {
    std::printf("test_chimera_ingest\n");

    // --- JSON numbers and duplicates do not throw and do not coerce ---
    CHECK_NOTHROW(parse_json("{\"a\":1,\"a\":2}"));
    CHECK(!parse_json("{\"a\":1,\"a\":2}").ok);
    CHECK(parse_json("{\"a\":1,\"a\":2}").error == "duplicate");
    CHECK(!parse_json("{\"n\":01}").ok);
    CHECK(!parse_json("{\"n\":-0}").ok);
    CHECK(!parse_json("{\"n\":1.0}").ok);
    CHECK(!parse_json("{\"n\":1e2}").ok);
    CHECK(!parse_json("{\"n\":+1}").ok);
    CHECK(parse_json("{\"n\":0}").ok);
    CHECK(parse_json("{\"n\":9007199254740991}").ok);
    CHECK(!parse_json("{\"n\":9007199254740992}").ok);

    int32_t dev = 0;
    CHECK(device_id_from_sensor_id("3f6c2a1e-8b4d-4e7a-9c15-2d8e6f0a7b93", dev));
    CHECK(dev == 1988090721);
    CHECK(!device_id_from_sensor_id("3F6C2A1E-8B4D-4E7A-9C15-2D8E6F0A7B93", dev));
    CHECK(!device_id_from_sensor_id("3f6c2a1e-8b4d-1e7a-9c15-2d8e6f0a7b93", dev));
    CHECK(key_id_for_pubkey(kChimeraTestOnlyPubkey) ==
          "ed25519:43f6e033f1fa7a0daf2883afaa0b6612");
    CHECK(classify_ed25519_point(kChimeraTestOnlyPubkey) == PointClass::Ok);

    // --- envelope ---
    const std::string one = minimal("session.start", "{\"transport\":\"tcp\"}");
    DeceptionBatch okb = parse_deception_batch(batch_of(1988090721, 42, 1795891526014ULL, {one}));
    CHECK(okb.ok);
    CHECK(okb.header.device_id == 1988090721);
    CHECK(okb.header.batch_seq == 42);
    CHECK(okb.header.record_count == 1);
    CHECK(okb.records.size() == 1);

    // Keys may arrive in any order.
    {
        std::string reordered =
            "CHIMERA-DECEPTION/1\nrecord_count=1\ntimestamp_ms=5\nbatch_seq=0\n"
            "device_id=1988090721\n\n" + one + "\n";
        CHECK(parse_deception_batch(reordered).ok);
    }
    auto bad = [](const std::string& p, const char* err) {
        DeceptionBatch b = parse_deception_batch(p);
        CHECK(!b.ok);
        CHECK(b.error == err);
    };
    bad("CHIMERA-DECEPTION/1\ndevice_id=1988090721\ndevice_id=1988090721\nbatch_seq=0\n"
        "timestamp_ms=1\nrecord_count=1\n\n{}\n", "duplicate_key");
    bad("CHIMERA-DECEPTION/1\ndevice_id=1988090721\nbatch_seq=0\ntimestamp_ms=1\n"
        "record_count=1\nextra=1\n\n{}\n", "unknown_key");
    bad("CHIMERA-DECEPTION/1\ndevice_id=1988090721\nbatch_seq=0\ntimestamp_ms=1\r\n"
        "record_count=1\n\n{}\n", "cr");
    bad("CHIMERA-DECEPTION/1\ndevice_id=7001\nbatch_seq=0\ntimestamp_ms=1\nrecord_count=1\n\n{}\n",
        "device_id");
    bad("CHIMERA-DECEPTION/1\ndevice_id=2147483648\nbatch_seq=0\ntimestamp_ms=1\n"
        "record_count=1\n\n{}\n", "device_id");
    bad("CHIMERA-DECEPTION/1\ndevice_id=01073741824\nbatch_seq=0\ntimestamp_ms=1\n"
        "record_count=1\n\n{}\n", "number");
    bad("CHIMERA-DECEPTION/1\ndevice_id=+1988090721\nbatch_seq=0\ntimestamp_ms=1\n"
        "record_count=1\n\n{}\n", "number");
    bad("CHIMERA-DECEPTION/1\ndevice_id=-1\nbatch_seq=0\ntimestamp_ms=1\nrecord_count=1\n\n{}\n",
        "number");
    bad("CHIMERA-DECEPTION/1\ndevice_id=1988090721\nbatch_seq=9223372036854775808\n"
        "timestamp_ms=1\nrecord_count=1\n\n{}\n", "batch_seq");
    bad("CHIMERA-DECEPTION/1\ndevice_id=1988090721\nbatch_seq=0\ntimestamp_ms=1\n"
        "record_count=0\n\n", "record_count");
    bad("CHIMERA-DECEPTION/1\ndevice_id=1988090721\nbatch_seq=0\ntimestamp_ms=1\n"
        "record_count=33\n\n", "record_count");
    bad("CHIMERA-DECEPTION/1\ndevice_id=1988090721\nbatch_seq=0\ntimestamp_ms=1\n"
        "record_count=1\n\n{}\n{}\n", "record_count");
    bad("NOPE\ndevice_id=1988090721\nbatch_seq=0\ntimestamp_ms=1\nrecord_count=1\n\n{}\n",
        "magic");
    {
        std::string huge(65537, 'A');
        std::string p = batch_of(1988090721, 0, 1, {huge});
        if (p.size() <= kDeceptionMaxBatch) bad(p, "record_size");
        else bad(p, "size");
    }
    {
        std::string huge(kDeceptionMaxBatch + 1, 'x');
        bad(huge, "size");
    }
    // The old stoll overflow must not escape.
    CHECK_NOTHROW(parse_deception_batch(
        "CHIMERA-DECEPTION/1\ndevice_id=999999999999999999999999\nbatch_seq=0\n"
        "timestamp_ms=1\nrecord_count=1\n\n{}\n"));
    CHECK(!parse_deception_batch(
        "CHIMERA-DECEPTION/1\ndevice_id=999999999999999999999999\nbatch_seq=0\n"
        "timestamp_ms=1\nrecord_count=1\n\n{}\n").ok);

    // --- provisional fields and sensor.health ---
    {
        auto end = [](const std::string& extra) {
            std::string data =
                "{\"reason\":\"client_closed\",\"duration_ms\":1,\"bytes_in\":2,\"bytes_out\":3,"
                "\"auth_attempts\":0,\"raw_input\":{\"b64\":\"\",\"captured_bytes\":0,"
                "\"total_bytes\":2,\"sha256\":\"\"}";
            if (!extra.empty()) data += "," + extra;
            data += "}";
            return minimal("session.end", data.c_str());
        };
        ValidateResult base = must_parse(end(""));
        CHECK(base.ok);
        CHECK(!base.view.has_edo);
        ValidateResult edo = must_parse(end("\"events_dropped_oversized\":1"));
        CHECK(edo.ok);
        CHECK(edo.view.events_dropped_oversized == 1);
        ValidateResult sat = must_parse(end("\"events_dropped_oversized\":4294967295"));
        CHECK(sat.ok);
        CHECK(!must_parse(end("\"events_dropped_oversized\":0")).ok);
        CHECK(must_parse(end("\"events_dropped_oversized\":0")).error == "events_dropped_oversized");
        CHECK(!must_parse(end("\"events_dropped_oversized\":-1")).ok);
        CHECK(!must_parse(end("\"events_dropped_oversized\":\"1\"")).ok);
        CHECK(!must_parse(end("\"events_dropped_oversized\":4294967296")).ok);
        CHECK(!parse_json(end("\"events_dropped_oversized\":1.5")).ok);
        CHECK(!must_parse(minimal("session.start",
                                  "{\"transport\":\"tcp\",\"events_dropped_oversized\":1}")).ok);

        ValidateResult h = must_parse(minimal(
            "sensor.health", "{\"events_dropped_queue_full\":2,\"future_counter\":9}",
            "production", "sensor", "sensor", "0.0.0.0", 0, "0.0.0.0", 0));
        CHECK(h.ok);
        CHECK(h.view.has_hq && h.view.hq == 2);
        CHECK(h.view.health_unknown.size() == 1);
        CHECK(!must_parse(minimal("sensor.health", "{}", "lab", "sensor", "sensor",
                                  "0.0.0.0", 0, "0.0.0.0", 0)).ok);
        CHECK(!must_parse(minimal("sensor.health", "{\"nope\":1}", "lab", "sensor", "sensor",
                                  "0.0.0.0", 0, "0.0.0.0", 0)).ok);
        CHECK(!must_parse(minimal("sensor.health", "{\"events_dropped_budget\":0}", "lab",
                                  "sensor", "sensor", "0.0.0.0", 0, "0.0.0.0", 0)).ok);
        CHECK(!must_parse(minimal("sensor.health", "{\"events_dropped_error\":1}", "lab",
                                  "telnet", "sensor", "0.0.0.0", 0, "0.0.0.0", 0)).ok);
        CHECK(!must_parse(minimal("sensor.health", "{\"events_dropped_error\":1}", "lab",
                                  "sensor", "sensor", "203.0.113.7", 1, "0.0.0.0", 0)).ok);
        CHECK(!must_parse(minimal("session.start", "{\"transport\":\"tcp\"}", "lab",
                                  "sensor", "generic-router")).ok);
    }

    // --- mapping: the published auth.attempt example, and the medium cap ---
    JVal fix;
    CHECK(load_fixture(fix));
    const JVal* vectors = at(fix, "vectors");
    CHECK(vectors && vectors->type == JType::Array && vectors->arr.size() == 2);
    if (vectors && vectors->arr.size() == 2) {
        const JVal* line = at(vectors->arr[0], "signed_event_line");
        const JVal* canon = at(vectors->arr[0], "canonical");
        const JVal* sha = at(vectors->arr[0], "canonical_sha256");
        CHECK(line && canon && sha);
        if (line && canon && sha) {
            JsonParse ev = parse_json(line->str);
            CHECK(ev.ok);
            if (ev.ok) {
                const std::string got = signing_input(ev.value);
                if (got != canon->str) {
                    std::printf("JCS mismatch\n got %s\n exp %s\n", got.c_str(), canon->str.c_str());
                }
                CHECK(got == canon->str);
                uint8_t dig[32];
                CHECK(sha256(reinterpret_cast<const uint8_t*>(got.data()), got.size(), dig));
                CHECK(to_hex(dig, 32) == sha->str);
                CHECK(verify_parsed(ev.value, kChimeraTestOnlyPubkey, "test-only-k1") == VerifyCode::Ok);
                ValidateResult vr = validate_event(ev.value);
                CHECK(vr.ok);
                MappedEvent mapped = map_event(vr.view, 1988090721, 0);
                CHECK(mapped.event.source == "chimera");
                CHECK(mapped.event.category == "deception.auth.credential");
                CHECK(mapped.event.severity == "medium");
                CHECK(mapped.event.device_id == 1988090721);
                CHECK(mapped.event.timestamp_ms == 1795891526014LL);
                CHECK(mapped.event.indicator == "203.0.113.7");
                CHECK(mapped.event.machine_ip == "198.51.100.2");
                CHECK(mapped.event.target_user == "root");
                const char* expect_detail =
                    "{\"decoy\":\"telnet\",\"dst_port\":2323,"
                    "\"event_id\":\"01a22379-f97e-70d0-aba1-66dd2431755d\","
                    "\"kind\":\"auth.attempt\",\"method\":\"telnet_login\","
                    "\"password_hmac_sha256\":\"c0889fd7c7c286a97552680057dfb9be6d7c48bcd14f083b5cce4a1200c20f7a\","
                    "\"password_key_id\":\"scs-lab-2026-11\",\"password_length\":6,"
                    "\"password_mode\":\"hmac_sha256\",\"profile\":\"generic-router\","
                    "\"sensor_id\":\"3f6c2a1e-8b4d-4e7a-9c15-2d8e6f0a7b93\","
                    "\"session_id\":\"01a22379-f95c-710a-8918-45bbf10579c0\","
                    "\"src_port\":51234,\"tenant\":\"scs\"}";
                if (mapped.event.detail != expect_detail) {
                    std::printf("DETAIL %s\n", mapped.event.detail.c_str());
                }
                CHECK(mapped.event.detail == expect_detail);
                CHECK(mapped.event.detail.size() <= kDetailMax);
                CHECK(mapped.event.severity != "high" && mapped.event.severity != "critical");
            }
        }
        // Second vector: unknown field is signed, and strict ingest rejects it.
        const JVal* line2 = at(vectors->arr[1], "signed_event_line");
        const JVal* canon2 = at(vectors->arr[1], "canonical");
        if (line2 && canon2) {
            JsonParse ev = parse_json(line2->str);
            CHECK(ev.ok);
            if (ev.ok) {
                CHECK(signing_input(ev.value) == canon2->str);
                CHECK(verify_parsed(ev.value, kChimeraTestOnlyPubkey, "test-only-k1") == VerifyCode::Ok);
                ValidateResult vr = validate_event(ev.value);
                CHECK(!vr.ok);
                CHECK(vr.error == "unknown_field");
            }
        }
    }

    const JVal* invalid = at(fix, "invalid");
    CHECK(invalid && invalid->type == JType::Array);
    if (invalid) {
        for (const JVal& item : invalid->arr) {
            const JVal* name = at(item, "name");
            const JVal* line = at(item, "signed_event_line");
            CHECK(name && line);
            if (!line) continue;
            JsonParse ev = parse_json(line->str);
            VerifyCode code = VerifyCode::ParseError;
            if (ev.ok) code = verify_parsed(ev.value, kChimeraTestOnlyPubkey, "test-only-k1");
            if (name && name->str == "duplicate-member-name") {
                CHECK(!ev.ok);
                CHECK(ev.error == "duplicate");
            } else if (name && name->str == "s-not-reduced") {
                CHECK(code == VerifyCode::SNotReduced);
            } else if (name && name->str == "small-order-r") {
                CHECK(code == VerifyCode::SmallOrderR);
            } else if (name && name->str == "non-canonical-r") {
                CHECK(code == VerifyCode::NonCanonicalR);
            } else {
                CHECK(code != VerifyCode::Ok);
            }
        }
    }
    const JVal* badpk = at(fix, "invalid_public_keys");
    CHECK(badpk && badpk->type == JType::Array);
    if (badpk) {
        for (const JVal& item : badpk->arr) {
            const JVal* name = at(item, "name");
            const JVal* hex = at(item, "public_key_hex");
            CHECK(name && hex);
            if (!hex) continue;
            std::vector<uint8_t> pk;
            CHECK(from_hex(hex->str, pk) && pk.size() == 32);
            if (pk.size() != 32) continue;
            const PointClass pc = classify_ed25519_point(pk.data());
            CHECK(pc != PointClass::Ok);
            Pipeline pipe;
            const EnrolError ee = pipe.enrol("scs", "3f6c2a1e-8b4d-4e7a-9c15-2d8e6f0a7b93", pk.data());
            CHECK(ee != EnrolError::Ok);
            if (name && name->str == "small-order-public-key") {
                CHECK(pc == PointClass::SmallOrder);
                CHECK(ee == EnrolError::SmallOrder);
                const JVal* line = at(item, "signed_event_line");
                if (line) {
                    JsonParse ev = parse_json(line->str);
                    CHECK(ev.ok);
                    if (ev.ok) {
                        CHECK(verify_parsed(ev.value, pk.data(), nullptr) == VerifyCode::SmallOrderKey);
                    }
                }
            } else {
                CHECK(pc == PointClass::NonCanonical);
                CHECK(ee == EnrolError::NonCanonical);
            }
        }
    }
    // The test key is refused on the production enrol path.
    {
        Pipeline pipe;
        CHECK(pipe.enrol("scs", "3f6c2a1e-8b4d-4e7a-9c15-2d8e6f0a7b93", kChimeraTestOnlyPubkey) ==
              EnrolError::TestKey);
        CHECK(pipe.enrol_test_only_label("scs", "3f6c2a1e-8b4d-4e7a-9c15-2d8e6f0a7b93",
                                         "test-only-k1", kChimeraTestOnlyPubkey) == EnrolError::Ok);
    }

    // Severity cap across kinds. No single event is high or critical.
    {
        const char* rows[][2] = {
            {"session.start", "{\"transport\":\"tcp\"}"},
            {"session.rejected", "{\"reason\":\"rate_limit\"}"},
            {"session.end",
             "{\"reason\":\"client_closed\",\"duration_ms\":1,\"bytes_in\":1,\"bytes_out\":1,"
             "\"auth_attempts\":0,\"raw_input\":{\"b64\":\"\",\"captured_bytes\":0,\"total_bytes\":0,"
             "\"sha256\":\"\"}}"},
            {"http.request",
             "{\"request\":1,\"method\":{\"text\":\"GET\"},\"target\":{\"text\":\"/a\"},"
             "\"version\":{\"text\":\"HTTP/1.1\"},\"headers\":[],\"status\":404}"},
        };
        for (auto& row : rows) {
            ValidateResult vr = must_parse(minimal(row[0], row[1]));
            CHECK(vr.ok);
            if (!vr.ok) continue;
            MappedEvent m = map_event(vr.view, dev, 0);
            CHECK(m.event.severity == "low");
            CHECK(m.event.source == "chimera");
            CHECK(m.event.detail.size() <= kDetailMax);
        }
        ValidateResult bare = must_parse(minimal(
            "auth.attempt",
            "{\"attempt\":1,\"method\":\"telnet_login\",\"username\":{\"text\":\"root\"},"
            "\"password\":{\"mode\":\"none\",\"length\":0},\"success\":false}"));
        CHECK(bare.ok);
        if (bare.ok) {
            MappedEvent m = map_event(bare.view, dev, 0);
            CHECK(m.event.category == "deception.auth.attempt");
            CHECK(m.event.severity == "medium");
        }
        ValidateResult cred = must_parse(minimal(
            "auth.attempt",
            "{\"attempt\":1,\"method\":\"telnet_login\",\"username\":{\"text\":\"root\"},"
            "\"password\":{\"mode\":\"plain\",\"length\":7,\"value\":{\"text\":\"hunter2\"}},"
            "\"success\":false}"));
        CHECK(cred.ok);
        if (cred.ok) {
            MappedEvent m = map_event(cred.view, dev, 0);
            CHECK(m.event.category == "deception.auth.credential");
            CHECK(m.event.severity == "medium");
            CHECK(m.event.detail.find("hunter2") == std::string::npos);
        }
        ValidateResult health = must_parse(minimal(
            "sensor.health", "{\"events_dropped_daily_cap\":4294967295}", "production", "sensor",
            "sensor", "0.0.0.0", 0, "0.0.0.0", 0));
        CHECK(health.ok);
        if (health.ok) {
            MappedEvent m = map_event(health.view, dev, 0);
            CHECK(m.health_only);
            CHECK(m.event.category == "deception.sensor.health");
            CHECK(m.event.severity == "low");
            CHECK(m.event.machine_ip.empty());
            CHECK(m.event.indicator.empty());
            CHECK(m.event.detail.find(">=4294967295") != std::string::npos);
        }
    }

    // Strip, quarantine, dedup, and who may enter correlation.
    {
        const std::string plain = minimal(
            "auth.attempt",
            "{\"attempt\":1,\"method\":\"telnet_login\",\"username\":{\"text\":\"root\"},"
            "\"password\":{\"mode\":\"plain\",\"length\":7,\"value\":{\"text\":\"hunter2\"}},"
            "\"success\":false}");
        const std::string http = minimal(
            "http.request",
            "{\"request\":1,\"method\":{\"text\":\"GET\"},"
            "\"target\":{\"text\":\"/login?password=hunter2&access_token=abc&x=1\"},"
            "\"version\":{\"text\":\"HTTP/1.1\"},"
            "\"headers\":[{\"name\":{\"text\":\"Cookie\"},\"value\":{\"text\":\"session=secret\"}},"
            "{\"name\":{\"text\":\"Authorization\"},\"value\":{\"text\":\"Basic abc\"}},"
            "{\"name\":{\"text\":\"Host\"},\"value\":{\"text\":\"example.test\"}}],"
            "\"status\":401,"
            "\"body\":{\"b64\":\"aGVsbG8=\",\"captured_bytes\":5,\"sha256\":"
            "\"2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824\"}}",
            "lab", "http", "admin-panel", "203.0.113.7", 9, "198.51.100.2", 8080);
        Pipeline pipe;
        CHECK(pipe.enrol_test_only_label("scs", "3f6c2a1e-8b4d-4e7a-9c15-2d8e6f0a7b93",
                                         "test-only-k1", kChimeraTestOnlyPubkey) == EnrolError::Ok);
        IngestResult lab = pipe.ingest(batch_of(1988090721, 1, 10, {plain, http}), 10);
        CHECK(lab.envelope_ok);
        CHECK(lab.for_correlation.empty());
        CHECK(lab.quarantined == 2);
        CHECK(lab.records_out.size() == 2);
        for (const auto& rec : lab.records_out) {
            CHECK(rec.disposition == "quarantined");
            CHECK(rec.reason == "unsigned");
            CHECK(!rec.feeds_correlation);
            CHECK(rec.stripped.find("hunter2") == std::string::npos);
            CHECK(rec.stripped.find("session=secret") == std::string::npos);
            CHECK(rec.stripped.find("Basic abc") == std::string::npos);
            CHECK(rec.stripped.find("aGVsbG8=") == std::string::npos);
        }
        CHECK(lab.records_out[1].stripped.find("REDACTED") != std::string::npos);
        CHECK(lab.records_out[1].stripped.find("example.test") != std::string::npos);

        // Signed lab vector is stored and mapped, and does not enter correlation.
        const JVal* line = vectors ? at(vectors->arr[0], "signed_event_line") : nullptr;
        CHECK(line);
        if (line) {
            IngestResult signed_lab = pipe.ingest(batch_of(1988090721, 2, 11, {line->str}), 11);
            CHECK(signed_lab.accepted == 1);
            CHECK(signed_lab.for_correlation.empty());
            CHECK(signed_lab.records_out[0].has_event);
            CHECK(signed_lab.records_out[0].event.severity == "medium");
            IngestResult again = pipe.ingest(batch_of(1988090721, 2, 12, {line->str}), 12);
            CHECK(again.batch_seq_resend);
            CHECK(again.duplicates == 1);
            CHECK(again.for_correlation.empty());
        }

        // A record whose sensor_id does not derive to the batch device is rejected.
        const std::string foreign = minimal(
            "session.start", "{\"transport\":\"tcp\"}");
        // Rewrite sensor id by text replace to a different v4.
        std::string other = foreign;
        const auto pos = other.find("3f6c2a1e-8b4d-4e7a-9c15-2d8e6f0a7b93");
        CHECK(pos != std::string::npos);
        other.replace(pos, 36, "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee");
        IngestResult mix = pipe.ingest(batch_of(1988090721, 3, 13, {foreign, other}), 13);
        CHECK(mix.envelope_ok);
        CHECK(mix.records_out.size() == 2);
        CHECK(mix.records_out[0].disposition == "quarantined");
        CHECK(mix.records_out[1].reason == "device_mismatch");
        CHECK(mix.for_correlation.empty());

        // Production + verified signature is the only correlation input.
        std::string prod_raw = minimal("session.start", "{\"transport\":\"tcp\"}", "production");
        prod_raw.replace(prod_raw.find("01a22379-f97e-70d0-aba1-66dd2431755d"), 36,
                         "01a22379-f97e-70d0-aba1-66dd2431755e");
        JsonParse body = parse_json(prod_raw);
        CHECK(body.ok);
        if (body.ok) {
            const std::string msg = signing_input(body.value);
            uint8_t sig[64];
            uint8_t seed[32];
            std::vector<uint8_t> seed_bytes;
            const JVal* tk = at(fix, "test_key");
            const JVal* seed_hex = tk ? at(*tk, "seed_hex") : nullptr;
            CHECK(seed_hex && from_hex(seed_hex->str, seed_bytes) && seed_bytes.size() == 32);
            if (seed_bytes.size() == 32) {
                std::memcpy(seed, seed_bytes.data(), 32);
                CHECK(sign_msg(seed, msg, sig));
                const std::string line_prod = with_sig(body.value, "test-only-k1", sig);
                // Re-sign check: the published vector signature must match our signer.
                if (vectors) {
                    const JVal* c0 = at(vectors->arr[0], "canonical");
                    const JVal* s0 = at(vectors->arr[0], "signature");
                    if (c0 && s0) {
                        uint8_t got[64];
                        CHECK(sign_msg(seed, c0->str, got));
                        CHECK(b64url_encode(got, 64) == s0->str);
                    }
                }
                IngestResult prod = pipe.ingest(batch_of(1988090721, 4, 14, {line_prod}), 14);
                if (prod.records_out.size() == 1 && prod.accepted != 1) {
                    std::printf("prod disposition=%s reason=%s\n",
                                prod.records_out[0].disposition.c_str(),
                                prod.records_out[0].reason.c_str());
                }
                CHECK(prod.accepted == 1);
                CHECK(prod.for_correlation.size() == 1);
                if (!prod.for_correlation.empty()) {
                    CHECK(prod.for_correlation[0].source == "chimera");
                    CHECK(prod.for_correlation[0].severity == "low");
                    CHECK(prod.for_correlation[0].category == "deception.session.start");
                    CorrelationEngine eng;
                    eng.ingest(prod.for_correlation[0]);
                    CHECK(eng.total_incidents() == 0);
                }

                // Retired key: same event id would dedup, so change nothing else and
                // enrol a fresh label as retired by re-verifying a flipped copy.
                Pipeline retired;
                CHECK(retired.enrol_test_only_label("scs", "3f6c2a1e-8b4d-4e7a-9c15-2d8e6f0a7b93",
                                                    "test-only-k1", kChimeraTestOnlyPubkey,
                                                    true) == EnrolError::Ok);
                IngestResult rq = retired.ingest(batch_of(1988090721, 1, 14, {line_prod}), 14);
                CHECK(rq.quarantined == 1);
                CHECK(rq.records_out[0].reason == "retired_key");
                CHECK(rq.for_correlation.empty());

                Pipeline unknown;
                IngestResult uq = unknown.ingest(batch_of(1988090721, 1, 14, {line_prod}), 14);
                CHECK(uq.records_out[0].reason == "unknown_key");
                CHECK(uq.for_correlation.empty());
            }
        }
    }

    // sensor.health updates the health view and never correlation.
    {
        Pipeline pipe;
        CHECK(pipe.enrol_test_only_label("scs", "3f6c2a1e-8b4d-4e7a-9c15-2d8e6f0a7b93",
                                         "test-only-k1", kChimeraTestOnlyPubkey) == EnrolError::Ok);
        auto health_line = [&](const char* id, int seq, const char* data) {
            std::string raw = minimal("sensor.health", data, "production", "sensor", "sensor",
                                      "0.0.0.0", 0, "0.0.0.0", 0);
            raw.replace(raw.find("01a22379-f97e-70d0-aba1-66dd2431755d"), 36, id);
            // seq is written as 0 in minimal(); replace the first "seq":0.
            const auto sp = raw.find("\"seq\":0");
            raw.replace(sp, 7, "\"seq\":" + std::to_string(seq));
            JsonParse body = parse_json(raw);
            CHECK(body.ok);
            uint8_t sig[64];
            uint8_t seed[32];
            std::vector<uint8_t> seed_bytes;
            const JVal* seed_hex = at(*at(fix, "test_key"), "seed_hex");
            from_hex(seed_hex->str, seed_bytes);
            std::memcpy(seed, seed_bytes.data(), 32);
            CHECK(sign_msg(seed, signing_input(body.value), sig));
            return with_sig(body.value, "test-only-k1", sig);
        };
        const std::string h1 = health_line("01a22379-f97e-70d0-aba1-66dd24317551", 0,
                                           "{\"events_dropped_queue_full\":3}");
        const std::string h2 = health_line("01a22379-f97e-70d0-aba1-66dd24317552", 2,
                                           "{\"events_dropped_queue_full\":4}");
        const std::string h3 = health_line("01a22379-f97e-70d0-aba1-66dd24317553", 3,
                                           "{\"events_dropped_error\":1}");
        IngestResult a = pipe.ingest(batch_of(1988090721, 10, 1000, {h1}), 1000);
        CHECK(a.accepted == 1);
        CHECK(a.health_updates == 1);
        CHECK(a.for_correlation.empty());
        IngestResult b = pipe.ingest(batch_of(1988090721, 11, 2000, {h2}), 2000);
        CHECK(b.health_suppressed == 1);
        CHECK(b.for_correlation.empty());
        IngestResult c = pipe.ingest(batch_of(1988090721, 12, 62000, {h3}), 62000);
        CHECK(c.health_updates == 1);
        CHECK(c.for_correlation.empty());
        HealthView hv;
        CHECK(pipe.health("scs", "3f6c2a1e-8b4d-4e7a-9c15-2d8e6f0a7b93", hv));
        CHECK(hv.queue_full == 3); // the suppressed delta was not added
        CHECK(hv.error == 1);
        CHECK(hv.lost_reports >= 1);
        CHECK(hv.excess == 1);
        CHECK(hv.anomaly);
    }

    // Clock skew clamp: a far-future ts becomes the receive time.
    {
        ValidateResult vr = must_parse(minimal("session.start", "{\"transport\":\"tcp\"}"));
        CHECK(vr.ok);
        MappedEvent m = map_event(vr.view, dev, 1000);
        CHECK(m.event.timestamp_ms == 1000);
        MappedEvent near = map_event(vr.view, dev, vr.view.ts_ms);
        CHECK(near.event.timestamp_ms == vr.view.ts_ms);
    }

    // batch_seq gap and reset.
    {
        Pipeline pipe;
        const std::string ev = minimal("session.start", "{\"transport\":\"tcp\"}");
        IngestResult a = pipe.ingest(batch_of(1988090721, 5, 1, {ev}), 1);
        CHECK(a.envelope_ok);
        CHECK(!a.batch_seq_gap);
        IngestResult b = pipe.ingest(batch_of(1988090721, 8, 1, {ev}), 1);
        CHECK(b.batch_seq_gap);
        IngestResult c = pipe.ingest(batch_of(1988090721, 1, 1, {ev}), 1);
        CHECK(c.batch_seq_reset);
        CHECK(!c.batch_seq_gap);
    }

    // Fuzz-style malformed inputs stay inside the parser.
    {
        std::mt19937 rng(0xC411u);
        std::uniform_int_distribution<int> len_d(0, 200);
        std::uniform_int_distribution<int> byte_d(0, 255);
        for (int n = 0; n < 200; ++n) {
            std::string s;
            s.resize(static_cast<size_t>(len_d(rng)));
            for (char& c : s) c = static_cast<char>(byte_d(rng));
            CHECK_NOTHROW(parse_deception_batch(s));
            CHECK_NOTHROW(parse_json(s));
            Pipeline pipe;
            CHECK_NOTHROW(pipe.ingest(s, 1));
        }
        const char* junk[] = {"", "{", "[]", "null", "CHIMERA-DECEPTION/1\n",
                              "CHIMERA-DECEPTION/1\n\n", "{\"schema\":", "\r\n"};
        for (const char* j : junk) {
            CHECK_NOTHROW(parse_deception_batch(j));
            CHECK_NOTHROW(parse_json(j));
        }
        const std::string deep(100000, '{');
        CHECK_NOTHROW(parse_deception_batch(deep));
        CHECK_NOTHROW(parse_json(deep));
    }

    // IPv6 is accepted; IPv4 leading zeros are not.
    CHECK(must_parse(minimal("session.start", "{\"transport\":\"tcp\"}", "lab", "telnet",
                             "generic-router", "2001:db8::1", 1, "::1", 23)).ok);
    CHECK(!must_parse(minimal("session.start", "{\"transport\":\"tcp\"}", "lab", "telnet",
                              "generic-router", "01.2.3.4", 1, "198.51.100.2", 23)).ok);

    // 1970 epoch and the published timestamp.
    {
        int64_t ms = -1;
        // Reuse validate on a crafted ts via a full event.
        std::string epoch = minimal("session.start", "{\"transport\":\"tcp\"}");
        epoch.replace(epoch.find("2026-11-28T18:45:26.014Z"), 24, "1970-01-01T00:00:00Z");
        // The replacement is shorter; the JSON string just needs to be valid.
        // Rebuild to avoid a partial overwrite.
        epoch = minimal("session.start", "{\"transport\":\"tcp\"}");
        const auto tp = epoch.find("2026-11-28T18:45:26.014Z");
        epoch.replace(tp, std::string("2026-11-28T18:45:26.014Z").size(), "1970-01-01T00:00:00Z");
        ValidateResult er = must_parse(epoch);
        CHECK(er.ok);
        CHECK(er.view.ts_ms == 0);
        (void)ms;
        MappedEvent past = map_event(er.view, dev, 10000);
        CHECK(past.event.timestamp_ms == 0);
    }

    // Follow-ups: command.attempt, ssh, heartbeat, explicit mapping.
    {
        auto bad_cmd = [](const char* data) {
            return !must_parse(minimal("command.attempt", data)).ok;
        };
        CHECK(bad_cmd("{\"context\":\"shell\",\"command\":1,\"line\":\"id\"}"));
        CHECK(bad_cmd("{\"context\":\"telnet_login\",\"command\":0,\"line\":\"id\"}"));
        CHECK(bad_cmd("{\"context\":\"telnet_login\",\"command\":1,\"line\":\"id\",\"truncated\":false}"));
        CHECK(bad_cmd("{\"context\":\"telnet_login\",\"command\":1,\"line\":\"id\",\"urls\":[\"file:///tmp/a\"]}"));
        CHECK(bad_cmd("{\"context\":\"telnet_login\",\"command\":1,\"line\":\"id\",\"urls\":[\"http://user@198.51.100.9/a\"]}"));
        CHECK(bad_cmd("{\"context\":\"telnet_login\",\"command\":1,\"line\":\"id\",\"extra\":1}"));
        CHECK(must_parse(minimal("command.attempt",
            "{\"context\":\"telnet_login\",\"command\":1,\"line\":\"id\",\"extra\":1}")).error ==
              "fields_outside_supported_revs");
        std::string long_line(1025, 'b');
        CHECK(!must_parse(minimal("command.attempt",
            ("{\"context\":\"telnet_login\",\"command\":1,\"line\":\"" + long_line + "\"}").c_str())).ok);
        std::string ok_line(1024, 'b');
        CHECK(must_parse(minimal("command.attempt",
            ("{\"context\":\"telnet_login\",\"command\":1,\"line\":\"" + ok_line + "\"}").c_str())).ok);

        const std::string cmd = minimal(
            "command.attempt",
            "{\"context\":\"telnet_login\",\"command\":2,\"line\":\"wget http://user:pass@198.51.100.2/a?x=1#f\","
            "\"truncated\":true,\"urls\":[\"http://198.51.100.2/a\"],\"urls_truncated\":true}");
        ValidateResult cv = must_parse(cmd);
        CHECK(cv.ok);
        MappedEvent cm = map_event(cv.view, dev, 0);
        CHECK(cm.mapped);
        CHECK(cm.event.category == "deception.command.attempt");
        CHECK(cm.event.severity == "medium");
        CHECK(cm.event.severity != "high" && cm.event.severity != "critical");
        CHECK(cm.event.detail.find("wget") == std::string::npos);
        CHECK(cm.event.detail.find("\"line\"") == std::string::npos);
        JsonParse cp = parse_json(cmd);
        CHECK(cp.ok);
        strip_event(cp.value);
        const std::string stored = jcs(cp.value);
        CHECK(stored.find("user:pass") == std::string::npos);
        CHECK(stored.find("?x=1") == std::string::npos);
        CHECK(stored.find("#f") == std::string::npos);
        CHECK(stored.find("http://198.51.100.2/a") != std::string::npos);

        EventView unmapped;
        unmapped.kind = "not.a.kind";
        unmapped.event_id = "01a22379-f97e-70d0-aba1-66dd2431755d";
        unmapped.tenant = "scs";
        unmapped.sensor_id = "3f6c2a1e-8b4d-4e7a-9c15-2d8e6f0a7b93";
        unmapped.session_id = "01a22379-f95c-710a-8918-45bbf10579c0";
        MappedEvent um = map_event(unmapped, dev, 0);
        CHECK(!um.mapped);
        CHECK(must_parse(minimal("not.a.kind", "{}")).error == "unknown_kind");

        ValidateResult ssh_pw = must_parse(minimal(
            "auth.attempt",
            "{\"attempt\":1,\"method\":\"ssh_password\",\"username\":{\"text\":\"root\"},"
            "\"password\":{\"mode\":\"none\",\"length\":4},\"success\":false}",
            "lab", "ssh", "openssh"));
        CHECK(ssh_pw.ok);
        MappedEvent sp = map_event(ssh_pw.view, dev, 0);
        CHECK(sp.event.category == "deception.auth.attempt");
        CHECK(sp.event.severity == "medium");
        ValidateResult other = must_parse(minimal(
            "auth.attempt",
            "{\"attempt\":1,\"method\":\"custom_gate\",\"username\":{\"text\":\"root\"},"
            "\"password\":{\"mode\":\"none\",\"length\":4},\"success\":false}"));
        CHECK(other.ok);
        MappedEvent op = map_event(other.view, dev, 0);
        CHECK(op.event.category == "deception.auth.credential");
        CHECK(op.event.severity == "medium");

        const char* ssh_end =
            "{\"reason\":\"client_closed\",\"duration_ms\":1,\"bytes_in\":1,\"bytes_out\":0,"
            "\"auth_attempts\":0,\"raw_input\":{\"b64\":\"\",\"captured_bytes\":0,\"total_bytes\":8,\"sha256\":\"\"},"
            "\"ssh\":{\"kexinit_bytes\":40}}";
        CHECK(must_parse(minimal("session.end", ssh_end, "lab", "ssh", "openssh")).ok);
        CHECK(!must_parse(minimal("session.end",
            "{\"reason\":\"client_closed\",\"duration_ms\":1,\"bytes_in\":1,\"bytes_out\":0,"
            "\"auth_attempts\":0,\"raw_input\":{\"b64\":\"\",\"captured_bytes\":0,\"total_bytes\":8,\"sha256\":\"\"},"
            "\"ssh\":{\"kexinit_bytes\":0}}", "lab", "ssh", "openssh")).ok);
        CHECK(!must_parse(minimal("session.end",
            "{\"reason\":\"client_closed\",\"duration_ms\":1,\"bytes_in\":1,\"bytes_out\":0,"
            "\"auth_attempts\":0,\"raw_input\":{\"b64\":\"YQ==\",\"captured_bytes\":1,\"total_bytes\":8,\"sha256\":\"\"},"
            "\"ssh\":{\"kexinit_bytes\":40}}", "lab", "ssh", "openssh")).ok);
        CHECK(must_parse(minimal("session.end", ssh_end, "lab", "telnet", "generic-router")).error ==
              "fields_outside_supported_revs");
        CHECK(must_parse(minimal("session.end",
            "{\"reason\":\"client_closed\",\"duration_ms\":1,\"bytes_in\":1,\"bytes_out\":0,"
            "\"auth_attempts\":0,\"raw_input\":{\"b64\":\"\",\"captured_bytes\":0,\"total_bytes\":8,\"sha256\":\"\"},"
            "\"ssh\":{\"kexinit_bytes\":40,\"publickey_offers\":2,"
            "\"publickey_sha256\":[\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
            "\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"]}}",
            "lab", "ssh", "openssh")).ok);
        CHECK(!must_parse(minimal("session.end",
            "{\"reason\":\"client_closed\",\"duration_ms\":1,\"bytes_in\":1,\"bytes_out\":0,"
            "\"auth_attempts\":0,\"raw_input\":{\"b64\":\"\",\"captured_bytes\":0,\"total_bytes\":8,\"sha256\":\"\"},"
            "\"ssh\":{\"kexinit_bytes\":40,\"publickey_offers\":1,"
            "\"publickey_sha256\":[\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\","
            "\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"]}}",
            "lab", "ssh", "openssh")).ok);

        uint8_t seed[32];
        std::vector<uint8_t> seed_bytes;
        const JVal* seed_hex = at(*at(fix, "test_key"), "seed_hex");
        CHECK(seed_hex && from_hex(seed_hex->str, seed_bytes) && seed_bytes.size() == 32);
        if (seed_bytes.size() == 32) std::memcpy(seed, seed_bytes.data(), 32);
        auto sign_raw = [&](std::string raw) {
            JsonParse body = parse_json(raw);
            CHECK(body.ok);
            uint8_t sig[64] = {};
            if (body.ok) CHECK(sign_msg(seed, signing_input(body.value), sig));
            return body.ok ? with_sig(body.value, "test-only-k1", sig) : std::string();
        };
        auto unique = [](std::string raw, unsigned n) {
            char eid[40];
            char sid[40];
            std::snprintf(eid, sizeof eid, "01a22379-f97e-70d0-aba1-%012x", n);
            std::snprintf(sid, sizeof sid, "01a22379-f95c-710a-8918-%012x", n);
            const auto ep = raw.find("01a22379-f97e-70d0-aba1-66dd2431755d");
            const auto sp = raw.find("01a22379-f95c-710a-8918-45bbf10579c0");
            if (ep != std::string::npos) raw.replace(ep, 36, eid);
            if (sp != std::string::npos) raw.replace(sp, 36, sid);
            return raw;
        };

        Pipeline pipe;
        CHECK(pipe.enrol_test_only_label("scs", "3f6c2a1e-8b4d-4e7a-9c15-2d8e6f0a7b93",
                                         "test-only-k1", kChimeraTestOnlyPubkey) == EnrolError::Ok);
        int notices = 0;
        for (int n = 1; n <= 10; ++n) {
            char ip[32];
            std::snprintf(ip, sizeof ip, "203.0.113.%d", n);
            std::string raw = unique(minimal(
                "ssh.handshake",
                "{\"stage\":\"kexinit\",\"client_version\":\"SSH-2.0-x\\u0001\","
                "\"hassh\":\"0123456789abcdef0123456789abcdef\","
                "\"hassh_algorithms\":\"curve25519;aes128-ctr;hmac-sha2;none\","
                "\"client_version_truncated\":true}",
                "production", "ssh", "openssh", ip, 22, "198.51.100.2", 22), static_cast<unsigned>(n));
            IngestResult ir = pipe.ingest(batch_of(1988090721, n, 1000000, {sign_raw(raw)}), 1000000);
            CHECK(ir.accepted == 1);
            CHECK(ir.for_correlation.size() == 1);
            CHECK(ir.for_correlation[0].severity == "low");
            CHECK(ir.for_correlation[0].category == "deception.ssh.handshake");
            CHECK(ir.for_correlation[0].detail.find("SSH-2.0") == std::string::npos);
            CHECK(ir.records_out[0].stripped.find("\\u0001") == std::string::npos);
            notices += static_cast<int>(ir.notices.size());
            if (!ir.notices.empty()) {
                CHECK(ir.notices[0].severity == "medium");
                CHECK(ir.notices[0].name == "deception.ssh.hassh");
                CHECK(!ir.notices[0].feeds_correlation);
            }
        }
        CHECK(notices == 1);
        std::string again = unique(minimal(
            "ssh.handshake",
            "{\"stage\":\"kexinit\",\"client_version\":\"SSH-2.0-x\","
            "\"hassh\":\"0123456789abcdef0123456789abcdef\","
            "\"hassh_algorithms\":\"curve25519;aes128-ctr;hmac-sha2;none\"}",
            "production", "ssh", "openssh", "203.0.113.11", 22, "198.51.100.2", 22), 11);
        IngestResult more = pipe.ingest(batch_of(1988090721, 11, 1000000, {sign_raw(again)}), 1000000);
        CHECK(more.notices.empty());
        CHECK(more.for_correlation[0].severity != "critical");

        std::string second = unique(minimal(
            "ssh.handshake",
            "{\"stage\":\"version\",\"client_version\":\"SSH-2.0-x\"}",
            "production", "ssh", "openssh"), 1);
        // A new event in a session that already had its handshake.
        second.replace(second.find("aba1-000000000001"), 17, "aba1-0000000000ff");
        IngestResult rep = pipe.ingest(batch_of(1988090721, 12, 1000000, {sign_raw(second)}), 1000000);
        CHECK(rep.records_out[0].reason == "session_kind_repeat");
        CHECK(rep.for_correlation.empty());

        pipe.prefill_hassh_slots("scs", 4096, 1000000, true);
        std::string overflow = unique(minimal(
            "ssh.handshake",
            "{\"stage\":\"kexinit\",\"client_version\":\"SSH-2.0-x\","
            "\"hassh\":\"ffffffffffffffffffffffffffffffff\","
            "\"hassh_algorithms\":\"curve25519;aes128-ctr;hmac-sha2;none\"}",
            "production", "ssh", "openssh", "203.0.113.20", 22, "198.51.100.2", 22), 20);
        IngestResult ov = pipe.ingest(batch_of(1988090721, 13, 1000000, {sign_raw(overflow)}), 1000000);
        CHECK(ov.accepted == 1);
        CHECK(ov.notices.empty());
        CHECK(pipe.hassh_overflow_count("scs") >= 1);

        const std::string hb = sign_raw(unique(minimal(
            "sensor.heartbeat", "{\"interval_secs\":300}", "production", "sensor", "sensor",
            "0.0.0.0", 0, "0.0.0.0", 0), 30));
        IngestResult h1 = pipe.ingest(batch_of(1988090721, 30, 1000000, {hb}), 1000000);
        CHECK(h1.accepted == 1);
        CHECK(!h1.records_out[0].has_event);
        CHECK(h1.for_correlation.empty());
        CHECK(h1.records_out[0].reason == "heartbeat");
        HealthView hv;
        CHECK(pipe.health("scs", "3f6c2a1e-8b4d-4e7a-9c15-2d8e6f0a7b93", hv));
        CHECK(hv.heartbeat_known);
        CHECK(hv.heartbeat_interval_secs == 300);
        const std::string hb2 = sign_raw(unique(minimal(
            "sensor.heartbeat", "{\"interval_secs\":300}", "production", "sensor", "sensor",
            "0.0.0.0", 0, "0.0.0.0", 0), 31));
        IngestResult h2 = pipe.ingest(batch_of(1988090721, 31, 1030000, {hb2}), 1030000);
        CHECK(h2.health_suppressed == 1);
        CHECK(pipe.poll_silence(1929999).empty());
        auto silent = pipe.poll_silence(1930000);
        CHECK(silent.size() == 1);
        CHECK(silent[0].name == "deception.sensor.silent");
        CHECK(silent[0].severity == "low");
        CHECK(!silent[0].feeds_correlation);
        CHECK(pipe.poll_silence(1930000).empty());
        const std::string beat = sign_raw(unique(minimal(
            "session.start", "{\"transport\":\"tcp\"}", "lab"), 40));
        CHECK(pipe.ingest(batch_of(1988090721, 40, 2000000, {beat}), 2000000).accepted == 1);
        CHECK(pipe.poll_silence(2000000).empty());

        Pipeline quiet;
        CHECK(quiet.poll_silence(999999999).empty());
        const std::string unsigned_hb = unique(minimal(
            "sensor.heartbeat", "{\"interval_secs\":300}", "production", "sensor", "sensor",
            "0.0.0.0", 0, "0.0.0.0", 0), 50);
        IngestResult uq = quiet.ingest(batch_of(1988090721, 1, 1, {unsigned_hb}), 1);
        CHECK(uq.quarantined == 1);
        CHECK(quiet.poll_silence(999999999).empty());

        Pipeline retired;
        CHECK(retired.enrol_test_only_label("scs", "3f6c2a1e-8b4d-4e7a-9c15-2d8e6f0a7b93",
                                            "test-only-k1", kChimeraTestOnlyPubkey) == EnrolError::Ok);
        CHECK(retired.ingest(batch_of(1988090721, 1, 1000, {hb}), 1000).accepted == 1);
        retired.retire_sensor("scs", "3f6c2a1e-8b4d-4e7a-9c15-2d8e6f0a7b93");
        CHECK(retired.poll_silence(1000 + 900000).empty());

        CHECK(!must_parse(minimal("sensor.heartbeat", "{\"interval_secs\":299}", "lab", "sensor",
                                  "sensor", "0.0.0.0", 0, "0.0.0.0", 0)).ok);
        CHECK(!must_parse(minimal("sensor.heartbeat", "{\"interval_secs\":300,\"extra\":1}", "lab",
                                  "sensor", "sensor", "0.0.0.0", 0, "0.0.0.0", 0)).ok);
        CHECK(!must_parse(minimal("ssh.handshake",
                                  "{\"stage\":\"kexinit\",\"client_version\":\"SSH-2.0-x\","
                                  "\"hassh\":\"0123456789abcdef0123456789abcdef\","
                                  "\"hassh_algorithms\":\"curve25519;aes128-ctr;hmac-sha2;none\","
                                  "\"hassh_algorithms_truncated\":false}",
                                  "lab", "ssh", "openssh")).ok);
    }

    // session.end reason rate_limited (chimera#273) is accepted and mapped.
    // Unknown reason strings, including session.rejected's rate_limit, stay rejected.
    {
        const char* limited =
            "{\"reason\":\"rate_limited\",\"duration_ms\":1,\"bytes_in\":0,\"bytes_out\":0,"
            "\"auth_attempts\":0,\"raw_input\":{\"b64\":\"\",\"captured_bytes\":0,\"total_bytes\":0,"
            "\"sha256\":\"\"}}";
        ValidateResult vr = must_parse(minimal("session.end", limited, "lab", "ssh", "openssh"));
        CHECK(vr.ok);
        CHECK(vr.view.reason == "rate_limited");
        if (vr.ok) {
            MappedEvent m = map_event(vr.view, dev, 0);
            CHECK(m.mapped);
            CHECK(m.event.category == "deception.session.end");
            CHECK(m.event.severity == "low");
            CHECK(m.event.detail.find("\"reason\":\"rate_limited\"") != std::string::npos);
        }
        ValidateResult unknown = must_parse(minimal(
            "session.end",
            "{\"reason\":\"not_a_reason\",\"duration_ms\":1,\"bytes_in\":0,\"bytes_out\":0,"
            "\"auth_attempts\":0,\"raw_input\":{\"b64\":\"\",\"captured_bytes\":0,\"total_bytes\":0,"
            "\"sha256\":\"\"}}",
            "lab", "ssh", "openssh"));
        CHECK(!unknown.ok);
        CHECK(unknown.error == "reason");
        ValidateResult near = must_parse(minimal(
            "session.end",
            "{\"reason\":\"rate_limit\",\"duration_ms\":1,\"bytes_in\":0,\"bytes_out\":0,"
            "\"auth_attempts\":0,\"raw_input\":{\"b64\":\"\",\"captured_bytes\":0,\"total_bytes\":0,"
            "\"sha256\":\"\"}}",
            "lab", "ssh", "openssh"));
        CHECK(!near.ok);
        CHECK(near.error == "reason");
    }

    const TestSensor sensor;
    test_duplicates(sensor);
    test_memory_is_bounded(sensor);
    test_clock_corrected(sensor);
    test_fingerprint_table(sensor);
    test_mapped_addresses(sensor);
    test_long_http_method();
    test_session_end_ssh();
    test_url_credentials();

    TEST_MAIN_RETURN();
}
