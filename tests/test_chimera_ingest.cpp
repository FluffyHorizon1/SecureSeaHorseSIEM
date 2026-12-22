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
        IngestResult rep = pipe.ingest(batch_of(1988090721, 12, 1000000, {sign_raw(second)}), 1000000);
        CHECK(rep.records_out[0].reason == "session_kind_repeat");
        CHECK(rep.for_correlation.empty());

        pipe.prefill_hassh_slots("scs", 4096);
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

    TEST_MAIN_RETURN();
}
