// CI end-to-end of a chimera sensor ship payload.
//
// The bytes are a CHIMERA-DECEPTION/1 batch, the body a sensor puts in
// message 0x0D. The shipped server.conf leaves chimera_ingest_enabled false,
// and this test checks that. With the flag on, the batch takes the same two
// steps server.cpp uses: Pipeline::ingest, then CorrelationEngine::ingest.
// The signing key is the published test-only vector. No customer data.
#include "test_util.h"
#include "chimera_ingest.h"
#include "correlation_engine.h"

#include <openssl/evp.h>

#include <cstdint>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#ifndef SEAHORSE_SOURCE_DIR
#define SEAHORSE_SOURCE_DIR "."
#endif

using namespace seahorse::chimera;

static const JVal* at(const JVal& o, const char* k) { return j_get(o, k); }

static std::string batch_of(int32_t device, int64_t seq, uint64_t ts, const std::string& rec) {
    std::ostringstream o;
    o << "CHIMERA-DECEPTION/1\n"
      << "device_id=" << device << "\n"
      << "batch_seq=" << seq << "\n"
      << "timestamp_ms=" << ts << "\n"
      << "record_count=1\n\n"
      << rec << "\n";
    return o.str();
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

static std::string with_sig(JVal body, const uint8_t sig[64]) {
    JVal s;
    s.type = JType::Object;
    JVal alg; alg.type = JType::String; alg.str = "ed25519";
    JVal kid; kid.type = JType::String; kid.str = "test-only-k1";
    JVal val; val.type = JType::String; val.str = b64url_encode(sig, 64);
    s.obj.push_back({"alg", std::move(alg)});
    s.obj.push_back({"key_id", std::move(kid)});
    s.obj.push_back({"value", std::move(val)});
    body.obj.push_back({"sig", std::move(s)});
    return jcs(body);
}

static bool conf_flag_false(const std::string& path, const std::string& key) {
    std::ifstream in(path);
    if (!in) return false;
    std::string line;
    while (std::getline(in, line)) {
        const auto hash = line.find('#');
        if (hash != std::string::npos) line = line.substr(0, hash);
        while (!line.empty() && (line.front() == ' ' || line.front() == '\t')) line.erase(line.begin());
        if (line.rfind(key, 0) != 0) continue;
        const auto eq = line.find('=');
        if (eq == std::string::npos) return false;
        std::string val = line.substr(eq + 1);
        while (!val.empty() && (val.front() == ' ' || val.front() == '\t')) val.erase(val.begin());
        while (!val.empty() && (val.back() == ' ' || val.back() == '\t' || val.back() == '\r')) val.pop_back();
        return val == "false";
    }
    return false;
}

// Mirrors process_deception_batch: the flag gates the pipeline, and only
// for_correlation is handed to the correlator.
static size_t ingest_ship(bool enabled, const std::string& payload, CorrelationEngine& eng) {
    if (!enabled) return eng.total_events();
    Pipeline pipe;
    if (pipe.enrol_test_only_label("scs", "3f6c2a1e-8b4d-4e7a-9c15-2d8e6f0a7b93",
                                   "test-only-k1", kChimeraTestOnlyPubkey) != EnrolError::Ok) {
        return static_cast<size_t>(-1);
    }
    IngestResult result = pipe.ingest(payload, 14);
    if (result.accepted != 1 || result.for_correlation.size() != 1) return static_cast<size_t>(-1);
    for (const auto& ev : result.for_correlation) eng.ingest(ev);
    return eng.total_events();
}

int main() {
    std::printf("test_chimera_ship_e2e\n");
    const std::string root = SEAHORSE_SOURCE_DIR;
    CHECK(conf_flag_false(root + "/server/config/server.conf", "chimera_ingest_enabled"));

    std::ifstream in(root + "/tests/fixtures/chimera.event.v1.sig.json");
    CHECK(in.good());
    std::string raw((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    JsonParse fix = parse_json(raw);
    CHECK(fix.ok);
    const JVal* tk = fix.ok ? at(fix.value, "test_key") : nullptr;
    const JVal* seed_hex = tk ? at(*tk, "seed_hex") : nullptr;
    std::vector<uint8_t> seed_bytes;
    CHECK(seed_hex && from_hex(seed_hex->str, seed_bytes) && seed_bytes.size() == 32);

    std::string event =
        "{\"schema\":\"chimera.event/1\","
        "\"event_id\":\"01a22379-f97e-70d0-aba1-66dd2431755e\","
        "\"ts\":\"2026-11-28T18:45:26.014Z\","
        "\"tenant\":\"scs\","
        "\"sensor\":{\"sensor_id\":\"3f6c2a1e-8b4d-4e7a-9c15-2d8e6f0a7b93\","
        "\"deployment_id\":\"scs-lab\",\"environment\":\"production\","
        "\"decoy\":\"ssh\",\"profile\":\"generic-router\","
        "\"software\":\"chimera-sensor 0.1.0\"},"
        "\"session_id\":\"01a22379-f95c-710a-8918-45bbf10579c0\","
        "\"seq\":1,"
        "\"src\":{\"ip\":\"203.0.113.7\",\"port\":51234},"
        "\"dst\":{\"ip\":\"198.51.100.2\",\"port\":22},"
        "\"kind\":\"session.start\",\"data\":{\"transport\":\"tcp\"}}";
    JsonParse body = parse_json(event);
    CHECK(body.ok);
    uint8_t seed[32];
    uint8_t sig[64];
    std::memcpy(seed, seed_bytes.data(), 32);
    CHECK(sign_msg(seed, signing_input(body.value), sig));
    const std::string line = with_sig(body.value, sig);
    const std::string ship = batch_of(1988090721, 1, 14, line);

    CorrelationEngine off_eng;
    CHECK(ingest_ship(false, ship, off_eng) == 0);
    CHECK(off_eng.total_events() == 0);

    CorrelationEngine on_eng;
    const size_t n = ingest_ship(true, ship, on_eng);
    CHECK(n == 1);
    CHECK(on_eng.total_events() == 1);

    Pipeline check;
    CHECK(check.enrol_test_only_label("scs", "3f6c2a1e-8b4d-4e7a-9c15-2d8e6f0a7b93",
                                      "test-only-k1", kChimeraTestOnlyPubkey) == EnrolError::Ok);
    IngestResult again = check.ingest(ship, 14);
    CHECK(again.accepted == 1);
    CHECK(again.for_correlation.size() == 1);
    CHECK(again.for_correlation[0].source == "chimera");
    CHECK(again.for_correlation[0].category == "deception.session.start");
    CHECK(again.for_correlation[0].device_id == 1988090721);
    CHECK(again.for_correlation[0].severity == "low");

    TEST_MAIN_RETURN();
}
