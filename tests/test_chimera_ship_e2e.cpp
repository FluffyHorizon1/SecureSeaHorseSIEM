// CI end-to-end of a chimera sensor ship payload.
//
// The bytes are a CHIMERA-DECEPTION/1 batch, the body a sensor puts in
// message 0x0D. The shipped server.conf leaves chimera_ingest_enabled false,
// read with the same get_bool the server uses. The off and on paths both
// call apply_deception_batch, which is the gate process_deception_batch
// calls. The signing key is the published test-only vector. No customer data.
#include "test_util.h"
#include "chimera_ingest.h"
#include "correlation_engine.h"
#include "server_protocol.h"

#include <openssl/evp.h>

#include <cstdint>
#include <cstring>
#include <filesystem>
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

static bool enrol(Pipeline& pipe) {
    return pipe.enrol_test_only_label("scs", "3f6c2a1e-8b4d-4e7a-9c15-2d8e6f0a7b93",
                                      "test-only-k1", kChimeraTestOnlyPubkey) == EnrolError::Ok;
}

int main() {
    std::printf("test_chimera_ship_e2e\n");
    const std::string root = SEAHORSE_SOURCE_DIR;
    // Same parser the server uses. The default argument is true so a missing
    // key fails this check instead of looking like the shipped false.
    const AppConfig shipped = load_config(root + "/server/config/server.conf");
    CHECK(shipped.data.count("chimera_ingest_enabled") == 1);
    CHECK(!shipped.get_bool("chimera_ingest_enabled", true));

    const auto look_dir = std::filesystem::temp_directory_path() / "seahorse-chimera-ship-e2e";
    std::filesystem::remove_all(look_dir);
    std::filesystem::create_directories(look_dir);
    const auto look_path = look_dir / "lookalike.conf";
    {
        std::ofstream out(look_path);
        // A prefix match would treat the first line as chimera_ingest_enabled.
        out << "chimera_ingest_enabled_x = false\n";
        out << "chimera_ingest_enabled = false\n";
        out << "chimera_ingest_enabled = true\n";
    }
    const AppConfig look = load_config(look_path.string());
    CHECK(look.get_bool("chimera_ingest_enabled_x", true) == false);
    CHECK(look.get_bool("chimera_ingest_enabled", false) == true);
    std::filesystem::remove_all(look_dir);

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
    Pipeline off_pipe;
    CHECK(enrol(off_pipe));
    IngestResult ignored;
    CHECK(!apply_deception_batch(false, &off_pipe, &off_eng,
                                 ship.data(), static_cast<uint32_t>(ship.size()), 14, ignored));
    CHECK(!apply_deception_batch(true, nullptr, &off_eng,
                                 ship.data(), static_cast<uint32_t>(ship.size()), 14, ignored));
    CHECK(!apply_deception_batch(true, &off_pipe, &off_eng, ship.data(), 0, 14, ignored));
    CHECK(off_eng.total_events() == 0);

    CorrelationEngine on_eng;
    Pipeline on_pipe;
    CHECK(enrol(on_pipe));
    IngestResult on;
    CHECK(apply_deception_batch(true, &on_pipe, &on_eng,
                                ship.data(), static_cast<uint32_t>(ship.size()), 14, on));
    CHECK(on_eng.total_events() == 1);
    CHECK(on.accepted == 1);
    CHECK(on.for_correlation.size() == 1);
    CHECK(on.for_correlation[0].source == "chimera");
    CHECK(on.for_correlation[0].category == "deception.session.start");
    CHECK(on.for_correlation[0].device_id == 1988090721);
    CHECK(on.for_correlation[0].severity == "low");

    TEST_MAIN_RETURN();
}
