// Phase 29: tests for config parsing / clamping (server_protocol.h AppConfig).
#include "test_util.h"
#include "server_protocol.h"
#include "mtls_identity.h"

#include <cstdio>
#include <fstream>
#include <string>

#ifndef SEAHORSE_SOURCE_DIR
#define SEAHORSE_SOURCE_DIR "."
#endif

int main() {
    std::printf("test_config\n");

    AppConfig c;
    c.set("port", "65432");
    c.set("flag_true", "true");
    c.set("flag_yes", "YES");
    c.set("flag_zero", "0");
    c.set("threads", "9999");
    c.set("bad_int", "not-an-int");

    CHECK(c.get("missing", "def") == "def");
    CHECK(c.get_int("port", 0) == 65432);
    CHECK(c.get_int("bad_int", 7) == 7);            // non-numeric -> default, no throw
    CHECK(c.get_bool("flag_true", false) == true);
    CHECK(c.get_bool("flag_yes", false) == true);
    CHECK(c.get_bool("flag_zero", true) == false);
    CHECK(c.get_bool("missing", true) == true);

    // Clamp guards resource-allocation keys
    CHECK(c.get_int_clamped("threads", 2, 1, 32) == 32);   // above max -> max
    CHECK(c.get_int_clamped("missing", 4, 1, 32) == 4);    // default within range
    CHECK(c.get_int_clamped("bad_int", 50, 1, 32) == 32);  // default itself clamped

    // The parser keeps the text before the first '#' and drops the rest.
    {
        const char* path = "test_config_hash.conf";
        std::remove(path);
        {
            std::ofstream out(path);
            CHECK(out.good());
            out << "mtls_device_bind = enforce # opt-out during reissue is warn\n";
            out << "token = ab#cd\n";
            out << "# full line comment\n";
            out << "log_file = /opt/seahorse/server/logs/server.log\n";
        }
        AppConfig loaded = load_config(path);
        CHECK(loaded.get("mtls_device_bind", "") == "enforce");
        CHECK(loaded.get("token", "") == "ab");
        CHECK(!loaded.data.count("#"));
        CHECK(loaded.get("log_file", "") == "/opt/seahorse/server/logs/server.log");
        std::remove(path);
    }

    // A file that omits the key uses the same default the server uses.
    // A payload that claims a different device id is rejected under that default.
    {
        const char* path = "test_config_nobind.conf";
        std::remove(path);
        {
            std::ofstream out(path);
            CHECK(out.good());
            out << "port = 65432\n";
        }
        AppConfig loaded = load_config(path);
        CHECK(!loaded.data.count("mtls_device_bind"));
        bool recognized = false;
        const MtlsBindMode mode = parse_mtls_bind_mode(
            loaded.get("mtls_device_bind", kMtlsDeviceBindDefault), &recognized);
        CHECK(recognized);
        CHECK(mode == MtlsBindMode::Enforce);
        CHECK(std::string(kMtlsDeviceBindDefault) == "enforce");
        CertIdentity bound;
        bound.status = CertIdentityStatus::Bound;
        bound.device_id = 7001;
        bound.source = "cn";
        const ClaimDecision mismatch = evaluate_device_claim(mode, bound, 7002);
        CHECK(mismatch.action == ClaimAction::Reject);
        CHECK(mismatch.reason == "mismatch");
        const ClaimDecision match = evaluate_device_claim(mode, bound, 7001);
        CHECK(match.action == ClaimAction::Accept);
        std::remove(path);
    }

    // The file the installer copies is enforce, and inline '#' comments
    // on other keys do not become part of the value.
    {
        const std::string path = std::string(SEAHORSE_SOURCE_DIR) + "/server/config/server.conf";
        AppConfig shipped = load_config(path);
        CHECK(shipped.get("mtls_device_bind", "") == "enforce");
        bool recognized = false;
        const MtlsBindMode mode = parse_mtls_bind_mode(
            shipped.get("mtls_device_bind", kMtlsDeviceBindDefault), &recognized);
        CHECK(recognized);
        CHECK(mode == MtlsBindMode::Enforce);
        CHECK(shipped.get("cls_z_high", "") == "3.0");
        CHECK(shipped.get("rbac_token_ttl_s", "") == "28800");
        CHECK(shipped.get("rbac_jwt_secret", "unset") == "");
        CertIdentity bound;
        bound.status = CertIdentityStatus::Bound;
        bound.device_id = 7001;
        const ClaimDecision mismatch = evaluate_device_claim(mode, bound, 42);
        CHECK(mismatch.action == ClaimAction::Reject);
        CHECK(mismatch.reason == "mismatch");
    }

    TEST_MAIN_RETURN();
}
