// Device id is derived from certificate names, then compared to the payload.
// These tests pin the mapping and the enforce/warn/off decision. They do not
// need OpenSSL; test_mtls_x509 checks that a real certificate yields the same
// names.
#include "test_util.h"
#include "mtls_identity.h"
#include "fleet_manager.h"
#include "server_protocol.h"

#include <fstream>
#include <string>

static CertNames names_cn(const std::string& cn) {
    CertNames n;
    n.common_names.push_back(cn);
    return n;
}

static void expect_bound(const CertIdentity& id, int32_t device, const char* source) {
    CHECK(id.status == CertIdentityStatus::Bound);
    CHECK(id.device_id == device);
    CHECK(id.source == source);
}

int main() {
    std::printf("test_mtls_identity\n");

    // --- DNS SAN is the preferred identity ---
    {
        CertNames n;
        n.dns_sans.push_back("device-7001.agent.seahorse");
        n.common_names.push_back("device-1");
        n.uri_sans.push_back("urn:seahorse:device:2");
        expect_bound(derive_device_identity(n), 7001, "dns");
    }
    {
        CertNames n;
        n.dns_sans.push_back("DEVICE-7001.AGENT.SEAHORSE.");
        expect_bound(derive_device_identity(n), 7001, "dns");
    }
    {
        CertNames n;
        n.dns_sans.push_back("www.example.com");
        n.dns_sans.push_back("device-42.agent.seahorse");
        expect_bound(derive_device_identity(n), 42, "dns");
    }
    // A DNS identity suppresses CN even when the DNS form is invalid.
    {
        CertNames n;
        n.dns_sans.push_back("device-007.agent.seahorse");
        n.common_names.push_back("device-42");
        auto id = derive_device_identity(n);
        CHECK(id.status == CertIdentityStatus::Invalid);
        CHECK(id.source == "dns");
        CHECK(id.device_id == 0);
    }
    {
        CertNames n;
        n.dns_sans.push_back("device-1.agent.seahorse");
        n.dns_sans.push_back("device-2.agent.seahorse");
        auto id = derive_device_identity(n);
        CHECK(id.status == CertIdentityStatus::Ambiguous);
        CHECK(id.device_id == 0);
    }
    {
        CertNames n;
        n.dns_sans.push_back("device-9.agent.seahorse");
        n.dns_sans.push_back("DEVICE-9.agent.seahorse");
        expect_bound(derive_device_identity(n), 9, "dns");
    }
    // Not our suffix: ignored, so CN can still bind.
    {
        CertNames n;
        n.dns_sans.push_back("device-7001.agent.seahorse.evil.com");
        n.common_names.push_back("device-5");
        expect_bound(derive_device_identity(n), 5, "cn");
    }
    // Overflow and empty id are invalid, not silently dropped.
    {
        CertNames n;
        n.dns_sans.push_back("device-2147483648.agent.seahorse");
        CHECK(derive_device_identity(n).status == CertIdentityStatus::Invalid);
    }
    {
        CertNames n;
        n.dns_sans.push_back("device-2147483647.agent.seahorse");
        expect_bound(derive_device_identity(n), 2147483647, "dns");
    }
    {
        CertNames n;
        n.dns_sans.push_back("device-.agent.seahorse");
        CHECK(derive_device_identity(n).status == CertIdentityStatus::Invalid);
    }

    // --- URI SAN is used only when no DNS identity is present ---
    {
        CertNames n;
        n.uri_sans.push_back("URN:SeaHorse:Device:88");
        n.common_names.push_back("device-1");
        expect_bound(derive_device_identity(n), 88, "uri");
    }
    {
        CertNames n;
        n.uri_sans.push_back("urn:seahorse:device:88/extra");
        CHECK(derive_device_identity(n).status == CertIdentityStatus::Invalid);
    }
    {
        CertNames n;
        n.uri_sans.push_back("urn:seahorse:device:3");
        n.uri_sans.push_back("urn:seahorse:device:4");
        CHECK(derive_device_identity(n).status == CertIdentityStatus::Ambiguous);
    }

    // --- CN fallback, including the legacy installer name ---
    {
        expect_bound(derive_device_identity(names_cn("device-7001")), 7001, "cn");
        expect_bound(derive_device_identity(names_cn("Device-7001")), 7001, "cn");
        expect_bound(derive_device_identity(names_cn("7001")), 7001, "cn");
        expect_bound(derive_device_identity(names_cn("device-7001.agent.seahorse")), 7001, "cn");
    }
    {
        auto id = derive_device_identity(names_cn("seahorse-client"));
        CHECK(id.status == CertIdentityStatus::Absent);
        CHECK(id.device_id == 0);
    }
    {
        auto id = derive_device_identity(names_cn("device-007"));
        CHECK(id.status == CertIdentityStatus::Invalid);
    }
    {
        auto id = derive_device_identity(names_cn("0"));
        CHECK(id.status == CertIdentityStatus::Invalid);
    }
    // Embedded NUL must not bind to the prefix before the NUL.
    {
        std::string cn("device-7001");
        cn.push_back('\0');
        cn += "evil";
        auto id = derive_device_identity(names_cn(cn));
        CHECK(id.status == CertIdentityStatus::Invalid);
        CHECK(id.device_id == 0);
    }
    {
        CertNames n;
        n.common_names.push_back("device-1");
        n.common_names.push_back("device-2");
        CHECK(derive_device_identity(n).status == CertIdentityStatus::Ambiguous);
    }
    {
        CertNames empty;
        CHECK(derive_device_identity(empty).status == CertIdentityStatus::Absent);
    }

    // --- Enforcement ---
    CertIdentity bound;
    bound.status = CertIdentityStatus::Bound;
    bound.device_id = 7001;
    bound.source = "cn";
    CertIdentity absent;
    absent.status = CertIdentityStatus::Absent;

    {
        auto d = evaluate_device_claim(MtlsBindMode::Enforce, bound, 7001);
        CHECK(d.action == ClaimAction::Accept);
        CHECK(d.reason == "match");
    }
    {
        auto d = evaluate_device_claim(MtlsBindMode::Enforce, bound, 7002);
        CHECK(d.action == ClaimAction::Reject);
        CHECK(d.reason == "mismatch");
    }
    {
        auto d = evaluate_device_claim(MtlsBindMode::Enforce, absent, 7001);
        CHECK(d.action == ClaimAction::Reject);
        CHECK(d.reason == "unbound");
    }
    {
        auto d = evaluate_device_claim(MtlsBindMode::Warn, bound, 7002);
        CHECK(d.action == ClaimAction::Flag);
        CHECK(d.reason == "mismatch");
    }
    {
        auto d = evaluate_device_claim(MtlsBindMode::Warn, absent, 7001);
        CHECK(d.action == ClaimAction::Flag);
        CHECK(d.reason == "unbound");
    }
    {
        auto d = evaluate_device_claim(MtlsBindMode::Off, bound, 7002);
        CHECK(d.action == ClaimAction::Accept);
        CHECK(d.reason == "disabled");
    }
    {
        CertIdentity bad;
        bad.status = CertIdentityStatus::Ambiguous;
        auto d = evaluate_device_claim(MtlsBindMode::Enforce, bad, 1);
        CHECK(d.action == ClaimAction::Reject);
        CHECK(d.reason == "ambiguous");
    }
    // device_id 0 is never a match, even if someone could mint that cert.
    {
        auto d = evaluate_device_claim(MtlsBindMode::Enforce, bound, 0);
        CHECK(d.action == ClaimAction::Reject);
        CHECK(d.reason == "mismatch");
    }
    // The named default is enforce, and a mismatched device is rejected under it.
    // warn remains an explicit opt-out: the same mismatch is flagged, not dropped.
    {
        bool ok = false;
        const MtlsBindMode mode = parse_mtls_bind_mode(kMtlsDeviceBindDefault, &ok);
        CHECK(ok);
        CHECK(mode == MtlsBindMode::Enforce);
        CHECK(std::string(kMtlsDeviceBindDefault) == "enforce");
        auto rejected = evaluate_device_claim(mode, bound, 7002);
        CHECK(rejected.action == ClaimAction::Reject);
        CHECK(rejected.reason == "mismatch");
        auto opted_out = evaluate_device_claim(MtlsBindMode::Warn, bound, 7002);
        CHECK(opted_out.action == ClaimAction::Flag);
        CHECK(opted_out.reason == "mismatch");
    }

    // --- Config parser. Unknown fails closed. ---
    {
        bool ok = false;
        CHECK(parse_mtls_bind_mode("enforce", &ok) == MtlsBindMode::Enforce);
        CHECK(ok);
        CHECK(parse_mtls_bind_mode(" WARN ", &ok) == MtlsBindMode::Warn);
        CHECK(ok);
        CHECK(parse_mtls_bind_mode("off", &ok) == MtlsBindMode::Off);
        CHECK(ok);
        ok = true;
        CHECK(parse_mtls_bind_mode("true", &ok) == MtlsBindMode::Enforce);
        CHECK(!ok);   // only the spelling "enforce" is recognised
        ok = true;
        CHECK(parse_mtls_bind_mode("false", &ok) == MtlsBindMode::Enforce);
        CHECK(!ok);   // "false" must not mean off
        ok = true;
        CHECK(parse_mtls_bind_mode("0", &ok) == MtlsBindMode::Enforce);
        CHECK(!ok);
        ok = true;
        CHECK(parse_mtls_bind_mode("sometimes", &ok) == MtlsBindMode::Enforce);
        CHECK(!ok);
        ok = true;
        CHECK(parse_mtls_bind_mode("", &ok) == MtlsBindMode::Enforce);
        CHECK(!ok);
        CHECK(std::string(mtls_bind_mode_str(MtlsBindMode::Warn)) == "warn");
        const std::string warn_line = mtls_relaxed_bind_warning(MtlsBindMode::Warn);
        CHECK(warn_line.find("mTLS device binding NOT enforced (mtls_device_bind=warn)") != std::string::npos);
        CHECK(warn_line.find("payload device_id is trusted") != std::string::npos);
        CHECK(mtls_relaxed_bind_warning(MtlsBindMode::Off).find("mtls_device_bind=off") != std::string::npos);
        CHECK(mtls_relaxed_bind_warning(MtlsBindMode::Enforce).empty());
        CHECK(mtls_peer_gap_is_loud(MtlsBindMode::Warn, CertIdentityStatus::Absent));
        CHECK(mtls_peer_gap_is_loud(MtlsBindMode::Off, CertIdentityStatus::Invalid));
        CHECK(mtls_peer_gap_is_loud(MtlsBindMode::Warn, CertIdentityStatus::Ambiguous));
        CHECK(!mtls_peer_gap_is_loud(MtlsBindMode::Enforce, CertIdentityStatus::Absent));
        CHECK(!mtls_peer_gap_is_loud(MtlsBindMode::Warn, CertIdentityStatus::Bound));
    }

    // warn + unbound logs every claim at WARN. No once-only suppression.
    // The line names the certificate CN, the socket peer, and the device id
    // enforce would have rejected.
    {
        const std::string cn = "seahorse-client";
        const std::string peer = "203.0.113.9";
        const int32_t claimed = 7001;
        const std::string line = format_unbound_warn_line(cn, peer, claimed);
        const std::string again = format_unbound_warn_line(cn, peer, claimed);
        CHECK(line == again);
        CHECK(line.find("cn=seahorse-client") != std::string::npos);
        CHECK(line.find("peer_ip=203.0.113.9") != std::string::npos);
        CHECK(line.find("would_reject_device_id=7001") != std::string::npos);

        const std::string path = "unbound_warn_test.log";
        std::remove(path.c_str());
        {
            AsyncLogger logger(path, 1024 * 1024, 2, false);
            logger.log(AsyncLogger::WARN, line);
            logger.log(AsyncLogger::WARN, again);
        }
        std::ifstream in(path);
        CHECK(in.good());
        std::string content((std::istreambuf_iterator<char>(in)),
                            std::istreambuf_iterator<char>());
        CHECK(content.find("[WARN]") != std::string::npos);
        int hits = 0;
        for (size_t pos = 0; (pos = content.find(line, pos)) != std::string::npos; pos += line.size())
            ++hits;
        CHECK(hits == 2);
        std::remove(path.c_str());
    }

    // Fleet keeps the agent-reported address and the socket address apart.
    {
        FleetManager fm;
        fm.update_telemetry(7, "host-a", "10.1.1.1", "Linux", 1000, "203.0.113.9");
        fm.update_telemetry(7, "host-a", "10.1.1.1", "Linux", 2000, "");
        const std::string j = fm.device_to_json(7);
        CHECK(j.find("\"machine_ip\":\"10.1.1.1\"") != std::string::npos);
        CHECK(j.find("\"peer_ip\":\"203.0.113.9\"") != std::string::npos);
        DeviceInfo info = fm.get_device(7);
        CHECK(info.machine_ip == "10.1.1.1");
        CHECK(info.peer_ip == "203.0.113.9");
    }

    TEST_MAIN_RETURN();
}
