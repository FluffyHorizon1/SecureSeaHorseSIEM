// Build real X509 certificates and confirm CN / DNS SAN / URI SAN are read
// with their true lengths (embedded NUL is not truncated) and then mapped
// by derive_device_identity.
#include "test_util.h"
#include "mtls_peer.h"

#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <vector>

static EVP_PKEY* make_key() {
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
    if (!ctx) return nullptr;
    EVP_PKEY* key = nullptr;
    if (EVP_PKEY_keygen_init(ctx) <= 0
        || EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 2048) <= 0
        || EVP_PKEY_keygen(ctx, &key) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        return nullptr;
    }
    EVP_PKEY_CTX_free(ctx);
    return key;
}

static bool add_cn_bytes(X509* cert, const unsigned char* bytes, int len) {
    X509_NAME* name = X509_get_subject_name(cert);
    X509_NAME_ENTRY* entry = X509_NAME_ENTRY_create_by_NID(
        nullptr, NID_commonName, V_ASN1_UTF8STRING, bytes, len);
    if (!entry) return false;
    int rc = X509_NAME_add_entry(name, entry, -1, 0);
    X509_NAME_ENTRY_free(entry);
    return rc == 1;
}

static bool add_sans(X509* cert, const std::vector<std::string>& dns,
                     const std::vector<std::string>& uri) {
    if (dns.empty() && uri.empty()) return true;
    GENERAL_NAMES* gens = sk_GENERAL_NAME_new_null();
    if (!gens) return false;
    for (const auto& d : dns) {
        GENERAL_NAME* gn = GENERAL_NAME_new();
        ASN1_IA5STRING* ia5 = ASN1_IA5STRING_new();
        if (!gn || !ia5
            || ASN1_STRING_set(ia5, d.data(), static_cast<int>(d.size())) != 1) {
            GENERAL_NAME_free(gn);
            ASN1_IA5STRING_free(ia5);
            sk_GENERAL_NAME_pop_free(gens, GENERAL_NAME_free);
            return false;
        }
        GENERAL_NAME_set0_value(gn, GEN_DNS, ia5);
        sk_GENERAL_NAME_push(gens, gn);
    }
    for (const auto& u : uri) {
        GENERAL_NAME* gn = GENERAL_NAME_new();
        ASN1_IA5STRING* ia5 = ASN1_IA5STRING_new();
        if (!gn || !ia5
            || ASN1_STRING_set(ia5, u.data(), static_cast<int>(u.size())) != 1) {
            GENERAL_NAME_free(gn);
            ASN1_IA5STRING_free(ia5);
            sk_GENERAL_NAME_pop_free(gens, GENERAL_NAME_free);
            return false;
        }
        GENERAL_NAME_set0_value(gn, GEN_URI, ia5);
        sk_GENERAL_NAME_push(gens, gn);
    }
    int rc = X509_add1_ext_i2d(cert, NID_subject_alt_name, gens, 0, 0);
    sk_GENERAL_NAME_pop_free(gens, GENERAL_NAME_free);
    return rc == 1;
}

static X509* make_cert(EVP_PKEY* key, const std::vector<std::string>& cns,
                       const std::vector<std::string>& dns,
                       const std::vector<std::string>& uri) {
    X509* cert = X509_new();
    if (!cert) return nullptr;
    if (X509_set_version(cert, 2) != 1) { X509_free(cert); return nullptr; }
    ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
    X509_gmtime_adj(X509_getm_notBefore(cert), 0);
    X509_gmtime_adj(X509_getm_notAfter(cert), 86400);
    if (X509_set_pubkey(cert, key) != 1) { X509_free(cert); return nullptr; }
    for (const auto& cn : cns) {
        if (!add_cn_bytes(cert, reinterpret_cast<const unsigned char*>(cn.data()),
                          static_cast<int>(cn.size()))) {
            X509_free(cert);
            return nullptr;
        }
    }
    if (!add_sans(cert, dns, uri)) { X509_free(cert); return nullptr; }
    X509_set_issuer_name(cert, X509_get_subject_name(cert));
    if (X509_sign(cert, key, EVP_sha256()) == 0) { X509_free(cert); return nullptr; }
    return cert;
}

int main() {
    std::printf("test_mtls_x509\n");
    EVP_PKEY* key = make_key();
    CHECK(key != nullptr);
    if (!key) { TEST_MAIN_RETURN(); }

    {
        X509* cert = make_cert(key, {"seahorse-client"}, {}, {});
        CHECK(cert != nullptr);
        if (cert) {
            CertNames names = cert_names_from_x509(cert);
            CHECK(names.common_names.size() == 1);
            CHECK(names.common_names[0] == "seahorse-client");
            CHECK(names.dns_sans.empty());
            auto id = derive_device_identity(names);
            CHECK(id.status == CertIdentityStatus::Absent);
            X509_free(cert);
        }
    }
    {
        X509* cert = make_cert(
            key, {"device-1"},
            {"device-7001.agent.seahorse", "not-a-device.example"},
            {"urn:seahorse:device:2"});
        CHECK(cert != nullptr);
        if (cert) {
            CertNames names = cert_names_from_x509(cert);
            CHECK(names.dns_sans.size() == 2);
            CHECK(names.uri_sans.size() == 1);
            CHECK(names.common_names.size() == 1);
            auto id = derive_device_identity(names);
            CHECK(id.status == CertIdentityStatus::Bound);
            CHECK(id.device_id == 7001);
            CHECK(id.source == "dns");
            X509_free(cert);
        }
    }
    {
        std::string cn("device-7001");
        cn.push_back('\0');
        cn += "evil";
        X509* cert = make_cert(key, {cn}, {}, {});
        CHECK(cert != nullptr);
        if (cert) {
            CertNames names = cert_names_from_x509(cert);
            CHECK(names.common_names.size() == 1);
            CHECK(names.common_names[0].size() == cn.size());
            CHECK(names.common_names[0].find('\0') != std::string::npos);
            auto id = derive_device_identity(names);
            CHECK(id.status == CertIdentityStatus::Invalid);
            CHECK(id.device_id == 0);
            X509_free(cert);
        }
    }
    {
        CHECK(cert_names_from_x509(nullptr).common_names.empty());
        CHECK(cert_names_from_ssl(nullptr).dns_sans.empty());
    }

    EVP_PKEY_free(key);
    TEST_MAIN_RETURN();
}
