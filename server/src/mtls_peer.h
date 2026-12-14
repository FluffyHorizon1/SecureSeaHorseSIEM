#ifndef MTLS_PEER_H
#define MTLS_PEER_H

// =============================================================================
// Read the verified mTLS peer certificate into CertNames.
// Call only after a successful SSL_accept with SSL_VERIFY_PEER. The names are
// taken from the certificate OpenSSL already authenticated; this does not
// re-check the signature, but it does refuse to read a cert when
// SSL_get_verify_result is not X509_V_OK.
// =============================================================================

#include "mtls_identity.h"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#endif

#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <string>

#include "wire_auth_log.h"

inline std::string asn1_ia5_to_string(const ASN1_STRING* s) {
    if (!s) return {};
    const unsigned char* data = ASN1_STRING_get0_data(s);
    int len = ASN1_STRING_length(s);
    if (!data || len < 0) return {};
    return std::string(reinterpret_cast<const char*>(data), static_cast<size_t>(len));
}

inline void append_subject_cns(X509* cert, CertNames& names) {
    X509_NAME* subj = X509_get_subject_name(cert);
    if (!subj) return;
    int loc = -1;
    while ((loc = X509_NAME_get_index_by_NID(subj, NID_commonName, loc)) >= 0) {
        X509_NAME_ENTRY* entry = X509_NAME_get_entry(subj, loc);
        if (!entry) continue;
        ASN1_STRING* data = X509_NAME_ENTRY_get_data(entry);
        names.common_names.push_back(asn1_ia5_to_string(data));
    }
}

inline void append_san_names(X509* cert, CertNames& names) {
    GENERAL_NAMES* sans = static_cast<GENERAL_NAMES*>(
        X509_get_ext_d2i(cert, NID_subject_alt_name, nullptr, nullptr));
    if (!sans) return;
    const int n = sk_GENERAL_NAME_num(sans);
    for (int i = 0; i < n; i++) {
        const GENERAL_NAME* gn = sk_GENERAL_NAME_value(sans, i);
        if (!gn) continue;
        int type = 0;
        const void* val = GENERAL_NAME_get0_value(gn, &type);
        if (type == GEN_DNS) {
            names.dns_sans.push_back(asn1_ia5_to_string(static_cast<const ASN1_STRING*>(val)));
        } else if (type == GEN_URI) {
            names.uri_sans.push_back(asn1_ia5_to_string(static_cast<const ASN1_STRING*>(val)));
        }
    }
    GENERAL_NAMES_free(sans);
}

// Names from an already-parsed certificate. Does not free `cert`.
inline CertNames cert_names_from_x509(X509* cert) {
    CertNames names;
    if (!cert) return names;
    append_subject_cns(cert, names);
    append_san_names(cert, names);
    return names;
}

inline X509* seahorse_get_peer_cert(const SSL* ssl) {
    if (!ssl) return nullptr;
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    return SSL_get1_peer_certificate(ssl);
#else
    return SSL_get_peer_certificate(const_cast<SSL*>(ssl));
#endif
}

// SHA-256 of the peer certificate, colon-separated uppercase hex, the same
// spelling verify_cert_pin compares. Empty when no certificate is present
// or the digest fails. Call only after a completed handshake.
inline std::string peer_cert_sha256_fingerprint(const SSL* ssl) {
    if (!ssl) return {};
    X509* cert = seahorse_get_peer_cert(ssl);
    if (!cert) return {};
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int md_len = 0;
    const int rc = X509_digest(cert, EVP_sha256(), md, &md_len);
    X509_free(cert);
    if (rc != 1) return {};
    return format_sha256_fingerprint(md, md_len);
}

// Peer certificate from a completed handshake. Empty names if verification
// did not succeed or no certificate was presented. Caller does not free.
inline CertNames cert_names_from_ssl(const SSL* ssl) {
    CertNames names;
    if (!ssl) return names;
    if (SSL_get_verify_result(ssl) != X509_V_OK) return names;
    X509* cert = seahorse_get_peer_cert(ssl);
    if (!cert) return names;
    names = cert_names_from_x509(cert);
    X509_free(cert);
    return names;
}

#endif
