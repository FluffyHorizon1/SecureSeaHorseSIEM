// Tests for passive TLS metadata: handshake parsing and fingerprints (client
// side) and ingest parsing plus detections (server side). Fixtures are real
// ClientHello bytes are built here; no network access is needed.
#include "tls_handshake.h"
#include "tls_metadata.h"

#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

static int failures = 0;
#define CHECK(cond) do { if (!(cond)) { std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); ++failures; } } while (0)

static void put16(std::vector<uint8_t>& v, uint16_t x) { v.push_back(x >> 8); v.push_back(x & 0xff); }

static std::vector<uint8_t> ext(uint16_t t, const std::vector<uint8_t>& d) {
    std::vector<uint8_t> e;
    put16(e, t); put16(e, static_cast<uint16_t>(d.size()));
    e.insert(e.end(), d.begin(), d.end());
    return e;
}

// A TLS 1.2 ClientHello with SNI, groups, point formats, ALPN and sigalgs.
static std::vector<uint8_t> client_hello(const std::string& sni, bool grease) {
    std::vector<uint8_t> body;
    put16(body, 0x0303);
    body.insert(body.end(), 32, 0x11);
    body.push_back(0);  // session id
    std::vector<uint16_t> cs;
    if (grease) cs.push_back(0x0a0a);
    for (uint16_t c : {uint16_t{0xc02f}, uint16_t{0xc030}, uint16_t{0x009c}}) cs.push_back(c);
    put16(body, static_cast<uint16_t>(cs.size() * 2));
    for (auto c : cs) put16(body, c);
    body.push_back(1); body.push_back(0);  // compression
    std::vector<uint8_t> exts;
    if (!sni.empty()) {
        std::vector<uint8_t> d;
        put16(d, static_cast<uint16_t>(sni.size() + 3));
        d.push_back(0);
        put16(d, static_cast<uint16_t>(sni.size()));
        for (char ch : sni) d.push_back(static_cast<uint8_t>(ch));
        auto e = ext(0, d); exts.insert(exts.end(), e.begin(), e.end());
    }
    { std::vector<uint8_t> d = {0, 4, 0x00, 0x1d, 0x00, 0x17}; auto e = ext(10, d); exts.insert(exts.end(), e.begin(), e.end()); }
    { std::vector<uint8_t> d = {1, 0}; auto e = ext(11, d); exts.insert(exts.end(), e.begin(), e.end()); }
    { std::vector<uint8_t> d = {0, 4, 0x04, 0x03, 0x08, 0x04}; auto e = ext(13, d); exts.insert(exts.end(), e.begin(), e.end()); }
    { std::vector<uint8_t> d = {0, 3, 2, 'h', '2'}; auto e = ext(16, d); exts.insert(exts.end(), e.begin(), e.end()); }
    put16(body, static_cast<uint16_t>(exts.size()));
    body.insert(body.end(), exts.begin(), exts.end());
    std::vector<uint8_t> msg = {1, 0, static_cast<uint8_t>(body.size() >> 8), static_cast<uint8_t>(body.size())};
    msg.insert(msg.end(), body.begin(), body.end());
    return msg;
}

static std::vector<uint8_t> server_hello() {
    std::vector<uint8_t> body;
    put16(body, 0x0303);
    body.insert(body.end(), 32, 0x22);
    body.push_back(0);
    put16(body, 0xc030);
    body.push_back(0);
    std::vector<uint8_t> exts;
    { auto e = ext(0xff01, {0}); exts.insert(exts.end(), e.begin(), e.end()); }
    { auto e = ext(11, {1, 0}); exts.insert(exts.end(), e.begin(), e.end()); }
    put16(body, static_cast<uint16_t>(exts.size()));
    body.insert(body.end(), exts.begin(), exts.end());
    std::vector<uint8_t> msg = {2, 0, static_cast<uint8_t>(body.size() >> 8), static_cast<uint8_t>(body.size())};
    msg.insert(msg.end(), body.begin(), body.end());
    return msg;
}

int main() {
    using namespace tlsmeta;
    auto ch = client_hello("example.com", false);
    auto h = parse_client_hello(ch.data(), ch.size());
    CHECK(h.ok);
    CHECK(h.sni == "example.com");
    CHECK(h.ciphers.size() == 3);
    // JA3 string: 771,49199-49200-156,0-10-11-13-16,29-23,0
    std::string expect = md5_hex("771,49199-49200-156,0-10-11-13-16,29-23,0");
    CHECK(ja3(h) == expect);
    std::string j4 = ja4(h);
    CHECK(j4.rfind("t12d", 0) == 0);
    CHECK(j4.size() == 36);
    CHECK(j4.substr(4, 6) == "0305h2");  // 3 ciphers, 5 extensions, ALPN h2

    auto chg = client_hello("example.com", true);
    auto hg = parse_client_hello(chg.data(), chg.size());
    CHECK(hg.ok);
    CHECK(ja3(hg) == expect);  // GREASE ignored

    auto nosni = client_hello("", false);
    auto hn = parse_client_hello(nosni.data(), nosni.size());
    CHECK(hn.ok && hn.sni.empty() && !hn.has_sni_ext);
    CHECK(ja4(hn).rfind("t12i", 0) == 0);

    // Truncated messages never read out of bounds and are not ok.
    for (size_t n = 0; n < ch.size(); ++n) {
        auto t = parse_client_hello(ch.data(), n);
        CHECK(!t.ok);
    }

    auto sh = server_hello();
    auto s = parse_server_hello(sh.data(), sh.size());
    CHECK(s.ok);
    CHECK(s.cipher == 0xc030);
    CHECK(ja3s(s) == md5_hex("771,49200,65281-11"));
    CHECK(ja4s(s).rfind("t1202", 0) == 0);

    // Records split across feeds.
    {
        std::vector<uint8_t> rec = {22, 3, 1, static_cast<uint8_t>(ch.size() >> 8), static_cast<uint8_t>(ch.size())};
        rec.insert(rec.end(), ch.begin(), ch.end());
        HandshakeStream hs;
        CHECK(hs.feed(rec.data(), 3));
        CHECK(hs.feed(rec.data() + 3, rec.size() - 3));
        std::vector<uint8_t> m;
        CHECK(hs.next_message(m));
        CHECK(m == ch);
        HandshakeStream bad;
        const uint8_t http[] = "GET / HTTP/1.1\r\n";
        CHECK(!bad.feed(http, sizeof http - 1));
    }

    // Server-side parsing.
    {
        std::string line = R"({"event_type":"tls_metadata","ts":"2026-12-26T08:30:32.319Z","ts_ms":1798273832319,"src_ip":"10.0.0.5","src_port":50000,"dst_ip":"93.184.216.34","dst_port":443,"sni":"example.com","ja3":"1c9a15ffefdbe3d51d703fde3c4086eb","ja4":"t12d270800_a2460661a67a_36cef8aed422","ja3s":"ec74a5c51106f0419184d0dd08fb05bc","ja4s":"t120400_c030_12a20535f9be","tls_version":"12","cert_seen":true,"cert_subject":"CN=selfsigned.test","cert_issuer":"CN=selfsigned.test","cert_not_before":"2026-12-26T08:29:38Z","cert_not_after":"2027-01-25T08:29:38Z","cert_self_signed":true,"cert_expired":false,"cert_sha256":"ab"})";
        auto e = tlsmeta_srv::parse_tls_line(line);
        CHECK(e.ok);
        CHECK(e.sni == "example.com");
        CHECK(e.cert_self_signed);
        CHECK(e.dst_ip == "93.184.216.34");
        CHECK(tlsmeta_srv::summarize(e).find("sni=example.com") != std::string::npos);
        CHECK(!tlsmeta_srv::parse_tls_line("{\"event_type\":\"other\"}").ok);
        CHECK(!tlsmeta_srv::parse_tls_line("not json").ok);
        CHECK(!tlsmeta_srv::parse_tls_line(std::string(5000, 'a')).ok);
        CHECK(!tlsmeta_srv::parse_tls_line(R"({"event_type":"tls_metadata","src_ip":"1.1.1.1; drop","dst_ip":"1.1.1.1"})").ok);

        CHECK(tlsmeta_srv::is_external_ip("93.184.216.34"));
        CHECK(!tlsmeta_srv::is_external_ip("10.0.0.1"));
        CHECK(!tlsmeta_srv::is_external_ip("192.168.1.1"));
        CHECK(!tlsmeta_srv::is_external_ip("172.16.5.5"));
        CHECK(!tlsmeta_srv::is_external_ip("127.0.0.1"));
        CHECK(!tlsmeta_srv::is_external_ip("100.64.0.1"));

        // Written to the working directory so the test also runs on Windows, where /tmp does not exist.
        const char* list = "han189_bad_fp.csv";
        {
            std::FILE* f = std::fopen(list, "w");
            CHECK(f != nullptr);
            if (!f) return 1;
            std::fputs("# comment\nja3_md5,Firstseen,Lastseen,Listingreason\n1c9a15ffefdbe3d51d703fde3c4086eb,2017,2019,Dridex\n", f);
            std::fclose(f);
        }
        tlsmeta_srv::DetectorConfig cfg;
        cfg.bad_list_file = list;
        cfg.rare_warmup = 2;
        tlsmeta_srv::Detector d(cfg);
        CHECK(d.bad_list_size() >= 1);
        int64_t now = 1798273832319;
        auto dets = d.evaluate(7105, e, now);
        bool bad = false, cert = false;
        for (auto& x : dets) { if (x.rule == "tls_known_bad_ja3") bad = true; if (x.rule == "tls_bad_cert_external") cert = true; }
        CHECK(bad);
        CHECK(cert);

        // no SNI to external IP
        auto e2 = e;
        e2.sni = "";
        e2.ja3 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        e2.cert_self_signed = false;
        bool nosni_hit = false;
        for (auto& x : d.evaluate(7105, e2, now + 1)) if (x.rule == "tls_no_sni_raw_ip") nosni_hit = true;
        CHECK(nosni_hit);

        // internal destination with self-signed cert is not flagged
        auto e3 = e;
        e3.dst_ip = "10.10.10.10";
        e3.ja3 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        bool cert_internal = false;
        for (auto& x : d.evaluate(7105, e3, now + 2)) if (x.rule == "tls_bad_cert_external") cert_internal = true;
        CHECK(!cert_internal);

        // beacon: 8 connections 60 s apart
        tlsmeta_srv::DetectorConfig bc;
        bc.rare_sni = false;
        tlsmeta_srv::Detector bd(bc);
        auto eb = e;
        eb.sni = "beacon.test";
        eb.ja3 = "cccccccccccccccccccccccccccccccc";
        eb.cert_self_signed = false;
        bool beacon = false;
        for (int i = 0; i < 8; ++i) {
            eb.ts_ms = now + i * 60000;
            for (auto& x : bd.evaluate(7105, eb, eb.ts_ms)) if (x.rule == "tls_periodic_beacon") beacon = true;
        }
        CHECK(beacon);

        // irregular intervals are not a beacon
        tlsmeta_srv::Detector bd2(bc);
        bool beacon2 = false;
        int64_t t = now;
        int gaps[] = {5, 70, 12, 300, 20, 90, 7, 400};
        for (int i = 0; i < 8; ++i) {
            t += gaps[i] * 1000;
            eb.ts_ms = t;
            for (auto& x : bd2.evaluate(7105, eb, t)) if (x.rule == "tls_periodic_beacon") beacon2 = true;
        }
        CHECK(!beacon2);

        // rare SNI after warm-up
        tlsmeta_srv::DetectorConfig rc;
        rc.rare_warmup = 3;
        rc.beacon = false;
        tlsmeta_srv::Detector rd(rc);
        auto er = e;
        er.cert_self_signed = false;
        er.ja3 = "dddddddddddddddddddddddddddddddd";
        for (int i = 0; i < 4; ++i) { er.sni = "common.test"; rd.evaluate(1, er, now + i); }
        er.sni = "rare-new.test";
        bool rare = false;
        for (auto& x : rd.evaluate(1, er, now + 10)) if (x.rule == "tls_rare_sni") rare = true;
        CHECK(rare);
        std::remove(list);
    }

    if (failures) { std::printf("%d checks failed\n", failures); return 1; }
    std::printf("tls metadata tests passed\n");
    return 0;
}
