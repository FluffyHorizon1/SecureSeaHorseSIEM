// Phase 37: signed blocklist (server) and dry-run enforcer (agent). Keys are
// generated here; the clock is passed in.
#include <cstdio>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>
#include "test_util.h"
#include "blocklist_wire.h"
#include "blocklist_enforcer.h"
#include "crypto_utils.h"

using namespace seahorse;

static PkeyPtr new_key(int type = EVP_PKEY_ED25519) {
    EVP_PKEY* k = nullptr;
    EVP_PKEY_CTX* c = EVP_PKEY_CTX_new_id(type, nullptr);
    if (c && EVP_PKEY_keygen_init(c) == 1) EVP_PKEY_keygen(c, &k);
    EVP_PKEY_CTX_free(c);
    return PkeyPtr(k);
}

static void write_pem(const char* path, EVP_PKEY* k, bool priv) {
    BIO* b = BIO_new_file(path, "wb");
    if (priv) PEM_write_bio_PrivateKey(b, k, nullptr, nullptr, 0, nullptr, nullptr);
    else      PEM_write_bio_PUBKEY(b, k);
    BIO_free(b);
}

static PkeyPtr public_half(EVP_PKEY* k) {
    write_pem("t_bl_pub.pem", k, false);
    PkeyPtr p = load_ed25519_pem("t_bl_pub.pem", false);
    std::remove("t_bl_pub.pem");
    return p;
}

static std::string slurp(const std::string& p) {
    std::ifstream f(p, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(f), {});
}

static const std::string N(32, 'a');

static void test_wire() {
    PkeyPtr key = new_key(), pub = public_half(key.get()), other = new_key();
    CHECK(key && pub && other);
    auto open = [&](const std::string& p, int dev = 7001, const std::string& nonce = N) {
        std::vector<BlocklistItem> out;
        return open_blocklist(pub.get(), p, dev, nonce, out);
    };
    auto sign = [&](const std::string& t) { return sign_blocklist(key.get(), t); };

    const std::string good = sign(blocklist_text(7001, N, {{"203.0.113.9", 60}, {"2001:db8::1", 5}}));
    std::vector<BlocklistItem> out;
    CHECK(open_blocklist(pub.get(), good, 7001, N, out).empty());
    CHECK(out.size() == 2 && out[0].ip == "203.0.113.9" && out[0].seconds == 60);
    CHECK(open(sign(blocklist_text(7001, N, {}))).empty());

    // Every flipped bit is caught.
    for (size_t i = 0; i < good.size(); ++i) {
        std::string bad = good;
        bad[i] = static_cast<char>(bad[i] ^ 1);
        CHECK(open(bad) == "bad signature");
    }
    CHECK(open(sign_blocklist(other.get(), blocklist_text(7001, N, {}))) == "bad signature");
    CHECK(open(good.substr(0, good.size() - 1)) == "bad signature");
    CHECK(open("") == "bad size");
    CHECK(open(std::string(kBlocklistMaxPayload + 1, 'x')) == "bad size");
    CHECK(open(good, 7002) == "for another device");
    CHECK(open(good, 7001, std::string(32, 'b')) == "not an answer to our request");
    CHECK(open(sign(blocklist_text(7001, "", {})), 7001, "") == "not an answer to our request");

    // Correctly signed, but not a list we accept.
    const std::string head = "SSH-BLOCKLIST/1\ndevice 7001\nnonce " + N + "\n";
    CHECK(open(sign("SSH-BLOCKLIST/2\ndevice 7001\nnonce " + N + "\nend 0\n")) == "unknown format");
    CHECK(open(sign(head)) == "unknown format");
    CHECK(open(sign(head + "end 0")) == "truncated");
    CHECK(open(sign(head + "203.0.113.9 60\nend 2\n")) == "bad entry count");
    CHECK(open(sign(head + "203.0.113.9\nend 1\n")) == "bad entry");
    CHECK(open(sign(head + "203.0.113.1/24 60\nend 1\n")) == "bad address");
    CHECK(open(sign(head + "2001:DB8::1 60\nend 1\n")) == "bad address");
    for (const char* n : {"0", "-1", "060", "604801", "99999999999", "1x", ""})
        CHECK(open(sign(head + "203.0.113.9 " + n + "\nend 1\n")) == "bad lifetime");
    CHECK(open(sign(head + "203.0.113.9 60\n203.0.113.9 61\nend 2\n")) == "duplicate address");

    CHECK(open(sign(head + "203.0.113.9/32 60\nend 1\n")) == "bad address");
    CHECK(open(sign(head + "203.0.113.0/33 60\nend 1\n")) == "bad address");
    CHECK(open(sign(head + "203.0.113.0/24 60\n2001:db8::/32 60\nend 2\n")).empty());

    // A full list of the longest entries fits the payload limit.
    std::vector<BlocklistItem> many;
    bool all = true;
    for (int i = 0; i < 10001; ++i) {
        char ip[48];
        std::snprintf(ip, sizeof(ip), "2001:db8:1111:1111:1111:1111:1111:%x/127", 0x1000 + 2 * i);
        all = add_blocklist_item(many, ip, 900000000000LL, 0);
    }
    CHECK(!all && many.size() == kBlocklistMaxEntries);
    CHECK(many[0].seconds == kBlocklistMaxLifetime);
    const std::string full = sign(blocklist_text(7001, N, many));
    CHECK(full.size() <= kBlocklistMaxPayload);
    CHECK(open(full).empty());

    std::vector<BlocklistItem> items;
    CHECK(add_blocklist_item(items, "203.0.113.9", 1000, 1000) && items.empty());
    CHECK(add_blocklist_item(items, "203.0.113.9", 1001, 1000) && items[0].seconds == 1);
}

static void test_request() {
    int32_t dev = 0; std::string n;
    CHECK(blocklist_nonce_ok(blocklist_nonce()) && blocklist_nonce() != blocklist_nonce());
    CHECK(parse_blocklist_request(build_blocklist_request(7001, N), dev, n) && dev == 7001 && n == N);
    for (const std::string& bad : {std::string(), std::string("SSH-BLREQ/1 "), "SSH-BLREQ/1 7001 " + N,
             "SSH-BLREQ/1 0 " + N + "\n", "SSH-BLREQ/1 -1 " + N + "\n", "SSH-BLREQ/1 9999999999 " + N + "\n",
             "SSH-BLREQ/2 7001 " + N + "\n", "SSH-BLREQ/1 7001 " + N.substr(1) + "\n",
             "SSH-BLREQ/1 7001 " + N.substr(1) + "\n\n", "SSH-BLREQ/1 7001 " + N + "\nx\n"})
        CHECK(!parse_blocklist_request(bad, dev, n));
}

static void test_keys() {
    PkeyPtr key = new_key(), x = new_key(EVP_PKEY_X25519);
    write_pem("t_bl.pem", key.get(), true);
    CHECK(load_ed25519_pem("t_bl.pem", true) != nullptr);
    CHECK(load_ed25519_pem("t_bl.pem", false) == nullptr);   // private where public belongs
    write_pem("t_bl.pem", x.get(), true);
    CHECK(load_ed25519_pem("t_bl.pem", true) == nullptr);    // wrong algorithm
    std::remove("t_bl.pem");
    CHECK(load_ed25519_pem("t_bl.pem", true) == nullptr);
    CHECK(load_ed25519_pem("", true) == nullptr);
}

struct Agent {
    PkeyPtr key = new_key();
    std::vector<std::string> log;
    BlocklistEnforcer e;
    explicit Agent(const std::string& allow = "198.51.100.0/24")
        : e(public_half(key.get()), allow, [this](bool, const std::string& m) { log.push_back(m); }) {
        e.set_keep_open({"192.0.2.1", "192.0.2.50", "2001:db8::50"});
    }
    // One full round, as the server would answer it.
    std::string answer(const std::vector<BlocklistItem>& items) {
        int32_t dev = 0; std::string n;
        CHECK(parse_blocklist_request(e.request(7001), dev, n));
        return sign_blocklist(key.get(), blocklist_text(dev, n, items));
    }
    bool poll(const std::vector<BlocklistItem>& items, int64_t now) { return e.on_reply(answer(items), now); }
    size_t count(const std::string& s) const {
        size_t c = 0;
        for (const auto& l : log) c += l.find(s) != std::string::npos;
        return c;
    }
};

static void test_enforcer() {
    Agent a;
    CHECK(a.e.problems().empty());
    CHECK(a.poll({{"203.0.113.9", 60}, {"203.0.113.10", 600}}, 0));
    CHECK(a.e.size() == 2 && a.count("DRY RUN: would block") == 2);
    CHECK(a.poll({{"203.0.113.9", 60}, {"203.0.113.10", 600}}, 1000));
    CHECK(a.count("would block") == 2);                      // no repeat per poll

    // Snapshot semantics: missing means released.
    CHECK(a.poll({{"203.0.113.9", 60}}, 1000));
    CHECK(!a.e.active("203.0.113.10") && a.count("would unblock 203.0.113.10") == 1);

    // Server gone: the block lapses on the agent's clock.
    a.e.expire(60999);
    CHECK(a.e.active("203.0.113.9"));
    a.e.expire(61000);
    CHECK(a.e.size() == 0 && a.count("(expired)") == 1);

    // Kill switch: an empty signed list clears everything.
    CHECK(a.poll({{"203.0.113.9", 60}}, 0));
    CHECK(a.poll({}, 0));
    CHECK(a.e.size() == 0);
}

static void test_refusals() {
    Agent a;
    const std::vector<BlocklistItem> hostile = {
        {"127.0.0.1", 60}, {"::1", 60}, {"169.254.1.1", 60}, {"fe80::1", 60},
        {"192.0.2.1", 60}, {"192.0.2.50", 60}, {"2001:db8::50", 60},   // server, own addresses
        {"198.51.100.7", 60}, {"203.0.113.9", 60}};
    CHECK(a.poll(hostile, 0) && a.poll(hostile, 1));
    CHECK(a.e.size() == 1 && a.e.active("203.0.113.9"));
    CHECK(a.count("Refused to block") == 8);                 // once each
    CHECK(a.poll({}, 2));
    CHECK(a.poll({{"127.0.0.1", 60}}, 3));
    CHECK(a.count("Refused to block") == 9);

    // Ranges: one that contains a protected address is refused as a whole.
    CHECK(a.poll({{"192.0.2.0/24", 60}, {"198.51.0.0/16", 60}, {"10.0.0.0/16", 60},
                  {"0.0.0.0/1", 60}, {"8.0.0.0/9", 60}, {"2000::/18", 60},
                  {"203.0.113.0/24", 60}, {"2a00:4c80::/29", 60}, {"10.1.2.3", 60}}, 3));
    CHECK(a.e.size() == 3 && a.e.active("203.0.113.0/24") && a.e.active("2a00:4c80::/29"));
    CHECK(a.e.active("10.1.2.3"));                           // one internal host is allowed

    // Thousands of new entries do not flood the log.
    std::vector<BlocklistItem> many;
    for (int i = 0; i < 500; ++i)
        many.push_back({"203.0." + std::to_string(i / 250) + "." + std::to_string(i % 250), 60});
    const size_t before = a.log.size();
    CHECK(a.poll(many, 3) && a.e.size() == 500);
    CHECK(a.log.size() - before <= 3 + 21 && a.count("and 480 more would be blocked") == 1);

    // This host is given an address that is currently blocked.
    CHECK(a.poll({{"203.0.113.9", 60}}, 4));
    a.e.set_keep_open({"203.0.113.9"});
    CHECK(a.e.size() == 0);
}

static void test_replies() {
    Agent a;
    const std::string first = a.answer({{"203.0.113.9", 60}});
    CHECK(a.e.on_reply(first, 0));
    CHECK(!a.e.on_reply(first, 0));                          // one answer per request
    const std::string stale = a.answer({});
    a.e.request(7001);
    CHECK(!a.e.on_reply(stale, 0));                          // answer to an older request
    CHECK(!a.e.on_reply("garbage", 0));
    CHECK(a.e.active("203.0.113.9"));                        // rejected lists change nothing
    // A bad reply does not use up the request.
    const std::string good = a.answer({});
    CHECK(!a.e.on_reply("garbage", 0) && a.e.on_reply(good, 0) && a.e.size() == 0);

    const Agent typo("198.51.100.0/33");
    CHECK(typo.e.problems().size() == 1);
    const BlocklistEnforcer no_key(nullptr, "", [](bool, const std::string&) {});
    CHECK(no_key.problems().size() == 1);
}

static void test_repo() {
    const std::string root = SEAHORSE_SOURCE_DIR;
    for (const char* f : {"ip_addr.h", "blocklist_wire.h"}) {
        const std::string s = slurp(root + "/server/src/" + f);
        CHECK(!s.empty() && s == slurp(root + "/client/src/" + f));
    }
    for (const char* side : {"/server", "/client"}) {
        const std::string s = slurp(root + side + "/src/crypto_utils.h");
        CHECK(s.find("MSG_BLOCKLIST_REQ  = 0x0E") != std::string::npos);
        CHECK(s.find("MSG_BLOCKLIST      = 0x0F") != std::string::npos);
    }
}

int main() {
    test_wire();
    test_request();
    test_keys();
    test_enforcer();
    test_refusals();
    test_replies();
    test_repo();
    TEST_MAIN_RETURN();
}
