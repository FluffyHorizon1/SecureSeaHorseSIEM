// Phase 38: block rules compiled from feeds.
#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <string>
#include "test_util.h"
#include "feed_rules.h"

using namespace seahorse;
namespace sfs = std::filesystem;

static const std::string DIR = "t_feed_rules";

static void feed(const std::string& name, const std::string& body) {
    sfs::create_directories(DIR);
    std::ofstream(DIR + "/" + name + ".csv", std::ios::trunc) << body;
}

static FeedRuleConfig cfg(const std::string& sources) {
    FeedRuleConfig c;
    c.dir = DIR; c.sources = sources; c.allowlist = "198.51.100.7, 2001:db8:1::/48";
    return c;
}

static bool has(const FeedRuleSet& s, const std::string& r) {
    return std::find(s.rules.begin(), s.rules.end(), r) != s.rules.end();
}
static std::string held(const FeedRuleSet& s, const std::string& v) {
    for (const auto& h : s.held) if (h.value == v) return h.reason;
    return "";
}

static void test_compile() {
    feed("a", "# comment\n"
              "cidr|203.0.113.77/24|critical|host bits set\n"
              "ip|203.0.113.5|critical|inside the /24\n"
              "ip|192.0.2.9|high|x\n"
              "ip|192.0.2.10|medium|x\n"
              "ip|192.0.2.11|HIGH|unknown severity word\n"
              "cidr|2A00:4C80::/29|critical|x\n"
              "domain|evil.example|critical|x\n");
    const FeedRuleSet s = compile_feed(cfg("a"), "a");
    CHECK(s.error.empty() && s.held.empty());
    CHECK(s.rules.size() == 3);
    CHECK(has(s, "203.0.113.0/24") && has(s, "192.0.2.9") && has(s, "2a00:4c80::/29"));
    CHECK(s.skipped == 2);
}

static void test_held() {
    feed("p", "ip|127.0.0.1|critical|\nip|192.168.1.1|critical|\ncidr|10.0.0.0/8|critical|\n"
              "cidr|0.0.0.0/0|critical|\ncidr|::/0|critical|\ncidr|8.0.0.0/9|critical|\n"
              "cidr|198.51.100.0/24|critical|\nip|198.51.100.7|critical|\ncidr|2001:db8::/32|critical|\n"
              "hash_sha256|abc123|critical|\nip|1.2.3.4:443|critical|\ncidr|1.2.3.0/|critical|\n"
              "ip|::ffff:10.0.0.1|critical|\nip|203.0.113.5|critical|\n");
    const FeedRuleSet s = compile_feed(cfg("p"), "p");
    CHECK(s.rules.size() == 1 && has(s, "203.0.113.5"));
    CHECK(s.held.size() == 13);
    CHECK(held(s, "127.0.0.1") == "protected system range");
    CHECK(held(s, "0.0.0.0/0") == "protected system range");
    CHECK(held(s, "::/0") == "protected system range");
    CHECK(held(s, "192.168.1.1") == "internal address");
    CHECK(held(s, "::ffff:10.0.0.1") == "internal address");
    CHECK(held(s, "10.0.0.0/8") == "range is too wide");
    CHECK(held(s, "8.0.0.0/9") == "range is too wide");
    CHECK(held(s, "198.51.100.0/24") == "touches ir_allowlist");
    CHECK(held(s, "198.51.100.7") == "touches ir_allowlist");
    CHECK(held(s, "2001:db8::/32") == "touches ir_allowlist");
    CHECK(held(s, "abc123") == "not an IP address or range");
    CHECK(held(s, "1.2.3.4:443") == "not an IP address or range");
}

static void test_whole_feed() {
    // Every entry is allowed on its own; together they are a sixteenth of IPv4.
    std::string wide;
    for (int i = 16; i < 32; ++i) wide += "cidr|" + std::to_string(i) + ".0.0.0/10|critical|\n"
                                        + "cidr|" + std::to_string(i) + ".64.0.0/10|critical|\n";
    feed("wide", wide);
    FeedRuleSet s = compile_feed(cfg("wide"), "wide");
    CHECK(s.rules.empty() && s.error == "covers too much of the internet");

    std::string v6;
    for (int i = 0; i < 1100; ++i) {
        char b[64];
        std::snprintf(b, sizeof(b), "cidr|%x:%x::/19|critical|\n", 0x2400 + i / 8, (i % 8) << 13);
        v6 += b;
    }
    feed("wide6", v6);
    CHECK(compile_feed(cfg("wide6"), "wide6").error == "covers too much of the internet");

    FeedRuleConfig c = cfg("many");
    c.max_entries = 2;
    feed("many", "ip|203.0.113.1|high|\nip|203.0.113.2|high|\nip|203.0.113.3|high|\n");
    s = compile_feed(c, "many");
    CHECK(s.rules.empty() && s.error.find("feed_block_max_entries") != std::string::npos);

    CHECK(!compile_feed(cfg("nope"), "nope").error.empty());
    c = cfg("many"); c.min_severity = "hihg";
    CHECK(!compile_feed(c, "many").error.empty() && compile_feed(c, "many").rules.empty());
}

static void test_active() {
    feed("one", "ip|203.0.113.1|high|\n");
    feed("two", "ip|203.0.113.1|high|\nip|203.0.113.2|high|\n");
    feed("unlisted", "ip|203.0.113.3|critical|\n");
    CHECK(FeedRules(cfg("")).active().empty());

    FeedRules f(cfg("one, two, missing"));
    CHECK(f.active().size() == 2 && f.active().at("203.0.113.1") == "one");

    const auto now = FeedTime::clock::now();
    CHECK(f.active(now + std::chrono::hours(71)).size() == 2);
    CHECK(f.active(now + std::chrono::hours(73)).empty());   // not updated for too long
    CHECK(f.active(now - std::chrono::hours(2)).empty());    // dated in the future

    feed("two", "ip|203.0.113.9|high|\n");
    CHECK(f.active().count("203.0.113.9") == 0);
    f.compile();
    CHECK(f.active().size() == 2 && f.active().count("203.0.113.9") == 1);
}

int main() {
    test_compile();
    test_held();
    test_whole_feed();
    test_active();
    std::error_code ec;
    sfs::remove_all(DIR, ec);
    TEST_MAIN_RETURN();
}
