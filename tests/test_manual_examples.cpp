// The rules and feed examples printed in docs/USER_MANUAL.md, loaded by the
// engines that read those files on a server. An operator copies them, and a
// line the engine rejects costs only a warning in the log.
#include "test_util.h"
#include "regex_engine.h"
#include "threat_intel.h"

#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#ifndef SEAHORSE_SOURCE_DIR
#define SEAHORSE_SOURCE_DIR "."
#endif

// The contents of every fenced block in the section with this heading.
static std::string blocks_in(const std::string& heading) {
    std::ifstream in(std::string(SEAHORSE_SOURCE_DIR) + "/docs/USER_MANUAL.md", std::ios::binary);
    std::string line, out;
    bool in_section = false;
    bool in_block = false;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.rfind("```", 0) == 0) {
            in_block = !in_block;
        } else if (in_block) {
            if (in_section) out += line + "\n";
        } else if (line.rfind("#", 0) == 0) {
            in_section = line.find(heading) != std::string::npos;
        }
    }
    return out;
}

static size_t example_lines(const std::string& text) {
    size_t n = 0;
    size_t pos = 0;
    while (pos < text.size()) {
        size_t end = text.find('\n', pos);
        if (end == std::string::npos) end = text.size();
        if (end > pos && text[pos] != '#') ++n;
        pos = end + 1;
    }
    return n;
}

static std::filesystem::path write_file(const std::string& name, const std::string& body) {
    auto dir = std::filesystem::temp_directory_path() / "seahorse_manual_examples";
    std::filesystem::create_directories(dir);
    std::ofstream out(dir / name, std::ios::binary | std::ios::trunc);
    out << body;
    return dir / name;
}

int main() {
    std::vector<std::string> log;
    auto keep = [&log](const std::string& m) {
        std::printf("  %s\n", m.c_str());
        log.push_back(m);
    };

    std::printf("== rules.conf examples (section 4.3) ==\n");
    const std::string rules = blocks_in("4.3 Detection Rules");
    CHECK(example_lines(rules) >= 2);
    RegexEngine engine(write_file("rules.conf", rules).string(), keep);
    CHECK(log.empty());
    CHECK(engine.user_rules_loaded() == example_lines(rules));

    std::printf("== feed examples (section 7.3) ==\n");
    const std::string feed = blocks_in("7.3 Threat Intelligence Feeds");
    CHECK(example_lines(feed) >= 2);
    log.clear();
    ThreatIntelEngine::Config cfg;
    cfg.feeds_dir = write_file("example.csv", feed).parent_path().string();
    ThreatIntelEngine intel(cfg, keep);
    CHECK(log.empty());
    CHECK(intel.total_iocs() == example_lines(feed));

    std::error_code ec;
    std::filesystem::remove_all(cfg.feeds_dir, ec);
    TEST_MAIN_RETURN();
}
