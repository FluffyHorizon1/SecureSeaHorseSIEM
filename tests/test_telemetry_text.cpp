// MSG_TELEMETRY text fields. machine_name[64], machine_ip[32] and os_user[32]
// arrive as fixed char arrays that a sender need not NUL-terminate.
// process_report() reads them only through telemetry_text(), which must stay
// inside each array and replace control bytes, so what reaches server.log,
// alerts.log, the fleet view and the database is bounded and on one line.
#include "test_util.h"
#include "server_protocol.h"
#include "alert_engine.h"

#include <cstddef>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#ifndef SEAHORSE_SOURCE_DIR
#define SEAHORSE_SOURCE_DIR "."
#endif

static std::string read_file(const std::string& path) {
    std::ifstream in(path);
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

static bool one_line(const std::string& s) {
    return s.find('\n') == std::string::npos && s.find('\r') == std::string::npos;
}

int main() {
    std::printf("test_telemetry_text\n");

    // A frame with no NUL at all, held the way handle_client_ssl() holds it:
    // an 854-byte heap buffer read as RawTelemetry. Each field ends at its own
    // array and nothing past the buffer is read (the ASan job checks that).
    {
        std::vector<char> payload(sizeof(RawTelemetry), 'A');
        const RawTelemetry* r = reinterpret_cast<const RawTelemetry*>(payload.data());
        const TelemetryText t = telemetry_text(*r);
        CHECK(t.machine_name == std::string(sizeof(r->machine_name), 'A'));
        CHECK(t.machine_ip == std::string(sizeof(r->machine_ip), 'A'));
        CHECK(t.os_user == std::string(sizeof(r->os_user), 'A'));
    }

    // Terminated fields stop at the NUL, as the agent sends them.
    {
        RawTelemetry r{};
        safe_strncpy(r.machine_name, "web-01", sizeof(r.machine_name));
        safe_strncpy(r.machine_ip, "10.0.0.5", sizeof(r.machine_ip));
        safe_strncpy(r.os_user, "svc", sizeof(r.os_user));
        const TelemetryText t = telemetry_text(r);
        CHECK(t.machine_name == "web-01");
        CHECK(t.machine_ip == "10.0.0.5");
        CHECK(t.os_user == "svc");
    }
    {
        RawTelemetry r{};
        const TelemetryText t = telemetry_text(r);
        CHECK(t.machine_name.empty() && t.machine_ip.empty() && t.os_user.empty());
    }

    // Control bytes become '?'; other bytes, UTF-8 included, are kept.
    {
        const char raw[] = "a\rb\nc\td\x1b[31me\x7f" "f\xc3\xa9";
        const std::string s = telemetry_text_field(raw, sizeof(raw));
        CHECK(s == "a?b?c?d?[31me?f\xc3\xa9");
        CHECK(telemetry_text_field("abc", 2) == "ab");
    }

    // A forged alert line in machine_ip with no NUL before os_user ends, laid
    // out as it is on the wire (it runs on into os_user).
    const char forged[] =
        "10.0.0.5\n[2026-12-03 09:00:00] [ALERT] device=4242 ip=10.9.9.9 x";
    static_assert(sizeof(forged) == 65, "fills machine_ip and os_user exactly");
    std::vector<char> payload(sizeof(RawTelemetry), '\0');
    std::memcpy(payload.data() + offsetof(RawTelemetry, machine_ip), forged, sizeof(forged));
    const RawTelemetry* r = reinterpret_cast<const RawTelemetry*>(payload.data());
    const TelemetryText t = telemetry_text(*r);
    CHECK(t.machine_ip == "10.0.0.5?[2026-12-03 09:00:00] [");
    CHECK(t.os_user == "ALERT] device=4242 ip=10.9.9.9 x");
    CHECK(one_line(t.machine_ip) && one_line(t.os_user));

    // process_report() passes machine_ip to AlertEngine::ingest, which writes
    // it into alerts.log: one alert must stay one line.
    const char* alert_log = "test_telemetry_text_alerts.log";
    std::remove(alert_log);
    {
        AlertConfig cfg;
        cfg.alert_log_path = alert_log;
        cfg.load_defaults();
        AlertEngine alerts(cfg);
        alerts.ingest(7001, t.machine_ip,
            {{"win_account_locked_4740", "high", "account_lockout", "<EventID>4740</EventID>"}});
        CHECK(alerts.total_alerts_fired() == 1);
    }
    {
        std::ifstream in(alert_log);
        std::string line;
        int lines = 0;
        bool forged_line = false;
        while (std::getline(in, line)) {
            ++lines;
            if (line.rfind("[2026-12-03 09:00:00] [ALERT]", 0) == 0) forged_line = true;
        }
        CHECK(lines == 1);
        CHECK(!forged_line);
    }
    std::remove(alert_log);

    // process_report() must keep reading the three fields through
    // telemetry_text() only. A later change that passes current.machine_ip
    // (or the other two) to a std::string or const char* parameter compiles
    // without a warning and brings the unbounded read back.
    {
        const std::string src =
            read_file(std::string(SEAHORSE_SOURCE_DIR) + "/server/src/server.cpp");
        CHECK(!src.empty());
        CHECK(src.find("telemetry_text(current)") != std::string::npos);
        for (const char* raw : {"current.machine_name", "current.machine_ip", "current.os_user"}) {
            const bool used = src.find(raw) != std::string::npos;
            if (used) std::printf("    server.cpp reads %s as a C string\n", raw);
            CHECK(!used);
        }
    }

    TEST_MAIN_RETURN();
}
