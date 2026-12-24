// Phase 33: tests for the Hunt DSL compiler -- this is the injection boundary,
// so the field allowlist and parameterisation are the properties under test.
#include "test_util.h"
#include "hunt_query.h"

int main() {
    std::printf("test_hunt\n");

    // Valid query compiles, binds the literal as a parameter (not concatenated).
    {
        HuntResult r = compile_hunt("search threats | where severity=critical | head 5");
        CHECK(r.ok);
        CHECK(r.compiled.sql.find("$1") != std::string::npos);      // parameter placeholder
        CHECK(r.compiled.params.size() == 1);
        CHECK(r.compiled.params.size() == 1 && r.compiled.params[0] == "critical");
        CHECK(r.compiled.sql.find("threat_detections") != std::string::npos); // real table
    }

    // Unknown source is rejected.
    {
        HuntResult r = compile_hunt("search not_a_table | head 5");
        CHECK(!r.ok);
    }

    // Non-whitelisted field is rejected at compile time (allowlist).
    {
        HuntResult r = compile_hunt("search threats | where evil_col=1");
        CHECK(!r.ok);
    }

    // Injection attempt in a VALUE is bound as a parameter, never inlined.
    {
        HuntResult r = compile_hunt("search threats | where severity=\"x'; DROP TABLE threat_detections;--\"");
        CHECK(r.ok);
        // The dangerous text is a bound parameter, and does NOT appear inline in SQL.
        bool in_params = false;
        for (auto& p : r.compiled.params) if (p.find("DROP TABLE") != std::string::npos) in_params = true;
        CHECK(in_params);
        CHECK(r.compiled.sql.find("DROP TABLE") == std::string::npos);
    }

    // A sort field must also be on the allowlist.
    {
        HuntResult r = compile_hunt("search ioc | sort evil_col desc");
        CHECK(!r.ok);
    }

    // Nothing stores correlations or audit records in the database, so a hunt
    // for them could only ever come back empty.
    CHECK(!compile_hunt("search correlations").ok);
    CHECK(!compile_hunt("search audit | where action=login").ok);
    CHECK(compile_hunt("search correlations").error.find("unknown source") != std::string::npos);
    for (const char* src : {"events", "threats", "ioc", "fim"})
        CHECK(compile_hunt(std::string("search ") + src).ok);

    // A value the column cannot hold is refused with the name of the field,
    // before PostgreSQL sees it.
    for (const char* bad : {"device_id=laptop", "device_id~71", "device_id=1.5",
                            "device_id=99999999999", "timestamp_ms>1.5",
                            "timestamp_ms>99999999999999999999", "confidence>high",
                            "confidence~0.9", "confidence>1.2.3", "confidence=\"\"",
                            "received_at~2026"}) {
        HuntResult r = compile_hunt(std::string("search threats | where ") + bad);
        const std::string text = bad;
        CHECK(!r.ok);
        CHECK(r.error.find(text.substr(0, text.find_first_of("=~><"))) != std::string::npos);
    }
    for (const char* good : {"device_id=7101", "device_id=\"7101\"", "device_id!=-1",
                             "device_id=2147483647", "timestamp_ms>1798073428046",
                             "confidence>0.7", "confidence>=1", "confidence<\"1e-3\"",
                             "received_at>\"2026-12-24 00:00\"", "mitre_id~T1110",
                             "severity=7", "description~\"100%\""})
        CHECK(compile_hunt(std::string("search threats | where ") + good).ok);

    // Every "where" narrows what the one before it left, so an OR in one stage
    // must not swallow the next stage.
    {
        HuntResult r = compile_hunt("search threats | where category=dga OR category=dns_tunnel"
                                    " | where device_id=7101 | where severity=high OR severity=low AND mitre_id~T1");
        CHECK(r.ok);
        CHECK(r.compiled.sql.find(" WHERE (category = $1 OR category = $2) AND (device_id = $3)"
                                  " AND (severity = $4 OR severity = $5 AND mitre_id ILIKE $6)"
                                  " ORDER BY") != std::string::npos);
        const std::vector<std::string> want = {"dga", "dns_tunnel", "7101", "high", "low", "%T1%"};
        CHECK(r.compiled.params == want);
        std::printf("    %s\n", r.compiled.sql.c_str());
    }

    // With more groups than the limit, the largest ones are kept.
    {
        HuntResult r = compile_hunt("search ioc | where feed_source=f | stats count by ioc_value");
        CHECK(r.ok);
        CHECK(r.compiled.sql == "SELECT ioc_value, COUNT(*) AS count FROM ioc_matches"
                                " WHERE (feed_source = $1) GROUP BY ioc_value"
                                " ORDER BY COUNT(*) DESC LIMIT 50");
        CHECK(compile_hunt("search ioc | stats count").compiled.sql.find("ORDER BY") == std::string::npos);
    }

    TEST_MAIN_RETURN();
}
