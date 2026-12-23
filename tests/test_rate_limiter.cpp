// Tests for FailureThrottle (login brute-force protection). The clock is
// injected, so no sleeping -- except in the race below, where a short sleep
// stands in for the PBKDF2 hash.
#include <atomic>
#include <chrono>
#include <cstdio>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>
#include "test_util.h"
#include "rate_limiter.h"
#include "rest_server.h"

// `n` threads released together, each making one login attempt with a wrong
// password through gated_attempt() (the /api/auth/login sequence). Returns
// how many attempts reached the password check.
static int race_wrong_passwords(FailureThrottle& users, FailureThrottle& ips,
                                int n, bool one_username) {
    std::atomic<int> checked{0};
    std::atomic<bool> go{false};
    std::vector<std::thread> threads;
    for (int k = 0; k < n; ++k) {
        const std::string user = one_username ? std::string("admin@example.test")
                                              : "user" + std::to_string(k) + "@example.test";
        threads.emplace_back([&users, &ips, &checked, &go, user] {
            while (!go.load()) std::this_thread::yield();
            gated_attempt(ips, "203.0.113.5", users, user, 1000, [&checked] {
                ++checked;
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
                return false;
            });
        });
    }
    go = true;
    for (auto& t : threads) t.join();
    return checked.load();
}

int main() {
    std::printf("test_rate_limiter\n");

    FailureThrottle::Config c;
    c.max_failures = 3; c.window_ms = 1000; c.lockout_ms = 5000; c.max_keys = 4;

    // ---- threshold & lockout ------------------------------------------------
    {
        FailureThrottle t(c);
        CHECK(t.retry_after_ms("a", 0) == 0);
        t.record_failure("a", 0);
        t.record_failure("a", 10);
        CHECK(t.retry_after_ms("a", 20) == 0);          // 2 < 3: still allowed
        t.record_failure("a", 20);                      // 3rd failure -> lock
        CHECK(t.retry_after_ms("a", 21) == 5000 - 1);   // locked until 20+5000
        CHECK(t.retry_after_ms("a", 4999) == 21);
        CHECK(t.retry_after_ms("a", 5020) == 0);        // expired exactly at lock end
        CHECK(t.retry_after_ms("a", 99999) == 0);
        // other keys unaffected
        CHECK(t.retry_after_ms("b", 21) == 0);
    }
    // ---- failures outside the window do not accumulate ---------------------------
    {
        FailureThrottle t(c);
        t.record_failure("a", 0);
        t.record_failure("a", 100);
        t.record_failure("a", 1200);   // first two aged out (window 1000)
        CHECK(t.retry_after_ms("a", 1201) == 0);
        t.record_failure("a", 1300);
        t.record_failure("a", 1400);   // 3 within window: 1200,1300,1400
        CHECK(t.retry_after_ms("a", 1401) > 0);
    }
    // ---- failures while locked do not extend the lock --------------------------------
    {
        FailureThrottle t(c);
        t.record_failure("a", 0); t.record_failure("a", 1); t.record_failure("a", 2);   // locked until 5002
        for (int i = 0; i < 50; ++i) t.record_failure("a", 100 + i);
        CHECK(t.retry_after_ms("a", 5002) == 0);
    }
    // ---- success clears history --------------------------------------------------------
    {
        FailureThrottle t(c);
        t.record_failure("a", 0); t.record_failure("a", 1);
        t.record_success("a");
        t.record_failure("a", 2); t.record_failure("a", 3);
        CHECK(t.retry_after_ms("a", 4) == 0);           // only 2 since the reset
        CHECK(t.tracked_keys() == 1);
        t.record_success("a");
        CHECK(t.tracked_keys() == 0);
    }
    // ---- after a lock expires the key gets a fresh budget ----------------------------------
    {
        FailureThrottle t(c);
        t.record_failure("a", 0); t.record_failure("a", 1); t.record_failure("a", 2);
        CHECK(t.retry_after_ms("a", 10) > 0);
        t.record_failure("a", 6000); t.record_failure("a", 6001);
        CHECK(t.retry_after_ms("a", 6002) == 0);
        t.record_failure("a", 6002);
        CHECK(t.retry_after_ms("a", 6003) > 0);
    }
    // ---- disabled (max_failures == 0) -----------------------------------------------------------
    {
        FailureThrottle::Config d = c; d.max_failures = 0;
        FailureThrottle t(d);
        for (int i = 0; i < 100; ++i) t.record_failure("a", i);
        CHECK(t.retry_after_ms("a", 101) == 0);
        CHECK(t.tracked_keys() == 0);
    }
    // ---- memory bound (max_keys) -------------------------------------------------------------------
    {
        FailureThrottle t(c);   // max_keys = 4
        for (int i = 0; i < 1000; ++i) t.record_failure("k" + std::to_string(i), i);
        CHECK(t.tracked_keys() <= 4);
        // expired entries are swept before live ones are evicted: a locked key
        // survives a flood of fresh single-failure keys only if it is the most recent;
        // at minimum the bound holds and the API keeps working.
        CHECK_NOTHROW(t.record_failure("zzz", 5000));
    }
    {   // dead entries are swept first, so a LIVE locked key is not evicted when stale ones exist
        FailureThrottle t(c);
        t.record_failure("stale1", 0); t.record_failure("stale2", 0); t.record_failure("stale3", 0);
        t.record_failure("locked", 9000); t.record_failure("locked", 9001); t.record_failure("locked", 9002);
        t.record_failure("new", 9003);    // map full (4) -> sweep stale1..3 -> room
        CHECK(t.retry_after_ms("locked", 9004) > 0);
        CHECK(t.tracked_keys() == 2);
    }
    // ---- key normalisation ---------------------------------------------------------------------------------
    CHECK(FailureThrottle::normalize_key("Alice@Example.COM") == "alice@example.com");
    CHECK(FailureThrottle::normalize_key(std::string(500, 'A')).size() == 128);
    CHECK(FailureThrottle::normalize_key("") == "");

    // ---- try_begin / finish: an attempt is reserved with the lock test -------
    {
        FailureThrottle t(c);                         // 3 failures, lockout 5000
        CHECK(t.try_begin("a", 0) == 0);
        CHECK(t.try_begin("a", 0) == 0);
        CHECK(t.try_begin("a", 0) == 0);
        CHECK(t.try_begin("a", 1) > 0);               // three in progress: budget taken
        t.finish("a", 10, true);
        t.finish("a", 11, true);
        CHECK(t.try_begin("a", 12) > 0);              // two failed, one still in progress
        t.finish("a", 12, true);                      // third failure: locked until 5012
        CHECK(t.try_begin("a", 13) == 5012 - 13);
        CHECK(t.retry_after_ms("a", 13) == 5012 - 13);
        CHECK(t.try_begin("a", 5012) == 0);           // lock over: fresh budget
    }
    {   // a released reservation is not a failure
        FailureThrottle t(c);
        for (int i = 0; i < 10; ++i) {
            CHECK(t.try_begin("ip", i) == 0);
            t.finish("ip", i, false);
        }
        CHECK(t.retry_after_ms("ip", 20) == 0);
    }
    {   // disabled: everything is admitted and nothing is tracked
        FailureThrottle::Config d = c; d.max_failures = 0;
        FailureThrottle t(d);
        for (int i = 0; i < 10; ++i) CHECK(t.try_begin("a", i) == 0);
        CHECK(t.tracked_keys() == 0);
    }

    // ---- gated_attempt: the /api/auth/login sequence -------------------------
    {   // sequential wrong passwords stop at the per-user limit
        FailureThrottle users(c);                     // 3 per user
        FailureThrottle::Config ci = c; ci.max_failures = 10;
        FailureThrottle ips(ci);
        int checks = 0;
        auto wrong = [&checks] { ++checks; return false; };
        for (int n = 0; n < 3; ++n)
            CHECK(gated_attempt(ips, "198.51.100.7", users, "alice", 100 + n, wrong).admitted);
        const GatedAttempt g = gated_attempt(ips, "198.51.100.7", users, "alice", 110, wrong);
        CHECK(!g.admitted);
        CHECK(g.retry_after_ms == 102 + 5000 - 110);  // locked from the third failure
        CHECK(checks == 3);
        // refusals by the user throttle do not use up the address's budget
        for (int n = 0; n < 20; ++n) gated_attempt(ips, "198.51.100.7", users, "alice", 120 + n, wrong);
        CHECK(checks == 3);
        CHECK(ips.retry_after_ms("198.51.100.7", 200) == 0);
        CHECK(gated_attempt(ips, "198.51.100.7", users, "bob", 200, wrong).admitted);
    }
    {   // success clears the user key and gives the address its slot back
        FailureThrottle users(c);
        FailureThrottle ips(c);                       // 3 per address
        auto wrong = [] { return false; };
        auto right = [] { return true; };
        gated_attempt(ips, "198.51.100.8", users, "carol", 0, wrong);
        gated_attempt(ips, "198.51.100.8", users, "dave", 1, wrong);
        const GatedAttempt ok = gated_attempt(ips, "198.51.100.8", users, "erin", 2, right);
        CHECK(ok.admitted && ok.ok);
        CHECK(users.tracked_keys() == 2);             // carol and dave; erin cleared
        CHECK(ips.retry_after_ms("198.51.100.8", 3) == 0);   // two failures, not three
        gated_attempt(ips, "198.51.100.8", users, "frank", 3, wrong);
        CHECK(ips.retry_after_ms("198.51.100.8", 4) > 0);    // third failure locks it
    }
    {   // a success while other attempts for the same user are still running:
        // they keep their reservations, so the budget is not handed out twice
        FailureThrottle t(c);                         // 3 per key
        CHECK(t.try_begin("grace", 0) == 0);
        CHECK(t.try_begin("grace", 0) == 0);
        CHECK(t.try_begin("grace", 0) == 0);          // three in flight
        t.finish("grace", 1, false);                  // one of them had the password
        t.record_success("grace");
        CHECK(t.tracked_keys() == 1);                 // two still in flight: entry kept
        CHECK(t.try_begin("grace", 2) == 0);          // one slot came back ...
        CHECK(t.try_begin("grace", 2) > 0);           // ... not a fresh budget of three
        t.finish("grace", 3, true);
        t.finish("grace", 3, true);
        CHECK(t.retry_after_ms("grace", 4) == 0);     // two failures since the success
        t.finish("grace", 5, true);                   // the third locks the key
        CHECK(t.retry_after_ms("grace", 6) > 0);
    }
    {   // the same through gated_attempt: a correct password arriving in the
        // middle of a burst does not hand the burst a new budget
        FailureThrottle users(c);                     // 3 per user
        FailureThrottle::Config ci = c; ci.max_failures = 100;
        FailureThrottle ips(ci);
        const std::string ip = "198.51.100.9", user = "heidi";
        bool extra_admitted = false, over_budget_admitted = true;
        auto right = [] { return true; };
        auto wrong = [] { return false; };
        // Two wrong-password checks are in flight (the lambdas below stand
        // for the password hash) when a third request has the password.
        const GatedAttempt outer = gated_attempt(ips, ip, users, user, 10, [&] {
            gated_attempt(ips, ip, users, user, 11, [&] {
                CHECK(gated_attempt(ips, ip, users, user, 12, right).ok);
                // Still two in flight: one more may start, a second may not.
                extra_admitted = gated_attempt(ips, ip, users, user, 13, [&] {
                    over_budget_admitted = gated_attempt(ips, ip, users, user, 14, wrong).admitted;
                    return false;
                }).admitted;
                return false;
            });
            return false;
        });
        CHECK(outer.admitted && !outer.ok);
        CHECK(extra_admitted);
        CHECK(!over_budget_admitted);
        CHECK(users.retry_after_ms(user, 20) > 0);    // three failures after the success: locked
    }
    {   // a check that throws counts as a failure for both keys
        FailureThrottle users(c);
        FailureThrottle ips(c);
        // volatile: a check the optimiser can prove always throws would make
        // the code after it unreachable, which MSVC /W4 reports (C4702).
        volatile bool hash_fails = true;
        auto boom = [&hash_fails]() -> bool {
            if (hash_fails) throw std::runtime_error("hash failed");
            return true;
        };
        int thrown = 0;
        for (int n = 0; n < 3; ++n) {
            try {
                gated_attempt(ips, "198.51.100.9", users, "gina", n, boom);
            } catch (const std::runtime_error&) { ++thrown; }
        }
        CHECK(thrown == 3);
        CHECK(users.retry_after_ms("gina", 3) > 0);
        CHECK(ips.retry_after_ms("198.51.100.9", 3) > 0);
    }

    // ---- concurrent attempts cannot all pass the lock test -------------------
    // The handler used to ask retry_after_ms(), hash the password, and only
    // then record the failure, so requests that arrived together all passed
    // the test before the first failure was recorded.
    {
        FailureThrottle::Config cu;                   // shipped: 5 per user
        FailureThrottle::Config ci = cu; ci.max_failures = 30;   // 30 per address
        {
            FailureThrottle users(cu), ips(ci);
            const int checked = race_wrong_passwords(users, ips, 64, true);
            std::printf("    64 concurrent logins, one username: %d password checks (limit 5)\n", checked);
            CHECK(checked <= 5);
        }
        {
            FailureThrottle users(cu), ips(ci);
            const int checked = race_wrong_passwords(users, ips, 64, false);
            std::printf("    64 concurrent logins, one address: %d password checks (limit 30)\n", checked);
            CHECK(checked <= 30);
        }
    }

    // ---- parse_trusted_proxies ------------------------------------------------
    {
        auto a = parse_trusted_proxies("  10.0.0.1, 10.0.0.2 ,192.168.1.1 ");
        CHECK(a.size() == 3);
        CHECK(a[0] == "10.0.0.1" && a[2] == "192.168.1.1");
        CHECK(parse_trusted_proxies("").empty());
        CHECK(parse_trusted_proxies("   ,  ,").empty());
        CHECK(parse_trusted_proxies("localhost, example.com, 10.0.0.1/24").empty()); // no hostnames/CIDR
        CHECK(parse_trusted_proxies("10.0.0.1:8080")[0] == "10.0.0.1");
        CHECK(parse_trusted_proxies("999.0.0.1").empty());
        CHECK(parse_trusted_proxies("1.2.3").empty());
        CHECK(parse_trusted_proxies("127.0.0.1").size() == 1);
    }

    // ---- effective_client_ip ---------------------------------------------------
    {
        const auto trusted = parse_trusted_proxies("10.0.0.1, 10.0.0.2");
        const std::vector<std::string> none;

        // empty / off by default: XFF is ignored, even from a "would-be" proxy
        CHECK(effective_client_ip("10.0.0.1", "1.2.3.4", none) == "10.0.0.1");
        CHECK(effective_client_ip("8.8.8.8", "1.2.3.4", none) == "8.8.8.8");

        // spoofed XFF from an UNTRUSTED peer is ignored
        CHECK(effective_client_ip("8.8.8.8", "1.2.3.4", trusted) == "8.8.8.8");
        CHECK(effective_client_ip("8.8.8.8", "1.2.3.4, 10.0.0.1", trusted) == "8.8.8.8");
        CHECK(effective_client_ip("8.8.8.8", "10.0.0.1", trusted) == "8.8.8.8");
        CHECK(effective_client_ip("1.2.3.4", "9.9.9.9", trusted) == "1.2.3.4");

        // trusted peer, no/empty XFF: fall back to peer
        CHECK(effective_client_ip("10.0.0.1", "", trusted) == "10.0.0.1");
        CHECK(effective_client_ip("10.0.0.1", "   ,  ", trusted) == "10.0.0.1");
        CHECK(effective_client_ip("", "1.2.3.4", trusted) == "");

        // right-most untrusted hop
        CHECK(effective_client_ip("10.0.0.1", "1.2.3.4", trusted) == "1.2.3.4");
        CHECK(effective_client_ip("10.0.0.1", "1.2.3.4, 9.9.9.9", trusted) == "9.9.9.9");
        CHECK(effective_client_ip("10.0.0.1", "1.2.3.4, 10.0.0.2", trusted) == "1.2.3.4");
        CHECK(effective_client_ip("10.0.0.1", "4.4.4.4, 1.2.3.4, 10.0.0.2", trusted) == "1.2.3.4");
        // entire chain trusted: left-most (claimed original client)
        CHECK(effective_client_ip("10.0.0.1", "10.0.0.2", trusted) == "10.0.0.2");
        CHECK(effective_client_ip("10.0.0.1", "10.0.0.2, 10.0.0.1", trusted) == "10.0.0.2");

        // whitespace, quotes, IPv4:port in the header
        CHECK(effective_client_ip("10.0.0.1", "  1.2.3.4  ", trusted) == "1.2.3.4");
        CHECK(effective_client_ip("10.0.0.1", "\"1.2.3.4\"", trusted) == "1.2.3.4");
        CHECK(effective_client_ip("10.0.0.1", "1.2.3.4:12345", trusted) == "1.2.3.4");
        CHECK(effective_client_ip("10.0.0.1", "4.4.4.4, 1.2.3.4:80, 10.0.0.2", trusted) == "1.2.3.4");
    }

    TEST_MAIN_RETURN();
}
