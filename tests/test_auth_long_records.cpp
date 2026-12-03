// Long MSG_LOG_BATCH records through the server's auth-log path.
//
// log_batch.h accepts records of up to 256 KiB in a frame of up to 1 MiB,
// and SessionScanner reads the first 64 KiB of each. The auth parsers used
// std::regex, and libstdc++'s matcher recurses once per character that a
// \S+, .*, [^<]* or \s* consumes, so one record with a run of about 26 KB
// overflowed the 8 MiB stack of a pool worker and the SIGSEGV killed the
// whole server. Each record below goes through serialize_log_batch,
// deserialize_log_batch and ingest_log_batch, as process_log_batch() does,
// on its own std::thread, because a DynamicThreadPool worker is one.
#include "test_util.h"
#include "log_batch.h"
#include "auth_log_ingest.h"

#include <string>
#include <thread>
#include <vector>

static std::vector<AuthEvent> ingest_on_worker(const LogBatch& batch) {
    const std::string wire = serialize_log_batch(batch);   // what the agent sends
    std::vector<AuthEvent> events;
    std::thread worker([&] {
        const LogBatch in = deserialize_log_batch(wire);
        AlertConfig ac;
        ac.enabled = true;
        ac.alert_log_path = "";
        ac.load_defaults();
        AlertEngine alerts(ac);
        CorrelationEngine corr;
        SessionScanner scanner;
        AuthIngestHooks hooks;
        hooks.alerts = &alerts;
        hooks.correlator = &corr;
        events = ingest_log_batch(scanner, in, "198.51.100.7", hooks);
    });
    worker.join();
    return events;
}

static std::vector<AuthEvent> ingest_on_worker(const char* source, const std::string& text) {
    LogBatch b;
    b.device_id = 7001;
    b.timestamp_ms = 1;
    b.records.push_back({source, 1, text});
    return ingest_on_worker(b);
}

static std::string evtx(const char* id, const std::string& user, const std::string& ip) {
    return std::string("<Event><System><EventID Qualifiers=\"0\">") + id +
           "</EventID><Level>0</Level></System><EventData>"
           "<Data Name=\"TargetUserName\">" + user + "</Data>"
           "<Data Name=\"IpAddress\">" + ip + "</Data>"
           "</EventData></Event>";
}

static bool one(const std::vector<AuthEvent>& ev, AuthEventType t) {
    return ev.size() == 1 && ev[0].type == t;
}

int main() {
    std::printf("test_auth_long_records\n");
    const size_t kUser = SessionScanner::kAuthFieldMaxBytes;
    const size_t kCmd  = SessionScanner::kAuthCommandMaxBytes;
    const char* linux_auth = kAuthSourceLinuxAuth;
    const char* syslog     = kAuthSourceLinuxSyslog;
    const char* windows    = kAuthSourceWindowsSecurity;
    const std::string sshd = "Dec  3 10:00:00 box sshd[1]: ";
    const std::string sudo = "Dec  3 10:00:00 box sudo:";

    // ---- Normal records still yield the same fields ------------------------
    {
        auto ev = ingest_on_worker(linux_auth,
            sshd + "Failed password for alice from 192.0.2.10 port 22 ssh2");
        CHECK(one(ev, AuthEventType::AUTH_LOGIN_FAILED));
        CHECK(ev.size() == 1 && ev[0].username == "alice");
        CHECK(ev.size() == 1 && ev[0].source_ip == "192.0.2.10");
        CHECK(ev.size() == 1 && ev[0].session_type == "ssh");
        CHECK(ev.size() == 1 && ev[0].detail == "SSH failed password");
    }
    {
        auto ev = ingest_on_worker(linux_auth,
            sshd + "Failed password for invalid user root from 192.0.2.11 port 22 ssh2");
        CHECK(one(ev, AuthEventType::AUTH_LOGIN_FAILED));
        CHECK(ev.size() == 1 && ev[0].username == "root");
        CHECK(ev.size() == 1 && ev[0].source_ip == "192.0.2.11");
    }
    {
        auto ev = ingest_on_worker(linux_auth,
            sshd + "Accepted publickey for alice from 192.0.2.10 port 22 ssh2");
        CHECK(one(ev, AuthEventType::AUTH_LOGIN_SUCCESS));
        CHECK(ev.size() == 1 && ev[0].username == "alice");
        CHECK(ev.size() == 1 && ev[0].source_ip == "192.0.2.10");
        CHECK(ev.size() == 1 && ev[0].detail == "SSH login accepted");
    }
    {
        auto ev = ingest_on_worker(syslog,
            sudo + "    alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/id -u");
        CHECK(one(ev, AuthEventType::AUTH_PRIVILEGE_ESCALATION));
        CHECK(ev.size() == 1 && ev[0].username == "alice");
        CHECK(ev.size() == 1 && ev[0].session_type == "sudo");
        CHECK(ev.size() == 1 && ev[0].detail == "sudo: /usr/bin/id -u");
    }
    {
        auto ev = ingest_on_worker(linux_auth, "su[99]: Successful su for root by alice; session opened");
        CHECK(one(ev, AuthEventType::AUTH_PRIVILEGE_ESCALATION));
        CHECK(ev.size() == 1 && ev[0].session_type == "su");
    }
    {
        auto ev = ingest_on_worker(windows, evtx("4625", "alice", "10.0.0.8"));
        CHECK(one(ev, AuthEventType::AUTH_LOGIN_FAILED));
        CHECK(ev.size() == 1 && ev[0].username == "alice");
        CHECK(ev.size() == 1 && ev[0].source_ip == "10.0.0.8");
        CHECK(ev.size() == 1 && ev[0].session_type == "windows");
        CHECK(ev.size() == 1 && ev[0].detail == "Failed authentication (EventID 4625)");
    }
    {
        auto ev = ingest_on_worker(windows, evtx("4634", "carol", "-"));
        CHECK(one(ev, AuthEventType::AUTH_LOGOUT));
        CHECK(ev.size() == 1 && ev[0].username == "carol");
        CHECK(ev.size() == 1 && ev[0].source_ip.empty());
    }
    {
        auto ev = ingest_on_worker(windows, "Event ID: 4740\nAccount Name: eve");
        CHECK(one(ev, AuthEventType::AUTH_ACCOUNT_LOCKOUT));
    }

    // ---- 40 KiB and 200 KiB records ----------------------------------------
    // Only the first 64 KiB of a record is parsed, so in the 200 KiB cases
    // anything written after the long run is never seen.
    for (size_t n : {size_t(40) * 1024, size_t(200) * 1024}) {
        std::printf(" run of %zu bytes\n", n);
        const bool past_cut = n > 64 * 1024;
        const std::string run(n, 'A');
        const std::string spaces(n, ' ');
        const std::string angles(n, '<');

        // "Failed password for <user>": the user name is cut, not dropped.
        auto ev = ingest_on_worker(linux_auth,
            sshd + "Failed password for " + run + " from 192.0.2.10 port 22 ssh2");
        CHECK(one(ev, AuthEventType::AUTH_LOGIN_FAILED));
        if (!past_cut) {
            CHECK(ev.size() == 1 && ev[0].username == std::string(kUser, 'A'));
            CHECK(ev.size() == 1 && ev[0].source_ip == "192.0.2.10");
        } else {
            CHECK(ev.size() == 1 && ev[0].username.empty() && ev[0].source_ip.empty());
        }

        ev = ingest_on_worker(linux_auth,
            sshd + "Accepted password for " + run + " from 192.0.2.10 port 22 ssh2");
        if (!past_cut) {
            CHECK(one(ev, AuthEventType::AUTH_LOGIN_SUCCESS));
            CHECK(ev.size() == 1 && ev[0].username == std::string(kUser, 'A'));
            CHECK(ev.size() == 1 && ev[0].source_ip == "192.0.2.10");
        } else {
            CHECK(ev.empty());
        }

        // A long method token and no "for ... from ...".
        CHECK(ingest_on_worker(linux_auth, "Accepted " + run).empty());

        // sudo with a long command: the command is cut.
        ev = ingest_on_worker(syslog,
            sudo + " alice : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/echo " + run);
        CHECK(one(ev, AuthEventType::AUTH_PRIVILEGE_ESCALATION));
        CHECK(ev.size() == 1 && ev[0].username == "alice");
        CHECK(ev.size() == 1 &&
              ev[0].detail == "sudo: " + ("/bin/echo " + run).substr(0, kCmd));

        // sudo with a long run between the user and COMMAND=.
        ev = ingest_on_worker(syslog, sudo + " root : " + run + " COMMAND=/bin/sh");
        if (!past_cut) {
            CHECK(one(ev, AuthEventType::AUTH_PRIVILEGE_ESCALATION));
            CHECK(ev.size() == 1 && ev[0].username == "root");
            CHECK(ev.size() == 1 && ev[0].detail == "sudo: /bin/sh");
        } else {
            CHECK(ev.empty());
        }

        // sudo with a long run of spaces before the user.
        ev = ingest_on_worker(syslog, sudo + spaces + "alice : TTY=pts/0 ; COMMAND=/usr/bin/id");
        if (!past_cut) {
            CHECK(one(ev, AuthEventType::AUTH_PRIVILEGE_ESCALATION));
            CHECK(ev.size() == 1 && ev[0].username == "alice");
            CHECK(ev.size() == 1 && ev[0].detail == "sudo: /usr/bin/id");
        } else {
            CHECK(ev.empty());
        }

        // Windows Event XML with a long TargetUserName, then a long IpAddress.
        ev = ingest_on_worker(windows, evtx("4625", run, "203.0.113.5"));
        CHECK(one(ev, AuthEventType::AUTH_LOGIN_FAILED));
        if (!past_cut) {
            CHECK(ev.size() == 1 && ev[0].username == std::string(kUser, 'A'));
            CHECK(ev.size() == 1 && ev[0].source_ip == "203.0.113.5");
        } else {
            CHECK(ev.size() == 1 && ev[0].username.empty() && ev[0].source_ip.empty());
        }
        ev = ingest_on_worker(windows, evtx("4624", "bob", run));
        CHECK(one(ev, AuthEventType::AUTH_LOGIN_SUCCESS));
        CHECK(ev.size() == 1 && ev[0].username == "bob");
        CHECK(ev.size() == 1 &&
              ev[0].source_ip == (past_cut ? std::string() : std::string(kUser, 'A')));

        // Long runs of spaces inside the event id forms.
        ev = ingest_on_worker(windows, "Event" + spaces + "ID: 4625");
        CHECK(past_cut ? ev.empty() : one(ev, AuthEventType::AUTH_LOGIN_FAILED));
        ev = ingest_on_worker(windows,
            "<Event><System><EventID>" + spaces + "4740</EventID></System></Event>");
        CHECK(past_cut ? ev.empty() : one(ev, AuthEventType::AUTH_ACCOUNT_LOCKOUT));

        // Long runs of '<' inside the EventID start tag.
        ev = ingest_on_worker(windows, "<EventID " + angles + ">4672</EventID>");
        CHECK(past_cut ? ev.empty() : one(ev, AuthEventType::AUTH_PRIVILEGE_ESCALATION));
        CHECK(ingest_on_worker(windows, "<EventID " + angles).empty());
    }

    // ---- A full-size record and a near-1 MiB batch -------------------------
    {
        std::string text = sshd + "Failed password for ";
        text.append(kLogBatchMaxBytes - text.size(), 'A');
        auto ev = ingest_on_worker(linux_auth, text);
        CHECK(one(ev, AuthEventType::AUTH_LOGIN_FAILED));
    }
    {
        const std::string run(200 * 1024, 'A');
        LogBatch b;
        b.device_id = 7001;
        b.timestamp_ms = 1;
        b.records.push_back({linux_auth, 1, sshd + "Failed password for " + run});
        b.records.push_back({syslog, 1, sudo + " alice : COMMAND=/bin/echo " + run});
        b.records.push_back({windows, 1, evtx("4625", run, "203.0.113.5")});
        b.records.push_back({windows, 1, "<EventID " + std::string(200 * 1024, '<')});
        CHECK(serialize_log_batch(b).size() < 1024 * 1024);
        auto ev = ingest_on_worker(b);
        CHECK(ev.size() == 3);
    }

    TEST_MAIN_RETURN();
}
