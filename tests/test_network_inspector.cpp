// Log text checks of the network inspector, driven through inspect() as the
// server does.
//   * Base64 in a URL is reported for a query parameter only.
//   * A DNS name is found in the query logs of BIND, dnsmasq and unbound, and
//     not in sentences that happen to contain the word "query".
#include "test_util.h"
#include "ascii_tolower.h"
#include "event_names.h"
#include "network_inspector.h"

#include <cstdio>
#include <string>
#include <vector>

static std::vector<NetworkFinding> inspect(const std::string& line) {
    NetworkInspector inspector{NetworkInspector::InspectorConfig{}};
    return inspector.inspect(line, 7001, "192.0.2.9");
}

static size_t base64_findings(const std::string& line) {
    size_t n = 0;
    for (const auto& f : inspect(line)) {
        if (f.category != seahorse::category::kProtoAnomaly) continue;
        if (f.description.find("Base64") == std::string::npos) continue;
        CHECK(f.severity == "high");
        ++n;
    }
    return n;
}

// The names the DNS checks reported, without repeats.
static std::vector<std::string> dns_names(const std::string& line) {
    std::vector<std::string> names;
    for (const auto& f : inspect(line)) {
        if (f.category != seahorse::category::kDga
            && f.category != seahorse::category::kDnsTunnel) continue;
        if (names.empty() || names.back() != f.indicator) names.push_back(f.indicator);
    }
    return names;
}

int main() {
    std::printf("test_network_inspector\n");

    const std::string hex64 = "4f1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e";
    const std::string b64 = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2w=";

    // ---- Base64 in a URL -----------------------------------------------------
    for (const std::string& line : {
            "10.0.0.1 - - \"GET /x?d=" + b64 + " HTTP/1.1\" 200",
            "10.0.0.1 - - \"GET /x?id=7&payload=" + b64 + " HTTP/1.1\" 200",
            "10.0.0.1 - - \"GET /x?a%5B0%5D=" + b64 + "&b=1 HTTP/1.1\" 200",
            "url=http://evil.example/c?q=" + std::string(40, 'A')}) {
        const size_t n = base64_findings(line);
        if (n != 1) std::printf("    %zu for: %s\n", n, line.c_str());
        CHECK(n == 1);
    }
    for (const std::string& line : {
            "dockerd[812]: time=\"2026-12-23T10:00:00.1Z\" level=info msg=\"ignoring event\" container="
                + hex64 + " module=libcontainerd namespace=moby",
            "containerd[700]: level=info msg=\"shim disconnected\" id=" + hex64 + " namespace=moby",
            "kubelet[1]: podSandboxID=" + hex64.substr(0, 40),
            std::string("sudo: bob : TTY=pts/0 ; USER=root ; "
                        "COMMAND=/usr/local/share/application/current/bin/run/script/now/please"),
            std::string("kernel: BOOT_IMAGE=/boot/vmlinuz/some/long/path/with/many/components/x root=UUID"),
            "10.0.0.1 - - \"GET /x?d=" + std::string(39, 'A') + " HTTP/1.1\" 200",
            "10.0.0.1 - - \"GET /static?" + hex64 + " HTTP/1.1\" 200"}) {
        const size_t n = base64_findings(line);
        if (n != 0) std::printf("    %zu for: %s\n", n, line.c_str());
        CHECK(n == 0);
    }

    // ---- DNS names in query logs ---------------------------------------------
    const std::string bad = "mzxw6ytboi4dqmrqgeztinzqgaytemzq7rkpxkd9wqhtznbvcxsdfghjklp.t.example.com";
    const std::string digits = "7mzxw6ytboi4dqmrqgeztinzqgaytemzq7rkpxkd9wqhtznbvcxsd.t.example.com";
    for (const std::string& name : {bad, digits}) {
        for (const std::string& line : {
                "dnsmasq[1]: query[A] " + name + " from 192.0.2.9",
                "dnsmasq[1]: 12 192.0.2.9/4242 query[TXT] " + name + " from 192.0.2.9",
                "dnsmasq[1]: query[type=65] " + name + " from 192.0.2.9",
                "query[A]: " + name,
                "DNS query for " + name,
                "resolver: dns lookup for " + name + " took 3 ms",
                "unbound: [1:0] info: 192.0.2.9 " + name + ". TXT IN",
                "unbound[77]: [77:1] info: 2001:db8::9 " + name + ". A IN"}) {
            const auto names = dns_names(line);
            const bool ok = names.size() == 1 && names[0] == name;
            if (!ok) std::printf("    %zu for: %s\n", names.size(), line.c_str());
            CHECK(ok);
        }
    }
    // Forms that were recognised before.
    for (const std::string& line : {
            "named[9]: client 192.0.2.5#53: query: " + bad + " IN A",
            "lookup " + bad,
            "resolved " + bad}) {
        const auto names = dns_names(line);
        CHECK(names.size() == 1 && names[0] == bad);
    }
    // An address in front does not hide the rest, and the full name is reported.
    CHECK(dns_names("query[A] 9.2.0.192." + bad) == std::vector<std::string>{"9.2.0.192." + bad});

    // Dotted names that would be reported if they were taken for DNS names.
    const std::string dotted = "com.example.billing.reports.internal.MonthlyStatementGenerator";
    CHECK(dns_names("DNS query for " + dotted).size() == 1);
    for (const std::string& line : {
            "app[3]: slow query for " + dotted + " took 812 ms",
            "app[3]: the query for all rows in " + dotted + " failed",
            "app[3]: query[SELECT] " + dotted + " rows=3",
            "app[3]: LDAP lookup for " + dotted,
            "app[3]: query was sent to " + dotted,
            "app[3]: info: " + dotted + " started",
            "app[3]: info: 10.0.0.7 " + dotted + " started",
            "app[3]: info: 10.0.0.7 " + dotted + " logged in",
            "app[3]: info: added " + dotted + " support in 3.2",
            "app[3]: info: a " + dotted + " was in use",
            // Reverse lookups are normal traffic.
            std::string("dnsmasq[1]: query[PTR] 9.2.0.192.in-addr.arpa from 192.0.2.9"),
            std::string("dnsmasq[1]: query[PTR] 9.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0."
                        "1.0.0.2.ip6.arpa from 192.0.2.9"),
            // So are blocklist lookups of a mail server.
            std::string("dnsmasq[1]: query[A] 9.2.0.192.zen.bl.example.org from 192.0.2.9"),
            std::string("dnsmasq[1]: query[A] 9.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0."
                        "1.0.0.2.zen.bl.example.org from 192.0.2.9"),
            std::string("dnsmasq[1]: query[A] www.example.com from 192.0.2.9")}) {
        const auto names = dns_names(line);
        if (!names.empty()) std::printf("    \"%s\" from: %s\n", names[0].c_str(), line.c_str());
        CHECK(names.empty());
    }

    TEST_MAIN_RETURN();
}
