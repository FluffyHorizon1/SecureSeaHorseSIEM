// Rows of /proc/net/tcp, tcp6, udp and udp6 as the kernel prints them
// (client/src/connection_inventory.h). IPv6 rows were reported with empty
// addresses, and a connection without a remote address is never checked for
// a suspicious port, so a peer of any dual-stack service went unflagged.
#include "test_util.h"

#ifdef _WIN32
int main() {
    std::printf("test_connection_scan: skipped on Windows (/proc/net parser)\n");
    return 0;
}
#else
#include "connection_inventory.h"

#include <arpa/inet.h>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

// The address column as the kernel writes it: %08X for each 32-bit word.
static std::string column(const char* ip, unsigned port) {
    uint32_t words[4] = {};
    const bool v6 = std::strchr(ip, ':') != nullptr;
    if (inet_pton(v6 ? AF_INET6 : AF_INET, ip, words) != 1) return "bad address in the test";
    std::string out;
    char buf[16];
    for (int i = 0; i < (v6 ? 4 : 1); ++i) {
        std::snprintf(buf, sizeof(buf), "%08X", words[i]);
        out += buf;
    }
    std::snprintf(buf, sizeof(buf), ":%04X", port);
    return out + buf;
}

static std::string row(const char* local, unsigned lport, const char* remote, unsigned rport,
                       const char* state) {
    return "   0: " + column(local, lport) + " " + column(remote, rport) + " " + state +
           " 00000000:00000000 00:00000000 00000000  1000        0 12345 1 0000000000000000";
}

static ConnectionEntry parsed(const std::string& line, const char* proto) {
    ConnectionEntry c;
    c.protocol = proto;
    CHECK(ConnectionScanner::parse_proc_net_row(line, c));
    return c;
}

int main() {
    std::printf("test_connection_scan\n");

    const ConnectionEntry v4 = parsed(row("192.168.0.5", 49153, "203.0.113.9", 4444, "01"), "tcp");
    CHECK(v4.local_addr == "192.168.0.5" && v4.local_port == 49153);
    CHECK(v4.remote_addr == "203.0.113.9" && v4.remote_port == 4444);
    CHECK(v4.state == "ESTABLISHED");

    // The same peer reached through an IPv6 socket: same address text.
    const ConnectionEntry mapped =
        parsed(row("::ffff:192.168.0.5", 443, "::ffff:203.0.113.9", 4444, "01"), "tcp6");
    CHECK(mapped.local_addr == "192.168.0.5" && mapped.local_port == 443);
    CHECK(mapped.remote_addr == "203.0.113.9" && mapped.remote_port == 4444);

    const ConnectionEntry v6 = parsed(row("2001:db8::5", 49154, "2001:db8:1:2:3:4:5:9", 31337, "02"), "tcp6");
    CHECK(v6.local_addr == "2001:db8::5");
    CHECK(v6.remote_addr == "2001:db8:1:2:3:4:5:9" && v6.remote_port == 31337);
    CHECK(v6.state == "SYN_SENT");

    const ConnectionEntry listening = parsed(row("::", 22, "::", 0, "0A"), "tcp6");
    CHECK(listening.local_addr == "::" && listening.remote_addr == "::");
    CHECK(listening.state == "LISTEN");
    const ConnectionEntry loopback = parsed(row("::1", 631, "::", 0, "0A"), "tcp6");
    CHECK(loopback.local_addr == "::1");
    const ConnectionEntry udp = parsed(row("::", 5353, "::", 0, "07"), "udp6");
    CHECK(udp.local_addr == "::" && udp.local_port == 5353);

    // Both peers behind IPv6 sockets are flagged, the unconnected ones not.
    // The IPv4 row and its IPv4-mapped twin stay two connections.
    ConnectionScanner scanner;
    ConnectionReport r;
    r.device_id = 7001;
    r.connections = { v4, mapped, v6, listening, loopback, udp };
    r.connections.back().remote_port = 4444;
    r.changes = scanner.diff(r.connections);
    const ConnectionReport out = deserialize_connection_report(serialize_connection_report(r));
    std::vector<std::string> flagged;
    size_t added = 0;
    for (const auto& ch : out.changes) {
        if (ch.type == ConnChangeType::CONN_SUSPICIOUS) flagged.push_back(ch.conn.remote_addr);
        if (ch.type == ConnChangeType::CONN_NEW) ++added;
    }
    CHECK(flagged.size() == 3);
    CHECK(flagged.size() == 3 && flagged[0] == "203.0.113.9" && flagged[1] == "203.0.113.9" &&
          flagged[2] == "2001:db8:1:2:3:4:5:9");
    CHECK(added == r.connections.size());
    CHECK(out.connections.size() == 6 && out.connections[2].remote_addr == v6.remote_addr);
    scanner.update_baseline(r.connections);
    size_t moved = 0;
    for (const auto& ch : scanner.diff(r.connections))
        if (ch.type != ConnChangeType::CONN_SUSPICIOUS) ++moved;
    CHECK(moved == 0);

    // Not a socket row: refused, no exception. (stoul threw on such text.)
    ConnectionEntry c;
    for (const char* bad : { "", "   0:", "   0: 0100007F:0016", "   0: 0100007F:0016 00000000:0000",
                             "   0: 0100007F 00000000:0000 0A", "   0: 0100007F: 00000000:0000 0A",
                             "   0: 0100007F:zz 00000000:0000 0A", "   0: 010000:0016 00000000:0000 0A",
                             "   0: 0100007F:0016 00000000:0000 xx", "   0: 0100007F:10016 00000000:0000 0A" }) {
        bool ok = true;
        CHECK_NOTHROW(ok = ConnectionScanner::parse_proc_net_row(bad, c));
        CHECK(!ok);
    }
    CHECK_NOTHROW(scanner.scan());

    TEST_MAIN_RETURN();
}
#endif
