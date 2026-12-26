// =============================================================================
// scs-tls-meta -- passive TLS handshake metadata collector for SCS SIEM (HAN-189)
// =============================================================================
// Opens one AF_PACKET socket and only receives on it. It never sends, blocks,
// drops or rewrites a packet, and it holds no keys: it reads the clear parts of
// TLS handshakes (SNI, JA3/JA4, JA3S/JA4S, and the certificate when the server
// still sends it in the clear, i.e. TLS 1.2 and older) and writes one JSON line
// per handshake to a file that the SCS SIEM agent forwards.
//
//   scs-tls-meta --interface eth0 --out /var/log/scs-tls-meta/tls.jsonl
//   scs-tls-meta --read capture.pcap --out -        (offline, for tests)
// =============================================================================

#include "tls_handshake.h"

#include <arpa/inet.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/filter.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>
#include <signal.h>
#include <errno.h>

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <sstream>

using namespace tlsmeta;

static volatile sig_atomic_t g_stop = 0;
static void on_signal(int) { g_stop = 1; }

struct Options {
    std::string iface;
    std::string out = "/var/log/scs-tls-meta/tls.jsonl";
    std::string read_pcap;
    std::set<uint16_t> ports = {443, 8443, 65432};
    bool all_ports = false;
    bool promisc = false;
    size_t max_flows = 4096;
    int flow_timeout_s = 20;
    long long max_bytes = 32LL * 1024 * 1024;
    int max_files = 3;
    int stats_s = 300;
};

struct Endpoint {
    std::string ip;
    uint16_t port = 0;
    bool operator<(const Endpoint& o) const { return ip < o.ip || (ip == o.ip && port < o.port); }
    bool operator==(const Endpoint& o) const { return ip == o.ip && port == o.port; }
};

struct Flow {
    Endpoint client, server;
    bool have_client = false;
    HandshakeStream cs, sc;
    // TCP reassembly per direction: next expected seq and a little out-of-order room.
    bool c_seq_init = false, s_seq_init = false;
    uint32_t c_next = 0, s_next = 0;
    std::map<uint32_t, std::string> c_ooo, s_ooo;
    ClientHelloInfo ch;
    ServerHelloInfo sh;
    CertInfo cert;
    bool ch_done = false, sh_done = false, cert_done = false;
    bool tls13 = false;
    bool emitted = false;
    int64_t first_ms = 0;
    int64_t last_ms = 0;
    std::string start_iso;
};

static std::string iso_time(int64_t ms) {
    time_t t = static_cast<time_t>(ms / 1000);
    struct tm tmv {};
    gmtime_r(&t, &tmv);
    char b[80];
    std::snprintf(b, sizeof b, "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ", tmv.tm_year + 1900, tmv.tm_mon + 1,
                  tmv.tm_mday, tmv.tm_hour, tmv.tm_min, tmv.tm_sec, static_cast<int>(ms % 1000));
    return b;
}

static std::string json_str(const std::string& s) {
    std::string o = "\"";
    for (unsigned char c : s) {
        if (c == '"' || c == '\\') { o.push_back('\\'); o.push_back(static_cast<char>(c)); }
        else if (c < 0x20 || c >= 0x7f) { char b[8]; std::snprintf(b, sizeof b, "\\u%04x", c); o += b; }
        else o.push_back(static_cast<char>(c));
    }
    o.push_back('"');
    return o;
}

class Output {
public:
    Output(std::string path, long long max_bytes, int max_files)
        : path_(std::move(path)), max_bytes_(max_bytes), max_files_(max_files) {}
    bool open() {
        if (path_ == "-") { fp_ = stdout; return true; }
        fp_ = std::fopen(path_.c_str(), "a");
        if (fp_) { fchmod(fileno(fp_), 0640); size_ = file_size(); }
        return fp_ != nullptr;
    }
    void line(const std::string& s) {
        if (!fp_) return;
        std::fputs(s.c_str(), fp_);
        std::fputc('\n', fp_);
        std::fflush(fp_);
        size_ += static_cast<long long>(s.size()) + 1;
        if (path_ != "-" && size_ >= max_bytes_) rotate();
    }
    long long lines = 0;
private:
    long long file_size() { struct stat st {}; return stat(path_.c_str(), &st) == 0 ? st.st_size : 0; }
    void rotate() {
        std::fclose(fp_);
        fp_ = nullptr;
        for (int i = max_files_; i >= 1; --i) {
            std::string from = i == 1 ? path_ : path_ + "." + std::to_string(i - 1);
            std::string to = path_ + "." + std::to_string(i);
            if (i == max_files_) unlink(to.c_str());  // our own rotated copy only
            rename(from.c_str(), to.c_str());
        }
        fp_ = std::fopen(path_.c_str(), "a");
        if (fp_) fchmod(fileno(fp_), 0640);
        size_ = 0;
    }
    std::string path_;
    long long max_bytes_;
    int max_files_;
    FILE* fp_ = nullptr;
    long long size_ = 0;
};

struct Stats {
    long long packets = 0, tcp = 0, flows = 0, events = 0, dropped_flows = 0, not_tls = 0;
};

class Collector {
public:
    Collector(const Options& o, Output& out) : opt_(o), out_(out) {}

    void packet(const uint8_t* p, size_t n, int64_t ts_ms) {
        stats_.packets++;
        if (n < 14) return;
        size_t off = 12;
        uint16_t etype = static_cast<uint16_t>((p[off] << 8) | p[off + 1]);
        off += 2;
        for (int vlan = 0; vlan < 2 && (etype == 0x8100 || etype == 0x88a8); ++vlan) {
            if (n < off + 4) return;
            etype = static_cast<uint16_t>((p[off + 2] << 8) | p[off + 3]);
            off += 4;
        }
        Endpoint src, dst;
        uint8_t proto = 0;
        const uint8_t* l4 = nullptr;
        size_t l4n = 0;
        char buf[INET6_ADDRSTRLEN];
        if (etype == 0x0800) {
            if (n < off + 20) return;
            const uint8_t* ip = p + off;
            size_t ihl = (ip[0] & 0x0f) * 4;
            if (ihl < 20 || n < off + ihl) return;
            uint16_t frag = static_cast<uint16_t>(((ip[6] & 0x1f) << 8) | ip[7]);
            if (frag != 0) return;  // fragments are not reassembled
            size_t tot = static_cast<size_t>((ip[2] << 8) | ip[3]);
            proto = ip[9];
            inet_ntop(AF_INET, ip + 12, buf, sizeof buf); src.ip = buf;
            inet_ntop(AF_INET, ip + 16, buf, sizeof buf); dst.ip = buf;
            l4 = ip + ihl;
            size_t avail = n - off - ihl;
            size_t iplen = tot >= ihl ? tot - ihl : 0;
            l4n = std::min(avail, iplen ? iplen : avail);
        } else if (etype == 0x86dd) {
            if (n < off + 40) return;
            const uint8_t* ip = p + off;
            proto = ip[6];
            inet_ntop(AF_INET6, ip + 8, buf, sizeof buf); src.ip = buf;
            inet_ntop(AF_INET6, ip + 24, buf, sizeof buf); dst.ip = buf;
            size_t plen = static_cast<size_t>((ip[4] << 8) | ip[5]);
            l4 = ip + 40;
            size_t avail = n - off - 40;
            l4n = std::min(avail, plen ? plen : avail);
            // Skip hop-by-hop, routing and destination options. Fragments are skipped.
            for (int k = 0; k < 4 && (proto == 0 || proto == 43 || proto == 60); ++k) {
                if (l4n < 2) return;
                size_t hl = (static_cast<size_t>(l4[1]) + 1) * 8;
                if (l4n < hl) return;
                proto = l4[0]; l4 += hl; l4n -= hl;
            }
            if (proto == 44) return;
        } else {
            return;
        }
        if (proto != 6 || l4n < 20) return;
        stats_.tcp++;
        size_t doff = (l4[12] >> 4) * 4;
        if (doff < 20 || l4n < doff) return;
        src.port = static_cast<uint16_t>((l4[0] << 8) | l4[1]);
        dst.port = static_cast<uint16_t>((l4[2] << 8) | l4[3]);
        uint32_t seq = (static_cast<uint32_t>(l4[4]) << 24) | (static_cast<uint32_t>(l4[5]) << 16) |
                       (static_cast<uint32_t>(l4[6]) << 8) | l4[7];
        uint8_t flags = l4[13];
        const uint8_t* pl = l4 + doff;
        size_t pn = l4n - doff;
        bool fin_rst = (flags & 0x05) != 0;

        if (!opt_.all_ports && !opt_.ports.count(src.port) && !opt_.ports.count(dst.port)) return;

        // Key: ordered pair of endpoints.
        std::string key = src < dst ? src.ip + ":" + std::to_string(src.port) + "-" + dst.ip + ":" + std::to_string(dst.port)
                                    : dst.ip + ":" + std::to_string(dst.port) + "-" + src.ip + ":" + std::to_string(src.port);
        auto it = flows_.find(key);
        if (it == flows_.end()) {
            if (pn == 0) return;
            // Only start a flow on something that looks like a TLS handshake record.
            if (!(pl[0] == 22 && pn >= 3 && pl[1] == 3)) return;
            if (flows_.size() >= opt_.max_flows) { expire(ts_ms, true); }
            if (flows_.size() >= opt_.max_flows) { stats_.dropped_flows++; return; }
            Flow f;
            f.first_ms = ts_ms;
            f.start_iso = iso_time(ts_ms);
            it = flows_.emplace(key, std::move(f)).first;
            stats_.flows++;
        }
        Flow& f = it->second;
        f.last_ms = ts_ms;

        if (pn > 0) {
            bool from_client;
            if (!f.have_client) {
                // The first TLS handshake message tells who the client is.
                bool is_ch = pn >= 6 && pl[0] == 22 && pl[5] == 1;
                f.have_client = true;
                if (is_ch) { f.client = src; f.server = dst; }
                else { f.client = dst; f.server = src; }
            }
            from_client = (src == f.client);
            if (from_client) reassemble(f.cs, f.c_seq_init, f.c_next, f.c_ooo, seq, pl, pn);
            else reassemble(f.sc, f.s_seq_init, f.s_next, f.s_ooo, seq, pl, pn);
            process(f, ts_ms);
        }
        if (fin_rst && !f.emitted) emit(f, ts_ms);
        if (fin_rst || f.emitted) {
            if (f.emitted) flows_.erase(it);
        }
    }

    void expire(int64_t now_ms, bool force_oldest = false) {
        int64_t oldest = 0;
        std::string oldest_key;
        for (auto it = flows_.begin(); it != flows_.end();) {
            Flow& f = it->second;
            if (now_ms - f.last_ms > opt_.flow_timeout_s * 1000LL || (force_oldest && false)) {
                if (!f.emitted) emit(f, now_ms);
                it = flows_.erase(it);
                continue;
            }
            if (oldest_key.empty() || f.last_ms < oldest) { oldest = f.last_ms; oldest_key = it->first; }
            ++it;
        }
        if (force_oldest && flows_.size() >= opt_.max_flows && !oldest_key.empty()) {
            auto it = flows_.find(oldest_key);
            if (it != flows_.end()) { if (!it->second.emitted) emit(it->second, now_ms); flows_.erase(it); }
        }
    }

    void flush_all(int64_t now_ms) {
        for (auto& kv : flows_) if (!kv.second.emitted) emit(kv.second, now_ms);
        flows_.clear();
    }

    Stats stats_;

private:
    static void reassemble(HandshakeStream& hs, bool& init, uint32_t& next, std::map<uint32_t, std::string>& ooo,
                           uint32_t seq, const uint8_t* pl, size_t pn) {
        if (!init) { init = true; next = seq; }
        int32_t delta = static_cast<int32_t>(seq - next);
        if (delta > 0) {
            if (ooo.size() < 16) ooo[seq] = std::string(reinterpret_cast<const char*>(pl), pn);
            return;
        }
        size_t skip = static_cast<size_t>(-delta);
        if (skip >= pn) return;  // retransmission
        hs.feed(pl + skip, pn - skip);
        next = seq + static_cast<uint32_t>(pn);
        // Drain anything that now follows.
        for (;;) {
            auto it = ooo.find(next);
            if (it == ooo.end()) {
                // overlap?
                bool found = false;
                for (auto j = ooo.begin(); j != ooo.end(); ++j) {
                    int32_t d = static_cast<int32_t>(j->first - next);
                    if (d < 0 && static_cast<size_t>(-d) < j->second.size()) {
                        size_t s = static_cast<size_t>(-d);
                        hs.feed(reinterpret_cast<const uint8_t*>(j->second.data()) + s, j->second.size() - s);
                        next = j->first + static_cast<uint32_t>(j->second.size());
                        ooo.erase(j);
                        found = true;
                        break;
                    }
                    if (d < 0) { ooo.erase(j); found = true; break; }
                }
                if (!found) break;
                continue;
            }
            hs.feed(reinterpret_cast<const uint8_t*>(it->second.data()), it->second.size());
            next += static_cast<uint32_t>(it->second.size());
            ooo.erase(it);
        }
    }

    void process(Flow& f, int64_t ts_ms) {
        std::vector<uint8_t> msg;
        if (!f.ch_done) {
            if (f.cs.failed()) { stats_.not_tls++; f.emitted = true; return; }
            while (!f.ch_done && f.cs.next_message(msg)) {
                if (msg.empty() || msg[0] != 1) continue;
                f.ch = parse_client_hello(msg.data(), msg.size());
                f.ch_done = f.ch.ok;
            }
        }
        while (f.sc.next_message(msg)) {
            if (msg.empty()) continue;
            if (msg[0] == 2 && !f.sh_done) {
                auto sh = parse_server_hello(msg.data(), msg.size());
                if (sh.ok && !sh.hello_retry) { f.sh = sh; f.sh_done = true; }
                if (sh.ok && negotiated_version_server(sh) == 0x0304) f.tls13 = true;
            } else if (msg[0] == 11 && !f.cert_done && !f.tls13) {
                f.cert = parse_certificate(msg.data(), msg.size(), static_cast<time_t>(ts_ms / 1000));
                f.cert_done = true;
            }
        }
        if (f.ch_done && f.sh_done && (f.cert_done || f.tls13 || f.sc.encrypted() || f.sc.saw_ccs())) emit(f, ts_ms);
    }

    void emit(Flow& f, int64_t) {
        if (f.emitted) return;
        f.emitted = true;
        if (!f.ch_done) return;
        std::ostringstream o;
        o << "{\"event_type\":\"tls_metadata\",\"ts\":" << json_str(f.start_iso)
          << ",\"ts_ms\":" << f.first_ms
          << ",\"src_ip\":" << json_str(f.client.ip) << ",\"src_port\":" << f.client.port
          << ",\"dst_ip\":" << json_str(f.server.ip) << ",\"dst_port\":" << f.server.port
          << ",\"sni\":" << json_str(f.ch.sni)
          << ",\"ja3\":" << json_str(ja3(f.ch))
          << ",\"ja4\":" << json_str(ja4(f.ch));
        if (f.sh_done) {
            uint16_t v = negotiated_version_server(f.sh);
            o << ",\"ja3s\":" << json_str(ja3s(f.sh)) << ",\"ja4s\":" << json_str(ja4s(f.sh))
              << ",\"tls_version\":" << json_str(version_code(v));
        } else {
            o << ",\"ja3s\":\"\",\"ja4s\":\"\",\"tls_version\":" << json_str(version_code(negotiated_version_client(f.ch)));
        }
        o << ",\"cert_seen\":" << (f.cert.seen ? "true" : "false");
        if (f.cert.seen) {
            o << ",\"cert_subject\":" << json_str(f.cert.subject)
              << ",\"cert_issuer\":" << json_str(f.cert.issuer)
              << ",\"cert_not_before\":" << json_str(f.cert.not_before)
              << ",\"cert_not_after\":" << json_str(f.cert.not_after)
              << ",\"cert_self_signed\":" << (f.cert.self_signed ? "true" : "false")
              << ",\"cert_expired\":" << (f.cert.expired ? "true" : "false")
              << ",\"cert_sha256\":" << json_str(f.cert.sha256);
        }
        o << "}";
        std::string s = o.str();
        if (s.size() > 4000) return;
        out_.line(s);
        out_.lines++;
        stats_.events++;
    }

    const Options& opt_;
    Output& out_;
    std::map<std::string, Flow> flows_;
};

static bool read_pcap(const std::string& path, Collector& c) {
    std::ifstream f(path, std::ios::binary);
    if (!f) { std::cerr << "cannot open " << path << "\n"; return false; }
    uint8_t gh[24];
    f.read(reinterpret_cast<char*>(gh), 24);
    if (f.gcount() != 24) return false;
    uint32_t magic = static_cast<uint32_t>(gh[0]) | (static_cast<uint32_t>(gh[1]) << 8) | (static_cast<uint32_t>(gh[2]) << 16) | (static_cast<uint32_t>(gh[3]) << 24);
    bool swap = false, ns = false;
    if (magic == 0xa1b2c3d4) {}
    else if (magic == 0xd4c3b2a1) swap = true;
    else if (magic == 0xa1b23c4d) ns = true;
    else if (magic == 0x4d3cb2a1) { swap = true; ns = true; }
    else { std::cerr << "not a pcap file\n"; return false; }
    auto rd32 = [&](const uint8_t* b) {
        return swap ? (static_cast<uint32_t>(b[3]) | (static_cast<uint32_t>(b[2]) << 8) | (static_cast<uint32_t>(b[1]) << 16) | (static_cast<uint32_t>(b[0]) << 24))
                    : (static_cast<uint32_t>(b[0]) | (static_cast<uint32_t>(b[1]) << 8) | (static_cast<uint32_t>(b[2]) << 16) | (static_cast<uint32_t>(b[3]) << 24));
    };
    uint32_t linktype = rd32(gh + 20);
    if (linktype != 1) { std::cerr << "only Ethernet captures are read\n"; return false; }
    int64_t last = 0;
    while (f) {
        uint8_t ph[16];
        f.read(reinterpret_cast<char*>(ph), 16);
        if (f.gcount() != 16) break;
        uint32_t sec = rd32(ph), frac = rd32(ph + 4), incl = rd32(ph + 8);
        if (incl > 262144) break;
        std::vector<uint8_t> pkt(incl);
        f.read(reinterpret_cast<char*>(pkt.data()), incl);
        if (static_cast<uint32_t>(f.gcount()) != incl) break;
        last = static_cast<int64_t>(sec) * 1000 + (ns ? frac / 1000000 : frac / 1000);
        c.packet(pkt.data(), pkt.size(), last);
    }
    c.flush_all(last);
    return true;
}


// Kernel filter: only TCP over IPv4/IPv6 (VLAN-tagged frames are passed and
// checked in user space). Most traffic on a busy host is UDP, and dropping it
// in the kernel keeps the collector's CPU low. Compiled from:
// (ether proto 0x0800 and ip proto 6) or (ether proto 0x86dd and ip6 proto 6)
// or ether proto 0x8100 or ether proto 0x88a8
static void attach_tcp_filter(int fd) {
    sock_filter code[] = {
        { 0x28, 0, 0, 0x0000000c },
        { 0x15, 0, 2, 0x00000800 },
        { 0x30, 0, 0, 0x00000017 },
        { 0x15, 8, 9, 0x00000006 },
        { 0x15, 0, 5, 0x000086dd },
        { 0x30, 0, 0, 0x00000014 },
        { 0x15, 5, 0, 0x00000006 },
        { 0x15, 0, 5, 0x0000002c },
        { 0x30, 0, 0, 0x00000036 },
        { 0x15, 2, 3, 0x00000006 },
        { 0x15, 1, 0, 0x00008100 },
        { 0x15, 0, 1, 0x000088a8 },
        { 0x06, 0, 0, 0x00040000 },
        { 0x06, 0, 0, 0x00000000 },
    };
    sock_fprog prog {};
    prog.len = static_cast<unsigned short>(sizeof code / sizeof code[0]);
    prog.filter = code;
    if (setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &prog, sizeof prog) < 0)
        std::perror("SO_ATTACH_FILTER (continuing without kernel filter)");
}

static int live(const Options& o, Collector& c) {
    int fd = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, htons(ETH_P_ALL));
    if (fd < 0) { std::perror("socket(AF_PACKET)"); return 2; }
    if (!o.iface.empty()) {
        unsigned idx = if_nametoindex(o.iface.c_str());
        if (!idx) { std::cerr << "no interface " << o.iface << "\n"; close(fd); return 2; }
        sockaddr_ll sll {};
        sll.sll_family = AF_PACKET;
        sll.sll_protocol = htons(ETH_P_ALL);
        sll.sll_ifindex = static_cast<int>(idx);
        if (bind(fd, reinterpret_cast<sockaddr*>(&sll), sizeof sll) < 0) { std::perror("bind"); close(fd); return 2; }
        if (o.promisc) {
            packet_mreq mr {};
            mr.mr_ifindex = static_cast<int>(idx);
            mr.mr_type = PACKET_MR_PROMISC;
            setsockopt(fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mr, sizeof mr);
        }
    }
    attach_tcp_filter(fd);
    int rcvbuf = 4 * 1024 * 1024;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof rcvbuf);
    timeval tv {1, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    std::vector<uint8_t> buf(65536);
    auto now_ms = [] {
        return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
    };
    int64_t last_expire = now_ms(), last_stats = now_ms();
    long long last_events = 0;
    while (!g_stop) {
        ssize_t n = recv(fd, buf.data(), buf.size(), 0);
        int64_t now = now_ms();
        if (n > 0) {
            // Outgoing packets are also delivered; they are part of the host's traffic.
            c.packet(buf.data(), static_cast<size_t>(n), now);
        } else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
            std::perror("recv");
            break;
        }
        if (now - last_expire >= 2000) { c.expire(now); last_expire = now; }
        if (o.stats_s > 0 && now - last_stats >= o.stats_s * 1000LL) {
            tpacket_stats st {};
            socklen_t sl = sizeof st;
            getsockopt(fd, SOL_PACKET, PACKET_STATISTICS, &st, &sl);
            std::cerr << "scs-tls-meta stats packets=" << c.stats_.packets << " tcp=" << c.stats_.tcp
                      << " flows=" << c.stats_.flows << " events=" << c.stats_.events
                      << " events_since_last=" << (c.stats_.events - last_events)
                      << " kernel_drops=" << st.tp_drops << " flow_table_drops=" << c.stats_.dropped_flows << "\n";
            last_events = c.stats_.events;
            last_stats = now;
        }
    }
    c.flush_all(now_ms());
    close(fd);
    return 0;
}

static void usage() {
    std::cerr << "scs-tls-meta --interface IFACE [--promisc] [--out FILE|-] [--ports 443,8443,65432|all]\n"
                 "             [--max-flows N] [--flow-timeout S] [--max-bytes N] [--stats-interval S]\n"
                 "scs-tls-meta --read FILE.pcap [--out FILE|-] [--ports ...]\n"
                 "Passive only: receives copies of packets, never sends or changes traffic.\n";
}

int main(int argc, char** argv) {
    Options o;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        auto next = [&]() -> std::string { if (i + 1 >= argc) { usage(); std::exit(2); } return argv[++i]; };
        if (a == "--interface") o.iface = next();
        else if (a == "--out") o.out = next();
        else if (a == "--read") o.read_pcap = next();
        else if (a == "--promisc") o.promisc = true;
        else if (a == "--max-flows") o.max_flows = static_cast<size_t>(std::stoul(next()));
        else if (a == "--flow-timeout") o.flow_timeout_s = std::stoi(next());
        else if (a == "--max-bytes") o.max_bytes = std::stoll(next());
        else if (a == "--stats-interval") o.stats_s = std::stoi(next());
        else if (a == "--ports") {
            std::string v = next();
            o.ports.clear();
            if (v == "all") o.all_ports = true;
            else {
                std::stringstream ss(v);
                std::string t;
                while (std::getline(ss, t, ',')) if (!t.empty()) o.ports.insert(static_cast<uint16_t>(std::stoi(t)));
            }
        } else if (a == "--version") { std::cout << "scs-tls-meta 1.0 (SCS SIEM TLS metadata, passive)\n"; return 0; }
        else { usage(); return 2; }
    }
    if (o.iface.empty() && o.read_pcap.empty()) { usage(); return 2; }
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    signal(SIGPIPE, SIG_IGN);
    Output out(o.out, o.max_bytes, o.max_files);
    if (!out.open()) { std::cerr << "cannot open output " << o.out << "\n"; return 2; }
    Collector c(o, out);
    if (!o.read_pcap.empty()) {
        bool ok = read_pcap(o.read_pcap, c);
        std::cerr << "packets=" << c.stats_.packets << " flows=" << c.stats_.flows << " events=" << c.stats_.events << "\n";
        return ok ? 0 : 1;
    }
    std::cerr << "scs-tls-meta: passive capture on " << o.iface << (o.promisc ? " (promiscuous)" : "") << "\n";
    return live(o, c);
}
