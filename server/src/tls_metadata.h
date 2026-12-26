#ifndef SCS_TLS_METADATA_H
#define SCS_TLS_METADATA_H

// =============================================================================
// SCS SIEM -- TLS metadata ingest and detections (HAN-189)
// =============================================================================
// Agents forward lines written by the passive scs-tls-meta collector as
// MSG_LOG_BATCH records with source "tls-metadata". Each line is one TLS
// handshake: SNI, JA3/JA4, JA3S/JA4S and, for TLS 1.2 and older, the server
// certificate. Nothing is decrypted anywhere in this path.
//
// Every handshake is stored as a security event (rule tls_metadata) and checked:
//   tls_known_bad_ja3     JA3 (or JA4) on the known-bad list (abuse.ch SSLBL)
//   tls_bad_cert_external self-signed or expired certificate from an external server
//   tls_no_sni_raw_ip     TLS to an address with no server name
//   tls_rare_sni          server name not seen before on this server, after warm-up
//   tls_periodic_beacon   repeated handshakes to one destination at regular intervals
// Input comes from agents and is treated as untrusted: sizes are capped and
// fields are sanitised before they are stored.
// =============================================================================

#include <cstdint>
#include <cstdio>
#include <ctime>
#include <cmath>
#include <fstream>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <vector>
#include <algorithm>
#include <sstream>

namespace tlsmeta_srv {

constexpr size_t kMaxLine = 4096;
constexpr size_t kMaxField = 200;

struct TlsEvent {
    bool ok = false;
    int64_t ts_ms = 0;
    std::string src_ip, dst_ip;
    int src_port = 0, dst_port = 0;
    std::string sni, ja3, ja4, ja3s, ja4s, tls_version;
    bool cert_seen = false;
    std::string cert_subject, cert_issuer, cert_not_before, cert_not_after, cert_sha256;
    bool cert_self_signed = false, cert_expired = false;
};

inline std::string sanitize(const std::string& s, size_t max = kMaxField) {
    std::string o;
    for (unsigned char c : s) {
        if (c < 0x20 || c == 0x7f) continue;
        o.push_back(static_cast<char>(c));
        if (o.size() >= max) break;
    }
    return o;
}

// Minimal reader for one flat JSON object with string, integer and boolean values.
class FlatJson {
public:
    explicit FlatJson(const std::string& s) : s_(s) {}
    bool parse() {
        size_t i = skip(0);
        if (i >= s_.size() || s_[i] != '{') return false;
        ++i;
        for (;;) {
            i = skip(i);
            if (i >= s_.size()) return false;
            if (s_[i] == '}') return true;
            if (s_[i] != '"') return false;
            std::string key;
            if (!str(i, key)) return false;
            i = skip(i);
            if (i >= s_.size() || s_[i] != ':') return false;
            i = skip(i + 1);
            if (i >= s_.size()) return false;
            if (s_[i] == '"') {
                std::string v;
                if (!str(i, v)) return false;
                strs_[key] = v;
            } else if (s_.compare(i, 4, "true") == 0) { bools_[key] = true; i += 4; }
            else if (s_.compare(i, 5, "false") == 0) { bools_[key] = false; i += 5; }
            else if (s_[i] == '-' || (s_[i] >= '0' && s_[i] <= '9')) {
                size_t st = i;
                if (s_[i] == '-') ++i;
                while (i < s_.size() && s_[i] >= '0' && s_[i] <= '9') ++i;
                if (i == st || (i == st + 1 && s_[st] == '-')) return false;
                if (i - st > 18) return false;
                nums_[key] = std::strtoll(s_.c_str() + st, nullptr, 10);
            } else return false;
            if (strs_.size() + nums_.size() + bools_.size() > 64) return false;
            i = skip(i);
            if (i < s_.size() && s_[i] == ',') { ++i; continue; }
            if (i < s_.size() && s_[i] == '}') return true;
            return false;
        }
    }
    std::string s(const std::string& k) const { auto it = strs_.find(k); return it == strs_.end() ? "" : it->second; }
    int64_t n(const std::string& k) const { auto it = nums_.find(k); return it == nums_.end() ? 0 : it->second; }
    bool b(const std::string& k) const { auto it = bools_.find(k); return it != bools_.end() && it->second; }
    bool has(const std::string& k) const { return strs_.count(k) || nums_.count(k) || bools_.count(k); }
private:
    size_t skip(size_t i) const { while (i < s_.size() && (s_[i] == ' ' || s_[i] == '\t' || s_[i] == '\r')) ++i; return i; }
    bool str(size_t& i, std::string& out) {
        if (s_[i] != '"') return false;
        ++i;
        while (i < s_.size()) {
            char c = s_[i++];
            if (c == '"') return true;
            if (c == '\\') {
                if (i >= s_.size()) return false;
                char e = s_[i++];
                switch (e) {
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/': out.push_back('/'); break;
                    case 'n': case 't': case 'r': case 'b': case 'f': out.push_back(' '); break;
                    case 'u': {
                        if (i + 4 > s_.size()) return false;
                        unsigned v = 0;
                        for (int k = 0; k < 4; ++k) {
                            char h = s_[i + k];
                            v <<= 4;
                            if (h >= '0' && h <= '9') v |= h - '0';
                            else if (h >= 'a' && h <= 'f') v |= h - 'a' + 10;
                            else if (h >= 'A' && h <= 'F') v |= h - 'A' + 10;
                            else return false;
                        }
                        i += 4;
                        out.push_back(v < 0x80 && v >= 0x20 ? static_cast<char>(v) : '?');
                        break;
                    }
                    default: return false;
                }
            } else out.push_back(c);
            if (out.size() > 1024) return false;
        }
        return false;
    }
    const std::string& s_;
    std::map<std::string, std::string> strs_;
    std::map<std::string, int64_t> nums_;
    std::map<std::string, bool> bools_;
};

inline bool is_hex(const std::string& s, size_t n) {
    if (s.size() != n) return false;
    for (char c : s) if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    return true;
}

inline bool valid_ja4(const std::string& s) {
    if (s.empty()) return true;
    if (s.size() < 20 || s.size() > 64) return false;
    for (char c : s) if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || c == '_')) return false;
    return true;
}

inline bool valid_ip_text(const std::string& s) {
    if (s.empty() || s.size() > 45) return false;
    for (char c : s) if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') || c == '.' || c == ':')) return false;
    return true;
}

inline TlsEvent parse_tls_line(const std::string& line) {
    TlsEvent e;
    if (line.size() > kMaxLine) return e;
    FlatJson j(line);
    if (!j.parse()) return e;
    if (j.s("event_type") != "tls_metadata") return e;
    e.ts_ms = j.n("ts_ms");
    e.src_ip = j.s("src_ip");
    e.dst_ip = j.s("dst_ip");
    if (!valid_ip_text(e.src_ip) || !valid_ip_text(e.dst_ip)) return e;
    e.src_port = static_cast<int>(j.n("src_port"));
    e.dst_port = static_cast<int>(j.n("dst_port"));
    if (e.src_port < 0 || e.src_port > 65535 || e.dst_port < 0 || e.dst_port > 65535) return e;
    e.sni = sanitize(j.s("sni"), 255);
    e.ja3 = j.s("ja3");
    e.ja3s = j.s("ja3s");
    if (!e.ja3.empty() && !is_hex(e.ja3, 32)) return e;
    if (!e.ja3s.empty() && !is_hex(e.ja3s, 32)) return e;
    e.ja4 = j.s("ja4");
    e.ja4s = j.s("ja4s");
    if (!valid_ja4(e.ja4) || !valid_ja4(e.ja4s)) return e;
    e.tls_version = sanitize(j.s("tls_version"), 4);
    e.cert_seen = j.b("cert_seen");
    if (e.cert_seen) {
        e.cert_subject = sanitize(j.s("cert_subject"));
        e.cert_issuer = sanitize(j.s("cert_issuer"));
        e.cert_not_before = sanitize(j.s("cert_not_before"), 32);
        e.cert_not_after = sanitize(j.s("cert_not_after"), 32);
        e.cert_sha256 = sanitize(j.s("cert_sha256"), 64);
        e.cert_self_signed = j.b("cert_self_signed");
        e.cert_expired = j.b("cert_expired");
    }
    e.ok = true;
    return e;
}

inline bool parse_ipv4(const std::string& s, uint32_t& out) {
    unsigned a, b, c, d;
    char extra;
    if (std::sscanf(s.c_str(), "%u.%u.%u.%u%c", &a, &b, &c, &d, &extra) != 4) return false;
    if (a > 255 || b > 255 || c > 255 || d > 255) return false;
    out = (a << 24) | (b << 16) | (c << 8) | d;
    return true;
}

// Private, loopback, link-local, CGNAT, multicast and similar are "internal".
inline bool is_external_ip(const std::string& ip) {
    uint32_t v;
    if (parse_ipv4(ip, v)) {
        auto in = [&](uint32_t net, int bits) { uint32_t m = bits == 0 ? 0 : (0xffffffffu << (32 - bits)); return (v & m) == (net & m); };
        if (in(0x0a000000, 8) || in(0xac100000, 12) || in(0xc0a80000, 16) || in(0x7f000000, 8) ||
            in(0xa9fe0000, 16) || in(0x64400000, 10) || in(0x00000000, 8) || in(0xc0000000, 24) ||
            in(0xc6120000, 15) || in(0xe0000000, 4) || in(0xf0000000, 4)) return false;
        return true;
    }
    std::string l = ip;
    std::transform(l.begin(), l.end(), l.begin(), [](unsigned char c) { return std::tolower(c); });
    if (l == "::1" || l == "::") return false;
    if (l.rfind("fe8", 0) == 0 || l.rfind("fe9", 0) == 0 || l.rfind("fea", 0) == 0 || l.rfind("feb", 0) == 0) return false;
    if (l.rfind("fc", 0) == 0 || l.rfind("fd", 0) == 0) return false;
    if (l.rfind("ff", 0) == 0) return false;
    return ip.find(':') != std::string::npos;
}

struct Detection {
    std::string rule;       // security_events.rule_name
    std::string severity;
    std::string category;
    std::string sub_type;   // threat_detections.sub_type
    std::string mitre_id, mitre_name, mitre_tactic;
    std::string description;
    double confidence = 0.7;
};

struct DetectorConfig {
    bool enabled = true;
    std::string bad_list_file;        // JA3 / JA4 known-bad list
    bool bad_fingerprint = true;
    bool bad_cert = true;
    bool no_sni = true;
    bool rare_sni = true;
    int rare_warmup = 200;            // handshakes seen before rare-SNI alerts start
    bool beacon = true;
    int beacon_min_intervals = 6;
    double beacon_max_cv = 0.15;
    double beacon_min_interval_s = 10.0;
    double beacon_max_interval_s = 3600.0;
    int alert_cooldown_s = 1800;      // one alert per (device, rule, indicator) in this time
};

class Detector {
public:
    explicit Detector(DetectorConfig cfg) : cfg_(std::move(cfg)) { load_bad_list(); }

    size_t bad_list_size() const { return bad_.size(); }
    const DetectorConfig& config() const { return cfg_; }

    void load_bad_list() {
        bad_.clear();
        if (cfg_.bad_list_file.empty()) return;
        std::ifstream f(cfg_.bad_list_file);
        std::string line;
        while (std::getline(f, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            size_t h = line.find('#');
            // keep '#' comments only when at start; reasons never contain '#'
            if (h == 0) continue;
            if (line.empty()) continue;
            std::string fp = line.substr(0, line.find(','));
            std::string reason;
            size_t c1 = line.find(',');
            if (c1 != std::string::npos) {
                size_t c2 = line.find(',', c1 + 1);
                size_t c3 = c2 == std::string::npos ? std::string::npos : line.find(',', c2 + 1);
                if (c3 != std::string::npos) reason = line.substr(c3 + 1);
                else if (c2 != std::string::npos) reason = line.substr(c2 + 1);
                else reason = line.substr(c1 + 1);
            }
            std::transform(fp.begin(), fp.end(), fp.begin(), [](unsigned char c) { return std::tolower(c); });
            while (!fp.empty() && fp.back() == ' ') fp.pop_back();
            if (fp.empty()) continue;
            bad_[fp] = sanitize(reason, 80);
        }
    }

    // Returns detections for one handshake. Thread safe.
    std::vector<Detection> evaluate(int32_t device_id, const TlsEvent& e, int64_t now_ms) {
        std::vector<Detection> out;
        if (!cfg_.enabled) return out;
        std::lock_guard<std::mutex> lock(mu_);
        ++seen_;

        if (cfg_.bad_fingerprint) {
            for (const auto& fp : {e.ja3, e.ja4}) {
                if (fp.empty()) continue;
                auto it = bad_.find(fp);
                if (it == bad_.end()) continue;
                Detection d;
                d.rule = "tls_known_bad_ja3"; d.severity = "high"; d.category = "tls_metadata";
                d.sub_type = "known_bad_fingerprint"; d.confidence = 0.85;
                d.mitre_id = "T1071.001"; d.mitre_name = "Web Protocols"; d.mitre_tactic = "Command and Control";
                d.description = "TLS client fingerprint " + fp + " is on the known-bad list" +
                                (it->second.empty() ? "" : " (" + it->second + ")") + ": " + e.src_ip + " -> " +
                                e.dst_ip + ":" + std::to_string(e.dst_port) + (e.sni.empty() ? "" : " sni=" + e.sni);
                if (cooldown_ok(device_id, d.rule, fp + "|" + e.src_ip, now_ms)) out.push_back(d);
                break;
            }
        }

        if (cfg_.bad_cert && e.cert_seen && (e.cert_self_signed || e.cert_expired) && is_external_ip(e.dst_ip)) {
            Detection d;
            d.rule = "tls_bad_cert_external"; d.severity = "medium"; d.category = "tls_metadata";
            d.sub_type = e.cert_expired ? "expired_cert" : "self_signed_cert"; d.confidence = 0.6;
            d.mitre_id = "T1573"; d.mitre_name = "Encrypted Channel"; d.mitre_tactic = "Command and Control";
            d.description = std::string(e.cert_expired ? "Expired" : "Self-signed") + " certificate from external server " +
                            e.dst_ip + ":" + std::to_string(e.dst_port) + (e.sni.empty() ? "" : " sni=" + e.sni) +
                            " subject=" + e.cert_subject + " issuer=" + e.cert_issuer + " not_after=" + e.cert_not_after;
            if (cooldown_ok(device_id, d.rule, e.dst_ip + "|" + e.cert_sha256, now_ms)) out.push_back(d);
        }

        if (cfg_.no_sni && e.sni.empty() && is_external_ip(e.dst_ip)) {
            Detection d;
            d.rule = "tls_no_sni_raw_ip"; d.severity = "low"; d.category = "tls_metadata";
            d.sub_type = "no_sni"; d.confidence = 0.4;
            d.mitre_id = "T1071"; d.mitre_name = "Application Layer Protocol"; d.mitre_tactic = "Command and Control";
            d.description = "TLS without a server name to " + e.dst_ip + ":" + std::to_string(e.dst_port) +
                            " from " + e.src_ip + " ja4=" + e.ja4;
            if (cooldown_ok(device_id, d.rule, e.src_ip + "|" + e.dst_ip, now_ms)) out.push_back(d);
        }

        if (!e.sni.empty()) {
            auto& cnt = sni_counts_[e.sni];
            bool first = cnt == 0;
            if (cnt < 1000000) ++cnt;
            if (cfg_.rare_sni && first && seen_ > static_cast<uint64_t>(cfg_.rare_warmup)) {
                Detection d;
                d.rule = "tls_rare_sni"; d.severity = "low"; d.category = "tls_metadata";
                d.sub_type = "rare_sni"; d.confidence = 0.35;
                d.mitre_id = "T1071.001"; d.mitre_name = "Web Protocols"; d.mitre_tactic = "Command and Control";
                d.description = "Server name not seen before: " + e.sni + " (" + e.src_ip + " -> " + e.dst_ip + ")";
                if (sni_counts_.size() < 200000) out.push_back(d);
            }
            if (sni_counts_.size() > 200000) sni_counts_.clear();
        }

        if (cfg_.beacon) {
            std::string key = std::to_string(device_id) + "|" + e.src_ip + "|" + e.dst_ip + "|" + std::to_string(e.dst_port) + "|" + e.sni;
            auto& t = beacon_[key];
            int64_t ts = e.ts_ms > 0 ? e.ts_ms : now_ms;
            if (t.empty() || ts > t.back()) t.push_back(ts);
            if (t.size() > static_cast<size_t>(cfg_.beacon_min_intervals + 3)) t.erase(t.begin());
            if (static_cast<int>(t.size()) >= cfg_.beacon_min_intervals + 1) {
                std::vector<double> iv;
                for (size_t i = 1; i < t.size(); ++i) iv.push_back((t[i] - t[i - 1]) / 1000.0);
                double mean = 0;
                for (double x : iv) mean += x;
                mean /= iv.size();
                double var = 0;
                for (double x : iv) var += (x - mean) * (x - mean);
                var /= iv.size();
                double cv = mean > 0 ? std::sqrt(var) / mean : 1e9;
                if (mean >= cfg_.beacon_min_interval_s && mean <= cfg_.beacon_max_interval_s && cv <= cfg_.beacon_max_cv) {
                    Detection d;
                    d.rule = "tls_periodic_beacon"; d.severity = "medium"; d.category = "tls_metadata";
                    d.sub_type = "periodic_tls"; d.confidence = 0.55;
                    d.mitre_id = "T1071.001"; d.mitre_name = "Web Protocols"; d.mitre_tactic = "Command and Control";
                    char b[64];
                    std::snprintf(b, sizeof b, "every %.0fs, jitter %.0f%%", mean, cv * 100);
                    d.description = "Regular TLS connections from " + e.src_ip + " to " + e.dst_ip + ":" +
                                    std::to_string(e.dst_port) + (e.sni.empty() ? "" : " sni=" + e.sni) + " " + b +
                                    " (" + std::to_string(iv.size()) + " intervals)";
                    if (cooldown_ok(device_id, d.rule, key, now_ms)) out.push_back(d);
                }
            }
            if (beacon_.size() > 100000) beacon_.clear();
        }
        return out;
    }

    uint64_t seen() const { return seen_; }

private:
    bool cooldown_ok(int32_t device_id, const std::string& rule, const std::string& ind, int64_t now_ms) {
        std::string k = std::to_string(device_id) + "|" + rule + "|" + ind;
        auto it = last_alert_.find(k);
        if (it != last_alert_.end() && now_ms - it->second < cfg_.alert_cooldown_s * 1000LL) return false;
        last_alert_[k] = now_ms;
        if (last_alert_.size() > 100000) last_alert_.clear();
        return true;
    }
    DetectorConfig cfg_;
    std::mutex mu_;
    std::map<std::string, std::string> bad_;
    std::map<std::string, uint32_t> sni_counts_;
    std::map<std::string, std::vector<int64_t>> beacon_;
    std::map<std::string, int64_t> last_alert_;
    uint64_t seen_ = 0;
};

// Compact one-line summary stored in security_events.matched_text (<= 512).
inline std::string summarize(const TlsEvent& e) {
    std::ostringstream o;
    o << "tls_metadata " << e.src_ip << ":" << e.src_port << " -> " << e.dst_ip << ":" << e.dst_port
      << " sni=" << (e.sni.empty() ? "-" : e.sni)
      << " ja3=" << e.ja3 << " ja4=" << e.ja4
      << " ja3s=" << (e.ja3s.empty() ? "-" : e.ja3s) << " ja4s=" << (e.ja4s.empty() ? "-" : e.ja4s)
      << " ver=" << e.tls_version;
    if (e.cert_seen) {
        o << " cert_subject=\"" << e.cert_subject << "\" cert_issuer=\"" << e.cert_issuer
          << "\" not_after=" << e.cert_not_after
          << " self_signed=" << (e.cert_self_signed ? "yes" : "no")
          << " expired=" << (e.cert_expired ? "yes" : "no");
    } else {
        o << " cert=not_visible";
    }
    std::string s = o.str();
    if (s.size() > 512) s.resize(512);
    return s;
}

}  // namespace tlsmeta_srv

#endif
