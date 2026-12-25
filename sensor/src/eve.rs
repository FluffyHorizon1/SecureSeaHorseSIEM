//! Events as JSON lines, in the shape that Suricata calls EVE. Whatever reads
//! this sensor's output can read Suricata's as well.
//!
//! Events hold addresses, counts and names. They never hold payload or the
//! path of a web request, which can contain passwords and tokens.

use crate::decode::{ICMP, ICMPV6, TCP, UDP};
use crate::flow::{App, Direction, End, Flow};
use crate::rules::{Action, Rule};
use std::fmt::Write;

const SECOND: i64 = 1_000_000;

/// Totals since the start.
#[derive(Default)]
pub struct Counts {
    /// Reported by the kernel: packets for this sensor, and those that it had
    /// no room for.
    pub kernel_packets: u64,
    pub kernel_drops: u64,
    pub packets: u64,
    pub bytes: u64,
    pub not_ip: u64,
    pub invalid: u64,
    pub fragments: u64,
    /// Packets that made the program fail. They were skipped.
    pub failures: u64,
    /// Connections open now, and all so far.
    pub flows: u64,
    pub flows_total: u64,
    /// Connections forgotten early to make room.
    pub evicted: u64,
    /// Bytes held now to put streams together.
    pub stream_memory: usize,
    /// Connections whose bytes were dropped early because memory was short.
    pub not_reassembled: u64,
    /// Places where bytes were missing.
    pub gaps: u64,
    /// Segments that the other side most likely does not take.
    pub doubtful: u64,
    /// Segments with bytes that were sent before and were different.
    pub overlaps: u64,
    /// Urgent bytes, of which more were sent than there is a reason for.
    pub urgent: u64,
    pub rules: u64,
    pub rules_skipped: u64,
    pub alerts: u64,
    /// Same rule and connection as an alert less than a minute before.
    pub alerts_repeated: u64,
    pub alerts_held_back: u64,
    pub records_held_back: u64,
    pub checks_given_up: u64,
    pub candidates_dropped: u64,
    pub limiter_full: u64,
    pub write_errors: u64,
}

pub struct Eve {
    sensor: String,
    interface: String,
    /// Add this to the engine's time to get microseconds since 1970.
    pub clock: i64,
    pub lines: String,
}

impl Eve {
    pub fn new(sensor: &str, interface: &str, clock: i64) -> Self {
        Eve { sensor: sensor.into(), interface: interface.into(), clock, lines: String::new() }
    }

    fn event(
        &mut self,
        kind: &str,
        now: i64,
        flow: Option<&Flow>,
        fill: impl FnOnce(&mut Json, i64),
    ) {
        let mut json = Json { out: &mut self.lines };
        json.out.push('{');
        json.text("timestamp", &timestamp(now + self.clock));
        if let Some(flow) = flow {
            json.number("flow_id", flow.id);
        }
        if !self.interface.is_empty() {
            json.text("in_iface", &self.interface);
        }
        json.text("event_type", kind);
        fill(&mut json, self.clock);
        if !self.sensor.is_empty() {
            json.text("host", &self.sensor);
        }
        json.out.push_str("}\n");
    }

    /// Something that no honest sender does, by the names that Suricata has for
    /// its kind and for itself.
    pub fn anomaly(
        &mut self,
        flow: &Flow,
        direction: Direction,
        (kind, event): (&str, &str),
        now: i64,
    ) {
        self.event("anomaly", now, Some(flow), |json, _| {
            json.ends(flow, direction);
            json.text("proto", &protocol(flow.proto));
            json.object("anomaly", |json| {
                json.text("type", kind);
                json.text("event", event);
            });
        });
    }

    /// `name` is the DNS name that matched, if it was one.
    pub fn alert(
        &mut self,
        rule: &Rule,
        flow: &Flow,
        direction: Direction,
        name: Option<&[u8]>,
        now: i64,
    ) {
        self.event("alert", now, Some(flow), |json, clock| {
            json.ends(flow, direction);
            json.text("proto", &protocol(flow.proto));
            json.text(
                "direction",
                match direction {
                    Direction::ToServer => "to_server",
                    Direction::ToClient => "to_client",
                },
            );
            json.object("alert", |json| {
                // This sensor cannot block. The rule may ask for it.
                json.text("action", "allowed");
                json.number("gid", rule.gid);
                json.number("signature_id", rule.sid);
                json.number("rev", rule.rev);
                json.text("signature", &rule.message);
                json.text("category", &rule.category);
                json.number("severity", rule.severity);
                match rule.action {
                    Action::Alert => {}
                    Action::Drop => json.text("requested_action", "drop"),
                    Action::Reject => json.text("requested_action", "reject"),
                }
            });
            json.names(flow);
            if let Some(name) = name {
                json.object("dns", |json| {
                    json.list("query", |json| {
                        json.out.push('{');
                        json.text("type", "query");
                        json.bytes("rrname", name);
                        json.out.push('}');
                    });
                });
            }
            json.object("flow", |json| {
                json.counters(flow);
                json.text("start", &timestamp(flow.start + clock));
                json.flag("handshake", flow.handshake);
                json.ends(flow, Direction::ToServer);
            });
        });
    }

    pub fn flow(&mut self, flow: &Flow, end: End, now: i64) {
        self.event("flow", now, Some(flow), |json, clock| {
            json.ends(flow, Direction::ToServer);
            json.text("proto", &protocol(flow.proto));
            json.names(flow);
            if flow.app == App::Dns {
                json.object("dns", |json| {
                    json.number("queries", flow.dns.queries);
                    json.number("nxdomain", flow.dns.missing);
                    json.list("rrnames", |json| {
                        for name in &flow.dns.names {
                            json.comma();
                            json.quoted(name.iter().map(|b| char::from(*b)));
                        }
                    });
                });
            }
            json.object("flow", |json| {
                json.counters(flow);
                json.text("start", &timestamp(flow.start + clock));
                json.text("end", &timestamp(flow.last + clock));
                json.number("age", (flow.last - flow.start) / SECOND);
                json.text(
                    "state",
                    match (flow.closed, flow.established()) {
                        (true, _) => "closed",
                        (_, true) => "established",
                        _ => "new",
                    },
                );
                json.text(
                    "reason",
                    match end {
                        End::Active => "active",
                        End::Closed | End::Timeout => "timeout",
                        End::Evicted => "forced",
                        End::Shutdown => "shutdown",
                    },
                );
                json.flag("alerted", flow.alerts > 0);
                if flow.proto == TCP {
                    json.flag("handshake", flow.handshake);
                }
            });
        });
    }

    pub fn stats(&mut self, counts: &Counts, now: i64, started: i64) {
        self.event("stats", now, None, |json, _| {
            json.object("stats", |json| {
                json.number("uptime", (now - started) / SECOND);
                json.object("capture", |json| {
                    json.number("kernel_packets", counts.kernel_packets);
                    json.number("kernel_drops", counts.kernel_drops);
                });
                json.object("decoder", |json| {
                    json.number("pkts", counts.packets);
                    json.number("bytes", counts.bytes);
                    json.number("invalid", counts.invalid);
                    json.number("not_ip", counts.not_ip);
                    json.number("fragments", counts.fragments);
                    json.number("failures", counts.failures);
                });
                json.object("flow", |json| {
                    json.number("active", counts.flows);
                    json.number("total", counts.flows_total);
                    json.number("evicted", counts.evicted);
                });
                json.object("tcp", |json| {
                    json.number("memuse", counts.stream_memory);
                    json.number("not_reassembled", counts.not_reassembled);
                    json.number("reassembly_gap", counts.gaps);
                    json.number("not_accepted", counts.doubtful);
                    json.number("overlap_diff_data", counts.overlaps);
                    json.number("urgent", counts.urgent);
                });
                json.object("detect", |json| {
                    json.number("rules_loaded", counts.rules);
                    json.number("rules_skipped", counts.rules_skipped);
                    json.number("alert", counts.alerts);
                    json.number("alerts_repeated", counts.alerts_repeated);
                    json.number("alerts_held_back", counts.alerts_held_back);
                    json.number("checks_given_up", counts.checks_given_up);
                    json.number("candidates_dropped", counts.candidates_dropped);
                    json.number("threshold_table_full", counts.limiter_full);
                });
                json.object("output", |json| {
                    json.number("flow_records_held_back", counts.records_held_back);
                    json.number("write_errors", counts.write_errors);
                });
            });
        });
    }
}

fn protocol(number: u8) -> String {
    match number {
        TCP => "TCP".into(),
        UDP => "UDP".into(),
        ICMP => "ICMP".into(),
        ICMPV6 => "IPv6-ICMP".into(),
        2 => "IGMP".into(),
        47 => "GRE".into(),
        50 => "ESP".into(),
        51 => "AH".into(),
        132 => "SCTP".into(),
        other => other.to_string(),
    }
}

/// `2026-12-24T14:00:00.123456+0000`
fn timestamp(micros: i64) -> String {
    let (days, rest) = (micros.div_euclid(86_400 * SECOND), micros.rem_euclid(86_400 * SECOND));
    // Days since 1 March of the year 0, so that leap days come last.
    let days = days + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted + 2) / 5 + 1;
    let month = if shifted < 10 { shifted + 3 } else { shifted - 9 };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    let (seconds, micros) = (rest / SECOND, rest % SECOND);
    let (hour, minute, second) = (seconds / 3600, seconds / 60 % 60, seconds % 60);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{micros:06}+0000")
}

/// Writes one line of JSON. Everything outside printable ASCII is escaped, so
/// names from the network cannot start a new line or confuse a terminal.
struct Json<'a> {
    out: &'a mut String,
}

impl Json<'_> {
    fn comma(&mut self) {
        if !self.out.ends_with(['{', '[']) {
            self.out.push(',');
        }
    }

    fn key(&mut self, key: &str) {
        self.comma();
        self.quoted(key.chars());
        self.out.push(':');
    }

    fn quoted(&mut self, text: impl Iterator<Item = char>) {
        self.out.push('"');
        for c in text {
            match c {
                '"' | '\\' => {
                    self.out.push('\\');
                    self.out.push(c);
                }
                ' '..='~' => self.out.push(c),
                _ => {
                    for unit in c.encode_utf16(&mut [0; 2]) {
                        let _ = write!(self.out, "\\u{unit:04x}");
                    }
                }
            }
        }
        self.out.push('"');
    }

    fn text(&mut self, key: &str, value: &str) {
        self.key(key);
        self.quoted(value.chars());
    }

    fn bytes(&mut self, key: &str, value: &[u8]) {
        self.key(key);
        self.quoted(value.iter().map(|b| char::from(*b)));
    }

    fn number(&mut self, key: &str, value: impl std::fmt::Display) {
        self.key(key);
        let _ = write!(self.out, "{value}");
    }

    fn flag(&mut self, key: &str, value: bool) {
        self.number(key, value);
    }

    fn object(&mut self, key: &str, fill: impl FnOnce(&mut Self)) {
        self.key(key);
        self.out.push('{');
        fill(self);
        self.out.push('}');
    }

    fn list(&mut self, key: &str, fill: impl FnOnce(&mut Self)) {
        self.key(key);
        self.out.push('[');
        fill(self);
        self.out.push(']');
    }

    fn ends(&mut self, flow: &Flow, direction: Direction) {
        let (from, to) = flow.ends(direction);
        let ports = matches!(flow.proto, TCP | UDP);
        self.text("src_ip", &from.ip.to_string());
        if ports {
            self.number("src_port", from.port);
        }
        self.text("dest_ip", &to.ip.to_string());
        if ports {
            self.number("dest_port", to.port);
        }
    }

    /// The application protocol and the name of the server.
    fn names(&mut self, flow: &Flow) {
        if flow.app != App::Unknown {
            self.text("app_proto", flow.app.name());
        }
        if !flow.tls_name.is_empty() {
            self.object("tls", |json| json.bytes("sni", &flow.tls_name));
        }
        if !flow.http_host.is_empty() {
            self.object("http", |json| json.bytes("hostname", &flow.http_host));
        }
    }

    fn counters(&mut self, flow: &Flow) {
        self.number("pkts_toserver", flow.up.packets);
        self.number("pkts_toclient", flow.down.packets);
        self.number("bytes_toserver", flow.up.bytes);
        self.number("bytes_toclient", flow.down.bytes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times() {
        for (seconds, expected) in [
            (0, "1970-01-01T00:00:00.000005+0000"),
            (951_782_400, "2000-02-29T00:00:00.000005+0000"),
            (1_798_113_599, "2026-12-24T11:59:59.000005+0000"),
            (4_107_542_400, "2100-03-01T00:00:00.000005+0000"),
            (-1, "1969-12-31T23:59:59.000005+0000"),
        ] {
            assert_eq!(timestamp(seconds * SECOND + 5), expected);
        }
    }

    #[test]
    fn strings_cannot_break_out() {
        let mut out = String::from("{");
        let mut json = Json { out: &mut out };
        json.bytes("a", b"x\"\\\n\x1b[31m\x00\xff");
        json.text("b", "\u{e9}\u{1f434}");
        assert_eq!(out, r#"{"a":"x\"\\\u000a\u001b[31m\u0000\u00ff","b":"\u00e9\ud83d\udc34""#);
    }
}
