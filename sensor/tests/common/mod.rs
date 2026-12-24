//! Made-up traffic, and a reader for the events that come out.
#![allow(dead_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use seahorse_sensor::config::Config;
use seahorse_sensor::decode::Frame;
use seahorse_sensor::engine::Engine;
use seahorse_sensor::rules::RuleSet;
use std::net::IpAddr;
use std::path::Path;

pub const FIN: u8 = 0x01;
pub const SYN: u8 = 0x02;
pub const RST: u8 = 0x04;
pub const PSH: u8 = 0x08;
pub const ACK: u8 = 0x10;
pub const SECOND: i64 = 1_000_000;

pub fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

/// An Ethernet frame around an IP packet.
pub fn frame(src: IpAddr, dst: IpAddr, proto: u8, body: &[u8]) -> Vec<u8> {
    let mut f = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1];
    match (src, dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            f.extend([0x08, 0x00, 0x45, 0]);
            f.extend((20 + body.len() as u16).to_be_bytes());
            f.extend([0, 1, 0x40, 0, 64, proto, 0, 0]);
            f.extend(src.octets());
            f.extend(dst.octets());
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            f.extend([0x86, 0xdd, 0x60, 0, 0, 0]);
            f.extend((body.len() as u16).to_be_bytes());
            f.extend([proto, 64]);
            f.extend(src.octets());
            f.extend(dst.octets());
        }
        _ => panic!("two kinds of address"),
    }
    f.extend(body);
    f
}

pub fn captured(link_type: u32, data: &[u8]) -> Frame<'_> {
    Frame { link_type, wire_len: data.len() as u32, check_sums: true, data }
}

pub fn tcp(ports: (u16, u16), seq: u32, ack: u32, flags: u8, data: &[u8]) -> Vec<u8> {
    let mut t = Vec::new();
    t.extend(ports.0.to_be_bytes());
    t.extend(ports.1.to_be_bytes());
    t.extend(seq.to_be_bytes());
    t.extend(ack.to_be_bytes());
    t.extend([0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
    t.extend(data);
    t
}

pub fn udp(ports: (u16, u16), data: &[u8]) -> Vec<u8> {
    let mut u = Vec::new();
    u.extend(ports.0.to_be_bytes());
    u.extend(ports.1.to_be_bytes());
    u.extend((8 + data.len() as u16).to_be_bytes());
    u.extend([0, 0]);
    u.extend(data);
    u
}

pub fn dns(name: &str, flags: [u8; 2]) -> Vec<u8> {
    let mut m = vec![0x12, 0x34, flags[0], flags[1], 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        m.push(label.len() as u8);
        m.extend(label.as_bytes());
    }
    m.extend([0, 0, 1, 0, 1]);
    m
}

pub fn client_hello(name: &str) -> Vec<u8> {
    let be = |n: usize| (n as u16).to_be_bytes();
    let mut ext = vec![0, 0];
    ext.extend(be(name.len() + 5));
    ext.extend(be(name.len() + 3));
    ext.push(0);
    ext.extend(be(name.len()));
    ext.extend(name.as_bytes());
    let mut body = vec![3, 3];
    body.extend([7; 32]);
    body.extend([0, 0, 2, 0x13, 1, 1, 0]);
    body.extend(be(ext.len()));
    body.extend(&ext);
    let mut out = vec![22, 3, 1];
    out.extend(be(body.len() + 4));
    out.extend([1, 0]);
    out.extend(be(body.len()));
    out.extend(&body);
    out
}

/// The time stamp option and what makes its length a multiple of four.
pub fn stamp(value: u32) -> Vec<u8> {
    let mut option = vec![1, 1, 8, 10];
    option.extend(value.to_be_bytes());
    option.extend([0; 4]);
    option
}

/// Fills in the checksums of a frame with IPv4 and TCP.
pub fn fill_in_sums(frame: &mut [u8]) {
    fn sum(data: &[u8]) -> [u8; 2] {
        let word = |w: &[u8]| u32::from(w[0]) * 256 + w.get(1).map_or(0, |b| u32::from(*b));
        let mut sum: u32 = data.chunks(2).map(word).sum();
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        (!sum as u16).to_be_bytes()
    }
    let header = usize::from(frame[14] & 15) * 4;
    let (ip, tcp) = frame[14..].split_at_mut(header);
    ip[10..12].fill(0);
    let of_ip = sum(ip);
    ip[10..12].copy_from_slice(&of_ip);
    tcp[16..18].fill(0);
    let length = (tcp.len() as u16).to_be_bytes();
    let of_tcp = sum(&[&ip[12..20], &[0, 6], &length, tcp].concat());
    tcp[16..18].copy_from_slice(&of_tcp);
}

/// A sensor with some rules, and what it has said so far.
pub struct Net {
    pub engine: Engine,
    pub time: i64,
    pub events: Vec<Json>,
    /// Fill in the checksums. Without them, packets look like those of a
    /// computer that leaves this to its network card.
    pub sums: bool,
}

impl Net {
    pub fn new(rules: &str) -> Net {
        Net::with("", rules)
    }

    pub fn with(settings: &str, rules: &str) -> Net {
        let config = Config::parse(settings, Path::new(".")).unwrap();
        let mut set = RuleSet::default();
        set.add("test.rules", rules.as_bytes(), &config.names);
        let skipped: Vec<_> = set.skipped.iter().map(|s| s.reason.as_str()).collect();
        assert!(skipped.is_empty(), "{skipped:?}");
        let engine = Engine::new(&config, set.rules, 0, 0);
        Net { engine, time: 0, events: Vec::new(), sums: false }
    }

    pub fn frame(&mut self, frame: &[u8]) {
        self.time += 1000;
        let mut frame = frame.to_vec();
        if self.sums {
            fill_in_sums(&mut frame);
        }
        self.engine.packet(self.time, 0, &captured(1, &frame));
        self.collect();
    }

    fn collect(&mut self) {
        for line in self.engine.take_output().lines() {
            self.events.push(Json::parse(line));
        }
    }

    pub fn wait(&mut self, seconds: i64) {
        for _ in 0..seconds {
            self.time += SECOND;
            self.engine.tick(self.time, 0);
        }
        self.collect();
    }

    pub fn finish(&mut self) {
        self.engine.finish();
        self.collect();
        assert_eq!(self.engine.counts().failures, 0);
        assert_eq!(self.engine.counts().stream_memory, 0);
    }

    pub fn udp(&mut self, from: (&str, u16), to: (&str, u16), data: &[u8]) {
        self.frame(&frame(ip(from.0), ip(to.0), 17, &udp((from.1, to.1), data)));
    }

    pub fn of_type(&self, kind: &str) -> Vec<&Json> {
        self.events.iter().filter(|e| e.text("event_type") == kind).collect()
    }

    /// The rules that have alerted, in order.
    pub fn alerts(&self) -> Vec<u32> {
        self.of_type("alert").iter().map(|e| e.number("alert.signature_id") as u32).collect()
    }
}

/// A TCP connection whose two ends count their bytes.
pub struct Conn {
    pub client: (IpAddr, u16),
    pub server: (IpAddr, u16),
    pub client_seq: u32,
    pub server_seq: u32,
    /// Routers that the client's packets may still pass.
    pub hops: u8,
    /// The room that both sides say they have.
    pub window: u16,
    /// TCP options in all packets.
    pub options: Vec<u8>,
}

impl Conn {
    pub fn new(client: (&str, u16), server: (&str, u16)) -> Conn {
        Conn {
            client: (ip(client.0), client.1),
            server: (ip(server.0), server.1),
            client_seq: 1000,
            server_seq: 5000,
            hops: 64,
            window: u16::MAX,
            options: Vec::new(),
        }
    }

    pub fn open(net: &mut Net, client: (&str, u16), server: (&str, u16)) -> Conn {
        let mut conn = Conn::new(client, server);
        net.frame(&conn.up(SYN, 0, b""));
        conn.client_seq += 1;
        net.frame(&conn.down(SYN | ACK, 0, b""));
        conn.server_seq += 1;
        net.frame(&conn.up(ACK, 0, b""));
        conn
    }

    /// A packet from the client, `ahead` bytes after what it has sent.
    pub fn up(&self, flags: u8, ahead: u32, data: &[u8]) -> Vec<u8> {
        let ack = if flags & ACK != 0 { self.server_seq } else { 0 };
        let seq = self.client_seq.wrapping_add(ahead);
        let segment = tcp((self.client.1, self.server.1), seq, ack, flags, data);
        let mut frame = frame(self.client.0, self.server.0, 6, &self.with_header(segment));
        frame[if self.client.0.is_ipv4() { 22 } else { 21 }] = self.hops;
        frame
    }

    fn with_header(&self, mut segment: Vec<u8>) -> Vec<u8> {
        segment[12] += (self.options.len() / 4 * 16) as u8;
        segment[14..16].copy_from_slice(&self.window.to_be_bytes());
        segment.splice(20..20, self.options.iter().copied());
        segment
    }

    pub fn down(&self, flags: u8, ahead: u32, data: &[u8]) -> Vec<u8> {
        let seq = self.server_seq.wrapping_add(ahead);
        let segment = tcp((self.server.1, self.client.1), seq, self.client_seq, flags, data);
        frame(self.server.0, self.client.0, 6, &self.with_header(segment))
    }

    pub fn say(&mut self, net: &mut Net, data: &[u8]) {
        net.frame(&self.up(PSH | ACK, 0, data));
        self.client_seq = self.client_seq.wrapping_add(data.len() as u32);
    }

    pub fn answer(&mut self, net: &mut Net, data: &[u8]) {
        net.frame(&self.down(PSH | ACK, 0, data));
        self.server_seq = self.server_seq.wrapping_add(data.len() as u32);
    }

    pub fn close(&mut self, net: &mut Net) {
        net.frame(&self.up(FIN | ACK, 0, b""));
        self.client_seq += 1;
        net.frame(&self.down(FIN | ACK, 0, b""));
        self.server_seq += 1;
        net.frame(&self.up(ACK, 0, b""));
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Flag(bool),
    Number(f64),
    Text(String),
    List(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl Json {
    /// Strict, so that a mistake in the output shows.
    pub fn parse(line: &str) -> Json {
        assert!(line.bytes().all(|b| (b' '..=b'~').contains(&b)), "{line:?}");
        let mut rest = line;
        let value = Json::value(&mut rest);
        assert_eq!(rest, "", "{line}");
        value
    }

    fn value(rest: &mut &str) -> Json {
        let first = rest.chars().next().expect("a value");
        match first {
            '"' => Json::Text(Json::string(rest)),
            '{' | '[' => {
                let close = if first == '{' { '}' } else { ']' };
                *rest = &rest[1..];
                let (mut list, mut object) = (Vec::new(), Vec::new());
                while !rest.starts_with(close) {
                    if !list.is_empty() || !object.is_empty() {
                        *rest = rest.strip_prefix(',').expect("a comma");
                    }
                    if first == '{' {
                        let key = Json::string(rest);
                        assert!(object.iter().all(|(k, _)| *k != key), "{key} twice");
                        *rest = rest.strip_prefix(':').expect("a colon");
                        object.push((key, Json::value(rest)));
                    } else {
                        list.push(Json::value(rest));
                    }
                }
                *rest = &rest[1..];
                if first == '{' {
                    Json::Object(object)
                } else {
                    Json::List(list)
                }
            }
            _ => {
                let end = rest.find([',', '}', ']']).unwrap_or(rest.len());
                let (word, tail) = rest.split_at(end);
                *rest = tail;
                match word {
                    "true" => Json::Flag(true),
                    "false" => Json::Flag(false),
                    _ => Json::Number(word.parse().expect("a number")),
                }
            }
        }
    }

    fn string(rest: &mut &str) -> String {
        *rest = rest.strip_prefix('"').expect("a quote");
        let mut units = Vec::new();
        loop {
            let c = rest.chars().next().expect("the closing quote");
            *rest = &rest[1..];
            match c {
                '"' => return String::from_utf16(&units).unwrap(),
                '\\' if rest.starts_with('u') => {
                    units.push(u16::from_str_radix(&rest[1..5], 16).unwrap());
                    *rest = &rest[5..];
                }
                '\\' => {
                    assert!(rest.starts_with(['"', '\\']));
                    units.push(u16::from(rest.as_bytes()[0]));
                    *rest = &rest[1..];
                }
                _ => units.push(c as u16),
            }
        }
    }

    /// `path` is like `alert.signature_id`.
    pub fn get(&self, path: &str) -> Option<&Json> {
        path.split('.').try_fold(self, |value, key| match value {
            Json::Object(fields) => fields.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        })
    }

    pub fn text(&self, path: &str) -> &str {
        match self.get(path) {
            Some(Json::Text(text)) => text,
            other => panic!("{path} is {other:?}"),
        }
    }

    pub fn number(&self, path: &str) -> f64 {
        match self.get(path) {
            Some(Json::Number(number)) => *number,
            other => panic!("{path} is {other:?}"),
        }
    }

    pub fn flag(&self, path: &str) -> bool {
        match self.get(path) {
            Some(Json::Flag(flag)) => *flag,
            other => panic!("{path} is {other:?}"),
        }
    }
}
