//! Damaged packets, rules, settings and capture files. Whatever comes in, the
//! sensor must keep going, stay within its limits and write valid events.
//!
//! `SEED=5 cargo test --test damaged` tries other damage.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

mod common;

use common::*;
use seahorse_sensor::config::Config;
use seahorse_sensor::engine::Engine;
use seahorse_sensor::pcap::PcapReader;
use seahorse_sensor::rules::RuleSet;
use std::path::Path;

const RULES: &str = r#"
alert tcp any any -> any any (msg:"a"; content:"GET"; content:!"x"; distance:1; within:9; sid:1;)
alert tcp any any -> any any (msg:"b"; content:"e"; offset:3; content:"e"; distance:-1; sid:2;)
alert tcp any any -> any any (msg:"c"; content:"e"; isdataat:!3,relative; sid:3;)
alert tcp any any <> any any (msg:"d"; flags:+S; sid:4;)
alert ip any any -> any any (msg:"e"; content:"|00 00|"; dsize:>9; sid:5;)
alert udp any any -> any 53 (msg:"f"; threshold:type both, track by_src, count 3, seconds 9; sid:6;)
alert dns any any -> any any (msg:"g"; dns.query; dotprefix; content:".example"; endswith; sid:7;)
alert tls any any -> any any (msg:"h"; tls.sni; content:"e"; nocase; bsize:>3; sid:8;)
alert http any any -> any any (msg:"i"; http.uri; content:"/a/"; http.host; content:!"b"; sid:9;)
alert http any any -> $HOME_NET any (msg:"j"; http.method; content:"GET"; sid:10;)
alert icmp any any -> any any (msg:"k"; itype:8; detection_filter:track by_dst, count 2, seconds 5; sid:11;)
drop tcp [10.0.0.0/8,!10.0.0.9] 1024: -> any any (msg:"l"; flow:established; sid:12;)
"#;

struct Random(u64);

impl Random {
    fn new() -> Random {
        let seed = std::env::var("SEED").ok().and_then(|s| s.parse().ok()).unwrap_or(1u64);
        Random(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }

    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 20) as usize % n.max(1)
    }

    fn damage(&mut self, data: &mut Vec<u8>) {
        for _ in 0..self.below(4) {
            let at = self.below(data.len());
            let near = self.below(data.len().min(60));
            match self.below(8) {
                0 => data.truncate(at),
                1 => data.extend_from_within(at..),
                2 if !data.is_empty() => drop(data.remove(at)),
                3 => data.insert(at, self.below(256) as u8),
                4 if !data.is_empty() => data[at] = self.below(256) as u8,
                5 if !data.is_empty() => data[near] = [0, 1, 127, 128, 255][self.below(5)],
                _ if !data.is_empty() => data[near] ^= 1 << self.below(8),
                _ => {}
            }
        }
    }
}

/// Whole conversations, to be damaged.
fn conversations() -> Vec<Vec<u8>> {
    let mut frames = Vec::new();
    let requests: [&[u8]; 4] = [
        b"GET /a/%2e./b?c HTTP/1.1\r\nHost: b.example:80\r\nUser-Agent: x\r\n\r\n",
        b"POST http://c.example/a/ HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n\
          3\r\nabc\r\n0\r\n\r\nGET /%u0061/%c0%ae HTTP/1.0\r\nHost: c\r\nHost: d\r\n\r\n",
        b"\x05\x01\x00some other protocol\x00\x00",
        &client_hello("www.b.example"),
    ];
    for (i, request) in requests.iter().enumerate() {
        for (client, server) in [("10.0.0.2", "10.0.0.1"), ("fe80::2", "fe80::1")] {
            let mut conn = Conn::new((client, 2000 + i as u16), (server, [80, 443][i / 2]));
            conn.client_seq = u32::MAX - 20;
            frames.push(conn.up(SYN, 0, b""));
            conn.client_seq = conn.client_seq.wrapping_add(1);
            frames.push(conn.down(SYN | ACK, 0, b""));
            conn.server_seq += 1;
            frames.push(conn.up(ACK, 0, b""));
            let (first, second) = request.split_at(request.len() / 3);
            frames.push(conn.up(PSH | ACK, first.len() as u32, second));
            frames.push(conn.up(PSH | ACK, 0, first));
            conn.client_seq = conn.client_seq.wrapping_add(request.len() as u32);
            frames.push(conn.down(PSH | ACK, 0, b"HTTP/1.1 200 OK\r\n\r\nhere"));
            frames.push(conn.up(FIN | ACK, 0, b""));
            frames.push(conn.down(RST | ACK, 0, b""));
        }
    }
    let (a, b) = (ip("10.0.0.2"), ip("10.0.0.1"));
    let query = udp((5353, 53), &dns("a.b.example", [1, 0]));
    frames.push(frame(a, b, 17, &query));
    frames.push(frame(b, a, 17, &udp((53, 5353), &dns("a.b.example", [0x81, 0x83]))));
    frames.push(frame(a, b, 1, &[8, 0, 0, 0, 0, 1, 0, 1, 1, 2, 3, 4]));
    // Extension headers and fragments, and a VLAN tag.
    let hops = [&[17, 0, 0, 0, 0, 0, 0, 0], query.as_slice()].concat();
    frames.push(frame(ip("fe80::2"), ip("fe80::1"), 0, &hops));
    let part = [&[17, 0, 0, 1, 0, 0, 0, 9], query.as_slice()].concat();
    frames.push(frame(ip("fe80::2"), ip("fe80::1"), 44, &part));
    let mut tagged = frame(a, b, 17, &query);
    tagged.splice(12..12, [0x81, 0x00, 0, 5]);
    frames.push(tagged);
    frames
}

#[test]
fn packets() {
    let settings = "max_flows = 300\nstream_memcap_mb = 1\nalerts_per_second = 20\n\
        events_per_second = 20\nflow_update_s = 5\nstats_interval_s = 5\n";
    let mut net = Net::with(settings, RULES);
    let mut random = Random::new();
    let whole = conversations();
    let mut frames = whole.clone();
    for round in 0..150_000 {
        let at = random.below(frames.len());
        let mut data = frames[at].clone();
        random.damage(&mut data);
        if random.below(20) == 0 {
            // Damage that adds up, but not for ever.
            frames[at] = if random.below(4) == 0 { whole[at].clone() } else { data.clone() };
        }
        let link = [1, 1, 1, 1, 0, 101, 108, 113, 228, 229, 276, 7][random.below(12)];
        let time = net.time + random.below(20_000) as i64;
        // The clock may also jump back.
        net.time = if random.below(1000) == 0 { time - 2 * SECOND } else { time };
        net.engine.packet(net.time, net.time, &captured(link, &data));
        if round % 1000 == 0 {
            for line in net.engine.take_output().lines() {
                net.events.push(Json::parse(line));
            }
            let counts = net.engine.counts();
            assert_eq!(counts.failures, 0);
            assert!(counts.stream_memory <= 1 << 20, "{}", counts.stream_memory);
        }
    }
    net.finish();
    let stats = net.of_type("stats");
    assert!(stats.iter().all(|s| s.number("stats.flow.active") <= 300.0));
    // The damage did not hide everything.
    let mut seen = net.alerts();
    seen.sort_unstable();
    seen.dedup();
    assert_eq!(seen, (1..=12).collect::<Vec<_>>());
    assert!(net.of_type("flow").len() > 100);
}

/// Whole packets in any order, whose numbers, flags and options do not fit.
#[test]
fn segments() {
    let rules = r#"
alert tcp any any -> any any (msg:"a"; content:"needle"; content:"abc"; distance:0; within:9; sid:1;)
alert tcp any any -> any any (msg:"b"; content:"abc"; content:!"zz"; distance:0; within:30; isdataat:!100,relative; sid:2;)
alert http any any -> any any (msg:"c"; http.uri; content:"/b"; startswith; sid:3;)
"#;
    let texts: [&[u8]; 10] = [
        b"GET /a/../b HTTP/1.1\r\n",
        b"Host: x\r\n",
        b"\r\n",
        b"Transfer-Encoding: chunked\r\n\r\n",
        b"5\r\nabcde\r\n",
        b"0\r\n\r\n",
        b"\x16\x03\x01\x00\x05\x01\x00\x00",
        b"needle abc",
        b"zz",
        b"Content-Length: 18446744073709551615\r\n\r\n",
    ];
    let mut net = Net::with("max_flows = 16\nstream_memcap_mb = 1", rules);
    let mut random = Random::new();
    for round in 0..60_000 {
        let mut conn = Conn::new(("10.0.0.1", 4000 + random.below(20) as u16), ("10.0.0.2", 80));
        let mut data = Vec::new();
        for _ in 0..random.below(4) {
            data.extend(texts[random.below(texts.len())]);
        }
        if random.below(400) == 0 {
            data.resize(1 + random.below(60_000), b'a');
        }
        // Mostly near each other, so that some of it fits.
        let mut number = |near: u32| {
            near.wrapping_add(match random.below(16) {
                0 => random.below(u32::MAX as usize) as u32,
                1 => 0u32.wrapping_sub(random.below(300) as u32),
                2 => (1 << 31) + random.below(5) as u32,
                3 => (4 << 20) - random.below(3) as u32,
                _ => [0, 1, 1, 2, 24, 1400][random.below(6)] * random.below(4) as u32,
            })
        };
        (conn.client_seq, conn.server_seq) = (number(1000), number(5000));
        if random.below(4) == 0 {
            conn.options = stamp([1, 99, 100, 101, 1 << 31][random.below(5)]);
        }
        conn.hops = [64, 64, 64, 63, 3, 255][random.below(6)];
        let flags = [SYN, SYN | ACK, RST, FIN | ACK, FIN, 0xff, ACK][random.below(24).min(6)];
        let mut frame = match random.below(2) {
            0 => conn.up(flags, 0, &data),
            _ => conn.down(flags, 0, &data),
        };
        if random.below(8) > 0 {
            fill_in_sums(&mut frame);
        }
        net.time += if random.below(1000) == 0 { 40 * SECOND } else { random.below(2000) as i64 };
        net.engine.packet(net.time, 0, &captured(1, &frame));
        if round % 1000 == 0 {
            for line in net.engine.take_output().lines() {
                net.events.push(Json::parse(line));
            }
            let counts = net.engine.counts();
            assert_eq!(counts.failures, 0);
            assert!(counts.stream_memory <= 1 << 20, "{}", counts.stream_memory);
        }
    }
    net.finish();
    let mut seen = net.alerts();
    seen.sort_unstable();
    seen.dedup();
    assert_eq!(seen, [1, 2, 3]);
    assert!(net.of_type("anomaly").len() > 100);
}

#[test]
fn rules_and_settings() {
    let mut random = Random::new();
    let lines: Vec<&str> = RULES.lines().filter(|l| !l.is_empty()).collect();
    let settings = "# comment\nhome_net = [10.0.0.0/8,!10.1.0.0/16]\nmax_flows = 100\n\
        var.DNS_SERVERS = $HOME_NET\nport.HTTP_PORTS = [80,8000:8080]\neve_file = x.json\n";
    let config = Config::parse(settings, Path::new(".")).unwrap();
    let (mut loaded, mut skipped) = (0, 0);
    for _ in 0..4000 {
        let mut set = RuleSet::default();
        for line in &lines {
            let mut text = line.as_bytes().to_vec();
            random.damage(&mut text);
            if random.below(3) == 0 {
                // A piece of another rule.
                let other = lines[random.below(lines.len())].as_bytes();
                let from = random.below(other.len());
                let to = from + random.below(other.len() - from);
                let at = random.below(text.len());
                text.splice(at..at, other[from..to].iter().copied());
            }
            set.add("damaged.rules", &text, &config.names);
        }
        loaded += set.rules.len();
        skipped += set.skipped.len();
        let mut engine = Engine::new(&config, set.rules, 0, 0);
        for data in &conversations()[..8] {
            engine.packet(1, 0, &captured(1, data));
        }
        assert_eq!(engine.counts().failures, 0);

        let mut text = settings.as_bytes().to_vec();
        random.damage(&mut text);
        let _ = Config::parse(&String::from_utf8_lossy(&text), Path::new("."));
    }
    assert!(loaded > 1000 && skipped > 1000, "{loaded} {skipped}");
}

#[test]
fn capture_files() {
    let mut random = Random::new();
    let mut whole = Vec::new();
    whole.extend(0xa1b2_c3d4u32.to_le_bytes());
    whole.extend([2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0, 0]);
    for data in conversations().iter().take(20) {
        whole.extend([1, 0, 0, 0, 2, 0, 0, 0]);
        whole.extend((data.len() as u32).to_le_bytes());
        whole.extend((data.len() as u32).to_le_bytes());
        whole.extend(data);
    }
    let count = |bytes: &[u8]| {
        let Ok(mut reader) = PcapReader::new(bytes) else { return 0 };
        std::iter::from_fn(|| reader.next_record().ok().flatten().map(|record| record.data.len()))
            .count()
    };
    assert_eq!(count(&whole), 20);
    let mut read = 0;
    for _ in 0..20_000 {
        let mut damaged = whole.clone();
        random.damage(&mut damaged);
        read += count(&damaged);
    }
    assert!(read > 20_000, "{read}");
}
