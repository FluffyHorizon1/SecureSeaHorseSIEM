//! The memory in use stays within its limits, whatever somebody sends.
//!
//! This is a single test, because the bytes are counted for the whole program.
#![allow(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

mod common;

use common::*;
use std::alloc::{GlobalAlloc, Layout, System};
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

struct Counting;

static USED: AtomicUsize = AtomicUsize::new(0);

// SAFETY: the system's allocator does all the work.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        USED.fetch_add(layout.size(), Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, at: *mut u8, layout: Layout) {
        USED.fetch_sub(layout.size(), Relaxed);
        unsafe { System.dealloc(at, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

const RULES: &str = r#"
alert tcp any any -> any any (msg:"a"; content:"abcd"; content:"xyz"; distance:0; sid:1;)
alert tcp any any -> any any (msg:"b"; flags:S; threshold:type both, track by_src, count 9, seconds 9; sid:2;)
alert udp any any -> any any (msg:"c"; dns.query; content:"a"; threshold:type limit, track by_dst, count 1, seconds 9; sid:3;)
"#;

/// A connection from one of many clients.
fn conn(i: u32) -> Conn {
    let [a, b, c, d] = i.to_be_bytes();
    let mut conn = Conn::new(("10.0.0.1", 4000), ("192.0.2.1", 80));
    conn.client.0 = IpAddr::from([11 + a, b, c, d]);
    conn
}

/// Opens a connection and returns its packets.
fn open(conn: &mut Conn) -> Vec<Vec<u8>> {
    let mut frames = vec![conn.up(SYN, 0, b"")];
    conn.client_seq += 1;
    frames.push(conn.down(SYN | ACK, 0, b""));
    conn.server_seq += 1;
    frames.push(conn.up(ACK, 0, b""));
    frames
}

/// Frames for one of 300 connections. The first ones open it.
fn in_turns(i: u32, frames: impl Fn(&Conn, u32) -> Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let mut conn = conn(i % 300);
    match i / 300 {
        0 => open(&mut conn),
        round => {
            (conn.client_seq, conn.server_seq) = (1001, 5001);
            frames(&conn, round - 1)
        }
    }
}

#[test]
fn memory() {
    const MANY: [u8; 1400] = [b'a'; 1400];
    // How often to send something, what to send, and the most memory in KiB.
    // 1024 KiB of that are for streams and for understanding them.
    type Send = fn(u32) -> Vec<Vec<u8>>;
    let cases: [(&str, u32, Send, usize); 10] = [
        (
            "a SYN with data and always another number",
            5000,
            |i| vec![conn(0).up(SYN, i * 1400, &MANY)],
            64,
        ),
        (
            "opened and reset in turns",
            20_000,
            |i| vec![conn(0).up(SYN, i * 7, b""), conn(0).up(RST, i * 7, b"")],
            256,
        ),
        // For each sender, the matches of a rule are counted.
        ("many senders", 70_000, |i| vec![conn(i).up(SYN, 0, b"")], 15 * 1024),
        (
            "much from both sides",
            3000,
            |i| {
                in_turns(i, |conn, round| {
                    let ahead = round * 1400;
                    vec![conn.up(ACK, ahead, &MANY), conn.down(ACK, ahead, &MANY)]
                })
            },
            1024 + 700,
        ),
        (
            "single bytes with holes between them",
            60_000,
            |i| {
                in_turns(i, |conn, round| {
                    vec![conn.up(ACK, 2 * round + 1, b"x"), conn.down(ACK, 2 * round + 1, b"x")]
                })
            },
            1024 + 700,
        ),
        (
            "many SYNs with a single byte",
            300 * 20,
            |i| vec![conn(i % 300).up(SYN, i / 300 * 1000, b"x")],
            1024 + 700,
        ),
        // Nothing of all that is needed any more in the end.
        (
            "holes that are filled",
            300,
            |i| {
                let mut conn = conn(i);
                let mut frames = open(&mut conn);
                let mut first = [conn.up(ACK, 0, b"y"), conn.down(ACK, 0, b"y")];
                first.iter_mut().for_each(|frame| frame[22] = 3);
                frames.extend(first);
                frames.extend([conn.up(ACK, 1, b"x"), conn.down(ACK, 1, b"x")]);
                conn.client_seq += 2;
                conn.server_seq += 2;
                frames.extend([conn.up(ACK, 0, b""), conn.down(ACK, 0, b"")]);
                frames
            },
            700,
        ),
        (
            "different copies that may not arrive",
            3000,
            |i| {
                in_turns(i, |conn, round| {
                    let mut frame = conn.up(ACK, 0, &[round as u8; 1400]);
                    frame[22] = 3;
                    vec![frame]
                })
            },
            1024 + 700,
        ),
        (
            "many names",
            20_000,
            |i| {
                let name = format!("{i}.{}.example", "x".repeat(60));
                let query = udp((5000, 53), &dns(&name, [1, 0]));
                vec![frame(conn(i % 300).client.0, ip("192.0.2.1"), 17, &query)]
            },
            1000,
        ),
        (
            "many requests",
            6000,
            |i| {
                in_turns(i, |conn, round| {
                    let host = "h".repeat(900);
                    let text =
                        format!("GET /{round:03} HTTP/1.1\r\nHost: {host}\r\nabcd: \r\n\r\n");
                    vec![conn.up(ACK, round * text.len() as u32, text.as_bytes())]
                })
            },
            1024 + 900,
        ),
    ];
    for (name, count, send, limit) in cases {
        let mut net = Net::with("max_flows = 300\nstream_memcap_mb = 1", RULES);
        let before = USED.load(Relaxed);
        let mut most = 0;
        for i in 0..count {
            for mut frame in send(i) {
                if frame[23] == 6 {
                    fill_in_sums(&mut frame);
                }
                net.time += 200;
                net.engine.packet(net.time, 0, &captured(1, &frame));
            }
            net.engine.take_output();
            most = most.max(USED.load(Relaxed).saturating_sub(before));
        }
        println!("{name}: {} of {limit} KiB", most / 1024);
        assert!(most / 1024 <= limit, "{name}: {} KiB", most / 1024);
        assert_eq!(net.engine.counts().failures, 0, "{name}");
    }
}
