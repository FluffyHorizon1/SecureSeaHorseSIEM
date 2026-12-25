//! Ways to hide an attack from the sensor. Nearly all of them worked once.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

mod common;

use common::*;

const CLIENT: &str = "198.51.100.7";
const SERVER: &str = "192.168.1.10";
const EVIL: &[u8] = b"GET /evil HTTP/1.1\r\nHost: a\r\n\r\n";
/// Another version of it, which the server does not take.
const DECOY: &[u8] = &[b'?'; EVIL.len()];
const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";

fn rule(sid: u32, header: &str, options: &str) -> String {
    format!("alert {header} (msg:\"rule {sid}\"; {options} sid:{sid}; rev:1;)\n")
}

fn web_rule() -> String {
    rule(1, "http any any -> any any", "http.uri; content:\"/evil\";")
}

/// Three rules that all have to see `EVIL`.
fn rules() -> String {
    web_rule()
        + &rule(2, "tcp any any -> any any", "content:\"/evil\"; content:\"Host\"; distance:0;")
        + &rule(3, "tcp any any -> any any", "flow:established,to_server; content:\"/evil\";")
}

fn sorted(net: &Net) -> Vec<u32> {
    let mut alerts = net.alerts();
    alerts.sort_unstable();
    alerts
}

/// Both ports are high, and the lower one belongs to the client. So a sensor
/// that has lost track takes the client for the server.
fn new() -> Conn {
    Conn::new((CLIENT, 2000), (SERVER, 8080))
}

fn open(net: &mut Net) -> Conn {
    Conn::open(net, (CLIENT, 2000), (SERVER, 8080))
}

/// Finishes the handshake after the SYN.
fn answer_syn(net: &mut Net, mut conn: Conn, pause: i64) -> Conn {
    conn.client_seq += 1;
    net.frame(&conn.down(SYN | ACK, 0, b""));
    conn.server_seq += 1;
    net.wait(pause);
    net.frame(&conn.up(ACK, 0, b""));
    conn
}

/// Sends something in a connection that is open.
fn send(net: &mut Net, frame: &dyn Fn(&Conn) -> Vec<u8>, pause: i64) -> Conn {
    let conn = open(net);
    net.frame(&frame(&conn));
    // The server says where it still is.
    net.frame(&conn.down(ACK, 0, b""));
    net.wait(pause);
    conn
}

/// Sends `DECOY` in a connection that is open, but changed.
fn decoy(net: &mut Net, mut conn: Conn, change: impl Fn(&mut Conn)) -> Conn {
    let (hops, options, seq) = (conn.hops, conn.options.clone(), conn.server_seq);
    change(&mut conn);
    net.frame(&conn.up(ACK, 0, DECOY));
    (conn.hops, conn.options, conn.server_seq) = (hops, options, seq);
    conn
}

/// Opens a connection in which both sides use time stamps.
fn open_with_stamps(net: &mut Net) -> Conn {
    let mut conn = new();
    conn.options = stamp(1000);
    net.frame(&conn.up(SYN, 0, b""));
    answer_syn(net, conn, 0)
}

#[test]
fn packets_that_the_server_does_not_take() {
    type Trick = fn(&mut Net) -> Conn;
    // Does the server get two versions of the same bytes?
    let tricks: [(&str, bool, Trick); 29] = [
        ("none", false, |net| open(net)),
        ("data before the SYN", false, |net| {
            net.frame(&new().up(0, 1_000_000, b"x"));
            net.frame(&new().up(ACK, 1_000_000, b"x"));
            open(net)
        }),
        ("data before the answer", false, |net| {
            net.frame(&new().up(SYN, 0, b""));
            net.frame(&new().up(ACK, 1, DECOY));
            answer_syn(net, new(), 0)
        }),
        ("two SYNs, and the first one counts", false, |net| {
            net.frame(&new().up(SYN, 0, b""));
            net.frame(&new().up(SYN, 1_000_000, b"x"));
            answer_syn(net, new(), 0)
        }),
        ("two SYNs, and the second one counts", false, |net| {
            net.frame(&new().up(SYN, 1_000_000, b"x"));
            net.frame(&new().up(SYN, 0, b""));
            answer_syn(net, new(), 0)
        }),
        ("data in a SYN", true, |net| {
            net.frame(&new().up(SYN, 0, b"POST / HTTP/1.1\r\nContent-Length: 999\r\n\r\n"));
            answer_syn(net, new(), 0)
        }),
        ("a slow handshake", false, |net| {
            net.frame(&new().up(SYN, 0, b""));
            answer_syn(net, new(), 31)
        }),
        ("a reset with a wrong number", false, |net| {
            send(net, &|conn| conn.up(RST, 500_000_000, b""), 11)
        }),
        ("a reset that gets lost", false, |net| send(net, &|conn| conn.up(RST, 0, b""), 50)),
        ("a FIN with a wrong number", false, |net| {
            send(net, &|conn| conn.up(FIN | ACK, 70_000, b""), 11)
        }),
        ("a FIN that gets lost", false, |net| send(net, &|conn| conn.up(FIN | ACK, 0, b""), 11)),
        ("a SYN in between", false, |net| send(net, &|conn| conn.up(SYN, 1_000_000, b"x"), 0)),
        ("a reset and a SYN", false, |net| {
            let conn = open(net);
            net.frame(&conn.up(RST, 0, b""));
            net.frame(&conn.up(SYN, 1_000_000, b""));
            net.frame(&conn.down(ACK, 0, b""));
            conn
        }),
        ("an answer to its own SYN", false, |net| {
            let conn = open(net);
            net.frame(&conn.up(SYN, 700_000_000, b""));
            let answer = tcp((2000, 8080), 1, conn.client_seq + 700_000_001, SYN | ACK, b"");
            net.frame(&frame(ip(CLIENT), ip(SERVER), 6, &answer));
            net.frame(&conn.down(ACK, 0, b""));
            conn
        }),
        ("bytes from somewhere else", false, |net| {
            let conn = open(net);
            for i in 0..20 {
                net.frame(&conn.up(ACK, 500_000_000 + i, b"x"));
            }
            conn
        }),
        ("bytes outside the window", false, |net| {
            send(net, &|conn| conn.up(ACK, 3_000_000, b"x"), 0)
        }),
        ("a decoy that starts inside the window", true, |net| {
            let mut conn = new();
            net.frame(&conn.up(SYN, 0, b""));
            conn.client_seq += 1;
            conn.window = 10;
            net.frame(&conn.down(SYN | ACK, 0, b""));
            conn.window = u16::MAX;
            conn.server_seq += 1;
            net.frame(&conn.up(ACK, 0, b""));
            net.frame(&conn.up(ACK, 0, &[&EVIL[..10], &DECOY[10..]].concat()));
            // The server takes ten bytes of it, and then it has room for more.
            conn.client_seq += 10;
            net.frame(&conn.down(ACK, 0, b""));
            conn.client_seq -= 10;
            conn
        }),
        ("a decoy that confirms too much", true, |net| {
            let conn = open(net);
            decoy(net, conn, |conn| conn.server_seq += 1_000_000)
        }),
        ("a decoy that confirms too little", true, |net| {
            let conn = open(net);
            decoy(net, conn, |conn| conn.server_seq = 5001u32.wrapping_sub(1_000_000))
        }),
        // This also happens by accident, so it is not reported.
        ("a decoy with a wrong checksum", false, |net| {
            net.sums = true;
            let conn = open(net);
            net.sums = false;
            let conn = decoy(net, conn, |_| {});
            net.sums = true;
            conn
        }),
        ("a decoy that gets lost", true, |net| {
            let conn = open(net);
            decoy(net, conn, |conn| conn.hops = 3)
        }),
        ("a decoy that gets lost, and a SYN with many hops", true, |net| {
            let mut conn = new();
            conn.hops = 255;
            net.frame(&conn.up(SYN, 0, b""));
            conn.hops = 64;
            let conn = answer_syn(net, conn, 0);
            decoy(net, conn, |conn| conn.hops = 3)
        }),
        ("a decoy that gets lost, and a SYN that gets lost", true, |net| {
            net.frame(&new().up(SYN, 0, b""));
            let mut conn = new();
            conn.hops = 3;
            net.frame(&conn.up(SYN, 1_000_000, b""));
            net.frame(&conn.up(SYN, 0, b""));
            let conn = answer_syn(net, new(), 0);
            decoy(net, conn, |conn| conn.hops = 3)
        }),
        ("a decoy with an old time stamp", true, |net| {
            let conn = open_with_stamps(net);
            decoy(net, conn, |conn| conn.options = stamp(990))
        }),
        ("a decoy with an old time stamp, and an older one that gets lost", true, |net| {
            let mut conn = new();
            conn.options = stamp(1000);
            net.frame(&conn.up(SYN, 0, b""));
            conn.options = stamp(10);
            net.frame(&conn.up(SYN, 0, b""));
            conn.options = stamp(1000);
            conn.client_seq += 1;
            net.frame(&conn.down(SYN | ACK, 0, b""));
            conn.server_seq += 1;
            decoy(net, conn, |conn| conn.options = stamp(990))
        }),
        ("a decoy without a time stamp", true, |net| {
            let conn = open_with_stamps(net);
            decoy(net, conn, |conn| conn.options.clear())
        }),
        ("a decoy with a signature", true, |net| {
            let conn = open(net);
            decoy(net, conn, |conn| {
                conn.options = vec![7; 20];
                conn.options[..4].copy_from_slice(&[1, 1, 19, 18]);
            })
        }),
        ("a decoy with IP options", true, |net| {
            let conn = open(net);
            let mut frame = conn.up(ACK, 0, DECOY);
            // The way that it wants to take.
            frame.splice(34..34, [131, 4, 4, 0]);
            frame[14] = 0x46;
            frame[17] += 4;
            net.frame(&frame);
            conn
        }),
        // The server believes that this is the end.
        ("a FIN with an old time stamp", false, |net| {
            let mut conn = open_with_stamps(net);
            conn.options = stamp(990);
            net.frame(&conn.up(FIN | ACK, 0, b""));
            net.frame(&conn.down(FIN | ACK, 0, b""));
            conn.server_seq += 1;
            conn.options = stamp(1001);
            net.wait(11);
            conn
        }),
    ];
    for (name, two_versions, trick) in tricks {
        for cut in [0, 7, 20] {
            for confirmed in [false, true] {
                let place = format!("{name}, cut at {cut}, {confirmed}");
                let mut net = Net::new(&rules());
                let mut conn = trick(&mut net);
                if confirmed {
                    // The server says that it has nothing yet.
                    net.frame(&conn.down(ACK, 0, b""));
                }
                conn.say(&mut net, &EVIL[..cut]);
                conn.say(&mut net, &EVIL[cut..]);
                conn.answer(&mut net, OK);
                assert_eq!(sorted(&net), [1, 2, 3], "{place}");
                net.finish();
                assert_eq!(sorted(&net), [1, 2, 3], "{place}");
                let anomalies = net.of_type("anomaly");
                assert_eq!(anomalies.len(), usize::from(two_versions), "{place}");
            }
        }
    }
}

/// TCP Fast Open: the server takes the data in a SYN, and a connection on the
/// same ports was there before.
#[test]
fn data_in_a_syn_on_used_ports() {
    type End = fn(&mut Conn, &mut Net);
    let ends: [(&str, End); 4] = [
        ("closed", |conn, net| conn.close(net)),
        ("reset", |conn, net| net.frame(&conn.up(RST, 0, b""))),
        ("reset by the server", |conn, net| net.frame(&conn.down(RST, 0, b""))),
        ("not closed as far as the sensor knows", |_, _| {}),
    ];
    // SYNs that the server does not answer, before and after the one that it
    // does, and their hops.
    let others = [(0, 0, 64), (1, 0, 64), (0, 1, 64), (9, 0, 3), (4, 5, 64), (0, 9, 65)];
    // And if the sensor cannot remember all of them.
    let too_many = [(20, 0, 64), (0, 20, 65)];
    for (how, end) in ends {
        for cut in [7, 20, EVIL.len()] {
            for (before, after, hops) in others.into_iter().chain(too_many) {
                let place = format!("{how}, cut at {cut}, {before} and {after}");
                let mut net = Net::new(&rules());
                let mut conn = open(&mut net);
                conn.say(&mut net, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
                conn.answer(&mut net, OK);
                end(&mut conn, &mut net);
                (conn.client_seq, conn.server_seq) = (700_000_000, 900_000_000);
                for i in 0..before + after + 1 {
                    if i == before {
                        net.frame(&conn.up(SYN, 0, &EVIL[..cut]));
                    } else {
                        conn.hops = hops;
                        net.frame(&conn.up(SYN, 70_000 * (i + 1), DECOY));
                        conn.hops = 64;
                    }
                }
                conn.client_seq += 1 + cut as u32;
                net.frame(&conn.down(SYN | ACK, 0, b""));
                conn.server_seq += 1;
                net.frame(&conn.up(ACK, 0, b""));
                conn.say(&mut net, &EVIL[cut..]);
                conn.answer(&mut net, OK);
                net.finish();
                if before + after < 10 {
                    let mut alerts = sorted(&net);
                    // The SYN by itself is looked at, too.
                    alerts.dedup();
                    assert_eq!(alerts, [1, 2, 3], "{place}");
                    assert_eq!(net.of_type("anomaly").len(), 0, "{place}");
                } else {
                    assert_eq!(net.of_type("anomaly").len(), 1, "{place}");
                }
            }
        }
    }
}

/// The server's answer comes after a lot of bytes that may never arrive.
#[test]
fn behind_many_doubtful_bytes() {
    for size in [10_000, 100_000, 900_000] {
        for piece in [100, 1400, 60_000] {
            let mut net = Net::new(&rules());
            let mut conn = new();
            conn.options = vec![1, 3, 3, 7];
            net.frame(&conn.up(SYN, 0, b""));
            let mut conn = answer_syn(&mut net, conn, 0);
            conn.options.clear();
            net.frame(&conn.down(ACK, 0, b""));
            // Fewer hops than the SYN.
            conn.hops = 63;
            let head =
                [b"GET / HTTP/1.1\r\nX: ", vec![b'x'; size].as_slice(), b"\r\n\r\n"].concat();
            for part in head.chunks(piece) {
                conn.say(&mut net, part);
            }
            conn.say(&mut net, &EVIL[..7]);
            conn.say(&mut net, &EVIL[7..]);
            conn.answer(&mut net, OK);
            net.finish();
            assert_eq!(net.engine.counts().gaps, 0, "{size} {piece}");
            assert_eq!(sorted(&net), [1, 2, 3], "{size} {piece}");
        }
    }
}

/// Which version arrives cannot always be known. But that there are two is a
/// sign by itself.
#[test]
fn two_versions_of_the_same_bytes() {
    let event = "stream.reassembly_overlap_different_data";
    // How many hops the two have left.
    for (first, second) in [(64, 64), (30, 64), (64, 30), (30, 30)] {
        for cut in [1, 7, 20] {
            let mut net = Net::new(&rules());
            let mut conn = open(&mut net);
            conn.hops = first;
            for piece in [&EVIL[..cut], &EVIL[cut..]] {
                net.frame(&conn.up(ACK, (piece.len() != cut) as u32 * cut as u32, piece));
            }
            conn.hops = second;
            conn.say(&mut net, DECOY);
            conn.answer(&mut net, OK);
            net.finish();
            let anomalies = net.of_type("anomaly");
            assert_eq!(anomalies.len(), 1, "{first} {second} {cut}");
            assert_eq!(anomalies[0].text("anomaly.event"), event);
            assert_eq!(anomalies[0].text("anomaly.type"), "stream");
            assert_eq!(anomalies[0].text("src_ip"), CLIENT);
        }
    }
    // Honest ones are the same.
    let mut net = Net::new(&rules());
    let mut conn = open(&mut net);
    for hops in [64, 30, 64] {
        conn.hops = hops;
        net.frame(&conn.up(ACK, 0, EVIL));
        net.frame(&conn.up(ACK, 7, &EVIL[7..]));
    }
    conn.say(&mut net, EVIL);
    conn.answer(&mut net, OK);
    // Is anybody there?
    net.frame(&conn.up(ACK, u32::MAX, b"\0"));
    net.finish();
    assert_eq!((sorted(&net), net.of_type("anomaly").len()), (vec![1, 2, 3], 0));
}

#[test]
fn tcp_in_fragments() {
    for (proto, wanted) in [(6, 2), (17, 0)] {
        let mut net = Net::new(&rules());
        for (from, to) in [(CLIENT, SERVER), (SERVER, CLIENT)] {
            for offset in 0..5 {
                let mut frame = frame(ip(from), ip(to), proto, EVIL);
                frame[20..22].copy_from_slice(&[0x20, offset]);
                net.frame(&frame);
            }
        }
        net.finish();
        let anomalies = net.of_type("anomaly");
        assert_eq!(anomalies.len(), wanted);
        assert!(anomalies.iter().all(|a| a.text("anomaly.event") == "decoder.tcp.fragment"));
    }
}

#[test]
fn later_bytes_come_first() {
    // Many small pieces.
    let mut net = Net::new(&rules());
    let conn = open(&mut net);
    for i in 0..2000 {
        net.frame(&conn.up(ACK, 100 + 2 * i, b"y"));
    }
    net.frame(&conn.up(ACK, 0, EVIL));
    assert_eq!(sorted(&net), [1, 2, 3]);
    net.finish();
    // An ordinary loss in front of the sensor, while much is on its way.
    let mut net = Net::new(&rule(1, "tcp any any -> any any", "content:\"evil\";"));
    let conn = open(&mut net);
    for i in 1..=45 {
        net.frame(&conn.down(ACK, i * 1400, &[b'z'; 1400]));
        net.frame(&conn.up(ACK, 0, b""));
    }
    let mut lost = vec![b'z'; 1402];
    lost[1398..].copy_from_slice(b"evil");
    net.frame(&conn.down(ACK, 0, &lost[..1400]));
    assert_eq!(net.alerts(), []);
    net.finish();
    assert_eq!(net.engine.counts().gaps, 0);
}

#[test]
fn answers_between_requests() {
    let post = b"POST / HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\nContent-Length: 31\r\n\r\n";
    let go_on = b"HTTP/1.1 100 Continue\r\n\r\n";
    let get = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
    // The client's part, the server's answer and so on. The number of times
    // that `/evil` was requested.
    let table: [(&[&[u8]], usize); 6] = [
        (&[EVIL, OK], 1),
        (&[&[get, &EVIL[..7]].concat(), OK, &EVIL[7..], OK], 1),
        (&[&[get, &EVIL[..25]].concat(), OK, &EVIL[25..], OK], 1),
        // It is the content of a file.
        (&[post, go_on, EVIL, OK], 0),
        (&[post, go_on, &[&[b'x'; 31], EVIL].concat(), OK], 1),
        // The server does not want the file.
        (&[post, OK, EVIL, OK], 1),
    ];
    for (i, (lines, wanted)) in table.into_iter().enumerate() {
        let mut net = Net::new(&web_rule());
        let mut conn = open(&mut net);
        for pair in lines.chunks(2) {
            conn.say(&mut net, pair[0]);
            conn.answer(&mut net, pair[1]);
        }
        net.finish();
        assert_eq!(net.alerts().len(), wanted, "{i}");
    }
}

/// `offset` and `depth` count from the start of a message, and only the first
/// message starts where the connection does.
#[test]
fn a_later_message_in_pieces() {
    let start = rule(1, "tcp any any -> any any", "content:\"GET /evil\"; depth:9;");
    let middle = "content:\"evil\"; offset:5; depth:4; isdataat:20; isdataat:!40;";
    let rules = start + &rule(2, "tcp any any -> any any", middle);
    for cut in 1..EVIL.len() {
        // Longer than what is kept of a stream, or not.
        for size in [1, 20_000] {
            let mut net = Net::new(&rules);
            let mut conn = open(&mut net);
            for piece in vec![b'x'; size].chunks(1400) {
                conn.say(&mut net, piece);
            }
            conn.answer(&mut net, OK);
            conn.say(&mut net, &EVIL[..cut]);
            conn.say(&mut net, &EVIL[cut..]);
            conn.answer(&mut net, OK);
            assert_eq!(sorted(&net), [1, 2], "{cut} {size}");
        }
    }
}

#[test]
fn something_long_in_front() {
    for size in [9_000, 40_000, 100_000] {
        // A request with a long head.
        let mut net = Net::new(&web_rule());
        let mut conn = open(&mut net);
        let mut head = b"GET / HTTP/1.1\r\nHost: a\r\n".to_vec();
        while head.len() < size {
            head.extend(b"X: ");
            head.extend([b'a'; 3000]);
            head.extend(b"\r\n");
        }
        head.extend(b"\r\n");
        head.extend(EVIL);
        for piece in head.chunks(1400) {
            conn.say(&mut net, piece);
        }
        conn.answer(&mut net, OK);
        assert_eq!(net.alerts(), [1], "{size}");

        // A ClientHello with another long extension.
        let mut net = Net::new(&rule(1, "tls any any -> any any", "tls.sni; content:\"evil\";"));
        let mut conn = open(&mut net);
        for piece in long_hello("evil.example", size).chunks(1400) {
            conn.say(&mut net, piece);
        }
        assert_eq!(net.alerts(), [1], "{size}");
    }
}

/// A ClientHello with `size` bytes in front of the name, in several records.
fn long_hello(name: &str, size: usize) -> Vec<u8> {
    let short = client_hello(name);
    // After the record header, the message header, and up to the extensions.
    let (start, rest) = short[9..].split_at(2 + 32 + 1 + 4 + 2);
    let mut extensions = Vec::new();
    for part in vec![0u8; size.min(50_000)].chunks(20_000) {
        extensions.extend([0, 21]);
        extensions.extend((part.len() as u16).to_be_bytes());
        extensions.extend(part);
    }
    extensions.extend(&rest[2..]);
    let mut message = start.to_vec();
    message.extend((extensions.len() as u16).to_be_bytes());
    message.extend(extensions);
    let mut whole = vec![1];
    whole.extend(&(message.len() as u32).to_be_bytes()[1..]);
    whole.extend(message);
    let mut out = Vec::new();
    for part in whole.chunks(16_000) {
        out.extend([22, 3, 1]);
        out.extend((part.len() as u16).to_be_bytes());
        out.extend(part);
    }
    out
}

#[test]
fn a_stray_byte_does_not_change_what_is_absent_or_last() {
    let rules = rule(1, "tcp any any -> any any", "content:\"LOGIN\"; content:!\"PASS\";")
        + &rule(2, "tcp any any -> any any", "content:\"quit\"; endswith;")
        + &rule(3, "tcp any any -> any any", "content:\"LOGIN\"; isdataat:!12,relative;");
    for ahead in [None, Some(60_000), Some(3_000_000), Some(500_000_000)] {
        let mut net = Net::new(&rules);
        let mut conn = open(&mut net);
        if let Some(ahead) = ahead {
            net.frame(&conn.up(ACK, ahead, b"x"));
        }
        conn.say(&mut net, b"LOGIN bob q");
        conn.say(&mut net, b"uit");
        conn.answer(&mut net, b"ok");
        conn.close(&mut net);
        net.finish();
        assert_eq!(sorted(&net), [1, 2, 3], "{ahead:?}");
    }
}

#[test]
fn bytes_that_only_look_encrypted() {
    let rules = rule(1, "tcp any any -> any any", "flow:established; content:\"uid=0(root)\";")
        + &web_rule().replace("sid:1", "sid:2");
    let mut net = Net::new(&rules);
    let mut conn = open(&mut net);
    conn.say(&mut net, &client_hello("a.example"));
    // Real records for a while, so that the sensor stops looking at them.
    let mut record = vec![23, 3, 3, 0x3e, 0x80];
    record.resize(5 + 16_000, b'?');
    for piece in record.repeat(3).chunks(1400) {
        conn.say(&mut net, piece);
        conn.answer(&mut net, piece);
    }
    conn.say(&mut net, b"id\n");
    conn.answer(&mut net, b"uid=0(ro");
    conn.answer(&mut net, b"ot) gid=0(root)\n");
    conn.say(&mut net, EVIL);
    conn.answer(&mut net, OK);
    assert_eq!(sorted(&net), [1, 2]);
    net.finish();
}

#[test]
fn memory_full_of_forged_data() {
    let mut net = Net::with("stream_memcap_mb = 1", &rules());
    net.sums = true;
    for i in 0..200u32 {
        let [_, _, a, b] = i.to_be_bytes();
        let source = std::net::IpAddr::from([20, 0, a, b]);
        for k in 0..12 {
            // With holes, so that all of it has to wait.
            let segment = tcp((40000, 80), 1 + k * 1401, 1, ACK, &[b'z'; 1400]);
            net.frame(&frame(source, ip(SERVER), 6, &segment));
        }
    }
    assert!(net.engine.counts().not_reassembled > 0);
    let mut conn = open(&mut net);
    conn.say(&mut net, &EVIL[..7]);
    conn.say(&mut net, &EVIL[7..]);
    conn.answer(&mut net, OK);
    assert_eq!(sorted(&net), [1, 2, 3]);
    net.finish();
}

#[test]
fn an_urgent_byte() {
    // Most programs do not see it among the others.
    let text = b"GET /evXil HTTP/1.1\r\nHost: a\r\n\r\n";
    // Where the text is cut, the pointer in the second part, and whether it
    // points to the X. 0 and 1 are both the first byte.
    for (cut, pointer, hit) in [
        (0, Some(8), true),
        (7, Some(1), true),
        (7, Some(0), true),
        (8, Some(0), false),
        (9, None, false),
        (20, None, false),
    ] {
        let mut net = Net::new(&rules());
        let mut conn = open(&mut net);
        let (a, b) = text.split_at(cut);
        for (data, urgent) in [(a, None), (b, pointer)] {
            let ports = (conn.client.1, conn.server.1);
            let mut segment = tcp(ports, conn.client_seq, conn.server_seq, PSH | ACK, data);
            if let Some(at) = urgent {
                segment[13] |= 0x20;
                segment[19] = at;
            }
            net.frame(&frame(ip(CLIENT), ip(SERVER), 6, &segment));
            conn.client_seq += data.len() as u32;
        }
        conn.answer(&mut net, OK);
        net.finish();
        let wanted: &[u32] = if hit { &[1, 2, 3] } else { &[] };
        assert_eq!(sorted(&net), wanted, "{cut} {pointer:?}");
    }
}

#[test]
fn many_extension_headers() {
    let rules = rule(1, "udp any any -> any any", "content:\"evil\";");
    for n in [0, 1, 8, 9, 100] {
        let mut net = Net::new(&rules);
        let mut body = Vec::new();
        for i in 1..=n {
            body.extend([if i == n { 17 } else { 60 }, 0, 1, 4, 0, 0, 0, 0]);
        }
        body.extend(udp((1, 9), b"evil"));
        let first = if n == 0 { 17 } else { 60 };
        net.frame(&frame(ip("2001:db8::1"), ip("2001:db8::2"), first, &body));
        assert_eq!(net.alerts(), [1], "{n}");
    }
}

#[test]
fn other_rules_do_not_use_up_the_work() {
    let mut rules = rule(1, "tcp any any -> any any", "content:\"uid=0(root)\";");
    let mut data = Vec::new();
    for i in 10..160 {
        let options = format!("content:\"mal{i:05}\"; content:\"zz\";");
        rules += &rule(i, "tcp any any -> any any", &options);
        data.extend(format!("mal{i:05}").bytes());
    }
    let mut net = Net::new(&rules);
    let mut conn = open(&mut net);
    for _ in 0..6 {
        conn.say(&mut net, &[b'q'; 1400]);
    }
    data.extend(b"uid=0(root)");
    conn.say(&mut net, &data);
    assert_eq!(net.alerts(), [1]);
    net.finish();
}

/// However a text is cut and in whatever order it arrives, a rule says the same
/// as for the text in one piece.
#[test]
fn cuts_do_not_matter() {
    let mut seed = 5u64;
    let mut random = move |n: usize| {
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (seed >> 33) as usize % n
    };
    let mut hits = 0;
    for round in 0..4000 {
        // With `depth` and the like, a single packet can match as well.
        let (mut options, mut positions) = (String::new(), false);
        for i in 0..=random(3) {
            let word: String = (0..=random(3)).map(|_| ['a', 'b'][random(2)]).collect();
            let absent = i > 0 && random(4) == 0;
            options += &format!("content:{}\"{word}\";", if absent { "!" } else { "" });
            let position = match random(6) {
                0 if i > 0 => format!("distance:{};", random(4)),
                1 | 2 if i > 0 => {
                    format!("distance:{}; within:{};", random(3), word.len() + random(4))
                }
                3 => format!("offset:{};", random(5)),
                4 => format!("depth:{};", word.len() + random(8)),
                5 if !absent => "endswith;".into(),
                _ => String::new(),
            };
            positions |= ["offset", "depth", "ends"].iter().any(|p| position.starts_with(p));
            options += &position;
            if random(8) == 0 {
                let (not, relative) = (random(2) == 0, random(2) == 0);
                positions |= not || !relative;
                let (not, relative) =
                    (["", "!"][not as usize], ["", ",relative"][relative as usize]);
                options += &format!("isdataat:{not}{}{relative};", 1 + random(5));
            }
        }
        let text: Vec<u8> = (0..=random(24)).map(|_| b"abc"[random(3)]).collect();
        let rules = rule(1, "tcp any any -> any any", &options);
        let later = random(2) == 0;
        let play = |pieces: &[(usize, usize)], first: u32| {
            let mut net = Net::new(&rules);
            let mut conn = Conn::new((CLIENT, 40000), (SERVER, 9));
            conn.client_seq = first;
            net.frame(&conn.up(SYN, 0, b""));
            conn.client_seq = first.wrapping_add(1);
            net.frame(&conn.down(SYN | ACK, 0, b""));
            conn.server_seq += 1;
            net.frame(&conn.up(ACK, 0, b""));
            if later {
                net.frame(&conn.up(ACK, 0, b"first"));
                conn.client_seq = conn.client_seq.wrapping_add(5);
                net.frame(&conn.down(ACK, 0, b"answer"));
                conn.server_seq += 6;
            }
            for (from, to) in pieces {
                net.frame(&conn.up(ACK, *from as u32, &text[*from..*to]));
            }
            net.finish();
            !net.alerts().is_empty()
        };
        let whole = play(&[(0, text.len())], 1000);
        let mut cuts: Vec<_> = (0..random(6)).map(|_| random(text.len() + 1)).collect();
        cuts.extend([0, text.len()]);
        cuts.sort_unstable();
        cuts.dedup();
        let mut pieces: Vec<_> = cuts.windows(2).map(|w| (w[0], w[1])).collect();
        for i in (1..pieces.len()).rev() {
            if random(3) == 0 {
                pieces.swap(i, random(i + 1));
            }
        }
        // The numbers wrap somewhere in the text.
        let cut = play(&pieces, u32::MAX - random(30) as u32);
        let same = whole == cut || (cut && positions);
        let shown = String::from_utf8_lossy(&text);
        assert!(same, "round {round}: {options} {shown:?} {pieces:?} later: {later}");
        hits += u32::from(whole);
    }
    assert!((500..3500).contains(&hits), "{hits}");
}
