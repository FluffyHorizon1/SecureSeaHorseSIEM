//! Honest traffic that looks odd. The sensor has to understand all of it, and
//! must not say that somebody tries to fool it.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

mod common;

use common::*;

const CLIENT: (&str, u16) = ("198.51.100.7", 40000);
const SERVER: (&str, u16) = ("192.168.1.10", 80);
const EVIL: &[u8] = b"GET /evil HTTP/1.1\r\nHost: a\r\n\r\n";
const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
const ROOT: &str = "alert tcp any any -> any any (msg:\"x\"; content:\"uid=0(root)\"; sid:4;)\n";

fn rules() -> String {
    let web = "alert http any any -> any any (msg:\"x\"; http.uri; content:\"/evil\"; sid:1;)\n";
    let any = "alert tcp any any -> any any (msg:\"x\"; ";
    let up =
        "flow:established,to_server; content:\"/evil\"; content:\"Host\"; distance:0; sid:2;)\n";
    let down =
        "flow:established,to_client; content:\"200\"; content:\"Length\"; distance:0; sid:3;)\n";
    [web, any, up, any, down].concat()
}

/// Sends 2 MB one way. After a while, what the other side says about them takes
/// a longer way.
#[test]
fn acks_that_take_a_longer_way() {
    for upload in [false, true] {
        for hops in [64, 63] {
            let mut net = Net::new(ROOT);
            let mut conn = Conn::new(CLIENT, SERVER);
            conn.options = vec![1, 3, 3, 7];
            net.frame(&conn.up(SYN, 0, b""));
            conn.client_seq += 1;
            net.frame(&conn.down(SYN | ACK, 0, b""));
            conn.server_seq += 1;
            conn.options.clear();
            // Both sides have room for 512 KB more.
            conn.window = 4096;
            net.frame(&conn.up(ACK, 0, b""));
            conn.say(&mut net, b"now");
            net.frame(&conn.down(ACK, 0, b""));

            let mut data = vec![b'z'; 1400 * 1500];
            data[1400 * 1400 - 4..][..11].copy_from_slice(b"uid=0(root)");
            let numbers = (conn.client_seq, conn.server_seq);
            let at = |conn: &mut Conn, n: usize| {
                let sent = 1400 * n as u32;
                (conn.client_seq, conn.server_seq) = numbers;
                *if upload { &mut conn.client_seq } else { &mut conn.server_seq } += sent;
            };
            // 200 packets are on their way at a time.
            for i in 0..1500 + 200 {
                if let Some(piece) = data.chunks(1400).nth(i) {
                    at(&mut conn, i);
                    let packet =
                        if upload { conn.up(ACK, 0, piece) } else { conn.down(ACK, 0, piece) };
                    net.frame(&packet);
                }
                if i >= 200 {
                    at(&mut conn, i - 199);
                    let mut ack =
                        if upload { conn.down(ACK, 0, b"") } else { conn.up(ACK, 0, b"") };
                    ack[22] = if i > 700 { hops } else { 64 };
                    net.frame(&ack);
                }
            }
            let counts = net.engine.counts();
            assert_eq!((counts.doubtful, counts.gaps), (0, 0), "{upload} {hops}");
            assert_eq!(net.alerts(), [4], "{upload} {hops}");
        }
    }
}

/// Windows asks with a byte that is 0, in the place of the last one it has sent.
#[test]
fn is_anybody_there() {
    // When is the other side's word that it has everything seen?
    for (seen, before) in [(true, false), (false, false), (true, true)] {
        let mut net = Net::new(&rules());
        let mut conn = Conn::open(&mut net, CLIENT, SERVER);
        conn.say(&mut net, EVIL);
        let answer = conn.down(PSH | ACK, 0, OK);
        conn.server_seq += OK.len() as u32;
        let ack = conn.up(ACK, 0, b"");
        let packets = if before { [&ack, &answer] } else { [&answer, &ack] };
        for packet in packets.into_iter().take(if seen { 2 } else { 1 }) {
            net.frame(packet);
        }
        for _ in 0..3 {
            net.wait(60);
            net.frame(&conn.down(ACK, u32::MAX, b"\0"));
            net.frame(&conn.up(ACK, 0, b""));
        }
        net.finish();
        assert_eq!(net.of_type("anomaly").len(), 0, "{seen} {before}");
    }
}

#[test]
fn the_end_takes_a_longer_way() {
    for hops in [64, 63] {
        let mut net = Net::new(&rules());
        let mut conn = Conn::open(&mut net, CLIENT, SERVER);
        conn.say(&mut net, EVIL);
        conn.answer(&mut net, OK);
        conn.hops = hops;
        conn.close(&mut net);
        net.wait(11);
        let flows = net.of_type("flow");
        assert_eq!(flows.len(), 1, "{hops}");
        assert_eq!(flows[0].text("flow.state"), "closed");
    }
}

#[test]
fn seen_before_and_after_a_router() {
    let mut net = Net::new(&rules());
    let mut conn = Conn::new(CLIENT, SERVER);
    let mut twice = |mut packet: Vec<u8>| {
        net.frame(&packet);
        packet[22] -= 1;
        net.frame(&packet);
    };
    twice(conn.up(SYN, 0, b""));
    conn.client_seq += 1;
    twice(conn.down(SYN | ACK, 0, b""));
    conn.server_seq += 1;
    twice(conn.up(ACK, 0, b""));
    for _ in 0..10 {
        for piece in EVIL.chunks(7) {
            twice(conn.up(ACK, 0, piece));
            conn.client_seq += piece.len() as u32;
        }
        twice(conn.down(ACK, 0, OK));
        conn.server_seq += OK.len() as u32;
    }
    net.finish();
    let mut alerts = net.alerts();
    alerts.sort_unstable();
    assert_eq!((alerts, net.engine.counts().doubtful), (vec![1, 2, 3], 0));
}

/// The connection was there before the sensor. It gets to see a request in two
/// parts and the answer.
#[test]
fn found_in_the_middle() {
    // What it sees first, and then in which order.
    let table = [
        (true, vec![0, 1, 2]),
        // The parts have changed places.
        (true, vec![1, 0, 2]),
        // The server's packets are captured first.
        (true, vec![2, 0, 1]),
        (false, vec![2, 0, 1]),
    ];
    for (before, order) in table {
        for no_sums in [false, true] {
            let mut conn = Conn::new(CLIENT, SERVER);
            let mut earlier = conn.down(ACK, 0, b"");
            fill_in_sums(&mut earlier);
            let (start, end) = EVIL.split_at(7);
            let request = [conn.up(ACK, 0, start), conn.up(ACK, 7, end)];
            conn.client_seq += EVIL.len() as u32;
            let mut packets = request.to_vec();
            packets.push(conn.down(ACK, 0, OK));
            packets.iter_mut().skip(if no_sums { 2 } else { 0 }).for_each(|p| fill_in_sums(p));
            conn.server_seq += OK.len() as u32;

            let mut net = Net::new(&rules());
            if before {
                net.frame(&earlier);
            }
            for i in &order {
                net.frame(&packets[*i]);
            }
            net.finish();
            let mut alerts = net.alerts();
            alerts.sort_unstable();
            assert_eq!(alerts, [1, 2, 3], "{before} {order:?} {no_sums}");
            assert_eq!(net.of_type("anomaly").len(), 0);
        }
    }
}

/// Only the server's packets take a way past the sensor.
#[test]
fn half_of_it_with_a_detour() {
    let mut net = Net::new(&rules());
    let mut conn = Conn::new(CLIENT, SERVER);
    conn.client_seq += 1;
    net.frame(&conn.down(SYN | ACK, 0, b""));
    conn.server_seq += 1;
    for piece in OK.chunks(10) {
        let mut packet = conn.down(ACK, 0, piece);
        packet[22] = 59;
        fill_in_sums(&mut packet);
        net.frame(&packet);
        conn.server_seq += piece.len() as u32;
    }
    net.finish();
    assert_eq!(net.alerts(), [3]);
}

struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963);
        (self.0 >> 33) as usize % n
    }

    fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }
}

/// What is special about a conversation, or about the way the sensor sees it.
#[derive(Debug)]
struct Kind {
    /// The network card of a computer cuts its data into packets only later.
    large: bool,
    stamps: bool,
    /// Are you still there?
    questions: bool,
    /// Every packet is seen before and after a router.
    twice: bool,
    /// Packets that go one way change places.
    swapped: bool,
    /// What goes one way is captured later.
    skewed: [usize; 2],
    /// From some point on, packets take another way.
    detour: [bool; 2],
    /// They take a different way every time.
    detours: bool,
    /// The sensor runs on this computer, and its card fills in the checksums.
    no_sums: [bool; 2],
    /// Only the other way can be seen.
    unseen: [bool; 2],
    /// The sensor starts in the middle.
    late: bool,
    lossy: bool,
}

impl Kind {
    fn new(random: &mut Random) -> Kind {
        let side = random.below(2);
        let mut one_side = |n| {
            let mut sides = [false; 2];
            sides[side] = random.one_in(n);
            sides
        };
        let (no_sums, unseen, skewed) = (one_side(6), one_side(12), one_side(4));
        let skew = 1 + random.below(60);
        Kind {
            large: random.one_in(6),
            stamps: random.one_in(2),
            questions: random.one_in(4),
            twice: random.one_in(6),
            // With both of these, late packets look like missing ones.
            swapped: random.one_in(4) && skewed == [false; 2],
            skewed: skewed.map(|yes| skew * usize::from(yes)),
            detour: [random.one_in(4), random.one_in(4)],
            detours: random.one_in(6),
            no_sums,
            unseen,
            late: random.one_in(6),
            lossy: random.one_in(6),
        }
    }
}

struct Packet {
    /// 0 for the client, 1 for the server.
    side: usize,
    time: usize,
    data: Vec<u8>,
}

fn conversation(random: &mut Random, kind: &Kind) -> Vec<Packet> {
    let mut packets = Vec::new();
    let mut time = 0;
    let mut send = |pause: usize, side: usize, data: Vec<u8>| {
        time += pause;
        packets.push(Packet { side, time, data });
    };
    let mut conn = Conn::new(CLIENT, SERVER);
    // The numbers start again at 0 soon.
    conn.client_seq = u32::MAX - random.below(3000) as u32;
    let mut clock = 1000;
    let mut tick = |random: &mut Random, conn: &mut Conn| {
        clock += random.below(3) as u32;
        if kind.stamps {
            conn.options = stamp(clock);
        }
    };
    tick(random, &mut conn);
    send(10, 0, conn.up(SYN, 0, b""));
    conn.client_seq = conn.client_seq.wrapping_add(1);
    send(10, 1, conn.down(SYN | ACK, 0, b""));
    conn.server_seq += 1;
    send(10, 0, conn.up(ACK, 0, b""));
    let most = if kind.large { 30_000 } else { 1400 };
    for _ in 0..2 + random.below(4) {
        let filler = vec![b'x'; random.below(3 * most)];
        let text = [b"GET /a HTTP/1.1\r\nHost: a\r\nX: ", &filler[..], b"\r\n\r\n", EVIL].concat();
        let start = conn.client_seq;
        let mut sent = 0;
        while sent < text.len() {
            tick(random, &mut conn);
            // Some bytes are sent again, together with new ones.
            let again = if random.one_in(6) { random.below(sent.min(most) + 1) } else { 0 };
            let to = text.len().min(sent + 1 + random.below(most));
            send(10, 0, conn.up(ACK, (sent - again) as u32, &text[sent - again..to]));
            sent = to;
            if random.one_in(3) {
                conn.client_seq = start.wrapping_add(sent as u32);
                send(10, 1, conn.down(ACK, 0, b""));
                conn.client_seq = start;
            }
        }
        conn.client_seq = start.wrapping_add(text.len() as u32);
        for part in [&OK[..10], &OK[10..], OK] {
            send(10, 1, conn.down(ACK, 0, part));
            conn.server_seq += part.len() as u32;
        }
        send(10, 0, conn.up(ACK, 0, b""));
        if kind.questions {
            // Most systems send no byte, some send the last one, and Windows a
            // 0. That looks like an attack if what comes before is not seen.
            let byte: &[u8] =
                [&b""[..], b"\n", b"\0"][random.below(if kind.lossy { 2 } else { 3 })];
            let (asks, answers) = (conn.down(ACK, u32::MAX, byte), conn.up(ACK, 0, b""));
            let (other, answers_it) = (conn.up(ACK, u32::MAX, byte), conn.down(ACK, 0, b""));
            if random.one_in(2) {
                send(9999, 1, asks);
                send(10, 0, answers);
            } else {
                send(9999, 0, other);
                send(10, 1, answers_it);
            }
        }
    }
    send(10, 0, conn.up(FIN | ACK, 0, b""));
    conn.client_seq = conn.client_seq.wrapping_add(1);
    send(10, 1, conn.down(FIN | ACK, 0, b""));
    conn.server_seq += 1;
    send(10, 0, conn.up(ACK, 0, b""));
    packets
}

/// What the sensor sees of it.
fn seen(random: &mut Random, kind: &Kind, mut packets: Vec<Packet>) -> Vec<Packet> {
    let turns = [random.below(packets.len()), random.below(packets.len())];
    for (i, Packet { side, time, data }) in packets.iter_mut().enumerate() {
        *time += kind.skewed[*side];
        if kind.detour[*side] && i > turns[*side] {
            data[22] -= 5;
        }
        if kind.detours {
            data[22] -= random.below(3) as u8;
        }
        if !kind.no_sums[*side] {
            fill_in_sums(data);
        }
    }
    if kind.swapped {
        for i in 1..packets.len() {
            if packets[i].side == packets[i - 1].side && random.one_in(4) {
                let time = packets[i].time;
                packets[i].time = std::mem::replace(&mut packets[i - 1].time, time);
                packets.swap(i, i - 1);
            }
        }
    }
    let mut seen = Vec::new();
    for (i, packet) in packets.into_iter().enumerate() {
        let late = kind.late && i < 5;
        if late || kind.unseen[packet.side] || (kind.lossy && random.one_in(20)) {
            continue;
        }
        if kind.twice {
            let mut data = packet.data.clone();
            data[22] -= 1;
            if !kind.no_sums[packet.side] {
                fill_in_sums(&mut data);
            }
            seen.push(Packet { data, time: packet.time + random.below(9), ..packet });
        }
        seen.push(packet);
    }
    seen.sort_by_key(|packet| packet.time);
    seen
}

#[test]
fn random_conversations() {
    let mut random = Random(1);
    let mut late = (0, 0);
    for round in 0..3000 {
        let kind = Kind::new(&mut random);
        let packets = conversation(&mut random, &kind);
        let packets = seen(&mut random, &kind, packets);
        let mut net = Net::new(&rules());
        for packet in &packets {
            net.frame(&packet.data);
        }
        net.finish();
        let place = format!("round {round}: {kind:?}");
        assert_eq!(net.of_type("anomaly").len(), 0, "{place}");
        let flows = net.of_type("flow");
        assert_eq!(flows.len(), 1, "{place}");
        assert_eq!(flows[0].text("src_ip"), CLIENT.0, "{place}");
        if kind.lossy {
            continue;
        }
        let mut alerts = net.alerts();
        alerts.sort_unstable();
        let mut expected = match kind.unseen {
            [true, _] => vec![3],
            [_, true] => vec![1, 2],
            _ => vec![1, 2, 3],
        };
        if kind.late && expected[0] == 1 {
            // It takes an answer to find out where the next request starts.
            late.0 += 1;
            late.1 += usize::from(alerts.contains(&1));
            alerts.retain(|id| *id != 1);
            expected.remove(0);
        }
        assert_eq!(alerts, expected, "{place}");
        // The last word about a doubtful end may come before it.
        let steady = !kind.twice && !kind.detours && kind.detour == [false; 2];
        if steady || kind.skewed == [0, 0] {
            let closed = flows[0].text("flow.state") == "closed";
            assert_eq!(closed, kind.unseen == [false; 2], "{place}");
        }
    }
    assert!(late.0 > 300 && late.1 * 10 > late.0 * 8, "{late:?}");
}
