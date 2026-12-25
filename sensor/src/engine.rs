//! Takes packets in and puts out events: finds the connection of each packet,
//! checks the rules and keeps count.

use crate::app::{self, Hello, Request};
use crate::config::Config;
use crate::decode::{decode, Frame, Skip, Tcp, Transport, ICMP, ICMPV6, SYN, TCP, UDP};
use crate::eve::{Counts, Eve};
use crate::flow::{App, Direction, End, Endpoint, Flow, Seen, Table};
use crate::inspect::{check, Effort, Input, Verdict};
use crate::limiter::{Budget, Limiter};
use crate::matcher::{Matcher, KEPT};
use crate::rules::{number, Buffer, Kind, Proto, Rule, Set, Test};
use crate::stream::{distance, Candidate, Missing, Odd, Segment, Stream, LITTLE_ROOM, WINDOW};
use crate::tcp::Trust;
use std::panic::{catch_unwind, AssertUnwindSafe};

const SECOND: i64 = 1_000_000;
/// The same rule alerts on the same connection only this often, unless the
/// rule has a `threshold` of its own.
const REPEAT: i64 = 60 * SECOND;
/// A rule that has been silent for this long may always alert.
const QUIET: i64 = 60 * SECOND;
/// Bytes to wait for the rest of a rule after its fast content.
const PATIENCE: u64 = 4 * 1024;
/// No more rules than this can wait at a time if their fast contents have at
/// least four bytes.
const MAX_CANDIDATES: usize = PATIENCE as usize / 4;
/// Bytes that may wait for missing ones before them, in one direction. As many
/// may wait because they are doubtful.
const ROOM: usize = 1024 * 1024;
/// What comes later in a TLS connection is encrypted.
const TLS_HANDSHAKE: u64 = 16 * 1024;
/// Work that a connection may cause at once. It earns more with each packet
/// and each byte.
const MAX_EFFORT: usize = 1 << 18;
const FIRST_EFFORT: usize = 1 << 16;
const EFFORT_PER_PACKET: usize = 4096;
const EFFORT_PER_BYTE: usize = 16;
/// Bytes of a host name that go into events.
const MAX_HOST: usize = 255;
/// Two versions of the same bytes. The receiver takes one of them, and the
/// other is there to hide that from whoever listens.
const TWO_VERSIONS: (&str, &str) = ("stream", "stream.reassembly_overlap_different_data");
/// TCP makes its packets small enough. In pieces they are hard to read, and
/// this sensor does not put them together.
const TCP_IN_FRAGMENTS: (&str, &str) = ("decode", "decoder.tcp.fragment");
/// DNS, multicast DNS and its Windows cousin.
const DNS_PORTS: [u16; 3] = [53, 5353, 5355];

/// The rules, sorted by when they are looked at. Matchers report the position
/// of a rule in `rules`.
struct Index {
    rules: Vec<Rule>,
    /// Part and test that hold the content that the matcher looks for.
    fast: Vec<(usize, usize)>,
    connection: Vec<u32>,
    packet: Vec<u32>,
    tcp_stream: Matcher,
    tcp_packet: Matcher,
    udp: Matcher,
    icmp: Matcher,
    other: Matcher,
    fields: Vec<(Buffer, Matcher)>,
}

const FIELDS: [Buffer; 6] = [
    Buffer::DnsQuery,
    Buffer::TlsSni,
    Buffer::HttpMethod,
    Buffer::HttpUri,
    Buffer::HttpHost,
    Buffer::HttpUserAgent,
];

impl Index {
    fn new(rules: Vec<Rule>) -> Self {
        let fast: Vec<_> = rules.iter().map(|rule| fast_content(rule).unwrap_or((0, 0))).collect();
        let matcher = |wanted: &dyn Fn(&Rule, Buffer) -> bool| {
            let mut patterns = Vec::new();
            for (id, (rule, (part, test))) in rules.iter().zip(&fast).enumerate() {
                let Some(part) = rule.parts.get(*part) else { continue };
                let Some(Test::Content(content)) = part.tests.get(*test) else { continue };
                if wanted(rule, part.buffer) {
                    patterns.push((content.bytes.as_slice(), id as u32));
                }
            }
            Matcher::new(&patterns)
        };
        let payload = |rule: &Rule| matches!(rule.kind, Kind::Payload | Kind::PacketPayload);
        let list = |kind: Kind| {
            let all = rules.iter().enumerate();
            all.filter(|(_, rule)| rule.kind == kind).map(|(id, _)| id as u32).collect()
        };
        Index {
            connection: list(Kind::Connection),
            packet: list(Kind::Packet),
            tcp_stream: matcher(&|r, _| r.kind == Kind::Payload && r.proto.covers(TCP)),
            // A position can count from the start or the end of a message or of a
            // packet.
            tcp_packet: matcher(&|r, _| {
                let positions = r.kind == Kind::Payload && has_position(r);
                (positions || r.kind == Kind::PacketPayload) && r.proto.covers(TCP)
            }),
            udp: matcher(&|r, _| payload(r) && r.proto.covers(UDP)),
            icmp: matcher(&|r, _| payload(r) && r.proto.covers(ICMP)),
            other: matcher(&|r, _| payload(r) && r.proto == Proto::Any),
            fields: FIELDS.map(|b| (b, matcher(&|_, buffer| buffer == b))).into(),
            fast,
            rules,
        }
    }
}

/// The content marked `fast_pattern`, or else the longest.
fn fast_content(rule: &Rule) -> Option<(usize, usize)> {
    let mut best = None;
    let mut best_rank = (false, 0);
    for (p, part) in rule.parts.iter().enumerate() {
        for (t, test) in part.tests.iter().enumerate() {
            let Test::Content(content) = test else { continue };
            let rank = (content.fast, content.bytes.len());
            if !content.negated && rank > best_rank {
                best = Some((p, t));
                best_rank = rank;
            }
        }
    }
    best
}

fn has_position(rule: &Rule) -> bool {
    rule.parts.iter().flat_map(|part| &part.tests).any(|test| match test {
        Test::Content(content) => {
            content.offset.is_some() || content.depth.is_some() || content.at_end
        }
        Test::DataAt { relative, negated, .. } => *negated || !relative,
    })
}

/// Protocol, addresses, ports and the state of the connection.
fn applies(rule: &Rule, flow: &Flow, direction: Direction) -> bool {
    let header = |from: Endpoint, to: Endpoint| {
        rule.src_port.contains(from.port)
            && rule.dst_port.contains(to.port)
            && rule.src.contains(number(from.ip))
            && rule.dst.contains(number(to.ip))
    };
    let (from, to) = flow.ends(direction);
    rule.proto.covers(flow.proto)
        && rule.direction.is_none_or(|d| d == direction || flow.guessed)
        && rule.established.is_none_or(|e| e == flow.established())
        && (header(from, to) || (rule.both_ways && header(to, from)))
}

/// How far one side of a connection has come.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    Talking,
    /// The other side has answered, so a message is complete.
    Answered,
    Over,
}

/// Where the fast content of a rule was found. Both are positions just after
/// the bytes that the matcher knows.
struct Hit {
    rule: u32,
    first: usize,
    last: usize,
}

/// Rules that were hit, each once.
struct Hits {
    list: Vec<Hit>,
    round: u64,
    /// For each rule the round in which it was last hit, and its place in
    /// `list`.
    seen_in: Vec<(u64, usize)>,
}

impl Hits {
    fn scan(&mut self, matcher: &Matcher, state: u32, data: &[u8]) -> u32 {
        self.list.clear();
        self.round += 1;
        matcher.scan(state, data, |rule, at| {
            let Some(seen) = self.seen_in.get_mut(rule as usize) else { return };
            if seen.0 != self.round {
                *seen = (self.round, self.list.len());
                self.list.push(Hit { rule, first: at, last: at });
            } else if let Some(hit) = self.list.get_mut(seen.1) {
                hit.last = at;
            }
        })
    }
}

/// What the client's bytes turned out to be, or a server's in TLS.
#[derive(Default)]
struct News {
    /// They are encrypted, so there is nothing to see for the rules.
    encrypted: bool,
    /// The server name in a TLS handshake. Empty if there is none.
    server_name: Option<Vec<u8>>,
    requests: Vec<Request>,
}

/// How often a rule alerts.
struct Noise {
    budget: Budget,
    last: i64,
}

/// One packet as the rules see it.
struct Packet<'a> {
    payload: &'a [u8],
    tcp: Option<&'a Tcp<'a>>,
    icmp: Option<(u8, u8)>,
    /// Neither ports nor payload are known.
    fragment: bool,
}

pub struct Engine {
    index: Index,
    flows: Table,
    work: Work,
    ended: Vec<(Box<Flow>, End)>,
    started: i64,
    next_stats: i64,
    stats_every: i64,
}

/// Everything that changes while the rules are checked.
struct Work {
    now: i64,
    eve: Eve,
    counts: Counts,
    hits: Hits,
    effort: Effort,
    limiter: Limiter,
    alerts: Budget,
    /// So that one noisy rule leaves room for the others.
    noise: Vec<Noise>,
    records: Budget,
    anomalies: Budget,
    /// Rules that the current packet has matched.
    matched: Vec<u32>,
    max_memory: usize,
}

impl Engine {
    /// `now` is in microseconds and only ever goes up; `clock` is what to add
    /// to get the time of day.
    pub fn new(config: &Config, rules: Vec<Rule>, now: i64, clock: i64) -> Self {
        let first_id = u64::try_from(now + clock).unwrap_or(0).max(1);
        let stats_every = i64::from(config.stats_interval_s) * SECOND;
        let count = rules.len();
        Engine {
            index: Index::new(rules),
            flows: Table::new(config.max_flows, config.flow_update_s, first_id),
            work: Work {
                now,
                eve: Eve::new(&config.sensor_name, &config.interface, clock),
                counts: Counts { rules: count as u64, ..Counts::default() },
                hits: Hits { list: Vec::new(), round: 0, seen_in: vec![(0, 0); count] },
                effort: Effort::default(),
                limiter: Limiter::default(),
                alerts: Budget::new(config.alerts_per_second),
                noise: (0..count)
                    .map(|_| Noise {
                        budget: Budget::new(config.alerts_per_second.div_ceil(4)),
                        last: i64::MIN / 2,
                    })
                    .collect(),
                records: Budget::new(config.events_per_second),
                anomalies: Budget::new(config.events_per_second.div_ceil(4)),
                matched: Vec::new(),
                max_memory: config.stream_memcap_mb * 1024 * 1024,
            },
            ended: Vec::new(),
            started: now,
            next_stats: now + stats_every,
            stats_every,
        }
    }

    pub fn counts(&mut self) -> &mut Counts {
        &mut self.work.counts
    }

    /// Events since the last call, one JSON object per line.
    pub fn take_output(&mut self) -> String {
        std::mem::take(&mut self.work.eve.lines)
    }

    pub fn output_size(&self) -> usize {
        self.work.eve.lines.len()
    }

    /// Runs a step that reads hostile bytes. If it fails, what is known about
    /// the connections may be wrong, so all of it is dropped.
    fn guarded(&mut self, step: impl FnOnce(&mut Self)) {
        if catch_unwind(AssertUnwindSafe(|| step(self))).is_err() {
            self.flows.clear();
            self.ended.clear();
            let work = &mut self.work;
            work.counts.failures += 1;
            work.counts.stream_memory = 0;
            // Drop an event that was not finished.
            let whole = work.eve.lines.rfind('\n').map_or(0, |at| at + 1);
            work.eve.lines.truncate(whole);
        }
    }

    /// Moves the time on. Call it now and then when there are no packets.
    pub fn tick(&mut self, now: i64, clock: i64) {
        self.guarded(|engine| engine.move_on(now, clock));
    }

    pub fn packet(&mut self, now: i64, clock: i64, frame: &Frame<'_>) {
        self.guarded(|engine| {
            engine.move_on(now, clock);
            engine.look_at(frame);
        });
    }

    fn move_on(&mut self, now: i64, clock: i64) {
        self.work.now = self.work.now.max(now);
        self.work.eve.clock = clock;
        let work = &mut self.work;
        self.flows.expire(work.now, &mut self.ended, |flow| work.record(flow, End::Active));
        self.finish_ended();
        if self.stats_every > 0 && self.work.now >= self.next_stats {
            self.next_stats = self.work.now + self.stats_every;
            self.write_stats();
        }
    }

    fn look_at(&mut self, frame: &Frame<'_>) {
        let counts = &mut self.work.counts;
        counts.packets += 1;
        counts.bytes += u64::from(frame.wire_len);
        let packet = match decode(frame) {
            Ok(packet) => packet,
            Err(Skip::NotIp) => {
                counts.not_ip += 1;
                return;
            }
            Err(_) => {
                counts.invalid += 1;
                return;
            }
        };
        let mut view = Packet { payload: &[], tcp: None, icmp: None, fragment: false };
        let (from_port, to_port) = match &packet.transport {
            Transport::Tcp(tcp) => {
                view.payload = tcp.payload;
                view.tcp = Some(tcp);
                (tcp.src_port, tcp.dst_port)
            }
            Transport::Udp { src_port, dst_port, payload } => {
                view.payload = payload;
                (*src_port, *dst_port)
            }
            Transport::Icmp { kind, code, payload } => {
                view.payload = payload;
                view.icmp = Some((*kind, *code));
                (0, 0)
            }
            Transport::Other { payload } => {
                view.payload = payload;
                (0, 0)
            }
            Transport::Fragment => {
                counts.fragments += 1;
                view.fragment = true;
                (0, 0)
            }
        };
        let seen = Seen {
            time: self.work.now,
            proto: packet.proto,
            from: Endpoint { ip: packet.src, port: from_port },
            to: Endpoint { ip: packet.dst, port: to_port },
            wire_len: frame.wire_len,
            tcp: view.tcp,
        };
        if let Some((flow, direction, trust)) = self.flows.packet(&seen, &mut self.ended) {
            self.work.packet(&self.index, flow, direction, trust, &view);
            self.work.count_memory(flow);
        }
        self.finish_ended();
        while self.work.counts.stream_memory > self.work.max_memory {
            let Some(flow) = self.flows.release() else { break };
            self.work.count_memory(flow);
            self.work.counts.not_reassembled += 1;
        }
    }

    /// Reports all connections as they are and forgets them.
    pub fn finish(&mut self) {
        self.guarded(|engine| {
            engine.flows.drain(&mut engine.ended);
            engine.finish_ended();
        });
        self.write_stats();
    }

    fn finish_ended(&mut self) {
        for (mut flow, end) in self.ended.drain(..) {
            let counts = &mut self.work.counts;
            counts.stream_memory = counts.stream_memory.saturating_sub(flow.counted);
            counts.evicted += u64::from(end == End::Evicted);
            self.work.finish(&self.index, &mut flow);
            self.work.record(&mut flow, end);
        }
    }

    fn write_stats(&mut self) {
        let work = &mut self.work;
        work.counts.flows = self.flows.len() as u64;
        work.counts.flows_total = self.flows.total();
        work.counts.checks_given_up = work.effort.given_up;
        work.counts.limiter_full = work.limiter.lost;
        work.eve.stats(&work.counts, work.now, self.started);
    }
}

impl Work {
    fn count_memory(&mut self, flow: &mut Flow) {
        let bytes = flow.memory();
        let counts = &mut self.counts;
        counts.stream_memory = (counts.stream_memory + bytes).saturating_sub(flow.counted);
        flow.counted = bytes;
    }

    fn packet(
        &mut self,
        index: &Index,
        flow: &mut Flow,
        direction: Direction,
        trust: Trust,
        packet: &Packet<'_>,
    ) {
        self.matched.clear();
        self.connection_rules(index, flow, direction, packet.fragment);
        if packet.fragment {
            if flow.proto == TCP {
                self.anomaly(flow, direction, TCP_IN_FRAGMENTS);
            }
            return;
        }
        let first = flow.up.packets + flow.down.packets == 1;
        let earned = EFFORT_PER_PACKET + EFFORT_PER_BYTE * packet.payload.len();
        let effort = if first { FIRST_EFFORT } else { flow.effort + earned };
        self.effort.left = effort.min(MAX_EFFORT);
        for id in &index.packet {
            let Some(rule) = index.rules.get(*id as usize) else { continue };
            if packet_matches(rule, packet) && applies(rule, flow, direction) {
                self.matched(index, flow, direction, *id);
            }
        }
        match (packet.tcp, flow.proto) {
            (Some(tcp), _) => {
                self.payload(index, &index.tcp_packet, flow, direction, packet, true);
                self.tcp(index, flow, direction, trust, tcp, packet);
            }
            (None, UDP) => {
                self.payload(index, &index.udp, flow, direction, packet, true);
                if [flow.client.port, flow.server.port].iter().any(|p| DNS_PORTS.contains(p)) {
                    self.dns(index, flow, direction, packet.payload);
                }
            }
            (None, ICMP | ICMPV6) => {
                self.payload(index, &index.icmp, flow, direction, packet, true);
            }
            (None, _) => self.payload(index, &index.other, flow, direction, packet, true),
        }
        flow.effort = self.effort.left;
    }

    fn connection_rules(
        &mut self,
        index: &Index,
        flow: &mut Flow,
        direction: Direction,
        fragment: bool,
    ) {
        let established = flow.established();
        let half = flow.half(direction);
        let first = !std::mem::replace(&mut half.seen, true);
        let now_established = established && !std::mem::replace(&mut half.seen_established, true);
        if !first && !now_established {
            return;
        }
        for id in &index.connection {
            let Some(rule) = index.rules.get(*id as usize) else { continue };
            let due = if rule.established == Some(true) { now_established } else { first };
            // The ports of a fragment are not known.
            let known = !fragment || (rule.src_port == Set::Any && rule.dst_port == Set::Any);
            if due && known && applies(rule, flow, direction) {
                self.matched(index, flow, direction, *id);
            }
        }
    }

    /// Rules on the payload of a single packet. If it is not `complete`, only
    /// what other bytes cannot change is a match.
    fn payload(
        &mut self,
        index: &Index,
        matcher: &Matcher,
        flow: &mut Flow,
        direction: Direction,
        packet: &Packet<'_>,
        complete: bool,
    ) {
        if packet.payload.is_empty() || matcher.is_empty() {
            return;
        }
        self.hits.scan(matcher, 0, packet.payload);
        let hits = std::mem::take(&mut self.hits.list);
        for Hit { rule: id, .. } in &hits {
            let Some(rule) = index.rules.get(*id as usize) else { continue };
            if !packet_matches(rule, packet) || !applies(rule, flow, direction) {
                continue;
            }
            let input = Input { data: packet.payload, before: 0, complete, fast: None };
            let effort = &mut self.effort;
            if rule.parts.iter().all(|part| check(part, &input, effort) == Verdict::Match) {
                self.matched(index, flow, direction, *id);
            }
        }
        self.hits.list = hits;
    }

    fn tcp(
        &mut self,
        index: &Index,
        flow: &mut Flow,
        direction: Direction,
        trust: Trust,
        tcp: &Tcp<'_>,
        packet: &Packet<'_>,
    ) {
        let other = direction.other();
        let established = flow.established();
        if established {
            // The packet may confirm what the other side has sent.
            self.read(index, flow, other, false);
        }
        if !tcp.payload.is_empty() {
            if trust == Trust::Yes {
                self.answer(index, flow, direction, tcp);
            }
            let odd = self.add(flow, direction, trust, tcp);
            if odd.alone {
                self.payload(index, &index.tcp_stream, flow, direction, packet, false);
            }
        }
        if established {
            self.read(index, flow, direction, false);
        }
    }

    /// Whoever answers has seen a complete message, if the answer comes after
    /// all of it.
    fn answer(&mut self, index: &Index, flow: &mut Flow, direction: Direction, tcp: &Tcp<'_>) {
        let half = flow.half(direction.other());
        let next = half.stream.as_ref().and_then(|stream| stream.next());
        if !half.talking || !half.tcp.has_all(next, tcp.ack) {
            return;
        }
        half.talking = false;
        self.candidates(index, flow, direction.other(), Stage::Answered);
        if let (Direction::ToClient, Some(talk)) = (direction, &mut flow.talk) {
            talk.http.answer(tcp.payload);
        }
    }

    /// Bytes out of order are the first thing to go when memory is short.
    fn room(&self) -> usize {
        let short = self.counts.stream_memory > self.max_memory / 2;
        if short {
            LITTLE_ROOM
        } else {
            ROOM
        }
    }

    fn add(&mut self, flow: &mut Flow, direction: Direction, trust: Trust, tcp: &Tcp<'_>) -> Odd {
        // Somebody with a forged address gets less.
        let room = if flow.handshake { self.room() } else { LITTLE_ROOM };
        let half = flow.half(direction);
        // If the start was missed, the other side may know what comes before.
        let before = half.tcp.acked.filter(|acked| distance(tcp.seq, *acked) > 0);
        let start = half.start.or(before).or(half.tcp.acked.map(|_| tcp.seq));
        let end = tcp.seq.wrapping_add(tcp.payload.len() as u32);
        let next = half.stream.as_ref().and_then(|stream| stream.next());
        // Not if it is only a copy of others.
        let new = trust == Trust::No || next.is_none_or(|next| distance(end, next) > 0);
        self.counts.doubtful += u64::from(trust != Trust::Yes && new);
        // Without a start, there is no place for doubtful bytes.
        let nowhere = trust == Trust::Maybe && half.stream.is_none() && start.is_none();
        if trust == Trust::No || nowhere {
            return Odd { alone: true, ..Odd::default() };
        }
        let stream = half.stream.get_or_insert_with(|| Box::new(Stream::new(start)));
        let segment = Segment {
            // A SYN comes before the first byte.
            seq: tcp.seq.wrapping_add(u32::from(tcp.flags & SYN != 0)),
            data: tcp.payload,
            urgent: tcp.urgent,
            acked: half.tcp.acked,
            doubt: (trust == Trust::Maybe).then_some(half.tcp.unlikely),
        };
        let odd = stream.insert(&segment, room);
        self.counts.urgent += u64::from(odd.urgent);
        if odd.differs {
            self.two_versions(flow, direction);
        }
        odd
    }

    fn two_versions(&mut self, flow: &mut Flow, direction: Direction) {
        self.counts.overlaps += 1;
        self.anomaly(flow, direction, TWO_VERSIONS);
    }

    /// Reports something that no honest sender does, once for each direction of
    /// a connection.
    fn anomaly(&mut self, flow: &mut Flow, direction: Direction, what: (&str, &str)) {
        if flow.half(direction).anomaly {
            return;
        }
        if !self.anomalies.has_room(self.now) {
            self.counts.records_held_back += 1;
            return;
        }
        self.anomalies.spend(1);
        flow.half(direction).anomaly = true;
        self.eve.anomaly(flow, direction, what, self.now);
    }

    /// Checks the bytes that have come in order since the last call. If the
    /// connection is `over`, it goes on after missing ones.
    fn read(&mut self, index: &Index, flow: &mut Flow, direction: Direction, over: bool) {
        let room = self.room();
        loop {
            let half = flow.half(direction);
            let missing = match half.tcp.acked {
                _ if over => Missing::GoOn,
                Some(acked) => Missing::Wait(acked),
                None => Missing::WaitAWhile,
            };
            let Some(stream) = &mut half.stream else { return };
            let fresh = stream.advance(missing, room);
            if std::mem::take(&mut stream.differs) {
                self.two_versions(flow, direction);
            }
            let Some(fresh) = fresh else { return };
            let half = flow.half(direction);
            let starts = !std::mem::replace(&mut half.talking, true);
            if let Some(stream) = half.stream.as_mut().filter(|_| starts) {
                stream.message = stream.end() - fresh.bytes as u64;
            }
            self.counts.gaps += u64::from(fresh.missing > 0);
            let news = read_protocol(flow, direction, fresh.bytes, fresh.missing);
            let Some(stream) = &mut flow.half(direction).stream else { return };
            if news.encrypted {
                stream.skim();
            } else {
                self.scan(index, flow, direction, fresh.bytes);
                self.candidates(index, flow, direction, Stage::Talking);
            }
            self.news(index, flow, news);
        }
    }

    /// Looks for the fast contents of the rules in the last `bytes` of a stream.
    fn scan(&mut self, index: &Index, flow: &mut Flow, direction: Direction, bytes: usize) {
        let Some(stream) = &mut flow.half(direction).stream else { return };
        let window = stream.window();
        let mut old = window.len().saturating_sub(bytes);
        if stream.keep < WINDOW {
            // The bytes before were skimmed.
            stream.keep = WINDOW;
            old = 0;
        }
        let new = stream.window().get(old..).unwrap_or_default();
        let from = stream.base() + old as u64;
        stream.matcher = self.hits.scan(&index.tcp_stream, stream.matcher, new);
        let hits = std::mem::take(&mut self.hits.list);
        for hit in &hits {
            self.hit(index, flow, direction, hit, from);
        }
        self.hits.list = hits;
    }

    /// The fast content of a rule is in the stream. `offset` is where the bytes
    /// begin that were searched.
    fn hit(
        &mut self,
        index: &Index,
        flow: &mut Flow,
        direction: Direction,
        hit: &Hit,
        offset: u64,
    ) {
        let id = hit.rule;
        let Some(rule) = index.rules.get(id as usize) else { return };
        if !applies(rule, flow, direction) {
            return;
        }
        let Some(stream) = &mut flow.half(direction).stream else { return };
        let (from, latest) = (offset + hit.first as u64, offset + hit.last as u64);
        let place = match stream.candidates.binary_search_by_key(&id, |c| c.rule) {
            Ok(known) => {
                if let Some(known) = stream.candidates.get_mut(known) {
                    known.latest = latest;
                    known.again = 0;
                }
                return;
            }
            Err(place) => place,
        };
        match self.check_stream(index, id, stream, from, false) {
            Verdict::Match => self.matched(index, flow, direction, id),
            Verdict::NoMatch => {}
            Verdict::Unsure if stream.candidates.len() >= MAX_CANDIDATES => {
                self.counts.candidates_dropped += 1;
            }
            Verdict::Unsure => {
                let again = stream.end() + 1;
                stream.candidates.insert(place, Candidate { rule: id, from, latest, again });
            }
        }
    }

    /// `from` is the position after the first bytes that the matcher found.
    fn check_stream(
        &mut self,
        index: &Index,
        id: u32,
        stream: &Stream,
        from: u64,
        complete: bool,
    ) -> Verdict {
        let Some(rule) = index.rules.get(id as usize) else { return Verdict::NoMatch };
        let (Some(part), Some((_, test))) = (rule.parts.first(), index.fast.get(id as usize))
        else {
            return Verdict::NoMatch;
        };
        let length = match part.tests.get(*test) {
            Some(Test::Content(content)) => content.bytes.len().min(KEPT),
            _ => 0,
        };
        let start = from.saturating_sub(length as u64);
        let (data, before) = (stream.window(), stream.base());
        let input = Input { data, before, complete, fast: Some((*test, start)) };
        let verdict = check(part, &input, &mut self.effort);
        if verdict == Verdict::Match || stream.message == 0 || !has_position(rule) {
            return verdict;
        }
        // Positions can also count from the start of the latest message.
        let old = stream.message.saturating_sub(before) as usize;
        let input = Input {
            data: data.get(old..).unwrap_or_default(),
            before: before.saturating_sub(stream.message),
            complete,
            fast: Some((*test, start.saturating_sub(stream.message))),
        };
        match check(part, &input, &mut self.effort) {
            Verdict::NoMatch => verdict,
            other => other,
        }
    }

    /// Looks at the rules that were waiting for more bytes.
    fn candidates(&mut self, index: &Index, flow: &mut Flow, direction: Direction, stage: Stage) {
        let Some(stream) = &mut flow.half(direction).stream else { return };
        if stream.candidates.is_empty() {
            return;
        }
        let end = stream.end();
        let mut waiting = std::mem::take(&mut stream.candidates);
        let mut matched = Vec::new();
        waiting.retain_mut(|candidate| {
            let last = stage == Stage::Over || end - candidate.latest > PATIENCE;
            let complete = last || stage == Stage::Answered;
            if candidate.again > end && !complete {
                return true;
            }
            match self.check_stream(index, candidate.rule, stream, candidate.from, complete) {
                Verdict::Match => matched.push(candidate.rule),
                Verdict::NoMatch if complete && !last => {
                    // The next message may have what is missing.
                    candidate.again = end + 1;
                    return true;
                }
                Verdict::NoMatch => {}
                Verdict::Unsure => {
                    // Longer and longer steps, so that a sender who dribbles
                    // out single bytes does not cause a check for each.
                    candidate.again = end + (end - candidate.latest).max(1);
                    return true;
                }
            }
            false
        });
        stream.candidates = waiting;
        for id in matched {
            self.matched(index, flow, direction, id);
        }
    }

    /// Checks the rules on what a client has said in TLS or HTTP.
    fn news(&mut self, index: &Index, flow: &mut Flow, news: News) {
        if let Some(name) = news.server_name {
            flow.app = App::Tls;
            flow.tls_name.clone_from(&name);
            self.fields(index, flow, &[(Buffer::TlsSni, &name)], None, &mut Vec::new());
        }
        for request in news.requests {
            flow.app = App::Http;
            let Request { method, uri, mut hosts, user_agent } = request;
            if hosts.is_empty() {
                hosts.push(Vec::new());
            }
            let mut matched = Vec::new();
            for host in hosts.iter().rev() {
                flow.http_host = host.get(..host.len().min(MAX_HOST)).unwrap_or_default().to_vec();
                let fields: [(Buffer, &[u8]); 4] = [
                    (Buffer::HttpMethod, &method),
                    (Buffer::HttpUri, &uri),
                    (Buffer::HttpHost, host),
                    (Buffer::HttpUserAgent, &user_agent),
                ];
                self.fields(index, flow, &fields, None, &mut matched);
            }
        }
    }

    fn dns(&mut self, index: &Index, flow: &mut Flow, direction: Direction, payload: &[u8]) {
        let Some(message) = app::dns(payload) else { return };
        flow.app = App::Dns;
        if message.response {
            flow.dns.missing += u32::from(message.code == 3);
        } else {
            flow.dns.queries += 1;
        }
        for name in &message.names {
            flow.dns.add(name);
            if !message.response && direction == Direction::ToServer {
                let fields = [(Buffer::DnsQuery, name.as_slice())];
                self.fields(index, flow, &fields, Some(name), &mut Vec::new());
            }
        }
    }

    /// Rules on the fields of one message from a client. Those in `matched` have
    /// matched it already.
    fn fields(
        &mut self,
        index: &Index,
        flow: &mut Flow,
        fields: &[(Buffer, &[u8])],
        name: Option<&[u8]>,
        matched: &mut Vec<u32>,
    ) {
        for (buffer, value) in fields {
            let Some((_, matcher)) = index.fields.iter().find(|(b, _)| b == buffer) else {
                continue;
            };
            if value.is_empty() || matcher.is_empty() {
                continue;
            }
            // Rules with `dotprefix` look for a dot in front.
            let mut dotted = vec![b'.'];
            dotted.extend_from_slice(value);
            self.hits.scan(matcher, 0, &dotted);
            let hits = std::mem::take(&mut self.hits.list);
            for Hit { rule: id, .. } in &hits {
                let Some(rule) = index.rules.get(*id as usize) else { continue };
                if matched.contains(id) || !applies(rule, flow, Direction::ToServer) {
                    continue;
                }
                let matches = rule.parts.iter().all(|part| {
                    let field = fields.iter().find(|(b, v)| *b == part.buffer && !v.is_empty());
                    field.is_some_and(|(_, data)| {
                        let input = Input { data, before: 0, complete: true, fast: None };
                        check(part, &input, &mut self.effort) == Verdict::Match
                    })
                });
                if matches {
                    matched.push(*id);
                    self.alert(index, flow, Direction::ToServer, *id, name);
                }
            }
            self.hits.list = hits;
        }
    }

    /// The same bytes can match as part of the stream and of the packet, which
    /// is only one match.
    fn matched(&mut self, index: &Index, flow: &mut Flow, direction: Direction, id: u32) {
        if !self.matched.contains(&id) {
            self.matched.push(id);
            self.alert(index, flow, direction, id, None);
        }
    }

    /// Counts a match and writes an alert unless there have been enough.
    fn alert(
        &mut self,
        index: &Index,
        flow: &mut Flow,
        direction: Direction,
        id: u32,
        name: Option<&[u8]>,
    ) {
        let now = self.now;
        let Some(rule) = index.rules.get(id as usize) else { return };
        let Some(noise) = self.noise.get_mut(id as usize) else { return };
        if rule.limit.is_none()
            && flow.last_alert(id, direction).is_some_and(|before| now - before < REPEAT)
        {
            self.counts.alerts_repeated += 1;
            return;
        }
        // Whoever makes other rules alert all the time cannot hide a rule that
        // was silent before.
        let room = noise.budget.has_room(now) && self.alerts.has_room(now);
        if !room && now - noise.last < QUIET {
            flow.alerts = flow.alerts.saturating_add(1);
            self.counts.alerts_held_back += 1;
            return;
        }
        if let Some(limit) = &rule.limit {
            let (from, to) = flow.ends(direction);
            if !self.limiter.allow(id, limit, from.ip, to.ip, now) {
                return;
            }
        } else {
            flow.has_alerted(id, direction, now);
        }
        noise.last = now;
        noise.budget.spend(1);
        self.alerts.spend(1);
        flow.alerts = flow.alerts.saturating_add(1);
        self.counts.alerts += 1;
        self.eve.alert(rule, flow, direction, name, now);
    }

    /// Looks at what is left when a connection is over.
    fn finish(&mut self, index: &Index, flow: &mut Flow) {
        if !flow.established() {
            return;
        }
        for direction in [Direction::ToServer, Direction::ToClient] {
            self.matched.clear();
            self.effort.left = flow.effort.max(FIRST_EFFORT);
            // First without the bytes that come after missing ones.
            self.candidates(index, flow, direction, Stage::Over);
            self.read(index, flow, direction, true);
            self.candidates(index, flow, direction, Stage::Over);
        }
        let Some(mut talk) = flow.talk.take() else { return };
        let mut news = News::default();
        talk.http.end(&mut news.requests);
        news.server_name = talk.hello.filter(|hello| !hello.is_empty()).map(server_name);
        self.news(index, flow, news);
    }

    fn record(&mut self, flow: &mut Flow, end: End) {
        if self.records.has_room(self.now) {
            let before = self.eve.lines.len();
            self.eve.flow(flow, end, self.now);
            // Somebody who sends long names gets fewer records.
            let kib = (self.eve.lines.len() - before) / 1024;
            self.records.spend(1 + kib as u32);
        } else {
            self.counts.records_held_back += 1;
        }
        flow.dns = Default::default();
    }
}

fn server_name(hello: Vec<u8>) -> Vec<u8> {
    app::server_name(&hello).unwrap_or_default()
}

/// Reads the last `bytes` of a stream as TLS or HTTP. `missing` is how many are
/// missing before them.
fn read_protocol(flow: &mut Flow, direction: Direction, bytes: usize, missing: u64) -> News {
    let mut news = News::default();
    let half = match direction {
        Direction::ToServer => &mut flow.up,
        Direction::ToClient => &mut flow.down,
    };
    let Some(stream) = &half.stream else { return news };
    let window = stream.window();
    let new = window.get(window.len().saturating_sub(bytes)..).unwrap_or_default();
    if flow.app == App::Tls {
        half.records.skip(missing);
        if half.records.read(new, |_, _| {}) {
            news.encrypted = stream.end() - bytes as u64 >= TLS_HANDSHAKE;
            return news;
        }
    }
    if direction == Direction::ToClient {
        return news;
    }
    let talk = flow.talk.get_or_insert_with(Box::default);
    if missing > 0 {
        talk.http.miss(missing, &mut news.requests);
        if let Some(hello) = talk.hello.take().filter(|hello| !hello.is_empty()) {
            half.records = Default::default();
            news.server_name = Some(server_name(hello));
            return news;
        }
    }
    if let Some(hello) = &mut talk.hello {
        match app::client_hello(&mut half.records, hello, new) {
            Hello::More => return news,
            Hello::NotTls => talk.hello = None,
            Hello::Done(name) => {
                news.server_name = Some(name.unwrap_or_default());
                flow.talk = None;
                return news;
            }
        }
    }
    talk.http.read(new, &mut news.requests);
    news
}

/// Conditions on the packet itself.
fn packet_matches(rule: &Rule, packet: &Packet<'_>) -> bool {
    let flags = packet.tcp.map(|tcp| tcp.flags);
    let icmp = |wanted: &Option<crate::rules::Number>, value: Option<u8>| {
        wanted.is_none_or(|n| value.is_some_and(|v| n.matches(u32::from(v))))
    };
    rule.flags.is_none_or(|wanted| flags.is_some_and(|f| wanted.matches(f)))
        && rule.payload_size.is_none_or(|size| size.matches(packet.payload.len() as u32))
        && icmp(&rule.icmp_type, packet.icmp.map(|(kind, _)| kind))
        && icmp(&rule.icmp_code, packet.icmp.map(|(_, code)| code))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn a_failure_costs_the_flows_but_not_the_sensor() {
        let config = Config::parse("", Path::new(".")).unwrap();
        let mut engine = Engine::new(&config, Vec::new(), 0, 0);
        // UDP from 1.1.1.1:1 to 2.2.2.2:2, without a link layer.
        let mut packet = vec![0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2];
        packet.extend([0, 1, 0, 2, 0, 8, 0, 0]);
        let frame = Frame { link_type: 101, wire_len: 28, check_sums: true, data: &packet };
        engine.packet(1, 0, &frame);
        assert_eq!(engine.flows.len(), 1);

        let before = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        engine.guarded(|engine| {
            engine.work.counts.stream_memory = 5;
            engine.work.eve.lines.push_str("{\"whole\":1}\n{\"half");
            panic!("on purpose");
        });
        std::panic::set_hook(before);
        assert_eq!((engine.counts().failures, engine.counts().stream_memory), (1, 0));
        assert_eq!(engine.flows.len(), 0);
        assert_eq!(engine.take_output(), "{\"whole\":1}\n");

        engine.packet(2, 0, &frame);
        assert_eq!(engine.flows.len(), 1);
        engine.finish();
        assert!(engine.take_output().contains("\"event_type\":\"flow\""));
    }
}
