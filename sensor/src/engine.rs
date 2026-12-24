//! Takes packets in and puts out events: finds the connection of each packet,
//! checks the rules and keeps count.

use crate::app::{self, Chunk, Hello, Http, Request};
use crate::config::Config;
use crate::decode::{decode, Skip, Tcp, Transport, ACK, ICMP, ICMPV6, SYN, TCP, UDP};
use crate::eve::{Counts, Eve};
use crate::flow::{Alerted, App, Direction, End, Endpoint, Flow, Reading, Seen, Table, TcpSeen};
use crate::inspect::{check, Effort, Input, Verdict};
use crate::limiter::{Budget, Limiter};
use crate::matcher::Matcher;
use crate::rules::{number, Buffer, Kind, Proto, Rule, Test};
use crate::stream::{Candidate, Missing, Stream};
use std::panic::{catch_unwind, AssertUnwindSafe};

const SECOND: i64 = 1_000_000;
/// The same rule alerts on the same connection only this often, unless the
/// rule has a `threshold` of its own.
const REPEAT: i64 = 60 * SECOND;
/// Bytes to wait for the rest of a rule after its fast content.
const PATIENCE: u64 = 4 * 1024;
const MAX_CANDIDATES: usize = 64;
/// What comes later in a TLS connection is encrypted.
const TLS_HANDSHAKE: u64 = 16 * 1024;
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
            // A position can count from the start or the end of the stream or of
            // a packet.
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
        && rule.direction.is_none_or(|d| d == direction)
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

/// Rules that were hit, each once.
struct Hits {
    list: Vec<u32>,
    round: u64,
    seen_in: Vec<u64>,
}

impl Hits {
    fn scan(&mut self, matcher: &Matcher, state: u32, data: &[u8]) -> u32 {
        self.list.clear();
        self.round += 1;
        matcher.scan(state, data, |rule, _| {
            if let Some(seen) = self.seen_in.get_mut(rule as usize) {
                if *seen != self.round {
                    *seen = self.round;
                    self.list.push(rule);
                }
            }
        })
    }
}

/// One packet as the rules see it.
struct Packet<'a> {
    payload: &'a [u8],
    tcp: Option<&'a Tcp<'a>>,
    icmp: Option<(u8, u8)>,
}

pub struct Engine {
    index: Index,
    flows: Table,
    work: Work,
    ended: Vec<(Flow, End)>,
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
    alerts_by_rule: Vec<Budget>,
    records: Budget,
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
                hits: Hits { list: Vec::new(), round: 0, seen_in: vec![0; count] },
                effort: Effort::new(),
                limiter: Limiter::default(),
                alerts: Budget::new(config.alerts_per_second),
                alerts_by_rule: (0..count)
                    .map(|_| Budget::new(config.alerts_per_second.div_ceil(4)))
                    .collect(),
                records: Budget::new(config.events_per_second),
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

    pub fn packet(&mut self, now: i64, clock: i64, link_type: u32, wire_len: u32, frame: &[u8]) {
        self.guarded(|engine| {
            engine.move_on(now, clock);
            engine.look_at(link_type, wire_len, frame);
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

    fn look_at(&mut self, link_type: u32, wire_len: u32, frame: &[u8]) {
        let counts = &mut self.work.counts;
        counts.packets += 1;
        counts.bytes += u64::from(wire_len);
        let packet = match decode(link_type, frame) {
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
        let mut view = Packet { payload: &[], tcp: None, icmp: None };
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
                (0, 0)
            }
        };
        let seen = Seen {
            time: self.work.now,
            proto: packet.proto,
            from: Endpoint { ip: packet.src, port: from_port },
            to: Endpoint { ip: packet.dst, port: to_port },
            wire_len,
            tcp: view.tcp.map(|tcp| TcpSeen {
                flags: tcp.flags,
                seq: tcp.seq,
                ack: tcp.ack,
                data: !tcp.payload.is_empty(),
            }),
        };
        if let Some((flow, direction)) = self.flows.packet(&seen, &mut self.ended) {
            let before = flow.memory();
            self.work.packet(&self.index, flow, direction, &view);
            let counts = &mut self.work.counts;
            counts.stream_memory = (counts.stream_memory + flow.memory()).saturating_sub(before);
        }
        self.finish_ended();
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
            counts.stream_memory = counts.stream_memory.saturating_sub(flow.memory());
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
        work.counts.limiter_full = work.limiter.full;
        work.counts.records_held_back = work.records.held_back;
        work.eve.stats(&work.counts, work.now, self.started);
    }
}

impl Work {
    fn packet(
        &mut self,
        index: &Index,
        flow: &mut Flow,
        direction: Direction,
        packet: &Packet<'_>,
    ) {
        self.matched.clear();
        self.effort.refill();
        self.connection_rules(index, flow, direction);
        for id in &index.packet {
            let Some(rule) = index.rules.get(*id as usize) else { continue };
            if packet_matches(rule, packet) && applies(rule, flow, direction) {
                self.matched(index, flow, direction, *id, None);
            }
        }
        match (packet.tcp, flow.proto) {
            (Some(tcp), _) => {
                self.payload(index, &index.tcp_packet, flow, direction, packet);
                self.tcp(index, flow, direction, tcp, packet);
            }
            (None, UDP) => {
                self.payload(index, &index.udp, flow, direction, packet);
                if [flow.client.port, flow.server.port].iter().any(|p| DNS_PORTS.contains(p)) {
                    self.dns(index, flow, direction, packet.payload);
                }
            }
            (None, ICMP | ICMPV6) => {
                self.payload(index, &index.icmp, flow, direction, packet);
            }
            (None, _) => self.payload(index, &index.other, flow, direction, packet),
        }
    }

    fn connection_rules(&mut self, index: &Index, flow: &mut Flow, direction: Direction) {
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
            if due && applies(rule, flow, direction) {
                self.matched(index, flow, direction, *id, None);
            }
        }
    }

    /// Rules on the payload of a single packet.
    fn payload(
        &mut self,
        index: &Index,
        matcher: &Matcher,
        flow: &mut Flow,
        direction: Direction,
        packet: &Packet<'_>,
    ) {
        if packet.payload.is_empty() || matcher.is_empty() {
            return;
        }
        self.hits.scan(matcher, 0, packet.payload);
        let hits = std::mem::take(&mut self.hits.list);
        for id in &hits {
            let Some(rule) = index.rules.get(*id as usize) else { continue };
            if !packet_matches(rule, packet) || !applies(rule, flow, direction) {
                continue;
            }
            let input = Input { data: packet.payload, before: 0, complete: true, fast: None };
            let effort = &mut self.effort;
            if rule.parts.iter().all(|part| check(part, &input, effort) == Verdict::Match) {
                self.matched(index, flow, direction, *id, None);
            }
        }
        self.hits.list = hits;
    }

    fn tcp(
        &mut self,
        index: &Index,
        flow: &mut Flow,
        direction: Direction,
        tcp: &Tcp<'_>,
        packet: &Packet<'_>,
    ) {
        let other = direction.other();
        if tcp.flags & ACK != 0 && flow.half(other).stream.as_ref().is_some_and(|s| s.has_gap()) {
            self.read(index, flow, other, Missing::Confirmed(tcp.ack));
        }
        if !tcp.payload.is_empty() {
            if flow.speaker == Some(other) {
                self.message_end(index, flow, other, Stage::Answered);
            }
            flow.speaker = Some(direction);
            self.add(flow, direction, tcp);
            if flow.half(direction).reading == Reading::Packets {
                self.payload(index, &index.tcp_stream, flow, direction, packet);
            }
        }
        if flow.established() {
            self.read(index, flow, direction, Missing::Wait);
        }
        if flow.app == App::Tls {
            for half in [&mut flow.up, &mut flow.down] {
                if half.stream.as_ref().is_some_and(|s| s.end() > TLS_HANDSHAKE) {
                    half.stream = None;
                    half.reading = Reading::Nothing;
                }
            }
        }
    }

    fn add(&mut self, flow: &mut Flow, direction: Direction, tcp: &Tcp<'_>) {
        let syn = match direction {
            Direction::ToServer => flow.client_seq,
            Direction::ToClient => flow.server_seq,
        };
        let half = flow.half(direction);
        if half.reading != Reading::Stream {
            return;
        }
        if half.stream.is_none() && self.counts.stream_memory >= self.max_memory {
            half.reading = Reading::Packets;
            self.counts.not_reassembled += 1;
            return;
        }
        let stream = half.stream.get_or_insert_with(|| Box::new(Stream::new(syn)));
        // The SYN comes before the first byte.
        let seq = tcp.seq.wrapping_add(u32::from(tcp.flags & SYN != 0));
        stream.insert(seq, tcp.payload);
    }

    /// Checks the bytes that have come in order since the last call.
    fn read(&mut self, index: &Index, flow: &mut Flow, direction: Direction, missing: Missing) {
        // Out-of-order bytes are the first thing to go when memory is short.
        let missing = match missing {
            Missing::Wait if self.counts.stream_memory >= self.max_memory => Missing::GoOn,
            other => other,
        };
        loop {
            let Some(stream) = &mut flow.half(direction).stream else { return };
            let gaps = stream.gaps;
            let Some(fresh) = stream.advance(missing) else { return };
            self.counts.gaps += u64::from(stream.gaps - gaps);
            let window = stream.window();
            let new = window.get(window.len() - fresh..).unwrap_or_default();
            stream.matcher = self.hits.scan(&index.tcp_stream, stream.matcher, new);
            let from = stream.end() - fresh as u64;
            let hits = std::mem::take(&mut self.hits.list);
            for id in &hits {
                self.hit(index, flow, direction, *id, from);
            }
            self.hits.list = hits;
            self.candidates(index, flow, direction, Stage::Talking);
            if direction == Direction::ToServer {
                self.client_data(index, flow, false);
            }
        }
    }

    /// The fast content of a rule is in the stream, at `from` or after it.
    fn hit(&mut self, index: &Index, flow: &mut Flow, direction: Direction, id: u32, from: u64) {
        let Some(rule) = index.rules.get(id as usize) else { return };
        if !applies(rule, flow, direction) {
            return;
        }
        let Some(stream) = &mut flow.half(direction).stream else { return };
        if let Some(known) = stream.candidates.iter_mut().find(|c| c.rule == id) {
            known.latest = from;
            known.again = 0;
            return;
        }
        match self.check_stream(index, id, stream, from, false) {
            Verdict::Match => self.matched(index, flow, direction, id, None),
            Verdict::NoMatch => {}
            Verdict::Unsure if stream.candidates.len() >= MAX_CANDIDATES => {
                self.counts.candidates_dropped += 1;
            }
            Verdict::Unsure => {
                let again = stream.end() + 1;
                stream.candidates.push(Candidate { rule: id, from, latest: from, again });
            }
        }
    }

    fn check_stream(
        &mut self,
        index: &Index,
        id: u32,
        stream: &Stream,
        from: u64,
        complete: bool,
    ) -> Verdict {
        let part = index.rules.get(id as usize).and_then(|rule| rule.parts.first());
        let (Some(part), Some((_, test))) = (part, index.fast.get(id as usize)) else {
            return Verdict::NoMatch;
        };
        let data = stream.window();
        let input = Input { data, before: stream.base(), complete, fast: Some((*test, from)) };
        check(part, &input, &mut self.effort)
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
            self.matched(index, flow, direction, id, None);
        }
    }

    /// This side's message is complete, unless some of it is still missing.
    fn message_end(&mut self, index: &Index, flow: &mut Flow, direction: Direction, stage: Stage) {
        if flow.half(direction).stream.as_ref().is_some_and(|s| !s.has_gap()) {
            self.candidates(index, flow, direction, stage);
            if direction == Direction::ToServer {
                self.client_data(index, flow, true);
            }
        }
    }

    /// Reads what a client says as TLS or HTTP. With `last`, its message is
    /// complete.
    fn client_data(&mut self, index: &Index, flow: &mut Flow, last: bool) {
        let Some(stream) = &flow.up.stream else { return };
        let (window, base) = (stream.window(), stream.base());
        if !flow.tls_checked {
            let hello = match base {
                0 => app::client_hello(window, last),
                _ => Hello::NotTls,
            };
            if hello == Hello::More {
                return;
            }
            flow.tls_checked = true;
            if let Hello::Done(name) = hello {
                let name = name.unwrap_or_default();
                flow.app = App::Tls;
                flow.tls_name.clone_from(&name);
                self.fields(index, flow, &[(Buffer::TlsSni, &name)], None, None);
                return;
            }
        }
        if flow.app == App::Tls {
            return;
        }
        let mut requests = Vec::new();
        while let Some(next) = flow.http_next {
            let start = next.checked_sub(base).and_then(|n| usize::try_from(n).ok());
            let Some(data) = start.and_then(|n| window.get(n..)) else {
                if next < base {
                    flow.http_next = None;
                }
                break;
            };
            if data.is_empty() {
                break;
            }
            if flow.http_chunks {
                let (length, chunks) = match app::chunk(data) {
                    Chunk::More => break,
                    Chunk::Broken => (None, false),
                    Chunk::Next(length) => (Some(length), true),
                    Chunk::Last(length) => (Some(length), false),
                };
                flow.http_next = length.map(|n| next.saturating_add(n));
                flow.http_chunks = chunks;
                continue;
            }
            match app::http_request(data, last) {
                Http::More => break,
                Http::NotHttp => flow.http_next = None,
                Http::Request(request) => {
                    flow.http_next = request.length.map(|n| next.saturating_add(n));
                    flow.http_chunks = request.chunked;
                    requests.push(request);
                }
            }
        }
        if last && flow.http_next.is_none_or(|next| next > stream.end()) {
            // Whatever the client says next is most likely a new request.
            flow.http_next = Some(stream.end());
            flow.http_chunks = false;
        }
        for request in requests {
            flow.app = App::Http;
            let Request { method, uri, mut hosts, user_agent, .. } = request;
            if hosts.is_empty() {
                hosts.push(Vec::new());
            }
            for (i, host) in hosts.iter().enumerate().rev() {
                flow.http_host.clone_from(host);
                let fields: [(Buffer, &[u8]); 4] = [
                    (Buffer::HttpMethod, &method),
                    (Buffer::HttpUri, &uri),
                    (Buffer::HttpHost, host),
                    (Buffer::HttpUserAgent, &user_agent),
                ];
                // The other rules need to see a request only once.
                let only = (i > 0).then_some(Buffer::HttpHost);
                self.fields(index, flow, &fields, None, only);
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
                self.fields(index, flow, &[(Buffer::DnsQuery, name)], Some(name), None);
            }
        }
    }

    /// Rules on the fields of one message from a client.
    fn fields(
        &mut self,
        index: &Index,
        flow: &mut Flow,
        fields: &[(Buffer, &[u8])],
        name: Option<&[u8]>,
        only: Option<Buffer>,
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
            for id in &hits {
                let Some(rule) = index.rules.get(*id as usize) else { continue };
                let wanted = only.is_none_or(|b| rule.parts.iter().any(|p| p.buffer == b));
                if !wanted || !applies(rule, flow, Direction::ToServer) {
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
                    self.matched(index, flow, Direction::ToServer, *id, name);
                }
            }
            self.hits.list = hits;
        }
    }

    /// Counts a match and writes an alert unless there have been enough.
    fn matched(
        &mut self,
        index: &Index,
        flow: &mut Flow,
        direction: Direction,
        id: u32,
        name: Option<&[u8]>,
    ) {
        let Some(rule) = index.rules.get(id as usize) else { return };
        // The same bytes can match as part of the stream and of the packet.
        if self.matched.contains(&id) {
            return;
        }
        self.matched.push(id);
        let now = self.now;
        if let Some(limit) = &rule.limit {
            let (from, to) = flow.ends(direction);
            if !self.limiter.allow(id, limit, from.ip, to.ip, now) {
                return;
            }
        } else {
            let before = flow.alerted.iter_mut().find(|a| a.rule == id && a.direction == direction);
            match before {
                Some(alerted) if now - alerted.time < REPEAT => {
                    self.counts.alerts_repeated += 1;
                    return;
                }
                Some(alerted) => alerted.time = now,
                None => flow.alerted.push(Alerted { rule: id, direction, time: now }),
            }
        }
        flow.alerts = flow.alerts.saturating_add(1);
        let own = self.alerts_by_rule.get_mut(id as usize);
        if own.is_some_and(|budget| budget.take(now)) && self.alerts.take(now) {
            self.counts.alerts += 1;
            self.eve.alert(rule, flow, direction, name, now);
        } else {
            self.counts.alerts_held_back += 1;
        }
    }

    /// Looks at what is left when a connection is over.
    fn finish(&mut self, index: &Index, flow: &mut Flow) {
        for direction in [Direction::ToServer, Direction::ToClient] {
            self.matched.clear();
            self.effort.refill();
            self.read(index, flow, direction, Missing::GoOn);
            self.message_end(index, flow, direction, Stage::Over);
        }
    }

    fn record(&mut self, flow: &mut Flow, end: End) {
        if self.records.take(self.now) {
            self.eve.flow(flow, end, self.now);
        }
        flow.dns = Default::default();
    }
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
        engine.packet(1, 0, 101, 28, &packet);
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

        engine.packet(2, 0, 101, 28, &packet);
        assert_eq!(engine.flows.len(), 1);
        engine.finish();
        assert!(engine.take_output().contains("\"event_type\":\"flow\""));
    }
}
