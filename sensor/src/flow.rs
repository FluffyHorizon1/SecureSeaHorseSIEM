//! Connections, and when they end.

use crate::app::{Http, Records};
use crate::decode::{Tcp, TCP};
use crate::stream::Stream;
use crate::tcp::{Side, Trust};
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, VecDeque};
use std::net::IpAddr;
#[cfg(test)]
use std::net::Ipv4Addr;

const SECOND: i64 = 1_000_000;
/// Rules to remember per connection, so that they do not alert again at once.
const MAX_ALERTED: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Endpoint {
    pub ip: IpAddr,
    pub port: u16,
}

/// Both directions of a connection have the same key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Key {
    low: Endpoint,
    high: Endpoint,
    proto: u8,
}

impl Key {
    pub fn new(proto: u8, a: Endpoint, b: Endpoint) -> Self {
        Key { low: a.min(b), high: a.max(b), proto }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    ToServer,
    ToClient,
}

impl Direction {
    pub fn other(self) -> Self {
        match self {
            Direction::ToServer => Direction::ToClient,
            Direction::ToClient => Direction::ToServer,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum App {
    Unknown,
    Dns,
    Http,
    Tls,
}

impl App {
    pub fn name(self) -> &'static str {
        match self {
            App::Unknown => "unknown",
            App::Dns => "dns",
            App::Http => "http",
            App::Tls => "tls",
        }
    }
}

/// What a client has said so far, read as TLS or HTTP.
pub struct Talk {
    /// The start of a TLS handshake. `None` once it is clear that this is
    /// something else.
    pub hello: Option<Vec<u8>>,
    pub http: Http,
}

impl Default for Talk {
    fn default() -> Self {
        Talk { hello: Some(Vec::new()), http: Http::default() }
    }
}

/// One side's packets.
#[derive(Default)]
pub struct Half {
    pub packets: u64,
    pub bytes: u64,
    /// Time of the last packet.
    pub last: i64,
    pub tcp: Side,
    pub stream: Option<Box<Stream>>,
    /// Sequence number of the first byte of a new stream, if known.
    pub start: Option<u32>,
    pub records: Records,
    /// It has said something that the other side has not answered.
    pub talking: bool,
    /// Something was reported that no honest sender does.
    pub anomaly: bool,
    /// Rules that need nothing but addresses and state were looked at: once at
    /// the first packet and once when the connection is established.
    pub seen: bool,
    pub seen_established: bool,
}

/// A rule that has alerted on a connection.
struct Alerted {
    rule: u32,
    direction: Direction,
    time: i64,
}

/// DNS names in one connection since the last report.
#[derive(Default)]
pub struct DnsSeen {
    pub queries: u32,
    /// Answers saying that a name does not exist.
    pub missing: u32,
    /// The first `MAX_NAMES` different ones.
    pub names: Vec<Vec<u8>>,
}

impl DnsSeen {
    const MAX_NAMES: usize = 16;
    const MAX_BYTES: usize = 1024;

    pub fn add(&mut self, name: &[u8]) {
        let bytes: usize = self.names.iter().map(Vec::len).sum();
        if self.names.len() < Self::MAX_NAMES
            && bytes + name.len() <= Self::MAX_BYTES
            && !self.names.iter().any(|n| n == name)
        {
            self.names.push(name.to_vec());
        }
    }
}

pub struct Flow {
    pub id: u64,
    pub proto: u8,
    pub client: Endpoint,
    pub server: Endpoint,
    pub start: i64,
    pub last: i64,
    pub up: Half,
    pub down: Half,
    /// The client has answered with the number the server chose. A sender
    /// with a forged address cannot know it.
    pub handshake: bool,
    /// There is data, but no complete handshake was seen before it.
    pub midstream: bool,
    /// The start was missed, so either end could be the client.
    pub guessed: bool,
    pub closed: bool,
    /// Who has reset the connection.
    pub reset_by: Option<Direction>,
    pub app: App,
    pub talk: Option<Box<Talk>>,
    pub http_host: Vec<u8>,
    pub tls_name: Vec<u8>,
    pub dns: DnsSeen,
    pub alerts: u32,
    alerted: Vec<Alerted>,
    /// Work that may still be spent on this connection.
    pub effort: usize,
    /// Bytes that the engine has counted for this connection.
    pub counted: usize,
    /// It is in one of the queues of `Table::holders`.
    held: bool,
    reported_packets: u64,
    next_report: i64,
    /// Earliest entry for this flow in `Table::deadlines`.
    due: i64,
}

impl Flow {
    /// Packets in both directions, or for TCP a handshake or data.
    pub fn established(&self) -> bool {
        if self.proto == TCP {
            self.handshake || self.midstream
        } else {
            self.up.packets > 0 && self.down.packets > 0
        }
    }

    pub fn half(&mut self, direction: Direction) -> &mut Half {
        match direction {
            Direction::ToServer => &mut self.up,
            Direction::ToClient => &mut self.down,
        }
    }

    /// Source and destination of packets in a direction.
    pub fn ends(&self, direction: Direction) -> (Endpoint, Endpoint) {
        match direction {
            Direction::ToServer => (self.client, self.server),
            Direction::ToClient => (self.server, self.client),
        }
    }

    /// Bytes held to put the connection back together and to understand it.
    pub fn memory(&self) -> usize {
        let halves = [&self.up, &self.down].map(|half| {
            half.stream.as_ref().map_or(0, |stream| stream.memory()) + half.tcp.memory()
        });
        let talk = self.talk.as_ref().map_or(0, |talk| {
            size_of::<Talk>() + talk.hello.as_ref().map_or(0, Vec::capacity) + talk.http.memory()
        });
        halves.iter().sum::<usize>() + talk
    }

    /// Drops all of that. The streams go on where they were.
    fn release(&mut self) {
        for half in [&mut self.up, &mut self.down] {
            if let Some(stream) = half.stream.take() {
                half.start = stream.next();
            }
            half.tcp.release();
        }
        self.talk = None;
    }

    /// The client is the other one.
    pub(crate) fn turn(&mut self) {
        std::mem::swap(&mut self.client, &mut self.server);
        std::mem::swap(&mut self.up, &mut self.down);
        self.reset_by = self.reset_by.map(Direction::other);
        for alerted in &mut self.alerted {
            alerted.direction = alerted.direction.other();
        }
        self.talk = None;
    }

    /// When the rule has last alerted in this direction.
    pub fn last_alert(&self, rule: u32, direction: Direction) -> Option<i64> {
        let mut known = self.alerted.iter();
        known.find(|a| a.rule == rule && a.direction == direction).map(|a| a.time)
    }

    pub fn has_alerted(&mut self, rule: u32, direction: Direction, time: i64) {
        self.alerted.retain(|a| a.rule != rule || a.direction != direction);
        if self.alerted.len() >= MAX_ALERTED {
            self.alerted.remove(0);
        }
        self.alerted.push(Alerted { rule, direction, time });
    }

    pub fn direction(&self, from: Endpoint) -> Direction {
        if from == self.client {
            Direction::ToServer
        } else {
            Direction::ToClient
        }
    }

    fn timeout(&self) -> i64 {
        let tcp = self.proto == TCP;
        let seconds = match (self.closed, self.established()) {
            // Anybody can send a reset that never arrives, so stay for a while.
            (true, true) if self.reset_by.is_some() => 60,
            (true, _) => 10,
            // A server may repeat its answer for that long.
            (_, false) if tcp => 60,
            (_, false) => 30,
            (_, true) if tcp => 600,
            (_, true) => 120,
        };
        seconds * SECOND
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// Still open; the record holds the counts so far.
    Active,
    Closed,
    Timeout,
    /// Removed to make room for new connections.
    Evicted,
    Shutdown,
}

/// What a packet says about its connection.
pub struct Seen<'a> {
    pub time: i64,
    pub proto: u8,
    pub from: Endpoint,
    pub to: Endpoint,
    pub wire_len: u32,
    pub tcp: Option<&'a Tcp<'a>>,
}

type Deadline = Reverse<(i64, u64, Key)>;

/// A flow that has a stream.
struct Holder {
    key: Key,
    id: u64,
    /// Time of its last packet, when it was put here.
    last: i64,
    /// It was seen with a complete handshake.
    proven: bool,
}

pub struct Table {
    /// In boxes, since they are large and come and go quickly.
    flows: HashMap<Key, Box<Flow>>,
    /// When to look at a flow again. A flow moves on only when it is looked
    /// at, so entries can be early and entries of removed flows are skipped.
    deadlines: BinaryHeap<Deadline>,
    /// The flows that have a stream, in two queues: first those without a
    /// handshake. The quietest are more or less in front.
    holders: [VecDeque<Holder>; 2],
    max_flows: usize,
    report_every: i64,
    next_id: u64,
    first_id: u64,
}

impl Table {
    pub fn new(max_flows: usize, report_every_s: u32, first_id: u64) -> Self {
        Table {
            flows: HashMap::new(),
            deadlines: BinaryHeap::new(),
            holders: Default::default(),
            max_flows: max_flows.max(1),
            report_every: i64::from(report_every_s) * SECOND,
            next_id: first_id,
            first_id,
        }
    }

    pub fn len(&self) -> usize {
        self.flows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }

    /// Connections since the start.
    pub fn total(&self) -> u64 {
        self.next_id - self.first_id
    }

    /// Finds or creates the flow of a packet and counts the packet. Flows that
    /// had to go are added to `ended`. Also returns whether the other end takes
    /// the packet's data.
    pub fn packet(
        &mut self,
        seen: &Seen<'_>,
        ended: &mut Vec<(Box<Flow>, End)>,
    ) -> Option<(&mut Flow, Direction, Trust)> {
        let key = Key::new(seen.proto, seen.from, seen.to);
        let mut old = None;
        if let Some(flow) = self.flows.get_mut(&key) {
            let expired = seen.time - flow.last > flow.timeout();
            let direction = flow.direction(seen.from);
            if expired || seen.tcp.is_some_and(|tcp| flow.is_replaced_by(direction, tcp)) {
                let end = if expired && !flow.closed { End::Timeout } else { End::Closed };
                old = self.flows.remove(&key).map(|flow| (flow, end));
            }
        }
        if !self.flows.contains_key(&key) {
            while self.flows.len() >= self.max_flows {
                ended.push((self.evict()?, End::Evicted));
            }
            let mut flow = self.create(seen);
            if let (Some((old, _)), Some(tcp)) = (&mut old, seen.tcp) {
                flow.begins_like(old, tcp);
            }
            self.deadlines.push(Reverse((flow.due, flow.id, key)));
            self.flows.insert(key, flow);
            self.tidy();
        }
        ended.extend(old);
        let flow = self.flows.get_mut(&key)?;
        flow.last = flow.last.max(seen.time);
        let mut direction = flow.direction(seen.from);
        let mut trust = Trust::Yes;
        if let Some(tcp) = &seen.tcp {
            trust = flow.tcp(direction, tcp);
            direction = flow.direction(seen.from);
            let soon = flow.last + flow.timeout();
            if flow.closed && soon < flow.due {
                flow.due = soon;
                self.deadlines.push(Reverse((soon, flow.id, key)));
            }
            // It may already hold what came with a SYN.
            if !flow.held && (!tcp.payload.is_empty() || flow.memory() > 0) {
                flow.held = true;
                let proven = flow.handshake;
                let [first, second] = &mut self.holders;
                let queue = if proven { second } else { first };
                queue.push_back(Holder { key, id: flow.id, last: seen.time, proven });
            }
        }
        let half = flow.half(direction);
        half.packets += 1;
        half.bytes += u64::from(seen.wire_len);
        half.last = seen.time;
        Some((flow, direction, trust))
    }

    /// Entries of flows that are gone pile up when connections come and go
    /// quickly.
    fn tidy(&mut self) {
        let flows = &self.flows;
        let enough = 2 * flows.len() + 1024;
        if self.deadlines.len() > enough {
            let all = flows.iter().map(|(key, flow)| Reverse((flow.due, flow.id, *key)));
            self.deadlines = all.collect();
        }
        if self.holders.iter().map(VecDeque::len).sum::<usize>() > enough {
            for queue in &mut self.holders {
                queue.retain(|h| flows.get(&h.key).is_some_and(|flow| flow.id == h.id));
            }
        }
    }

    /// Makes room: drops the streams of a connection that has been quiet for
    /// long. Returns it, or `None` if there are no more streams.
    pub fn release(&mut self) -> Option<&mut Flow> {
        let mut tries = 0;
        let (key, id) = loop {
            // Somebody with forged addresses can fill the memory, but not
            // complete a handshake. So that does not push out real connections.
            let [first, second] = &mut self.holders;
            let holder = first.pop_front().or_else(|| second.pop_front())?;
            let found = self.flows.get_mut(&holder.key).filter(|flow| flow.id == holder.id);
            let Some(flow) = found else { continue };
            if flow.memory() == 0 {
                flow.held = false;
                continue;
            }
            let proven = flow.handshake;
            let active = flow.last > holder.last && tries < 8;
            if active || proven != holder.proven {
                tries += u32::from(active);
                let queue = if proven { second } else { first };
                queue.push_back(Holder { last: flow.last, proven, ..holder });
                continue;
            }
            break (holder.key, holder.id);
        };
        let flow = self.flows.get_mut(&key).filter(|flow| flow.id == id)?;
        flow.held = false;
        flow.release();
        Some(flow)
    }

    fn create(&mut self, seen: &Seen<'_>) -> Box<Flow> {
        let mut client = seen.from;
        let mut server = seen.to;
        let from_server = match seen.tcp {
            // The lower port is most likely the server. A SYN tells for sure.
            Some(_) => client.port < server.port,
            // An answer to something that was missed.
            None => (1..1024).contains(&client.port) && server.port >= 1024,
        };
        if from_server {
            std::mem::swap(&mut client, &mut server);
        }
        let id = self.next_id;
        self.next_id += 1;
        let next_report = match self.report_every {
            0 => i64::MAX,
            every => seen.time + every,
        };
        let mut flow = Box::new(Flow {
            id,
            proto: seen.proto,
            client,
            server,
            start: seen.time,
            last: seen.time,
            up: Half::default(),
            down: Half::default(),
            handshake: false,
            midstream: false,
            guessed: seen.tcp.is_some(),
            closed: false,
            reset_by: None,
            app: App::Unknown,
            talk: None,
            http_host: Vec::new(),
            tls_name: Vec::new(),
            dns: DnsSeen::default(),
            alerts: 0,
            alerted: Vec::new(),
            effort: 0,
            counted: 0,
            held: false,
            reported_packets: 0,
            next_report,
            due: 0,
        });
        flow.due = (flow.last + flow.timeout()).min(next_report);
        flow
    }

    /// Removes flows whose time has come and adds them to `ended`. `active` is
    /// called for flows that stay and are due for a report.
    pub fn expire(
        &mut self,
        now: i64,
        ended: &mut Vec<(Box<Flow>, End)>,
        mut active: impl FnMut(&mut Flow),
    ) {
        while self.deadlines.peek().is_some_and(|Reverse((at, ..))| *at <= now) {
            let Some(Reverse((_, id, key))) = self.deadlines.pop() else { break };
            let Some(flow) = self.flows.get_mut(&key).filter(|f| f.id == id) else { continue };
            if flow.last + flow.timeout() <= now {
                let end = if flow.closed { End::Closed } else { End::Timeout };
                ended.extend(self.flows.remove(&key).map(|old| (old, end)));
                continue;
            }
            if flow.next_report <= now {
                let packets = flow.up.packets + flow.down.packets;
                if packets != flow.reported_packets {
                    active(flow);
                    flow.reported_packets = packets;
                }
                flow.next_report = now + self.report_every;
            }
            flow.due = (flow.last + flow.timeout()).min(flow.next_report).max(now + 1);
            self.deadlines.push(Reverse((flow.due, id, key)));
        }
    }

    /// Takes out the flow that would time out first. Half-open connections
    /// have the shortest timeout, so a SYN flood pushes out its own.
    fn evict(&mut self) -> Option<Box<Flow>> {
        let mut tries = 0;
        while let Some(Reverse((at, id, key))) = self.deadlines.pop() {
            let Some(flow) = self.flows.get_mut(&key).filter(|f| f.id == id) else { continue };
            let expiry = flow.last + flow.timeout();
            if expiry > at && tries < 8 {
                tries += 1;
                flow.due = expiry;
                self.deadlines.push(Reverse((expiry, id, key)));
                continue;
            }
            return self.flows.remove(&key);
        }
        // Every flow has an entry, so this is not reached.
        let key = self.flows.keys().next().copied()?;
        self.flows.remove(&key)
    }

    /// Drops everything without a report.
    pub fn clear(&mut self) {
        self.flows.clear();
        self.deadlines.clear();
        self.holders = Default::default();
    }

    pub fn drain(&mut self, ended: &mut Vec<(Box<Flow>, End)>) {
        self.deadlines.clear();
        self.holders = Default::default();
        let mut rest: Vec<Box<Flow>> = self.flows.drain().map(|(_, flow)| flow).collect();
        rest.sort_by_key(|f| f.id);
        ended.extend(rest.into_iter().map(|flow| {
            let end = if flow.closed { End::Closed } else { End::Shutdown };
            (flow, end)
        }));
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
pub(crate) mod tests {
    use super::*;
    use crate::decode::{ACK, FIN, RST, SYN};

    /// The client and the server in most tests.
    pub const C: Endpoint = Endpoint { ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), port: 40_000 };
    pub const S: Endpoint = Endpoint { ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), port: 80 };

    pub struct Net {
        pub table: Table,
        pub ended: Vec<(Box<Flow>, End)>,
        pub time: i64,
    }

    impl Net {
        pub fn new(max: usize) -> Self {
            Net { table: Table::new(max, 0, 1), ended: Vec::new(), time: SECOND }
        }

        pub fn send(&mut self, from: Endpoint, to: Endpoint, tcp: &Tcp<'_>) -> Trust {
            let tcp = Some(tcp);
            let seen = Seen { time: self.time, proto: TCP, from, to, wire_len: 60, tcp };
            self.table.packet(&seen, &mut self.ended).unwrap().2
        }

        pub fn tcp(
            &mut self,
            from: Endpoint,
            to: Endpoint,
            flags: u8,
            (seq, ack): (u32, u32),
            payload: &[u8],
        ) -> Trust {
            self.send(from, to, &tcp(flags, seq, ack, payload))
        }

        /// The usual three packets. The first bytes are 1001 and 5001.
        pub fn open(&mut self) {
            self.tcp(C, S, SYN, (1000, 0), b"");
            self.tcp(S, C, SYN | ACK, (5000, 1001), b"");
            self.tcp(C, S, ACK, (1001, 5001), b"");
        }

        pub fn flow(&mut self) -> &mut Flow {
            assert_eq!(self.table.len(), 1);
            self.table.flows.values_mut().next().unwrap()
        }

        pub fn wait(&mut self, seconds: i64) {
            self.time += seconds * SECOND;
            self.table.expire(self.time, &mut self.ended, |_| {});
        }
    }

    pub fn tcp(flags: u8, seq: u32, ack: u32, payload: &[u8]) -> Tcp<'_> {
        let window = 0xffff;
        Tcp {
            src_port: 0,
            dst_port: 0,
            seq,
            ack,
            flags,
            window,
            scale: None,
            urgent: None,
            stamp: None,
            hops: 64,
            odd: 0,
            payload,
        }
    }

    fn at(ip: [u8; 4], port: u16) -> Endpoint {
        Endpoint { ip: ip.into(), port }
    }

    #[test]
    fn a_connection_from_start_to_end() {
        let mut net = Net::new(10);
        net.open();
        assert!(net.flow().handshake && !net.flow().midstream && !net.flow().guessed);
        assert_eq!((net.flow().client, net.flow().server), (C, S));
        net.tcp(C, S, FIN | ACK, (1001, 5001), b"");
        net.wait(60);
        assert!(net.ended.is_empty(), "half closed is not closed");
        net.tcp(S, C, FIN | ACK, (5001, 1002), b"");
        net.tcp(C, S, ACK, (1002, 5002), b"");
        net.wait(11);
        assert_eq!(net.ended.len(), 1);
        assert_eq!(net.ended[0].1, End::Closed);
        assert_eq!((net.ended[0].0.up.packets, net.ended[0].0.down.packets), (4, 2));
    }

    #[test]
    fn a_missed_start_is_marked() {
        let mut net = Net::new(10);
        net.tcp(S, C, ACK, (1, 1), b"x");
        assert!(net.flow().midstream && !net.flow().handshake && net.flow().established());
        assert!(net.flow().guessed);
        assert_eq!(net.flow().client, C);
    }

    #[test]
    fn a_syn_flood_pushes_out_its_own_flows() {
        let mut net = Net::new(100);
        net.open();
        for i in 0..5000u32 {
            let [_, a, b, d] = i.to_be_bytes();
            net.time += 1000;
            net.tcp(at([20, a, b, d], 1024), S, SYN, (i, 0), b"");
        }
        assert_eq!(net.table.len(), 100);
        assert!(net.table.flows.contains_key(&Key::new(TCP, C, S)));
        assert!(net.ended.iter().all(|(f, end)| *end == End::Evicted && f.client != C));
    }

    #[test]
    fn queues_do_not_grow_without_flows() {
        let mut net = Net::new(100);
        // Open and reset in turn, or a new connection each time.
        net.open();
        for i in 0..10_000 {
            net.time += 10;
            net.tcp(S, C, RST, (5001, 0), b"");
            net.tcp(C, S, ACK, (1001 + i, 5001), b"x");
            assert!(!net.flow().closed);
        }
        for i in 0..10_000 {
            net.time += 10;
            net.tcp(C, at([192, 0, 2, 2], 80), SYN, (i, 0), b"x");
            net.tcp(at([192, 0, 2, 2], 80), C, RST | ACK, (0, i + 1), b"");
        }
        let holders: usize = net.table.holders.iter().map(VecDeque::len).sum();
        assert!(net.table.deadlines.len() < 1500 && holders < 1500);
        assert_eq!((net.table.len(), net.ended.len()), (2, 9999));
    }

    #[test]
    fn long_connections_are_reported_while_open() {
        let mut net = Net::new(10);
        net.table = Table::new(10, 60, 1);
        net.open();
        let mut reports = Vec::new();
        for i in 0..300 {
            net.time += SECOND;
            if i < 150 {
                net.tcp(C, S, ACK, (1001 + i, 5001), b"x");
            }
            net.table.expire(net.time, &mut net.ended, |f| reports.push(f.up.packets));
        }
        // Nothing to say once the connection is quiet.
        assert_eq!(reports, [62, 122, 152]);
    }

    #[test]
    fn what_came_with_a_syn_makes_room() {
        for (size, other) in [(1000, 0), (0, 1000), (1000, 1000)] {
            let mut net = Net::new(10);
            // The ports were used before, and the server answers only one of two.
            net.open();
            net.tcp(C, S, SYN, (700_000, 0), &vec![b'x'; other]);
            net.tcp(C, S, SYN, (900_000, 0), &vec![b'x'; size]);
            net.tcp(S, C, SYN | ACK, (80_000, 900_001 + size as u32), b"");
            assert_eq!(net.ended.len(), 1);
            assert!(net.flow().memory() > 1000);
            assert_eq!(net.table.release().map(|flow| flow.memory()), Some(0));
        }
    }

    #[test]
    fn quiet_and_unproven_connections_make_room_first() {
        let mut net = Net::new(1000);
        net.open();
        let from = |i: u32| at([20, 0, 0, i as u8], 40_000);
        for i in 0..200 {
            net.time += 1;
            net.tcp(from(i), S, ACK, (1, 1), b"x");
        }
        net.tcp(C, S, ACK, (1001, 5001), b"x");
        // One of them is not quiet.
        net.time += 1;
        net.tcp(from(0), S, ACK, (2, 1), b"x");
        for flow in net.table.flows.values_mut() {
            flow.talk = Some(Box::default());
        }
        let mut order = Vec::new();
        while let Some(flow) = net.table.release() {
            assert_eq!(flow.memory(), 0);
            order.push(flow.client);
        }
        assert_eq!(order.len(), 201);
        assert_eq!((order[0], order[199], order[200]), (from(1), from(0), C));
        // They can hold something again.
        net.tcp(from(5), S, ACK, (2, 1), b"x");
        assert_eq!(net.table.holders[0].len(), 1);
    }
}
