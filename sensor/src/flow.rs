//! Connections, and when they end.

use crate::decode::{ACK, FIN, RST, SYN, TCP};
use crate::stream::Stream;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::net::IpAddr;

const SECOND: i64 = 1_000_000;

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

/// What the rules get to see of one side's data.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Reading {
    #[default]
    Stream,
    /// Each packet by itself, because too much memory is in use.
    Packets,
    /// The rest is encrypted.
    Nothing,
}

/// One side's packets.
#[derive(Default)]
pub struct Half {
    pub packets: u64,
    pub bytes: u64,
    pub stream: Option<Box<Stream>>,
    pub reading: Reading,
    /// Rules that need nothing but addresses and state were looked at: once at
    /// the first packet and once when the connection is established.
    pub seen: bool,
    pub seen_established: bool,
}

/// A rule that has alerted on a connection.
pub struct Alerted {
    pub rule: u32,
    pub direction: Direction,
    pub time: i64,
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

    pub fn add(&mut self, name: &[u8]) {
        if self.names.len() < Self::MAX_NAMES && !self.names.iter().any(|n| n == name) {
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
    /// First sequence numbers, from the SYN and the SYN+ACK.
    pub client_seq: Option<u32>,
    pub server_seq: Option<u32>,
    /// The client has answered with the number the server chose. A sender
    /// with a forged address cannot know it.
    pub handshake: bool,
    /// There is data, but no complete handshake was seen before it.
    pub midstream: bool,
    pub closed: bool,
    reset: bool,
    fin_up: bool,
    fin_down: bool,
    /// Sequence number of a SYN inside the open connection. Only the server's
    /// answer shows whether a new connection really starts.
    new_syn: Option<u32>,
    pub app: App,
    pub http_host: Vec<u8>,
    pub tls_name: Vec<u8>,
    pub dns: DnsSeen,
    pub alerts: u32,
    pub alerted: Vec<Alerted>,
    /// Who sent the last bytes.
    pub speaker: Option<Direction>,
    /// The first bytes from the client were checked for TLS.
    pub tls_checked: bool,
    /// Stream offset at which the next HTTP request starts, if known.
    pub http_next: Option<u64>,
    /// A chunk of a body starts there instead.
    pub http_chunks: bool,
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

    /// Bytes held to put the connection back together.
    pub fn memory(&self) -> usize {
        [&self.up, &self.down].into_iter().flat_map(|h| &h.stream).map(|s| s.memory()).sum()
    }

    pub fn direction(&self, from: Endpoint) -> Direction {
        if from == self.client {
            Direction::ToServer
        } else {
            Direction::ToClient
        }
    }

    fn timeout(&self) -> i64 {
        let seconds = if self.closed {
            10
        } else if !self.established() {
            30
        } else if self.proto == TCP {
            600
        } else {
            120
        };
        seconds * SECOND
    }

    fn track_tcp(&mut self, direction: Direction, tcp: &TcpSeen) {
        let kind = tcp.flags & (SYN | ACK);
        match direction {
            Direction::ToClient if kind == SYN | ACK && !self.midstream => {
                self.server_seq.get_or_insert(tcp.seq);
            }
            Direction::ToServer if kind == ACK && !self.handshake => {
                // The bare ACK may have been missed, so allow for some data.
                self.handshake = self
                    .server_seq
                    .is_some_and(|first| tcp.ack.wrapping_sub(first.wrapping_add(1)) < 1 << 20);
            }
            Direction::ToServer if kind == SYN && !self.handshake => {
                self.client_seq = Some(tcp.seq);
            }
            _ => {}
        }
        if tcp.data && kind & SYN == 0 && !self.handshake {
            self.midstream = true;
        }
        if tcp.flags & RST != 0 {
            self.reset = true;
        } else if tcp.data {
            // The reset was forged or did not arrive.
            self.reset = false;
        }
        if tcp.flags & FIN != 0 {
            match direction {
                Direction::ToServer => self.fin_up = true,
                Direction::ToClient => self.fin_down = true,
            }
        }
        self.closed = self.reset || (self.fin_up && self.fin_down);
    }

    /// The same ports are used for a new connection.
    fn replaced_by(&mut self, tcp: &TcpSeen) -> bool {
        match tcp.flags & (SYN | ACK | RST | FIN) {
            SYN if Some(tcp.seq) != self.client_seq => {
                self.new_syn = Some(tcp.seq);
                self.closed
            }
            both if both == SYN | ACK => {
                self.handshake && self.new_syn.is_some_and(|seq| seq.wrapping_add(1) == tcp.ack)
            }
            _ => false,
        }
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
pub struct Seen {
    pub time: i64,
    pub proto: u8,
    pub from: Endpoint,
    pub to: Endpoint,
    pub wire_len: u32,
    pub tcp: Option<TcpSeen>,
}

#[derive(Clone, Copy)]
pub struct TcpSeen {
    pub flags: u8,
    pub seq: u32,
    pub ack: u32,
    pub data: bool,
}

type Deadline = Reverse<(i64, u64, Key)>;

pub struct Table {
    flows: HashMap<Key, Flow>,
    /// When to look at a flow again. A flow moves on only when it is looked
    /// at, so entries can be early and entries of removed flows are skipped.
    deadlines: BinaryHeap<Deadline>,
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
    /// had to go are added to `ended`.
    pub fn packet(
        &mut self,
        seen: &Seen,
        ended: &mut Vec<(Flow, End)>,
    ) -> Option<(&mut Flow, Direction)> {
        let key = Key::new(seen.proto, seen.from, seen.to);
        let mut client_seq = None;
        if let Some(flow) = self.flows.get_mut(&key) {
            let expired = seen.time - flow.last > flow.timeout();
            let replaced = seen.tcp.is_some_and(|tcp| flow.replaced_by(&tcp));
            if expired || replaced {
                client_seq = flow.new_syn;
                let end = if expired && !flow.closed { End::Timeout } else { End::Closed };
                ended.extend(self.flows.remove(&key).map(|old| (old, end)));
            }
        }
        if !self.flows.contains_key(&key) {
            while self.flows.len() >= self.max_flows {
                ended.push((self.evict()?, End::Evicted));
            }
            let flow = self.create(seen, client_seq);
            self.deadlines.push(Reverse((flow.due, flow.id, key)));
            self.flows.insert(key, flow);
        }
        let flow = self.flows.get_mut(&key)?;
        flow.last = flow.last.max(seen.time);
        let direction = flow.direction(seen.from);
        let half = flow.half(direction);
        half.packets += 1;
        half.bytes += u64::from(seen.wire_len);
        if let Some(tcp) = &seen.tcp {
            flow.track_tcp(direction, tcp);
            let soon = flow.last + flow.timeout();
            if flow.closed && soon < flow.due {
                flow.due = soon;
                self.deadlines.push(Reverse((soon, flow.id, key)));
            }
        }
        Some((flow, direction))
    }

    fn create(&mut self, seen: &Seen, client_seq: Option<u32>) -> Flow {
        let mut client = seen.from;
        let mut server = seen.to;
        if let Some(tcp) = &seen.tcp {
            let from_server = match tcp.flags & (SYN | ACK) {
                SYN => false,
                both if both == SYN | ACK => true,
                // The start was missed. The lower port is most likely the server.
                _ => client.port < server.port,
            };
            if from_server {
                std::mem::swap(&mut client, &mut server);
            }
        } else if (1..1024).contains(&client.port) && server.port >= 1024 {
            // An answer to something that was missed.
            std::mem::swap(&mut client, &mut server);
        }
        let id = self.next_id;
        self.next_id += 1;
        let next_report = match self.report_every {
            0 => i64::MAX,
            every => seen.time + every,
        };
        let mut flow = Flow {
            id,
            proto: seen.proto,
            client,
            server,
            start: seen.time,
            last: seen.time,
            up: Half::default(),
            down: Half::default(),
            client_seq,
            server_seq: None,
            handshake: false,
            midstream: false,
            closed: false,
            reset: false,
            fin_up: false,
            fin_down: false,
            new_syn: None,
            app: App::Unknown,
            http_host: Vec::new(),
            tls_name: Vec::new(),
            dns: DnsSeen::default(),
            alerts: 0,
            alerted: Vec::new(),
            speaker: None,
            tls_checked: false,
            http_next: Some(0),
            http_chunks: false,
            reported_packets: 0,
            next_report,
            due: 0,
        };
        flow.due = (flow.last + flow.timeout()).min(next_report);
        flow
    }

    /// Removes flows whose time has come and adds them to `ended`. `active` is
    /// called for flows that stay and are due for a report.
    pub fn expire(
        &mut self,
        now: i64,
        ended: &mut Vec<(Flow, End)>,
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
    fn evict(&mut self) -> Option<Flow> {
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
    }

    pub fn drain(&mut self, ended: &mut Vec<(Flow, End)>) {
        self.deadlines.clear();
        let mut rest: Vec<Flow> = self.flows.drain().map(|(_, flow)| flow).collect();
        rest.sort_by_key(|f| f.id);
        ended.extend(rest.into_iter().map(|flow| {
            let end = if flow.closed { End::Closed } else { End::Shutdown };
            (flow, end)
        }));
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;

    fn at(ip: [u8; 4], port: u16) -> Endpoint {
        Endpoint { ip: ip.into(), port }
    }

    struct Net {
        table: Table,
        ended: Vec<(Flow, End)>,
        time: i64,
    }

    impl Net {
        fn new(max: usize) -> Self {
            Net { table: Table::new(max, 0, 1), ended: Vec::new(), time: 0 }
        }

        fn tcp(&mut self, from: Endpoint, to: Endpoint, flags: u8, seq: u32, ack: u32, data: bool) {
            let tcp = Some(TcpSeen { flags, seq, ack, data });
            let seen = Seen { time: self.time, proto: TCP, from, to, wire_len: 60, tcp };
            self.table.packet(&seen, &mut self.ended).unwrap();
        }

        fn flow(&self) -> &Flow {
            assert_eq!(self.table.len(), 1);
            self.table.flows.values().next().unwrap()
        }

        fn wait(&mut self, seconds: i64) {
            self.time += seconds * SECOND;
            self.table.expire(self.time, &mut self.ended, |_| {});
        }
    }

    const PSH: u8 = 0x08;

    fn open(net: &mut Net, c: Endpoint, s: Endpoint, client_seq: u32) {
        net.tcp(c, s, SYN, client_seq, 0, false);
        net.tcp(s, c, SYN | ACK, 5000, client_seq.wrapping_add(1), false);
        net.tcp(c, s, ACK, client_seq.wrapping_add(1), 5001, false);
    }

    #[test]
    fn a_connection_from_start_to_end() {
        let (c, s) = (at([10, 0, 0, 1], 40000), at([192, 0, 2, 1], 80));
        let mut net = Net::new(10);
        open(&mut net, c, s, 100);
        assert!(net.flow().handshake && !net.flow().midstream);
        assert_eq!((net.flow().client, net.flow().server), (c, s));
        net.tcp(c, s, FIN | ACK, 101, 5001, false);
        net.wait(60);
        assert!(net.ended.is_empty(), "half closed is not closed");
        net.tcp(s, c, FIN | ACK, 5001, 102, false);
        net.tcp(c, s, ACK, 102, 5002, false);
        net.wait(11);
        assert_eq!(net.ended.len(), 1);
        assert_eq!(net.ended[0].1, End::Closed);
        assert_eq!((net.ended[0].0.up.packets, net.ended[0].0.down.packets), (4, 2));
    }

    #[test]
    fn a_forged_ack_does_not_complete_a_handshake() {
        let (c, s) = (at([10, 0, 0, 1], 40000), at([192, 0, 2, 1], 80));
        let mut net = Net::new(10);
        net.tcp(c, s, SYN, 100, 0, false);
        net.tcp(s, c, SYN | ACK, 0x7000_0000, 101, false);
        net.tcp(c, s, ACK | PSH, 101, 1, true);
        assert!(!net.flow().handshake);
        assert!(net.flow().midstream);
    }

    #[test]
    fn a_reset_does_not_hide_later_data() {
        let (c, s) = (at([10, 0, 0, 1], 40000), at([192, 0, 2, 1], 80));
        let mut net = Net::new(10);
        open(&mut net, c, s, 100);
        net.tcp(s, c, RST, 5001, 0, false);
        assert!(net.flow().closed);
        net.tcp(c, s, ACK | PSH, 101, 5001, true);
        assert!(!net.flow().closed && net.flow().handshake);
        net.wait(60);
        assert!(net.ended.is_empty());
    }

    #[test]
    fn a_syn_inside_a_connection_needs_the_servers_answer() {
        let (c, s) = (at([10, 0, 0, 1], 40000), at([192, 0, 2, 1], 80));
        let mut net = Net::new(10);
        open(&mut net, c, s, 100);
        net.tcp(c, s, SYN, 9000, 0, false);
        net.tcp(c, s, ACK | PSH, 101, 5001, true);
        assert_eq!(net.flow().client_seq, Some(100));
        net.tcp(s, c, SYN | ACK, 7000, 9001, false);
        assert_eq!(net.ended.len(), 1);
        assert_eq!(net.flow().client_seq, Some(9000));
        assert_eq!(net.flow().client, c);
        net.tcp(c, s, ACK, 9001, 7001, false);
        assert!(net.flow().handshake);
    }

    #[test]
    fn a_missed_start_is_marked() {
        let (c, s) = (at([10, 0, 0, 1], 40000), at([192, 0, 2, 1], 443));
        let mut net = Net::new(10);
        net.tcp(s, c, ACK | PSH, 1, 1, true);
        assert!(net.flow().midstream && !net.flow().handshake && net.flow().established());
        assert_eq!(net.flow().client, c);
    }

    #[test]
    fn a_syn_flood_pushes_out_its_own_flows() {
        let (c, s) = (at([10, 0, 0, 1], 40000), at([192, 0, 2, 1], 80));
        let mut net = Net::new(100);
        open(&mut net, c, s, 100);
        for i in 0..5000u32 {
            let [_, a, b, d] = i.to_be_bytes();
            net.time += 1000;
            net.tcp(at([20, a, b, d], 1024), s, SYN, i, 0, false);
        }
        assert_eq!(net.table.len(), 100);
        assert!(net.table.deadlines.len() < 1000);
        assert!(net.table.flows.contains_key(&Key::new(TCP, c, s)));
        assert!(net.ended.iter().all(|(f, end)| *end == End::Evicted && f.client != c));
    }

    #[test]
    fn flipping_between_open_and_reset_does_not_use_memory() {
        let (c, s) = (at([10, 0, 0, 1], 40000), at([192, 0, 2, 1], 80));
        let mut net = Net::new(10);
        open(&mut net, c, s, 100);
        for i in 0..10_000 {
            net.time += 10;
            net.tcp(s, c, RST, 5001, 0, false);
            net.tcp(c, s, ACK | PSH, 101 + i, 5001, true);
        }
        assert!(net.table.deadlines.len() < 10, "{}", net.table.deadlines.len());
    }

    #[test]
    fn long_connections_are_reported_while_open() {
        let (c, s) = (at([10, 0, 0, 1], 40000), at([192, 0, 2, 1], 80));
        let mut net = Net::new(10);
        net.table = Table::new(10, 60, 1);
        open(&mut net, c, s, 100);
        let mut reports = Vec::new();
        for i in 0..300 {
            net.time += SECOND;
            if i < 150 {
                net.tcp(c, s, ACK | PSH, 101 + i, 5001, true);
            }
            net.table.expire(net.time, &mut net.ended, |f| reports.push(f.up.packets));
        }
        // Nothing to say once the connection is quiet.
        assert_eq!(reports, [62, 122, 152]);
    }
}
