//! What the packets of a TCP connection say about it, and which of them the
//! other end takes.
//!
//! Whoever sends packets can make up anything: a reset that never arrives,
//! bytes that the other end throws away. So what counts is the other end's word.
//! A connection starts when it answers a SYN, and it has the bytes that it
//! confirms.

use crate::app;
use crate::decode::{Tcp, ACK, BAD_SUM, FIN, RST, SIGNED, SYN};
use crate::flow::{Direction, Flow};
use crate::pieces::DAMAGED;
use crate::stream::{distance, Segment, Stream, LITTLE_ROOM, MAX_AHEAD};

/// Reasons to doubt that the other end takes a packet, next to those that
/// `decode` knows. It has no time stamp, although both ends use them.
const UNSTAMPED: u8 = 8;
/// Its time stamp is older than that of another packet.
const OLD: u8 = 16;
/// It has fewer hops left than others that have arrived.
const FEW_HOPS: u8 = 32;
/// Its numbers are wrong.
const NUMBERS: u8 = 64;
/// If the other end takes a packet in spite of one of these, it takes all such
/// packets.
const HABITS: u8 = BAD_SUM | SIGNED | UNSTAMPED;
/// The packet that completes the handshake may have been missed, so allow for
/// some data after it.
const MISSED: i32 = 1 << 20;
/// SYNs with different numbers to remember.
const MAX_SYNS: usize = 10;

/// Does the other end take the bytes of a packet?
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trust {
    Yes,
    /// Only if it says so later.
    Maybe,
    No,
}

/// If it came several times, nobody knows which one arrives. So this has the
/// latest time stamp, the most hops and what is odd about all of them.
#[derive(Clone)]
struct Syn {
    /// The number of the first byte after it.
    first: u32,
    scale: Option<u8>,
    stamp: Option<u32>,
    hops: u8,
    odd: u8,
    /// It can bring bytes already. The server says whether it takes them.
    data: u32,
    stream: Option<Box<Stream>>,
}

impl Syn {
    fn new(first: u32, tcp: &Tcp<'_>) -> Self {
        let Tcp { scale, stamp, hops, odd, payload, .. } = *tcp;
        Syn { first, scale, stamp, hops, odd, data: payload.len() as u32, stream: None }
    }

    fn is_answered_by(&self, ack: u32) -> bool {
        ack.wrapping_sub(self.first) <= self.data
    }

    /// It could be either of the two that arrives.
    fn or(&mut self, other: &Syn) {
        self.scale = self.scale.max(other.scale);
        self.stamp = latest(self.stamp, other.stamp);
        self.hops = self.hops.max(other.hops);
        self.odd &= other.odd;
        self.data = self.data.max(other.data);
    }

    fn came_as(&mut self, tcp: &Tcp<'_>) {
        self.or(&Syn::new(self.first, tcp));
        if tcp.payload.is_empty() {
            return;
        }
        let segment = Segment {
            seq: self.first,
            data: tcp.payload,
            urgent: tcp.urgent,
            acked: None,
            doubt: Some(unlikely(tcp.odd, tcp.hops)),
        };
        let new = || Box::new(Stream::new(Some(self.first)));
        self.stream.get_or_insert_with(new).insert(&segment, LITTLE_ROOM);
    }

    /// The bytes that it brings into a connection.
    fn stream(self) -> Option<Box<Stream>> {
        let mut stream = self.stream?;
        if self.odd & BAD_SUM != 0 {
            stream.accept_sums();
        }
        Some(stream)
    }
}

/// Bytes after `top` that the other end may have thrown away.
struct Doubt {
    from: u32,
    to: u32,
    /// Reasons that hold for all of them.
    odd: u8,
    hops: u8,
    stamp: Option<u32>,
    /// The number after a FIN.
    fin: Option<u32>,
}

/// The numbers of one end's bytes.
#[derive(Default)]
pub struct Side {
    /// SYNs that have not led to a connection yet, the most likely ones first.
    /// Honest clients send one at a time.
    syns: Vec<Syn>,
    /// Any of the others, if there were too many.
    any_syn: Option<Box<Syn>>,
    /// The first byte, if the start was seen.
    first: Option<u32>,
    /// Another first byte. The client's answer tells which one it is.
    also: Option<u32>,
    /// By how many bits the windows that this end announces are to be shifted,
    /// if both have agreed on that.
    scale: Option<u8>,
    /// The byte after the last one that was seen.
    top: Option<u32>,
    /// The byte that the other end expects next.
    pub acked: Option<u32>,
    /// The same, but far away from all bytes that were seen.
    claimed: Option<u32>,
    /// The first byte that the other end has no room for, and the most room it
    /// has had.
    edge: Option<u32>,
    room: u32,
    /// The latest time stamp, if both ends use them.
    stamp: Option<u32>,
    /// This many hops are enough.
    hops: u8,
    /// Reasons to doubt that have turned out to mean nothing here.
    fine: u8,
    doubt: Option<Doubt>,
    /// How unlikely it is that the other end takes the latest doubtful packet.
    pub unlikely: u16,
    fin: bool,
}

/// Which of two doubtful packets has arrived? Most likely the one with the
/// lower number.
fn unlikely(odd: u8, hops: u8) -> u16 {
    let has = |reasons: u8| u16::from(odd & reasons != 0);
    let mostly_dropped = 512 * has(OLD | NUMBERS) + 256 * has(SIGNED);
    DAMAGED * has(BAD_SUM) + mostly_dropped + u16::from(u8::MAX - hops)
}

/// The later one of two numbers.
fn later(a: Option<u32>, b: u32) -> Option<u32> {
    a.filter(|a| distance(*a, b) > 0).or(Some(b))
}

fn latest(a: Option<u32>, b: Option<u32>) -> Option<u32> {
    b.map_or(a, |b| later(a, b))
}

impl Side {
    fn add_syn(&mut self, tcp: &Tcp<'_>) {
        let first = tcp.seq.wrapping_add(1);
        if !self.syns.iter().any(|syn| syn.first == first) {
            self.syns.reserve_exact(1);
            self.syns.push(Syn::new(first, tcp));
        }
        if let Some(syn) = self.syns.iter_mut().find(|syn| syn.first == first) {
            syn.came_as(tcp);
        }
        // If they are equally likely, the server takes the first one.
        self.syns.sort_by_key(|syn| unlikely(syn.odd, syn.hops));
        if self.syns.len() > MAX_SYNS {
            if let Some(last) = self.syns.pop() {
                let any = || Box::new(Syn { stream: None, ..last.clone() });
                self.any_syn.get_or_insert_with(any).or(&last);
            }
        }
    }

    /// The SYN that the other end answers with `ack`.
    fn answered(&self, ack: u32) -> Option<Syn> {
        let known = self.syns.iter().find(|syn| syn.is_answered_by(ack));
        if known.is_some() {
            return known.cloned();
        }
        let mut any = Syn { first: ack, ..Syn::clone(self.any_syn.as_ref()?) };
        if any.data > 0 {
            // There were several versions of the first bytes, and nobody knows
            // any more which one the server has.
            let mut stream = Stream::new(Some(ack));
            stream.differs = true;
            any.stream = Some(Box::new(stream));
        }
        Some(any)
    }

    /// What a SYN of this end and the answer to it say about later packets.
    fn agree(&mut self, syn: &Syn, answer: &Tcp<'_>) {
        self.scale = Some(syn.scale.filter(|_| answer.scale.is_some()).unwrap_or(0));
        self.stamp = syn.stamp.filter(|_| answer.stamp.is_some());
        self.hops = syn.hops;
        self.fine = syn.odd & HABITS;
    }

    fn is_answered_by(&self, ack: u32) -> bool {
        self.any_syn.is_some() || self.syns.iter().any(|syn| syn.is_answered_by(ack))
    }

    fn forget_syns(&mut self) {
        self.syns = Vec::new();
        self.any_syn = None;
    }

    /// Bytes held for connections that may still start.
    pub fn memory(&self) -> usize {
        let streams = self.syns.iter().flat_map(|syn| &syn.stream);
        streams.map(|stream| stream.memory()).sum()
    }

    pub fn release(&mut self) {
        for syn in &mut self.syns {
            syn.stream = None;
        }
    }

    /// Does `ack` cover everything up to `next`, where the stream ends?
    pub fn has_all(&self, next: Option<u32>, ack: u32) -> bool {
        next.is_some_and(|next| ack.wrapping_sub(next) <= u32::from(self.fin))
    }

    /// The other end says that it has everything before `ack`. Returns whether
    /// that settles a doubt.
    fn confirm(&mut self, ack: u32) -> bool {
        if self.top.is_some_and(|top| distance(ack, top).unsigned_abs() >= MAX_AHEAD) {
            self.claimed = Some(ack);
            return false;
        }
        let mut settled = false;
        if let Some(doubt) = self.doubt.as_mut().filter(|d| distance(ack, d.from) > 0) {
            // They have arrived, so others like them will as well.
            settled = true;
            self.fine |= doubt.odd & HABITS;
            if doubt.odd & FEW_HOPS != 0 {
                self.hops = self.hops.min(doubt.hops);
            }
            self.stamp = self.stamp.and_then(|known| later(doubt.stamp, known));
            self.fin |= doubt.fin == Some(ack);
            doubt.from = if distance(ack, doubt.to) > 0 { doubt.to } else { ack };
            self.top = later(self.top, doubt.from);
            if doubt.from == doubt.to {
                self.doubt = None;
            }
        }
        // Nobody can have what was not sent.
        let known = self.top.filter(|top| distance(ack, *top) > 0).unwrap_or(ack);
        self.acked = later(self.acked, known);
        settled
    }

    /// The other end may throw away the bytes of this packet, which end at
    /// `end`.
    fn doubt(&mut self, tcp: &Tcp<'_>, end: u32, odd: u8) {
        let from = later(self.top, tcp.seq).unwrap_or(tcp.seq);
        if distance(end, from) <= 0 {
            return;
        }
        let fin = (tcp.flags & FIN != 0).then_some(end);
        let new = Doubt { from, to: end, odd, hops: tcp.hops, stamp: tcp.stamp, fin };
        let doubt = self.doubt.get_or_insert(new);
        if distance(from, doubt.from) < 0 {
            doubt.from = from;
        }
        if distance(end, doubt.to) > 0 {
            doubt.to = end;
        }
        doubt.odd &= odd;
        doubt.hops = doubt.hops.max(tcp.hops);
        doubt.stamp = latest(doubt.stamp, tcp.stamp);
        doubt.fin = fin.or(doubt.fin);
    }

    /// The other end takes everything up to `end`.
    fn trust(&mut self, end: u32) {
        self.top = later(self.top, end);
        self.doubt.take_if(|doubt| {
            if distance(end, doubt.from) > 0 {
                doubt.from = end;
            }
            distance(doubt.to, doubt.from) <= 0
        });
    }

    /// Everything about a packet that lets a receiver drop it, except for its
    /// numbers.
    fn doubts(&self, tcp: &Tcp<'_>) -> u8 {
        let stamp = match (self.stamp, tcp.stamp) {
            (Some(_), None) => UNSTAMPED,
            (Some(known), Some(new)) if distance(new, known) < 0 => OLD,
            _ => 0,
        };
        let hops = if tcp.hops < self.hops { FEW_HOPS } else { 0 };
        (tcp.odd | stamp | hops) & !self.fine
    }

    /// Many packets were missed, and `seq` is where the other end is by now.
    fn catch_up(&mut self, seq: u32) {
        let near = |number: Option<u32>| {
            number.is_some_and(|n| distance(seq, n).unsigned_abs() < MAX_AHEAD)
        };
        if near(self.claimed) && !near(self.top) {
            self.acked = self.claimed;
            self.top = self.claimed;
            self.edge = None;
            self.doubt = None;
        }
    }
}

impl Flow {
    fn sides(&mut self, direction: Direction) -> (&mut Side, &mut Side) {
        match direction {
            Direction::ToServer => (&mut self.up.tcp, &mut self.down.tcp),
            Direction::ToClient => (&mut self.down.tcp, &mut self.up.tcp),
        }
    }

    /// Does this packet start a new connection on the same ports? Anybody can
    /// send a SYN, so the other end's answer to it decides.
    pub(crate) fn is_replaced_by(&mut self, direction: Direction, tcp: &Tcp<'_>) -> bool {
        let (open, closed) = (self.established(), self.closed);
        let maybe_not_closed = open && self.reset_by.is_some();
        let first = tcp.seq.wrapping_add(1);
        let late = self.is_late(direction, first);
        let (mine, other) = self.sides(direction);
        match tcp.flags & (SYN | ACK | RST) {
            SYN => closed && !maybe_not_closed,
            both if both == SYN | ACK => {
                let new = !late && ![mine.first, mine.also].contains(&Some(first));
                new && (closed || (open && other.is_answered_by(tcp.ack)))
            }
            _ => false,
        }
    }

    /// If a new connection starts with the server's answer, the SYN before it
    /// was taken for a part of the old one.
    pub(crate) fn begins_like(&mut self, old: &mut Flow, tcp: &Tcp<'_>) {
        if tcp.flags & (SYN | ACK) == SYN {
            return;
        }
        let (mut up, mut down) = (&mut old.up, &mut old.down);
        if self.client != old.client {
            std::mem::swap(&mut up, &mut down);
        }
        for (new, old) in [(&mut self.up.tcp, &mut up.tcp), (&mut self.down.tcp, &mut down.tcp)] {
            new.syns = std::mem::take(&mut old.syns);
            new.any_syn = old.any_syn.take();
        }
    }

    /// Takes note of a packet. This can turn the flow around.
    pub(crate) fn tcp(&mut self, direction: Direction, tcp: &Tcp<'_>) -> Trust {
        let trust = match tcp.flags & (SYN | ACK | RST | FIN) {
            reset if reset & RST != 0 => {
                self.reset(direction, tcp);
                Trust::No
            }
            SYN => self.syn(direction, tcp),
            both if both == SYN | ACK => self.syn_ack(direction, tcp),
            ack if ack & (SYN | ACK) == ACK => self.ack(direction, tcp),
            // No system takes anything else.
            _ => Trust::No,
        };
        self.closed = self.reset_by.is_some() || (self.up.tcp.fin && self.down.tcp.fin);
        trust
    }

    fn syn(&mut self, direction: Direction, tcp: &Tcp<'_>) -> Trust {
        self.half(direction).tcp.add_syn(tcp);
        if !self.established() && self.up.tcp.first.is_none() {
            self.guessed = false;
            if direction == Direction::ToClient {
                self.turn();
            }
        }
        // Its bytes count if the server's answer says so.
        Trust::No
    }

    /// The server says which SYN it has taken, and which data with it.
    fn syn_ack(&mut self, direction: Direction, tcp: &Tcp<'_>) -> Trust {
        let first = tcp.seq.wrapping_add(1);
        let open = self.established();
        if open && self.is_late(direction, first) {
            self.complete_late(first, tcp);
            return Trust::Maybe;
        }
        let nothing_before = self.up.packets + self.down.packets == 0;
        let (mine, other) = self.sides(direction);
        if mine.first == Some(first) {
            mine.fine &= tcp.odd;
            mine.hops = mine.hops.max(tcp.hops);
            return Trust::Maybe;
        }
        if open || !(nothing_before || other.is_answered_by(tcp.ack)) {
            other.confirm(tcp.ack);
            return Trust::No;
        }
        let syn = other.answered(tcp.ack);
        let start = syn.as_ref().map_or(tcp.ack, |syn| syn.first);
        if other.first == Some(start) && mine.first.is_some() {
            mine.also = Some(first);
            return Trust::No;
        }
        if direction == Direction::ToServer {
            self.turn();
        }
        self.guessed = false;
        // If the client does not shift its windows, neither does the server.
        let scaled = syn.as_ref().is_none_or(|syn| syn.scale.is_some());
        let window = u32::from(tcp.window);
        self.up.tcp = Side {
            syns: std::mem::take(&mut self.up.tcp.syns),
            any_syn: self.up.tcp.any_syn.take(),
            first: Some(start),
            top: Some(tcp.ack),
            acked: Some(tcp.ack),
            // The window of a SYN is never shifted.
            edge: Some(tcp.ack.wrapping_add(window)),
            room: window,
            ..Side::default()
        };
        if let Some(syn) = &syn {
            self.up.tcp.agree(syn, tcp);
        }
        self.down.tcp = Side {
            first: Some(first),
            scale: Some(tcp.scale.filter(|_| scaled).unwrap_or(0)),
            top: Some(first),
            stamp: tcp.stamp,
            hops: tcp.hops,
            fine: tcp.odd & HABITS,
            unlikely: unlikely(0, tcp.hops),
            ..Side::default()
        };
        self.down.tcp.doubt(tcp, first.wrapping_add(tcp.payload.len() as u32), 0);
        self.up.stream = syn.and_then(Syn::stream);
        self.down.stream = None;
        self.up.start = Some(start);
        self.down.start = Some(first);
        Trust::Maybe
    }

    /// The server chooses the number `first`. Has the client confirmed that
    /// already? Then the server's packets are captured late.
    fn is_late(&self, direction: Direction, first: u32) -> bool {
        let server = &self.down.tcp;
        let known = !self.handshake && !self.guessed && direction == Direction::ToClient;
        known && server.first.is_none() && server.acked == Some(first)
    }

    fn complete_late(&mut self, first: u32, tcp: &Tcp<'_>) {
        self.midstream = false;
        self.handshake = true;
        if let Some(syn) = self.up.tcp.answered(tcp.ack) {
            self.up.tcp.agree(&syn, tcp);
        }
        self.up.tcp.forget_syns();
        let half = &mut self.down;
        half.tcp.first = Some(first);
        half.tcp.top = later(half.tcp.top, first);
        if half.stream.is_none() {
            half.start = Some(first);
        }
    }

    /// The client answers with the number that the server has chosen. Somebody
    /// with a forged address cannot know it.
    fn complete(&mut self, ack: u32) {
        let half = &mut self.down;
        let firsts = [half.tcp.first, half.tcp.also].into_iter().flatten();
        let fits = firsts.filter(|first| (0..=MISSED).contains(&distance(ack, *first)));
        let Some(first) = fits.min_by_key(|first| distance(ack, *first)) else { return };
        if half.tcp.first != Some(first) {
            half.tcp.first = Some(first);
            half.tcp.top = Some(first);
            half.start = Some(first);
            half.stream = None;
        }
        half.tcp.also = None;
        half.tcp.forget_syns();
        self.up.tcp.forget_syns();
        self.handshake = true;
    }

    /// Any packet that is not about the start or a reset.
    fn ack(&mut self, direction: Direction, tcp: &Tcp<'_>) -> Trust {
        if !self.handshake && direction == Direction::ToServer {
            self.complete(tcp.ack);
        }
        let data = tcp.payload.len() as u32;
        let end = tcp.seq.wrapping_add(data).wrapping_add(u32::from(tcp.flags & FIN != 0));
        let handshake = self.handshake;
        // If the other end's packets take another way, it is not known what it
        // has sent.
        let visible = self.half(direction.other()).packets > 0;
        let (mine, other) = self.sides(direction);
        let settled = other.confirm(tcp.ack);
        mine.catch_up(tcp.seq);

        // It confirms something that the other end has not sent, or too little.
        let after = |number: Option<u32>| number.map_or(0, |n| distance(tcp.ack, n));
        let too_little = match handshake {
            true => -i64::from(after(other.acked)) > i64::from(other.room),
            false => after(other.first) < 0,
        };
        let wrong_ack = visible && (after(other.top) > 0 || too_little);
        // The other end does not have room for all of it. Some take a part, and
        // others nothing.
        let after_data = tcp.seq.wrapping_add(data);
        let beyond = mine.edge.is_some_and(|edge| distance(after_data, edge) > 0);
        let is_far = |number: u32, top: Option<u32>| {
            top.is_some_and(|top| distance(number, top).unsigned_abs() >= MAX_AHEAD)
        };
        let far = mine.acked.is_some() && is_far(tcp.seq, mine.top);
        let numbers = if wrong_ack || beyond || far { NUMBERS } else { 0 };
        let odd = mine.doubts(tcp) | numbers;
        let trust = if odd == 0 { Trust::Yes } else { Trust::Maybe };
        let readable = odd & BAD_SUM == 0 && !far && !is_far(tcp.ack, other.top);
        if let Some(scale) = mine.scale.filter(|_| readable) {
            // This end has so much room, whether the other gets to know or not.
            let window = u32::from(tcp.window) << scale;
            other.edge = later(other.edge, tcp.ack.wrapping_add(window));
            if trust == Trust::Yes {
                other.room = other.room.max(window);
            }
        }
        if trust == Trust::Yes {
            mine.trust(end);
            mine.stamp = mine.stamp.and_then(|known| later(tcp.stamp, known));
            mine.fin |= tcp.flags & FIN != 0;
        } else {
            mine.doubt(tcp, end, odd);
            mine.unlikely = unlikely(odd, tcp.hops);
        }

        // A sender that goes on was not reset, and neither was one that still
        // gets answers.
        if self.reset_by.is_some_and(|by| by != direction || data > 0) {
            self.reset_by = None;
        }
        // Nobody settles a doubt if the other end's packets are not seen.
        let taken = trust == Trust::Yes || (!visible && odd & BAD_SUM == 0);
        if !self.handshake && !self.midstream && (settled || (data > 0 && taken)) {
            self.start_in_the_middle(direction, tcp);
        }
        let from_client = || app::is_from_client(tcp.payload);
        if self.guessed && direction == Direction::ToClient && data > 0 && from_client() {
            self.turn();
        }
        trust
    }

    /// There is data, but the handshake was not seen, or only a part of it.
    fn start_in_the_middle(&mut self, direction: Direction, tcp: &Tcp<'_>) {
        self.midstream = true;
        let half = self.half(direction);
        if half.tcp.first.is_none() {
            // The SYN that has led here, if it was seen.
            let near = |syn: &&Syn| tcp.seq.wrapping_sub(syn.first) <= u32::from(u16::MAX);
            let syn = half.tcp.syns.iter().find(near).cloned();
            half.start = syn.as_ref().map(|syn| syn.first);
            half.stream = syn.and_then(Syn::stream);
        }
    }

    /// A reset counts only if its number is exactly the one that the other end
    /// expects. Everybody else ignores it since RFC 5961.
    fn reset(&mut self, direction: Direction, tcp: &Tcp<'_>) {
        let next = self.half(direction).stream.as_ref().and_then(|stream| stream.next());
        let (mine, other) = self.sides(direction);
        let fits = if mine.top.is_some() {
            // Many systems send one without a time stamp.
            mine.doubts(tcp) & !UNSTAMPED == 0
                && [mine.top, mine.acked, next].contains(&Some(tcp.seq))
        } else {
            // The answer to a SYN.
            other.syns.is_empty() || tcp.flags & ACK == 0 || other.is_answered_by(tcp.ack)
        };
        if fits {
            self.reset_by = Some(direction);
        }
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::decode::EXTRAS;
    use crate::flow::tests::{tcp, Net, C, S};
    use crate::flow::{End, Endpoint};
    use Trust::{Maybe, No, Yes};

    /// What is different about a packet.
    type Change = fn(&mut Tcp<'_>);

    /// The usual handshake, with windows that are shifted by these numbers.
    fn open_scaled(client: Option<u8>, server: Option<u8>) -> Net {
        let mut net = Net::new(10);
        net.send(C, S, &Tcp { scale: client, ..tcp(SYN, 1000, 0, b"") });
        net.send(S, C, &Tcp { scale: server, window: 100, ..tcp(SYN | ACK, 5000, 1001, b"") });
        net.send(C, S, &Tcp { window: 100, ..tcp(ACK, 1001, 5001, b"") });
        assert!(net.flow().handshake);
        net
    }

    #[test]
    fn data_outside_the_window() {
        for (client, server, up) in
            [(None, None, 100), (Some(1), None, 100), (None, Some(3), 100), (Some(1), Some(3), 800)]
        {
            let mut net = open_scaled(client, server);
            // The window of a SYN+ACK is never shifted.
            assert_eq!(net.tcp(C, S, ACK, (1101, 5001), b"x"), Maybe);
            assert_eq!(net.tcp(C, S, ACK, (1100, 5001), b"x"), Yes);
            net.send(S, C, &Tcp { window: 100, ..tcp(ACK, 5001, 1101, b"") });
            assert_eq!(net.tcp(C, S, ACK, (1101 + up, 5001), b"x"), Maybe);
            assert_eq!(net.tcp(C, S, ACK, (1101 + up, 5001), b""), Yes);
            assert_eq!(net.tcp(C, S, ACK, (1100 + up, 5001), b"x"), Yes);
        }
    }

    #[test]
    fn a_window_that_was_open_does_not_close() {
        let mut net = open_scaled(None, None);
        net.send(S, C, &Tcp { window: 5000, ..tcp(ACK, 5001, 1001, b"") });
        net.send(S, C, &Tcp { window: 0, ..tcp(ACK, 5001, 1001, b"") });
        assert_eq!(net.tcp(C, S, ACK, (3000, 5001), b"x"), Yes);
    }

    #[test]
    fn whose_word_makes_room() {
        let changes: [(Change, bool); 7] = [
            (|_| {}, true),
            (|t| t.hops = 3, true),
            (|t| t.stamp = Some(99), true),
            (|t| t.seq = 1_000_000, true),
            // It could say anything.
            (|t| t.odd = BAD_SUM, false),
            (|t| t.seq = 2_000_000_000, false),
            (|t| t.ack = 2_000_000_000, false),
        ];
        for (i, (change, makes_room)) in changes.into_iter().enumerate() {
            let mut net = open_with_stamps();
            let up = |seq, data| Tcp { stamp: Some(100), ..tcp(ACK, seq, 5001, data) };
            // Up to the end of what the server had room for at first, and then
            // one byte too many.
            assert_eq!(net.send(C, S, &up(1001 + 65_534, b"x")), Yes);
            assert_eq!(net.send(C, S, &up(1001 + 65_534, b"xy")), Maybe);
            let mut packet = Tcp { stamp: Some(100), ..tcp(ACK, 5001, 1002, b"") };
            change(&mut packet);
            net.send(S, C, &packet);
            let trust = if makes_room { Yes } else { Maybe };
            assert_eq!(net.send(C, S, &up(1001 + 65_534, b"xy")), trust, "{i}");
        }
    }

    #[test]
    fn a_doubtful_end() {
        for (said, closes) in [(1001, false), (1002, false), (1003, false), (1004, true)] {
            let mut net = open_with_stamps();
            let stamped = |packet| Tcp { stamp: Some(100), ..packet };
            net.send(S, C, &stamped(tcp(FIN | ACK, 5001, 1001, b"")));
            let end = Tcp { hops: 63, ..stamped(tcp(FIN | ACK, 1001, 5002, b"ab")) };
            assert_eq!(net.send(C, S, &end), Maybe);
            assert!(!net.flow().closed);
            net.send(S, C, &stamped(tcp(ACK, 5002, said, b"")));
            assert_eq!(net.flow().closed, closes, "{said}");
        }
    }

    #[test]
    fn the_other_sides_word_settles_a_doubt() {
        let mut net = open_scaled(None, None);
        assert_eq!(net.tcp(C, S, ACK, (1501, 5001), &[7; 500]), Maybe);
        // It says that it does not have them. Nor does it have bytes that
        // nobody has sent.
        net.tcp(S, C, ACK, (5001, 1001), b"");
        assert_eq!(net.tcp(S, C, ACK, (5001, 1501), b""), Maybe);
        assert_eq!(net.flow().up.tcp.top, Some(1001));
        // It has the first part of them.
        assert_eq!(net.tcp(S, C, ACK, (5001, 1700), b""), Yes);
        assert_eq!((net.flow().up.tcp.top, net.flow().up.tcp.acked), (Some(1700), Some(1700)));
        assert_eq!(net.tcp(S, C, ACK, (5001, 2001), b"x"), Yes);
        assert_eq!((net.flow().up.tcp.top, net.flow().up.tcp.acked), (Some(2001), Some(2001)));
    }

    /// A handshake in which both sides use time stamps.
    fn open_with_stamps() -> Net {
        let mut net = Net::new(10);
        for (from, to, packet) in [
            (C, S, tcp(SYN, 1000, 0, b"")),
            (S, C, tcp(SYN | ACK, 5000, 1001, b"")),
            (C, S, tcp(ACK, 1001, 5001, b"")),
        ] {
            net.send(from, to, &Tcp { stamp: Some(100), ..packet });
        }
        net
    }

    #[test]
    fn the_other_end_takes_what_it_has_taken_before() {
        let changes: [(Change, bool); 8] = [
            (|t| t.odd = BAD_SUM, true),
            (|t| t.odd = SIGNED, true),
            (|t| t.odd = BAD_SUM | SIGNED, true),
            (|t| t.stamp = None, true),
            (|t| t.hops = 63, true),
            // These are not all alike.
            (|t| t.odd = EXTRAS, false),
            (|t| t.stamp = Some(99), false),
            (|t| t.ack = 5002, false),
        ];
        for (i, (change, learns)) in changes.into_iter().enumerate() {
            let mut net = open_with_stamps();
            let odd = |seq| {
                let mut packet = Tcp { stamp: Some(100), ..tcp(ACK, seq, 5001, b"x") };
                change(&mut packet);
                packet
            };
            let answer = |ack| Tcp { stamp: Some(100), ..tcp(ACK, 5001, ack, b"") };
            assert_eq!(net.send(C, S, &odd(1001)), Maybe, "{i}");
            // The server has nothing yet.
            net.send(S, C, &answer(1001));
            assert_eq!(net.send(C, S, &odd(1001)), Maybe, "{i}");
            net.send(S, C, &answer(1002));
            assert_eq!(net.send(C, S, &odd(1002)), if learns { Yes } else { Maybe }, "{i}");
        }
    }

    #[test]
    fn nobody_knows_which_of_several_doubtful_packets_has_arrived() {
        let first = |change: Change| {
            let mut packet = Tcp { stamp: Some(100), ..tcp(ACK, 1001, 5001, b"x") };
            change(&mut packet);
            packet
        };
        let answer = Tcp { stamp: Some(100), ..tcp(ACK, 5001, 1002, b"") };
        // The packets that were sent, and one like which others are not taken
        // for granted afterwards.
        let table: [([Change; 2], Change, Trust); 6] = [
            ([|t| t.hops = 3, |t| t.hops = 30], |t| t.hops = 29, Maybe),
            ([|t| t.hops = 3, |t| t.hops = 30], |t| t.hops = 30, Yes),
            ([|t| t.hops = 30, |t| t.odd = BAD_SUM], |t| t.hops = 30, Maybe),
            ([|t| t.hops = 30, |t| t.odd = BAD_SUM], |t| t.odd = BAD_SUM, Maybe),
            // The server knows the latest time stamp.
            ([|t| (t.hops, t.stamp) = (30, Some(200)), |t| t.hops = 30], |t| t.hops = 30, Maybe),
            (
                [|t| (t.hops, t.stamp) = (30, Some(200)), |t| t.hops = 30],
                |t| t.stamp = Some(200),
                Yes,
            ),
        ];
        for (i, (sent, last, trust)) in table.into_iter().enumerate() {
            let mut net = open_with_stamps();
            for change in sent {
                assert_eq!(net.send(C, S, &first(change)), Maybe, "{i}");
            }
            net.send(S, C, &answer);
            assert_eq!(net.send(C, S, &Tcp { seq: 1002, ..first(last) }), trust, "{i}");
        }
    }

    #[test]
    fn a_reset_that_does_not_arrive() {
        let changes: [(Change, bool); 5] = [
            (|_| {}, true),
            (|t| t.stamp = None, true),
            (|t| t.stamp = Some(99), false),
            (|t| t.hops = 3, false),
            (|t| t.odd = BAD_SUM, false),
        ];
        for (i, (change, closes)) in changes.into_iter().enumerate() {
            let mut net = open_with_stamps();
            let mut packet = Tcp { stamp: Some(100), ..tcp(RST, 1001, 0, b"") };
            change(&mut packet);
            net.send(C, S, &packet);
            assert_eq!(net.flow().closed, closes, "{i}");
        }
    }

    #[test]
    fn a_forged_ack_starts_nothing() {
        for ack in [1, 5000, 9_000_000] {
            let mut net = Net::new(10);
            net.tcp(C, S, SYN, (1000, 0), b"");
            net.tcp(S, C, SYN | ACK, (5000, 1001), b"");
            assert_eq!(net.tcp(C, S, ACK, (1001, ack), b"GET /"), Maybe);
            assert!(!net.flow().established(), "{ack}");
            // But if the server takes the data, the sensor has missed a lot.
            assert_eq!(net.tcp(S, C, ACK, (5001, 1006), b""), Yes);
            assert!(net.flow().midstream && !net.flow().handshake);
        }
    }

    #[test]
    fn only_the_server_can_answer_a_syn() {
        let mut net = Net::new(10);
        // Something before the SYN, which no system takes.
        assert_eq!(net.tcp(S, C, 0, (7, 7), b"x"), No);
        assert_eq!(net.tcp(C, S, SYN | FIN, (7, 7), b"x"), No);
        assert_eq!(net.tcp(C, S, SYN, (1000, 0), b""), No);
        assert_eq!(net.tcp(C, S, SYN | ACK, (5000, 1001), b""), No);
        assert_eq!(net.tcp(S, C, SYN | ACK, (5000, 999), b""), No);
        assert!(net.flow().down.tcp.first.is_none() && net.flow().up.tcp.first.is_none());
        assert_eq!(net.tcp(S, C, SYN | ACK, (5000, 1001), b""), Maybe);
        net.tcp(C, S, ACK, (1001, 5001), b"");
        assert!(net.flow().handshake);
        assert_eq!((net.flow().client, net.flow().up.start), (C, Some(1001)));
    }

    #[test]
    fn the_server_chooses_one_of_several_syns() {
        for count in [2, MAX_SYNS, MAX_SYNS + 1, 20] {
            for real in 0..count {
                let mut net = Net::new(10);
                for i in 0..count {
                    let mut syn = tcp(SYN, 1000 * i as u32, 0, b"abc");
                    // The last ones look best.
                    (syn.hops, syn.stamp) = (10 + i as u8, Some(50 + i as u32));
                    net.send(C, S, &syn);
                }
                let first = 1000 * real as u32 + 1;
                net.send(S, C, &Tcp { stamp: Some(1), ..tcp(SYN | ACK, 5000, first, b"") });
                assert_eq!(net.flow().up.start, Some(first));
                // Like one of them, and like none of them.
                let packet = |hops, stamp| {
                    let stamp = Some(stamp);
                    Tcp { hops, stamp, ..tcp(ACK, first, 5001, b"x") }
                };
                assert_eq!(net.send(C, S, &packet(99, 99)), Yes);
                assert!(net.flow().handshake);
                assert_eq!(net.flow().up.tcp.memory(), 0);
                assert_eq!(net.send(C, S, &packet(9, 99)), Maybe, "{real} of {count}");
                assert_eq!(net.send(C, S, &packet(99, 49)), Maybe, "{real} of {count}");
            }
        }
    }

    #[test]
    fn an_answer_that_is_captured_late() {
        for (ack, same) in [(5001, true), (5002, false), (5000, false)] {
            let mut net = Net::new(10);
            net.send(C, S, &Tcp { scale: Some(4), hops: 60, ..tcp(SYN, 1000, 0, b"") });
            let id = net.flow().id;
            net.tcp(C, S, ACK, (1001, ack), b"");
            assert_eq!(net.tcp(C, S, ACK, (1001, ack), b"GET /"), Yes);
            assert!(net.flow().midstream);
            // Only the server can send it.
            net.tcp(C, S, SYN | ACK, (7000, ack), b"");
            net.send(S, C, &Tcp { scale: Some(3), ..tcp(SYN | ACK, 5000, 1001, b"") });
            assert_eq!((net.flow().id == id, net.flow().handshake), (same, same), "{ack}");
            net.tcp(C, S, ACK, (1006, 5001), b"");
            assert!(net.flow().handshake);
            assert_eq!((net.flow().client, net.flow().up.start), (C, Some(1001)));
            assert_eq!(net.flow().down.start, Some(5001));
            let up = &net.flow().up.tcp;
            assert_eq!((up.scale, up.hops), (Some(4), 60));
        }
    }

    #[test]
    fn the_client_chooses_one_of_several_answers() {
        for real in [5000, 6000] {
            let mut net = Net::new(10);
            net.tcp(C, S, SYN, (1000, 0), b"");
            net.tcp(S, C, SYN | ACK, (5000, 1001), b"");
            net.tcp(S, C, SYN | ACK, (6000, 1001), b"");
            assert_eq!(net.tcp(C, S, ACK, (1001, real + 1), b"x"), Yes);
            assert!(net.flow().handshake);
            assert_eq!(net.flow().down.start, Some(real + 1));
        }
    }

    #[test]
    fn data_in_a_syn_counts_if_the_server_says_so() {
        for taken in [0, 5] {
            let mut net = Net::new(10);
            assert_eq!(net.tcp(C, S, SYN, (1000, 0), b"hello"), No);
            assert!(net.flow().up.stream.is_none() && net.flow().memory() > 0);
            assert_eq!(net.tcp(S, C, SYN | ACK, (5000, 1001 + taken), b"hi"), Maybe);
            assert!(net.flow().up.stream.is_some());
            assert_eq!(net.flow().up.tcp.acked, Some(1001 + taken));
            assert_eq!(net.flow().up.start, Some(1001));
            assert_eq!(net.tcp(C, S, ACK, (1001 + taken, 5003), b"x"), Yes);
            assert!(net.flow().handshake);
        }
    }

    #[test]
    fn a_new_connection_needs_the_servers_answer() {
        let mut net = Net::new(10);
        net.open();
        let id = net.flow().id;
        assert_eq!(net.tcp(C, S, SYN, (9000, 0), b"x"), No);
        assert_eq!(net.tcp(C, S, ACK, (1001, 5001), b"x"), Yes);
        // This does not answer it.
        assert_eq!(net.tcp(S, C, SYN | ACK, (7000, 1001), b""), No);
        assert_eq!(net.flow().id, id);
        assert_eq!(net.tcp(S, C, SYN | ACK, (7000, 9001), b""), Maybe);
        assert_eq!(net.ended.len(), 1);
        assert!(net.flow().id != id && !net.flow().established());
        assert_eq!((net.flow().client, net.flow().up.start), (C, Some(9001)));
        net.tcp(C, S, ACK, (9001, 7001), b"");
        assert!(net.flow().handshake);
    }

    #[test]
    fn a_late_answer_still_belongs_to_its_syn() {
        let mut net = Net::new(10);
        net.send(C, S, &Tcp { scale: Some(4), ..tcp(SYN, 1000, 0, b"") });
        net.wait(99);
        assert_eq!(net.ended.len(), 1);
        net.wait(-99);
        net.send(C, S, &Tcp { scale: Some(4), ..tcp(SYN, 1000, 0, b"") });
        // The time is up, but nobody has looked yet.
        net.time += 99_000_000;
        net.send(S, C, &Tcp { scale: Some(4), ..tcp(SYN | ACK, 5000, 1001, b"") });
        assert_eq!(net.ended.len(), 2);
        assert_eq!((net.flow().up.tcp.scale, net.flow().down.tcp.scale), (Some(4), Some(4)));
    }

    #[test]
    fn only_an_exact_reset_counts() {
        let mut net = Net::new(10);
        net.open();
        net.tcp(C, S, ACK, (1001, 5001), b"abc");
        for (from, to, seq) in [(C, S, 1003), (C, S, 1005), (S, C, 5000), (S, C, 0)] {
            assert_eq!(net.tcp(from, to, RST, (seq, 0), b""), No);
            assert!(!net.flow().closed, "{seq}");
        }
        for (from, to, seq) in [(C, S, 1004), (S, C, 5001)] {
            net.tcp(from, to, RST, (seq, 0), b"");
            assert!(net.flow().closed);
            // It did not arrive.
            net.tcp(C, S, ACK, (1004, 5001), b"x");
            net.tcp(S, C, ACK, (5001, 1005), b"");
            assert!(!net.flow().closed && net.flow().handshake);
        }
    }

    #[test]
    fn a_reset_connection_is_not_forgotten_at_once() {
        let mut net = Net::new(10);
        net.open();
        let id = net.flow().id;
        net.tcp(C, S, RST, (1001, 0), b"");
        net.tcp(C, S, SYN, (9000, 0), b"");
        net.wait(50);
        assert_eq!(net.tcp(C, S, ACK, (1001, 5001), b"x"), Yes);
        assert!(net.flow().id == id && !net.flow().closed);
        net.tcp(C, S, RST, (1002, 0), b"");
        net.wait(61);
        assert_eq!((net.table.len(), net.ended.len()), (0, 1));
        // A refused connection leaves soon, and makes room for another try.
        for i in 0..5 {
            net.tcp(C, S, SYN, (100 * i, 0), b"");
            net.tcp(S, C, RST | ACK, (0, 100 * i + 7), b"");
            assert!(!net.flow().closed);
            net.tcp(S, C, RST | ACK, (0, 100 * i + 1), b"");
            assert!(net.flow().closed);
        }
        assert_eq!(net.ended.len(), 5);
        net.wait(11);
        assert_eq!(net.ended.len(), 6);
        assert!(net.ended.iter().all(|(_, end)| *end == End::Closed));
    }

    #[test]
    fn a_connection_that_is_seen_from_one_side_only() {
        let mut net = Net::new(10);
        net.tcp(C, S, SYN, (1000, 0), b"");
        for i in 0..100_000 {
            net.time += 1000;
            assert_eq!(net.tcp(C, S, ACK, (1001 + 1400 * i, 5001 + i), &[7; 1400]), Yes);
        }
        assert!(net.flow().midstream && net.flow().up.start == Some(1001));
        // Only the server is seen, and it never says what the client has sent.
        let mut net = Net::new(10);
        net.tcp(S, C, SYN | ACK, (5000, 1001), b"");
        for i in 0..10_000 {
            net.time += 1000;
            assert_eq!(net.tcp(S, C, ACK, (5001 + 1400 * i, 1001 + i), &[7; 1400]), Yes);
        }
        assert!(net.flow().midstream && net.flow().down.start == Some(5001));
        // The server is not seen for a while.
        let mut net = Net::new(10);
        net.open();
        let (mut seq, mut ack) = (1001, 5001);
        for i in 0..10_000 {
            net.time += 1000;
            let trust = net.tcp(C, S, ACK, (seq, ack), &[7; 1400]);
            assert_eq!(trust, if i == 0 { Yes } else { Maybe });
            (seq, ack) = (seq + 1400, ack + 1);
        }
        for _ in 0..3 {
            net.tcp(S, C, ACK, (ack, seq), b"abc");
            ack += 3;
            net.tcp(C, S, ACK, (seq, ack), b"x");
            seq += 1;
        }
        assert_eq!(net.tcp(S, C, ACK, (ack, seq), b"abc"), Yes);
        assert_eq!(net.tcp(C, S, ACK, (seq, ack + 3), b"x"), Yes);
    }

    #[test]
    fn far_away_is_doubtful_until_the_other_side_is_there_too() {
        let mut net = Net::new(10);
        net.open();
        net.tcp(C, S, ACK, (1001, 5001), b"abc");
        net.tcp(S, C, ACK, (5001, 1004), b"");
        let far = 1004 + (1 << 30);
        assert_eq!(net.tcp(C, S, ACK, (far, 5001), b"abc"), Maybe);
        // Many packets were lost on the way to the sensor.
        assert_eq!(net.tcp(S, C, ACK, (5001, far + 3), b""), Maybe);
        assert_eq!(net.tcp(C, S, ACK, (far + 3, 5001), b"abc"), Yes);
        assert_eq!(net.flow().up.tcp.acked, Some(far + 3));
        assert_eq!(net.tcp(S, C, ACK, (5001, far + 6), b"abc"), Yes);
    }

    #[test]
    fn who_is_the_client() {
        let high = Endpoint { port: 8080, ..S };
        let low = Endpoint { port: 2000, ..C };
        // By a request, since the ports say otherwise.
        let mut net = Net::new(10);
        net.tcp(low, high, ACK, (1, 1), b"GET /a HTTP/1.1\r\n");
        assert_eq!((net.flow().client, net.flow().up.packets), (low, 1));
        assert!(net.flow().guessed);
        // By a SYN.
        let mut net = Net::new(10);
        net.tcp(low, high, SYN, (1, 0), b"");
        assert!(net.flow().client == low && !net.flow().guessed);
        // By the answer to one that was missed.
        let mut net = Net::new(10);
        net.tcp(high, low, SYN | ACK, (1, 1), b"");
        assert!(net.flow().client == low && !net.flow().guessed);
        assert_eq!((net.flow().up.packets, net.flow().down.packets), (0, 1));
        net.tcp(low, high, ACK, (1, 2), b"");
        assert!(net.flow().handshake);
    }

    #[test]
    fn random_packets() {
        let mut seed = 5u64;
        let mut random = move |n: u64| {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963);
            (seed >> 33) % n
        };
        let mut open = 0;
        for _ in 0..3000 {
            let mut net = Net::new(3);
            for _ in 0..60 {
                net.time += random(3) as i64 * [1, 1000, 1_500_000][random(3) as usize % 3];
                let (from, to) = if random(2) == 0 { (C, S) } else { (S, C) };
                let mut number = || {
                    let near = [0, 1000, 5000, 1 << 31, u32::MAX - 3, 1 << 22];
                    near[random(6) as usize % 6].wrapping_add(random(5) as u32)
                };
                let (seq, ack) = (number(), number());
                let flags = [SYN, SYN | ACK, ACK, ACK, ACK, ACK | FIN, RST, 0xff];
                let packet = Tcp {
                    window: [0, 1, 0xffff][random(3) as usize % 3],
                    scale: [None, Some(0), Some(14)][random(3) as usize % 3],
                    ..tcp(
                        flags[random(8) as usize % 8],
                        seq,
                        ack,
                        &[7; 3][..random(4) as usize % 4],
                    )
                };
                net.send(from, to, &packet);
                net.wait(0);
                open += u32::from(net.table.len() == 1 && net.flow().handshake);
            }
        }
        assert!(open > 10_000, "{open}");
    }
}
