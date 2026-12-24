//! One direction of a TCP connection, put back in order.
//!
//! Only the last few KiB are kept, so a pattern that is split over several
//! packets is found and memory stays bounded. The first copy of a byte wins. A
//! later copy that is different is reported, since an honest sender has no
//! reason to send one.

use std::collections::BTreeMap;

/// Bytes that usually stay available for matching.
pub const WINDOW: usize = 8 * 1024;
/// Bytes in front of a TLS record.
const RECORD_HEADER: usize = 5;
/// Pieces to hold while something before them is missing, for each KiB that may
/// wait.
const PIECES: usize = 8;
/// Bytes and pieces to hold if nothing is seen from the other side, so that
/// nobody says what has arrived.
const MAX_WAITING_ALONE: (usize, usize) = (64 * 1024, 64);
/// The same for doubtful bytes.
const MAX_ASIDE: (usize, usize) = (64 * 1024, 64);
/// Bytes that are at least as doubtful as this have a wrong checksum. So it is
/// no wonder if they are different.
pub const DAMAGED: u16 = 1024;
/// Small pieces that follow each other become one, up to this size.
const JOINED: usize = 4 * 1024;
/// Bytes to hand out at once.
const STEP: usize = 64 * 1024;
/// A segment further away than this does not belong to the connection, or else
/// many packets were missed.
pub const MAX_AHEAD: u32 = 4 * 1024 * 1024;
/// After this many such segments, each just behind the one before, it was the
/// packets.
const MAX_MISFITS: u8 = 8;
/// Missing parts to remember, in case they still come.
const MAX_SKIPPED: usize = 8;
/// Urgent bytes to leave out. Programs that use them send one now and then.
const MAX_URGENT: u32 = 8;

/// What to do about bytes that are missing.
#[derive(Clone, Copy)]
pub enum Missing {
    /// Wait until the other side says that it has them. This is the number of
    /// the byte that it expects next.
    Wait(u32),
    /// The other side is not seen, so wait for a few more packets.
    WaitAWhile,
    GoOn,
}

/// A rule that more bytes may still make a match.
#[derive(Clone, Copy)]
pub struct Candidate {
    pub rule: u32,
    /// Stream offset of the first bytes that made it a candidate, and of the
    /// latest.
    pub from: u64,
    pub latest: u64,
    /// Stream length at which to look at it again.
    pub again: u64,
}

/// Bytes as they came in.
pub struct Segment<'a> {
    pub seq: u32,
    pub data: &'a [u8],
    /// How far after `seq` the urgent byte is.
    pub urgent: Option<u16>,
    /// The byte that the other side expects next, if it has said so.
    pub acked: Option<u32>,
    /// The other side takes these bytes only under circumstances that cannot
    /// be seen. Its answer will tell. A higher number is less likely.
    pub doubt: Option<u16>,
}

impl Segment<'_> {
    /// A single byte that the other side has got already. This is how some
    /// systems ask whether it is still there, and it can be any byte.
    fn is_question(&self) -> bool {
        self.data.len() == 1 && self.acked.is_none_or(|acked| distance(acked, self.seq) > 0)
    }
}

/// What is unusual about a segment.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Odd {
    /// Not all of its bytes come out of the stream the way they are. It has to
    /// be looked at by itself as well.
    pub alone: bool,
    /// Some of its bytes came before and were different.
    pub differs: bool,
    /// One more urgent byte than there is a reason for.
    pub urgent: bool,
}

/// Doubtful bytes.
struct Aside {
    doubt: u16,
    place: u64,
    data: Vec<u8>,
}

/// New bytes at the end of the window.
#[derive(Debug, PartialEq, Eq)]
pub struct Fresh {
    pub bytes: usize,
    /// How many are missing before them.
    pub missing: u64,
}

/// There are two ways to count. A stream offset counts the bytes that came out
/// or are missing, so it goes with the window and with rules. A place also
/// counts the urgent bytes that were left out, so it goes with the sequence
/// numbers.
pub struct Stream {
    /// Bytes to keep available for matching.
    pub keep: usize,
    /// Next sequence number in order. `None` until the first packet.
    next: Option<u32>,
    /// The stream was not seen from its first byte on.
    in_the_middle: bool,
    /// Stream offset of the first byte in `window`.
    base: u64,
    window: Vec<u8>,
    /// Bytes at the end of `window` that `advance` has not reported.
    fresh: usize,
    /// Bytes missing before them.
    missing: u64,
    /// Pieces by their place. They do not overlap.
    waiting: BTreeMap<u64, Vec<u8>>,
    waiting_bytes: usize,
    /// The most likely ones come first.
    aside: Vec<Aside>,
    aside_bytes: usize,
    /// Doubtful bytes were different from others in the same place. One of the
    /// two is there only to fool somebody.
    pub differs: bool,
    /// Places where missing parts begin and end.
    skipped: Vec<(i64, i64)>,
    /// Times that bytes were missing.
    pub gaps: u32,
    /// Segments in a row that are too far away, and where the next would be.
    misfits: u8,
    misfit: u32,
    /// Place of the next urgent byte.
    urgent: Option<u64>,
    /// Urgent bytes left out.
    left_out: u32,
    /// Stream offset after the last of them.
    left_out_at: u64,
    /// Stream offset where the latest message starts. A message is what one side
    /// says until the other one answers.
    pub message: u64,
    /// Matcher state after the last byte in `window`.
    pub matcher: u32,
    /// Sorted by rule.
    pub candidates: Vec<Candidate>,
}

/// How far `a` is after `b`, or before it if negative.
pub fn distance(a: u32, b: u32) -> i32 {
    a.wrapping_sub(b) as i32
}

impl Stream {
    /// `first` is the sequence number of the first byte. Without it, the first
    /// segment is taken as the start.
    pub fn new(first: Option<u32>) -> Self {
        Stream {
            keep: WINDOW,
            next: first,
            in_the_middle: first.is_none(),
            base: 0,
            window: Vec::new(),
            fresh: 0,
            missing: 0,
            waiting: BTreeMap::new(),
            waiting_bytes: 0,
            aside: Vec::new(),
            aside_bytes: 0,
            differs: false,
            skipped: Vec::new(),
            gaps: 0,
            misfits: 0,
            misfit: 0,
            urgent: None,
            left_out: 0,
            left_out_at: 0,
            message: 0,
            matcher: 0,
            candidates: Vec::new(),
        }
    }

    /// Sequence number just after the bytes that are in order.
    pub fn next(&self) -> Option<u32> {
        self.next
    }

    /// Later bytes have arrived, but some before them are missing.
    pub fn has_gap(&self) -> bool {
        !self.waiting.is_empty()
    }

    /// The bytes in the window need not be checked, because they are encrypted.
    /// Only what could be the start of the next record has to stay.
    pub fn skim(&mut self) {
        self.keep = RECORD_HEADER;
        self.matcher = 0;
        self.candidates = Vec::new();
    }

    pub fn window(&self) -> &[u8] {
        &self.window
    }

    /// Stream offset of the first byte in the window.
    pub fn base(&self) -> u64 {
        self.base
    }

    /// Stream offset just after the last byte in the window.
    pub fn end(&self) -> u64 {
        self.base + self.window.len() as u64
    }

    /// The place that `next` stands for.
    fn place(&self) -> u64 {
        self.end() + u64::from(self.left_out)
    }

    pub fn memory(&self) -> usize {
        // Every piece in the map also takes some room of its own.
        size_of::<Self>()
            + self.window.capacity()
            + self.waiting_bytes
            + self.waiting.len() * 64
            + self.aside_bytes
            + self.aside.capacity() * size_of::<Aside>()
            + self.skipped.capacity() * size_of::<(i64, i64)>()
            + self.candidates.capacity() * size_of::<Candidate>()
    }

    pub fn insert(&mut self, segment: &Segment<'_>) -> Odd {
        let mut odd = Odd::default();
        if segment.data.is_empty() {
            return odd;
        }
        if let Some(doubt) = segment.doubt {
            odd.alone = true;
            let ahead = self.next.map(|next| distance(segment.seq, next));
            if let Some(ahead) = ahead.filter(|ahead| ahead.unsigned_abs() < MAX_AHEAD) {
                self.set_aside(doubt, ahead, segment);
            }
            return odd;
        }
        let next = *self.next.get_or_insert(segment.seq);
        let mut ahead = distance(segment.seq, next);
        if ahead.unsigned_abs() < MAX_AHEAD {
            self.misfits = 0;
        } else if self.catch_up(next, segment) {
            ahead = distance(segment.seq, self.next.unwrap_or(segment.seq));
        } else {
            odd.alone = true;
            return odd;
        }
        let place = self.place() as i64 + i64::from(ahead);
        let old = ahead.min(0).unsigned_abs() as usize;
        let (old, new) = segment.data.split_at(old.min(segment.data.len()));
        if !old.is_empty() && !segment.is_question() {
            odd = self.look_back(place, old);
        }
        if let Some(after) = segment.urgent {
            self.expect_urgent(place + i64::from(after), &mut odd);
        }
        if ahead <= 0 && self.waiting.is_empty() {
            self.append(new);
        } else {
            let place = self.place() + ahead.max(0).unsigned_abs() as u64;
            odd.differs |= self.wait(place, new);
        }
        odd.alone |= odd.differs;
        odd
    }

    /// Is the connection really where this segment is, far from the others?
    fn catch_up(&mut self, next: u32, segment: &Segment<'_>) -> bool {
        let new = match segment.acked {
            // The other side has got there as well.
            Some(acked) if distance(segment.seq, acked).unsigned_abs() < MAX_AHEAD => acked,
            Some(_) => return false,
            None => {
                let follows = self.misfits > 0 && self.misfit == segment.seq;
                self.misfits = if follows { self.misfits + 1 } else { 1 };
                self.misfit = segment.seq.wrapping_add(segment.data.len() as u32);
                if self.misfits < MAX_MISFITS {
                    return false;
                }
                segment.seq
            }
        };
        self.waiting.clear();
        self.waiting_bytes = 0;
        self.skip_to(self.place() + u64::from(new.wrapping_sub(next)));
        true
    }

    fn set_aside(&mut self, doubt: u16, ahead: i32, segment: &Segment<'_>) {
        let old = ahead.min(0).unsigned_abs() as usize;
        let (old, new) = segment.data.split_at(old.min(segment.data.len()));
        if doubt < DAMAGED && !segment.is_question() {
            let place = self.place() as i64 + i64::from(ahead);
            self.differs |= self.look_back(place, old).differs;
        }
        let place = self.place() + ahead.max(0).unsigned_abs() as u64;
        let full = self.aside_bytes + new.len() > MAX_ASIDE.0 || self.aside.len() >= MAX_ASIDE.1;
        if !new.is_empty() && !full {
            let at = self.aside.partition_point(|other| other.doubt <= doubt);
            self.aside.insert(at, Aside { doubt, place, data: new.to_vec() });
            self.aside_bytes += new.len();
        }
    }

    /// Takes the doubtful bytes that the other side has, unless there are
    /// others in their place.
    fn believe(&mut self, missing: Missing) {
        let here = self.place();
        let confirmed = match (missing, self.next) {
            (Missing::Wait(acked), Some(next)) => {
                here + u64::from(distance(acked, next).max(0).unsigned_abs())
            }
            _ => u64::MAX,
        };
        if self.aside.iter().all(|aside| aside.place >= confirmed) {
            return;
        }
        self.aside_bytes = 0;
        for mut aside in std::mem::take(&mut self.aside) {
            if aside.place < here {
                // There were others.
                let old = aside.data.len().min((here - aside.place) as usize);
                let new = aside.data.split_off(old);
                let differs = self.look_back(aside.place as i64, &aside.data).differs;
                self.differs |= differs && aside.doubt < DAMAGED;
                (aside.place, aside.data) = (here, new);
            }
            let known = confirmed.saturating_sub(aside.place);
            let known = usize::try_from(known).unwrap_or(usize::MAX).min(aside.data.len());
            let differs = self.wait(aside.place, aside.data.get(..known).unwrap_or_default());
            self.differs |= differs && aside.doubt < DAMAGED;
            if known < aside.data.len() {
                aside.data.drain(..known);
                aside.place += known as u64;
                self.aside_bytes += aside.data.len();
                self.aside.push(aside);
            }
        }
    }

    /// Bytes from before `next`. They are a copy, or come late.
    fn look_back(&self, place: i64, data: &[u8]) -> Odd {
        let end = place + data.len() as i64;
        let late = (self.in_the_middle && place < 0)
            || self.skipped.iter().any(|(from, to)| place < *to && *from < end);
        // The part that the window still has.
        let first = self.base.max(self.left_out_at);
        let from = place.max((first + u64::from(self.left_out)) as i64);
        let copy = data.get((from - place) as usize..).filter(|copy| !copy.is_empty());
        let differs = copy.is_some_and(|copy| {
            let at = (from as u64 - u64::from(self.left_out) - self.base) as usize;
            self.window.get(at..at + copy.len()) != Some(copy)
        });
        Odd { alone: late, differs, urgent: false }
    }

    /// Programs get to see an urgent byte apart from the others, if at all.
    /// Only the latest one counts.
    fn expect_urgent(&mut self, place: i64, odd: &mut Odd) {
        // Some programs do ask for it among the others.
        odd.alone = true;
        let Ok(place) = u64::try_from(place) else { return };
        if place < self.place() || self.urgent.is_some_and(|known| place <= known) {
            return;
        }
        odd.urgent = self.left_out >= MAX_URGENT;
        if !odd.urgent {
            self.urgent = Some(place);
        }
    }

    /// Keeps bytes for later. Returns whether they are different where there
    /// are some already.
    fn wait(&mut self, mut place: u64, mut data: &[u8]) -> bool {
        let mut differs = false;
        while !data.is_empty() {
            let after = self.waiting.range(place + 1..).next().map(|(at, _)| (at - place) as usize);
            let mut n = data.len().min(after.unwrap_or(usize::MAX));
            let mut joined = None;
            if let Some((start, piece)) = self.waiting.range_mut(..=place).next_back() {
                let into = (place - start) as usize;
                if into < piece.len() {
                    n = data.len().min(piece.len() - into);
                    differs |= piece.get(into..into + n) != data.get(..n);
                    place += n as u64;
                    data = data.get(n..).unwrap_or_default();
                    continue;
                }
                if into == piece.len() && into < JOINED {
                    n = n.min(JOINED - into);
                    piece.extend_from_slice(data.get(..n).unwrap_or_default());
                    joined = Some(*start);
                }
            }
            if joined.is_none() {
                self.waiting.insert(place, data.get(..n).unwrap_or_default().to_vec());
            }
            self.waiting_bytes += n;
            self.join(joined.unwrap_or(place));
            place += n as u64;
            data = data.get(n..).unwrap_or_default();
        }
        differs
    }

    /// Makes one piece out of two small ones if nothing is between them.
    fn join(&mut self, place: u64) {
        let size = |at: &u64| self.waiting.get(at).map(Vec::len);
        let Some(first) = size(&place) else { return };
        let next = place + first as u64;
        if size(&next).is_none_or(|second| first + second > JOINED) {
            return;
        }
        if let Some(second) = self.waiting.remove(&next) {
            if let Some(piece) = self.waiting.get_mut(&place) {
                piece.extend_from_slice(&second);
            }
        }
    }

    fn append(&mut self, data: &[u8]) {
        let mut data = data;
        self.next = self.next.map(|n| n.wrapping_add(data.len() as u32));
        let urgent = self.urgent.and_then(|at| at.checked_sub(self.place()));
        if let Some(at) = urgent.map(|at| at as usize).filter(|at| *at < data.len()) {
            let before = data.get(..at).unwrap_or_default();
            self.window.extend_from_slice(before);
            self.fresh += before.len();
            self.urgent = None;
            self.left_out += 1;
            self.left_out_at = self.end();
            data = data.get(at + 1..).unwrap_or_default();
        }
        self.window.extend_from_slice(data);
        self.fresh += data.len();
    }

    /// Moves waiting bytes into the window. Returns how many bytes at the end
    /// of the window are new, or `None` when there is nothing to look at. Call
    /// it until it returns `None`, because only then it forgets old bytes. Up
    /// to `room` bytes may wait.
    pub fn advance(&mut self, missing: Missing, room: usize) -> Option<Fresh> {
        if self.fresh == 0 {
            self.trim();
        }
        if !self.aside.is_empty() {
            self.believe(missing);
        }
        while self.fresh < STEP {
            let Some((&place, _)) = self.waiting.first_key_value() else { break };
            if place > self.place() {
                if self.fresh > 0 || !self.gives_up(place, missing, room) {
                    break;
                }
                self.skip_to(place);
            }
            if let Some((_, piece)) = self.waiting.pop_first() {
                self.waiting_bytes -= piece.len();
                let known = (self.place() - place) as usize;
                self.append(piece.get(known..).unwrap_or_default());
            }
        }
        (self.fresh > 0).then(|| Fresh {
            bytes: std::mem::take(&mut self.fresh),
            missing: std::mem::take(&mut self.missing),
        })
    }

    /// Is it time to go on without the bytes up to `place`?
    fn gives_up(&self, place: u64, missing: Missing, room: usize) -> bool {
        let (bytes, pieces) = match missing {
            Missing::WaitAWhile => MAX_WAITING_ALONE,
            _ => (room, room / 1024 * PIECES),
        };
        let confirmed = match (missing, self.next) {
            (Missing::Wait(acked), Some(next)) => {
                i64::from(distance(acked, next)) >= (place - self.place()) as i64
            }
            (Missing::GoOn, _) => true,
            _ => false,
        };
        confirmed || self.waiting_bytes > bytes || self.waiting.len() > pieces
    }

    /// Nothing from before a gap may take part in a match after it.
    fn skip_to(&mut self, place: u64) {
        let from = self.place();
        let missing = place - from;
        self.next = self.next.map(|n| n.wrapping_add(missing as u32));
        self.gaps += 1;
        self.misfits = 0;
        self.missing += missing;
        self.base = self.end() + missing;
        self.window.clear();
        self.fresh = 0;
        self.matcher = 0;
        self.candidates.clear();
        self.urgent = self.urgent.filter(|at| *at >= place);
        if self.skipped.len() >= MAX_SKIPPED {
            self.skipped.remove(0);
        }
        self.skipped.push((from as i64, place as i64));
    }

    /// Forgets old bytes. It does so only now and then, because the others have
    /// to be moved.
    fn trim(&mut self) {
        if self.window.len() > 2 * self.keep {
            let extra = self.window.len() - self.keep;
            self.window.drain(..extra);
            self.base += extra as u64;
            self.window.shrink_to(4 * self.keep.max(JOINED / 4));
        }
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;

    const ROOM: usize = 1 << 20;

    fn insert(s: &mut Stream, seq: u32, data: &[u8]) -> Odd {
        s.insert(&segment(seq, data))
    }

    fn segment(seq: u32, data: &[u8]) -> Segment<'_> {
        Segment { seq, data, urgent: None, acked: None, doubt: None }
    }

    /// Everything the stream hands out, with '~' where bytes are missing.
    fn read(s: &mut Stream, missing: Missing, out: &mut Vec<u8>) {
        while let Some(fresh) = s.advance(missing, ROOM) {
            if fresh.missing > 0 {
                out.push(b'~');
            }
            out.extend_from_slice(&s.window()[s.window().len() - fresh.bytes..]);
        }
    }

    fn play(syn: u32, pieces: &[(u32, &[u8])]) -> Vec<u8> {
        let first = syn.wrapping_add(1);
        let mut s = Stream::new(Some(first));
        let mut out = Vec::new();
        for (at, data) in pieces {
            insert(&mut s, first.wrapping_add(*at), data);
            read(&mut s, Missing::WaitAWhile, &mut out);
        }
        read(&mut s, Missing::GoOn, &mut out);
        assert_eq!((s.waiting_bytes, s.waiting.len()), (0, 0));
        out
    }

    #[test]
    fn puts_segments_in_order() {
        assert_eq!(play(7, &[(0, b"abc"), (3, b"def")]), b"abcdef");
        assert_eq!(play(7, &[(3, b"def"), (0, b"abc")]), b"abcdef");
        assert_eq!(play(7, &[(6, b"ghi"), (3, b"def"), (0, b"abc")]), b"abcdefghi");
    }

    #[test]
    fn sequence_numbers_may_wrap() {
        let syn = u32::MAX - 3;
        assert_eq!(play(syn, &[(0, b"abc"), (3, b"def")]), b"abcdef");
        assert_eq!(play(syn, &[(3, b"def"), (0, b"abc")]), b"abcdef");
    }

    #[test]
    fn the_first_copy_wins() {
        assert_eq!(play(7, &[(0, b"abc"), (0, b"XYZ"), (3, b"def")]), b"abcdef");
        assert_eq!(play(7, &[(0, b"abc"), (1, b"XYdef")]), b"abcdef");
        assert_eq!(play(7, &[(3, b"def"), (3, b"XYZg"), (0, b"abc")]), b"abcdefg");
        assert_eq!(play(7, &[(3, b"def"), (0, b"abcXY")]), b"abcdef");
        assert_eq!(play(7, &[(2, b"c"), (4, b"e"), (0, b"abXdYf")]), b"abcdef");
    }

    #[test]
    fn a_different_copy_is_noticed() {
        let odd = |alone, differs| Odd { alone, differs, urgent: false };
        for waiting in [false, true] {
            let mut s = Stream::new(Some(100));
            let first = if waiting { 110 } else { 100 };
            assert_eq!(insert(&mut s, first, b"abcdef"), odd(false, false));
            assert_eq!(insert(&mut s, first, b"abcdef"), odd(false, false));
            assert_eq!(insert(&mut s, first + 2, b"cdefgh"), odd(false, false));
            assert_eq!(insert(&mut s, first + 4, b"eX"), odd(true, true));
            assert_eq!(insert(&mut s, first + 7, b"Xijk"), odd(true, true));
        }
        // Asking whether the other side is still there.
        let mut s = Stream::new(Some(100));
        insert(&mut s, 100, b"abc");
        assert_eq!(insert(&mut s, 102, b"\0"), odd(false, false));
        for (acked, answer) in [(103, odd(false, false)), (102, odd(true, true))] {
            let byte = Segment { acked: Some(acked), ..segment(102, b"\0") };
            assert_eq!(s.insert(&byte), answer);
        }
        // What the window has lost cannot be compared.
        let long = [b'x'; 3 * WINDOW];
        insert(&mut s, 103, &long);
        while s.advance(Missing::WaitAWhile, ROOM).is_some() {}
        assert_eq!(s.window().len(), WINDOW);
        assert_eq!(insert(&mut s, 100, b"XYZ"), odd(false, false));
        assert_eq!(insert(&mut s, 103 + 2 * WINDOW as u32, b"xY"), odd(true, true));
        // From where it still has something on, it can.
        let mut copy = [b'x'; 2 * WINDOW + 5];
        assert_eq!(insert(&mut s, 103, &copy), odd(false, false));
        copy[2 * WINDOW + 4] = b'Y';
        assert_eq!(insert(&mut s, 103, &copy), odd(true, true));
    }

    #[test]
    fn missing_bytes_break_the_stream() {
        assert_eq!(play(7, &[(0, b"abc"), (5, b"fg")]), b"abc~fg");
        assert_eq!(play(7, &[(2, b"c"), (5, b"f")]), b"~c~f");
    }

    #[test]
    fn what_comes_too_late_is_reported() {
        let mut s = Stream::new(Some(100));
        insert(&mut s, 110, b"xyz");
        assert_eq!(s.advance(Missing::GoOn, ROOM), Some(Fresh { bytes: 3, missing: 10 }));
        assert_eq!(s.advance(Missing::GoOn, ROOM), None);
        assert!(insert(&mut s, 105, b"late").alone);
        assert!(!insert(&mut s, 110, b"xyz").alone);
        assert!(!insert(&mut s, 95, b"early").alone, "before the first byte");
        // The start was not seen, so there may be bytes before it.
        let mut s = Stream::new(None);
        insert(&mut s, 110, b"xyz");
        assert!(insert(&mut s, 105, b"early").alone);
        // Only the latest gaps are remembered.
        for i in 0..100 {
            insert(&mut s, 1000 + i * 10, b"x");
            while s.advance(Missing::GoOn, ROOM).is_some() {}
        }
        assert_eq!(s.skipped.len(), MAX_SKIPPED);
        assert!(insert(&mut s, 1985, b"late").alone);
    }

    #[test]
    fn far_away_segments_are_ignored() {
        assert_eq!(play(7, &[(0, b"abc"), (90_000_000, b"zzz"), (3, b"def")]), b"abcdef");
        // However many there are, unless they follow each other.
        let far = |i: u32| (90_000_000 + i * 7, &b"z"[..]);
        let pieces: Vec<_> = [(0, &b"abc"[..])].into_iter().chain((0..50).map(far)).collect();
        assert_eq!(play(7, &pieces), b"abc");
        // The other side knows better.
        let mut s = Stream::new(Some(100));
        for i in 0..50 {
            let segment = Segment { acked: Some(100), ..segment(90_000_000 + i, b"z") };
            assert!(s.insert(&segment).alone);
        }
        insert(&mut s, 100, b"abc");
        assert_eq!(s.window(), b"abc");
    }

    #[test]
    fn follows_the_connection_after_a_long_loss() {
        let mut s = Stream::new(None);
        let mut out = Vec::new();
        insert(&mut s, 0, b"abc");
        read(&mut s, Missing::WaitAWhile, &mut out);
        for i in 0..10u32 {
            insert(&mut s, 50_000_000 + i, b"z");
            read(&mut s, Missing::WaitAWhile, &mut out);
        }
        assert_eq!((out.as_slice(), s.gaps), (b"abc~zzz".as_slice(), 1));
        // At once if the other side says so, also over the end of the numbers.
        for seq in [900_000_000, 4_000_000_000] {
            let acked = Some(seq - 2);
            s.insert(&Segment { acked, ..segment(seq + 1, b"d") });
            s.insert(&Segment { acked, ..segment(seq - 2, b"abc") });
            out.clear();
            read(&mut s, Missing::Wait(seq - 2), &mut out);
            assert_eq!(out, b"~abcd");
        }
    }

    #[test]
    fn data_before_a_long_loss_is_not_reported_as_new() {
        // Nobody has read "hello" when the position moves on.
        let mut s = Stream::new(Some(0));
        insert(&mut s, 0, b"hello");
        for i in 0..8 {
            insert(&mut s, 50_000_000 + i, b"z");
        }
        assert_eq!(s.advance(Missing::WaitAWhile, ROOM).unwrap().bytes, 1);
        assert_eq!(s.window(), b"z");
    }

    #[test]
    fn a_confirmed_gap_will_not_be_filled() {
        let mut s = Stream::new(Some(100));
        insert(&mut s, 100, b"abc");
        insert(&mut s, 110, b"xyz");
        insert(&mut s, 120, b"last");
        while s.advance(Missing::Wait(100), ROOM).is_some() {}
        assert!(s.has_gap());
        // Before the missing bytes, up to "abc", up to one byte before "xyz".
        for acked in [90, 103, 109] {
            assert!(s.advance(Missing::Wait(acked), ROOM).is_none());
        }
        assert_eq!(s.advance(Missing::Wait(110), ROOM), Some(Fresh { bytes: 3, missing: 7 }));
        assert_eq!(s.window(), b"xyz");
        // The next gap was not confirmed.
        assert!(s.advance(Missing::Wait(113), ROOM).is_none());
    }

    #[test]
    fn a_long_gap_is_given_up() {
        for (missing, most) in [(Missing::WaitAWhile, 70_000), (Missing::Wait(1), 1_100_000)] {
            let mut s = Stream::new(Some(1));
            let block = [b'x'; 1000];
            let mut out = Vec::new();
            for i in 0..2000u32 {
                insert(&mut s, 1001 + i * 1000, &block);
                read(&mut s, missing, &mut out);
                assert!(s.memory() < most * 3 / 2, "{}", s.memory());
            }
            read(&mut s, Missing::GoOn, &mut out);
            assert_eq!(s.gaps, 1);
            assert_eq!(out.len(), 2_000_001);
        }
    }

    #[test]
    fn many_small_pieces_become_few() {
        let text: Vec<u8> = (0..20_000u32).map(|i| (i * 7 % 251) as u8).collect();
        let every_other = (0..10_000).map(|i| i * 2).chain((0..10_000).map(|i| i * 2 + 1));
        let orders: [Vec<u32>; 3] =
            [(1..20_000).collect(), (1..20_000).rev().collect(), every_other.skip(1).collect()];
        for order in orders {
            let mut s = Stream::new(Some(5));
            let mut most = 0;
            for at in order {
                let odd = insert(&mut s, 5 + at, &text[at as usize..][..1]);
                assert_eq!(odd, Odd::default());
                most = most.max(s.waiting.len());
            }
            assert!(s.waiting.len() < 12, "{}", s.waiting.len());
            assert!(most <= 10_000);
            assert_eq!(s.waiting_bytes, 19_999);
            insert(&mut s, 5, &text[..1]);
            let mut out = Vec::new();
            read(&mut s, Missing::Wait(5), &mut out);
            assert!(out == text);
        }
    }

    #[test]
    fn the_window_stays_small() {
        let mut s = Stream::new(None);
        let block = [b'x'; 1460];
        for i in 0..1000u32 {
            insert(&mut s, i * 1460, &block);
            while s.advance(Missing::WaitAWhile, ROOM).is_some() {}
            assert!(s.window().len() <= 2 * WINDOW + 1460);
        }
        assert_eq!(s.end(), 1_460_000);
        assert!(s.memory() < 100_000, "{}", s.memory());
    }

    #[test]
    fn an_urgent_byte_is_left_out() {
        let with = |s: &mut Stream, seq, data, urgent| {
            s.insert(&Segment { urgent: Some(urgent), ..segment(seq, data) })
        };
        let mut s = Stream::new(Some(100));
        assert_eq!(with(&mut s, 100, b"ab!cd", 2), Odd { alone: true, ..Odd::default() });
        assert_eq!((s.window(), s.next()), (&b"abcd"[..], Some(105)));
        // The next packet goes on where it should, and copies are recognised.
        assert_eq!(insert(&mut s, 105, b"ef"), Odd::default());
        assert!(!insert(&mut s, 103, b"cdef").differs);
        assert!(insert(&mut s, 103, b"cdXf").differs);
        // The byte itself comes later, and not in order.
        with(&mut s, 107, b"g", 2);
        insert(&mut s, 109, b"!i");
        insert(&mut s, 108, b"h");
        while s.advance(Missing::Wait(100), ROOM).is_some() {}
        assert_eq!((s.window(), s.next()), (&b"abcdefghi"[..], Some(111)));
        // Only so many are left out.
        let mut odd = Odd::default();
        for i in 0..10 {
            odd = with(&mut s, 111 + i, b"!", 0);
        }
        assert!(odd.urgent);
        assert_eq!(s.window(), b"abcdefghi!!!!");
    }

    #[test]
    fn doubtful_bytes_need_the_other_sides_word() {
        let doubtful =
            |s: &mut Stream, seq, data| s.insert(&Segment { doubt: Some(5), ..segment(seq, data) });
        // Better ones take their place.
        let mut s = Stream::new(Some(100));
        assert!(doubtful(&mut s, 103, b"XYZ").alone);
        insert(&mut s, 100, b"abc");
        assert!(!s.has_gap());
        insert(&mut s, 103, b"def");
        let mut out = Vec::new();
        read(&mut s, Missing::Wait(106), &mut out);
        assert_eq!((out.as_slice(), s.has_gap()), (&b"abcdef"[..], false));
        // There are no better ones. The other side took only a part at first.
        doubtful(&mut s, 106, b"ghijk");
        read(&mut s, Missing::Wait(106), &mut out);
        assert_eq!(out, b"abcdef");
        read(&mut s, Missing::Wait(108), &mut out);
        assert_eq!(out, b"abcdefgh");
        insert(&mut s, 108, b"IJ");
        read(&mut s, Missing::Wait(111), &mut out);
        assert_eq!((out.as_slice(), s.has_gap()), (&b"abcdefghIJk"[..], false));
        // Nobody will say anything.
        for missing in [Missing::WaitAWhile, Missing::GoOn] {
            let mut s = Stream::new(Some(100));
            doubtful(&mut s, 100, b"abc");
            out.clear();
            read(&mut s, missing, &mut out);
            assert_eq!(out, b"abc");
        }
        // However many there are.
        let mut s = Stream::new(Some(100));
        for i in 0..100_000 {
            doubtful(&mut s, 100 + i % 5000, &[b'x'; 1400]);
        }
        assert!(s.memory() < 70_000, "{}", s.memory());
    }

    #[test]
    fn two_versions_of_doubtful_bytes() {
        // How doubtful the two are, and which one counts.
        for (first, second, wanted) in [
            (Some(5), Some(5), b"abcdef"),
            (Some(5), Some(6), b"abcdef"),
            (Some(5), Some(4), b"abcXef"),
            (Some(5), None, b"abcXef"),
            (Some(DAMAGED), None, b"abcXef"),
            (None, Some(5), b"abcdef"),
            (None, Some(DAMAGED), b"abcdef"),
        ] {
            let damaged = [first, second].contains(&Some(DAMAGED));
            for (from, to) in [(2, 6), (3, 4), (0, 6), (4, 6)] {
                for when in 0..3 {
                    let mut s = Stream::new(Some(100));
                    let mut out = Vec::new();
                    let piece = |seq, data, doubt| Segment {
                        doubt,
                        acked: Some(100),
                        ..segment(seq, data)
                    };
                    let one = piece(100, b"abcdef", first);
                    let two = piece(100 + from as u32, &b"abcXef"[from..to], second);
                    let mut noticed = s.insert(&one).differs;
                    if when == 1 {
                        read(&mut s, Missing::Wait(100), &mut out);
                    }
                    noticed |= s.insert(&two).differs;
                    read(&mut s, Missing::Wait(103), &mut out);
                    if when == 2 {
                        read(&mut s, Missing::Wait(104), &mut out);
                    }
                    read(&mut s, Missing::Wait(106), &mut out);
                    noticed |= s.differs;
                    let place = format!("{first:?} {second:?} {from} {when}");
                    let other = from < 4;
                    assert_eq!(noticed, other && !damaged, "{place}");
                    // One of the pieces has only a part of the bytes.
                    let text: &[u8] = if other { wanted } else { b"abcdef" };
                    assert_eq!(out, text, "{place}");
                    assert_eq!((s.aside.len(), s.aside_bytes), (0, 0));
                }
            }
        }
    }

    /// Random pieces of a text come out as the text.
    #[test]
    fn any_order_and_overlap() {
        let mut seed = 9u64;
        let mut below = move |n: u64| {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            (seed >> 33) % n
        };
        for _ in 0..3000 {
            let text: Vec<u8> = (0..1 + below(60)).map(|i| b'a' + (i % 26) as u8).collect();
            let first = u32::MAX - below(50) as u32;
            let mut s = Stream::new(Some(first));
            let mut out = Vec::new();
            let mut pieces: Vec<(usize, usize)> = Vec::new();
            let mut at = 0;
            while at < text.len() {
                let n = (1 + below(9) as usize).min(text.len() - at);
                pieces.push((at.saturating_sub(below(5) as usize), at + n));
                at += n;
            }
            for i in (1..pieces.len()).rev() {
                pieces.swap(i, below(i as u64 + 1) as usize);
            }
            for (from, to) in pieces {
                let odd = insert(&mut s, first.wrapping_add(from as u32), &text[from..to]);
                assert_eq!(odd, Odd::default());
                read(&mut s, Missing::Wait(first), &mut out);
            }
            assert_eq!(out, text);
            assert!(!s.has_gap());
        }
    }
}
