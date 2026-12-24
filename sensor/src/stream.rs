//! One direction of a TCP connection, put back in order.
//!
//! Only the last `WINDOW` bytes are kept, so a pattern that is split over
//! several packets is found and memory stays bounded. The first copy of a byte
//! wins; later copies are dropped.

use std::collections::BTreeMap;

/// Bytes that stay available for matching.
pub const WINDOW: usize = 8 * 1024;
/// Out-of-order bytes to hold before the missing part is given up.
const MAX_WAITING: usize = 64 * 1024;
const MAX_WAITING_PIECES: usize = 64;
/// A segment further ahead than this does not belong to the connection.
const MAX_AHEAD: u32 = 4 * 1024 * 1024;
/// After this many such segments in a row, many packets must have been missed.
const MAX_MISFITS: u8 = 8;

/// What to do about bytes that are missing.
#[derive(Clone, Copy)]
pub enum Missing {
    Wait,
    /// Go on without those that the other side says it has.
    Confirmed(u32),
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

#[derive(Default)]
pub struct Stream {
    /// Next sequence number in order. `None` until the first packet.
    next: Option<u32>,
    /// Stream offset of the first byte in `window`.
    base: u64,
    window: Vec<u8>,
    /// Bytes at the end of `window` that `advance` has not reported.
    fresh: usize,
    waiting: BTreeMap<u64, Vec<u8>>,
    waiting_bytes: usize,
    /// Places where bytes are missing.
    pub gaps: u32,
    /// Segments in a row that are too far away.
    misfits: u8,
    /// Matcher state after the last byte in `window`.
    pub matcher: u32,
    pub candidates: Vec<Candidate>,
}

impl Stream {
    /// `syn` is the sequence number of the SYN, which comes just before the
    /// data. Without it the first segment is taken as the start.
    pub fn new(syn: Option<u32>) -> Self {
        Stream { next: syn.map(|seq| seq.wrapping_add(1)), ..Stream::default() }
    }

    /// The other side confirms bytes that were not seen here, so they will not
    /// come again.
    fn lost(&self, ack: u32) -> bool {
        let (Some(next), Some((&offset, _))) = (self.next, self.waiting.first_key_value()) else {
            return false;
        };
        let missing = offset.saturating_sub(self.end());
        let confirmed = ack.wrapping_sub(next);
        confirmed <= i32::MAX as u32 && u64::from(confirmed) >= missing
    }

    /// Later bytes have arrived, but some before them are missing.
    pub fn has_gap(&self) -> bool {
        !self.waiting.is_empty()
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

    pub fn memory(&self) -> usize {
        // Every piece in the map also takes some room of its own.
        size_of::<Self>()
            + self.window.capacity()
            + self.waiting_bytes
            + self.waiting.len() * 64
            + self.candidates.capacity() * size_of::<Candidate>()
    }

    pub fn insert(&mut self, seq: u32, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let next = *self.next.get_or_insert(seq);
        let ahead = seq.wrapping_sub(next);
        if ahead == 0 && self.waiting.is_empty() {
            self.append(data);
        } else if ahead < MAX_AHEAD {
            self.wait(self.end() + u64::from(ahead), data);
        } else {
            // Starts in the past. Keep what reaches into the future.
            let old = next.wrapping_sub(seq);
            if let Some(new) = data.get(old as usize..).filter(|d| !d.is_empty()) {
                self.wait(self.end(), new);
            } else if old > MAX_AHEAD {
                self.misfits += 1;
                if self.misfits >= MAX_MISFITS {
                    self.waiting.clear();
                    self.waiting_bytes = 0;
                    self.skip_to(self.end() + 1);
                    self.next = Some(seq);
                    self.append(data);
                }
                return;
            }
        }
        self.misfits = 0;
    }

    fn wait(&mut self, offset: u64, data: &[u8]) {
        let known = self.waiting.get(&offset).map_or(0, Vec::len);
        if data.len() > known {
            self.waiting_bytes = self.waiting_bytes - known + data.len();
            // Bytes that are already there stay as they are.
            let piece = self.waiting.entry(offset).or_default();
            piece.extend_from_slice(data.get(known..).unwrap_or_default());
        }
    }

    fn append(&mut self, data: &[u8]) {
        self.window.extend_from_slice(data);
        self.fresh += data.len();
        self.next = self.next.map(|n| n.wrapping_add(data.len() as u32));
    }

    /// Moves waiting bytes into the window. Returns how many bytes at the end
    /// of the window are new, or `None` when there is nothing to look at.
    /// Call it until it returns `None`.
    pub fn advance(&mut self, missing: Missing) -> Option<usize> {
        if self.fresh == 0 {
            self.trim();
            if let Some((&offset, _)) = self.waiting.first_key_value() {
                let go_on = match missing {
                    Missing::Wait => false,
                    Missing::Confirmed(ack) => self.lost(ack),
                    Missing::GoOn => true,
                };
                let full =
                    self.waiting_bytes > MAX_WAITING || self.waiting.len() > MAX_WAITING_PIECES;
                if offset > self.end() && (go_on || full) {
                    self.skip_to(offset);
                }
            }
        }
        while let Some(entry) = self.waiting.first_entry() {
            let end = self.base + self.window.len() as u64;
            if *entry.key() > end {
                break;
            }
            let known = (end - *entry.key()) as usize;
            let piece = entry.remove();
            self.waiting_bytes -= piece.len();
            self.append(piece.get(known..).unwrap_or_default());
        }
        (self.fresh > 0).then(|| std::mem::take(&mut self.fresh))
    }

    /// Nothing from before a gap may take part in a match after it.
    fn skip_to(&mut self, offset: u64) {
        let missing = offset - self.end();
        self.next = self.next.map(|n| n.wrapping_add(missing as u32));
        self.gaps += 1;
        self.misfits = 0;
        self.base = offset;
        self.window.clear();
        self.matcher = 0;
        self.candidates.clear();
    }

    fn trim(&mut self) {
        let extra = self.window.len().saturating_sub(WINDOW);
        if extra > 0 {
            self.window.drain(..extra);
            self.base += extra as u64;
            self.window.shrink_to(2 * WINDOW);
        }
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;

    /// Everything the stream hands out, with '~' where bytes are missing.
    fn read(s: &mut Stream, end: bool, out: &mut Vec<u8>) {
        let mut gaps = s.gaps;
        while let Some(n) = s.advance(if end { Missing::GoOn } else { Missing::Wait }) {
            if s.gaps != gaps {
                out.push(b'~');
                gaps = s.gaps;
            }
            out.extend_from_slice(&s.window()[s.window().len() - n..]);
        }
    }

    fn play(first: u32, pieces: &[(u32, &[u8])]) -> Vec<u8> {
        let mut s = Stream::new(Some(first));
        let mut out = Vec::new();
        for (at, data) in pieces {
            s.insert(first.wrapping_add(1).wrapping_add(*at), data);
            read(&mut s, false, &mut out);
        }
        read(&mut s, true, &mut out);
        assert_eq!(s.waiting_bytes, 0);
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
        let first = u32::MAX - 3;
        assert_eq!(play(first, &[(0, b"abc"), (3, b"def")]), b"abcdef");
        assert_eq!(play(first, &[(3, b"def"), (0, b"abc")]), b"abcdef");
    }

    #[test]
    fn the_first_copy_wins() {
        assert_eq!(play(7, &[(0, b"abc"), (0, b"XYZ"), (3, b"def")]), b"abcdef");
        assert_eq!(play(7, &[(0, b"abc"), (1, b"XYdef")]), b"abcdef");
        assert_eq!(play(7, &[(3, b"def"), (3, b"XYZg"), (0, b"abc")]), b"abcdefg");
        assert_eq!(play(7, &[(3, b"def"), (0, b"abcXY")]), b"abcXYf");
    }

    #[test]
    fn missing_bytes_break_the_stream() {
        assert_eq!(play(7, &[(0, b"abc"), (5, b"fg")]), b"abc~fg");
        assert_eq!(play(7, &[(2, b"c"), (5, b"f")]), b"~c~f");
    }

    #[test]
    fn far_away_segments_are_ignored() {
        assert_eq!(play(7, &[(0, b"abc"), (90_000_000, b"zzz"), (3, b"def")]), b"abcdef");
    }

    #[test]
    fn follows_the_connection_after_a_long_loss() {
        let mut s = Stream::default();
        let mut out = Vec::new();
        s.insert(0, b"abc");
        read(&mut s, false, &mut out);
        for i in 0..10u32 {
            s.insert(50_000_000 + i, b"z");
            read(&mut s, false, &mut out);
        }
        assert_eq!((out.as_slice(), s.gaps), (b"abczzz".as_slice(), 1));
    }

    #[test]
    fn a_confirmed_gap_will_not_be_filled() {
        let mut s = Stream::new(Some(99));
        assert!(!s.lost(500));
        s.insert(100, b"abc");
        s.insert(110, b"xyz");
        s.insert(120, b"last");
        while s.advance(Missing::Wait).is_some() {}
        assert!(s.has_gap());
        // Before the missing bytes, up to "abc", up to one byte before "xyz".
        for ack in [90, 103, 109] {
            assert!(s.advance(Missing::Confirmed(ack)).is_none());
        }
        assert_eq!(s.advance(Missing::Confirmed(110)), Some(3));
        assert_eq!(s.window(), b"xyz");
        // The next gap was not confirmed.
        assert!(s.advance(Missing::Confirmed(113)).is_none());
    }

    #[test]
    fn a_long_gap_is_given_up() {
        let mut s = Stream::new(Some(0));
        let block = [b'x'; 1000];
        let mut out = Vec::new();
        for i in 0..200u32 {
            s.insert(1 + 1000 + i * 1000, &block);
            read(&mut s, false, &mut out);
            assert!(s.memory() < 400_000, "{}", s.memory());
        }
        read(&mut s, true, &mut out);
        assert_eq!(s.gaps, 1);
        assert_eq!(out.len(), 200_001);
    }

    #[test]
    fn the_window_stays_small() {
        let mut s = Stream::default();
        let block = [b'x'; 1460];
        for i in 0..1000u32 {
            s.insert(i * 1460, &block);
            while s.advance(Missing::Wait).is_some() {}
            assert!(s.window().len() <= WINDOW + 1460);
        }
        assert_eq!(s.end(), 1_460_000);
        assert!(s.memory() < 100_000, "{}", s.memory());
    }
}
