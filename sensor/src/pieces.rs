//! Bytes that cannot go into a stream yet.

use std::collections::BTreeMap;

/// Bytes that are at least as doubtful as this have a wrong checksum. So it is
/// no wonder if they are different.
pub const DAMAGED: u16 = 1024;
/// Small pieces that follow each other become one, up to this size.
pub const JOINED: usize = 4 * 1024;
/// Pieces to hold for each KiB that there is room for.
const PIECES: usize = 8;
/// The map keeps its pieces in nodes. Most of them have at least five, and this
/// is what such a node and the allocator take for them.
const NODE: usize = 560;

#[derive(Clone)]
pub struct Piece {
    /// See `Segment::doubt`. It is 0 for bytes that are not doubtful.
    pub doubt: u16,
    pub data: Vec<u8>,
}

/// Pieces by their place. They do not overlap: if there are several versions of
/// a byte, the least doubtful one stays, and if they are alike, the first.
#[derive(Clone, Default)]
pub struct Pieces {
    map: BTreeMap<u64, Piece>,
    bytes: usize,
    /// The memory for them, which can be more.
    held: usize,
}

/// The bytes between two places, if the first of them is at `start`.
fn part(data: &[u8], start: u64, from: u64, to: u64) -> &[u8] {
    data.get((from - start) as usize..(to - start) as usize).unwrap_or_default()
}

impl Pieces {
    /// Returns whether there was another version of some of the bytes, and that
    /// is strange.
    pub fn add(&mut self, place: u64, data: &[u8], doubt: u16) -> bool {
        let end = place + data.len() as u64;
        // One that starts before may reach up to here.
        let start = self.map.range(..place).next_back().map_or(place, |(at, _)| *at);
        let mut differs = false;
        let (mut worse, mut free) = (Vec::new(), Vec::new());
        let mut next = place;
        for (&at, piece) in self.map.range(start..end) {
            let (from, to) = (at.max(place), end.min(at + piece.data.len() as u64));
            if from >= to {
                continue;
            }
            let same = part(data, place, from, to) == part(&piece.data, at, from, to);
            differs |= !same && doubt.max(piece.doubt) < DAMAGED;
            if piece.doubt > doubt {
                worse.push(at);
            } else {
                free.push((next, from));
                next = to;
            }
        }
        free.push((next, end));
        for at in worse {
            self.cut(at, place, end);
        }
        for (from, to) in free {
            self.put(from, part(data, place, from, to), doubt);
        }
        differs
    }

    fn insert(&mut self, place: u64, piece: Piece) {
        self.bytes += piece.data.len();
        self.held += piece.data.capacity();
        self.map.insert(place, piece);
    }

    fn remove(&mut self, place: u64) -> Option<Piece> {
        let piece = self.map.remove(&place)?;
        self.bytes -= piece.data.len();
        self.held -= piece.data.capacity();
        if self.map.is_empty() {
            // It would keep the memory of its last node.
            self.map = BTreeMap::new();
        }
        Some(piece)
    }

    /// Removes what the piece at `at` has between two places.
    fn cut(&mut self, at: u64, from: u64, to: u64) {
        let Some(Piece { doubt, data }) = self.remove(at) else { return };
        let end = at + data.len() as u64;
        for (from, to) in [(at, from), (to, end)] {
            if from < to {
                self.insert(from, Piece { doubt, data: part(&data, at, from, to).to_vec() });
            }
        }
    }

    /// Adds bytes where there are none.
    fn put(&mut self, mut place: u64, mut data: &[u8], doubt: u16) {
        while !data.is_empty() {
            let before = self.map.range_mut(..place).next_back().filter(|(at, piece)| {
                let size = piece.data.len();
                piece.doubt == doubt && size < JOINED && **at + size as u64 == place
            });
            let mut n = data.len();
            let mut start = place;
            if let Some((at, piece)) = before {
                n = n.min(JOINED - piece.data.len());
                start = *at;
                self.held -= piece.data.capacity();
                piece.data.extend_from_slice(data.get(..n).unwrap_or_default());
                self.held += piece.data.capacity();
                self.bytes += n;
            } else {
                self.insert(place, Piece { doubt, data: data.to_vec() });
            }
            self.join(start);
            place += n as u64;
            data = data.get(n..).unwrap_or_default();
        }
    }

    /// Makes one piece out of two small ones if nothing is between them.
    fn join(&mut self, place: u64) {
        let Some(first) = self.map.get(&place) else { return };
        let (size, doubt) = (first.data.len(), first.doubt);
        let next = place + size as u64;
        let fits = |second: &Piece| second.doubt == doubt && size + second.data.len() <= JOINED;
        if !self.map.get(&next).is_some_and(fits) {
            return;
        }
        if let (Some(mut first), Some(second)) = (self.remove(place), self.remove(next)) {
            first.data.extend_from_slice(&second.data);
            self.insert(place, first);
        }
    }

    /// All of them have wrong checksums, and that means nothing.
    pub fn accept_sums(&mut self) {
        for piece in self.map.values_mut() {
            piece.doubt %= DAMAGED;
        }
    }

    /// The place of the first piece.
    pub fn first(&self) -> Option<u64> {
        self.map.first_key_value().map(|(at, _)| *at)
    }

    /// The place after the last byte.
    pub fn end(&self) -> Option<u64> {
        self.map.last_key_value().map(|(at, piece)| at + piece.data.len() as u64)
    }

    /// Takes the first piece out if it starts before `place`.
    pub fn take_before(&mut self, place: u64) -> Option<(u64, Piece)> {
        let at = self.first().filter(|first| *first < place)?;
        Some((at, self.remove(at)?))
    }

    /// Is there more than there should be?
    pub fn exceeds(&self, room: usize) -> bool {
        self.bytes > room || self.map.len() > room / 1024 * PIECES
    }

    /// Drops the last pieces if there are too many. The first ones are needed
    /// first.
    pub fn shorten(&mut self, room: usize) {
        while self.exceeds(room) {
            let Some(last) = self.map.last_key_value().map(|(at, _)| *at) else { return };
            self.remove(last);
        }
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    pub fn clear(&mut self) {
        *self = Pieces::default();
    }

    pub fn memory(&self) -> usize {
        self.held + self.map.len().div_ceil(5) * NODE
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    /// The simple way: every byte by itself.
    type Model = [Option<(u16, u8)>; 64];

    fn check(pieces: &Pieces, model: &Model) {
        let mut all: Model = [None; 64];
        let (mut bytes, mut held, mut end) = (0, 0, 0);
        for (&at, piece) in &pieces.map {
            assert!(!piece.data.is_empty() && at >= end, "they overlap");
            end = at + piece.data.len() as u64;
            bytes += piece.data.len();
            held += piece.data.capacity();
            for (i, byte) in piece.data.iter().enumerate() {
                all[at as usize + i] = Some((piece.doubt, *byte));
            }
        }
        assert_eq!(all, *model);
        assert_eq!((pieces.bytes, pieces.held), (bytes, held));
        assert_eq!(pieces.end().unwrap_or(0), end);
        assert_eq!(pieces.first().is_none(), pieces.is_empty());
    }

    #[test]
    fn the_least_doubtful_version_stays() {
        let mut seed = 5u64;
        let mut random = move |n: usize| {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963);
            (seed >> 33) as usize % n
        };
        let (mut replaced, mut different) = (0, 0);
        for _ in 0..3000 {
            let mut pieces = Pieces::default();
            let mut model: Model = [None; 64];
            for _ in 0..20 {
                let place = random(50);
                let doubt = [0, 1, 2, DAMAGED][random(4)];
                let data: Vec<u8> = (0..random(14)).map(|_| b"abb"[random(3)]).collect();
                let mut differs = false;
                for (old, new) in model[place..].iter_mut().zip(&data) {
                    if let Some((known, byte)) = *old {
                        differs |= byte != *new && known.max(doubt) < DAMAGED;
                        replaced += u32::from(known > doubt);
                    }
                    if old.is_none_or(|(known, _)| known > doubt) {
                        *old = Some((doubt, *new));
                    }
                }
                assert_eq!(pieces.add(place as u64, &data, doubt), differs);
                different += u32::from(differs);
                check(&pieces, &model);
            }
            let limit = random(64);
            while let Some((at, piece)) = pieces.take_before(limit as u64) {
                assert!((at as usize) < limit);
                model[at as usize..][..piece.data.len()].fill(None);
                check(&pieces, &model);
            }
            assert!(model[..limit].iter().all(Option::is_none));
        }
        assert!(replaced > 10_000 && different > 10_000, "{replaced} {different}");
    }

    #[test]
    fn small_pieces_become_one() {
        let text: Vec<u8> = (0..20_000u32).map(|i| (i * 7 % 251) as u8).collect();
        let every_other = (0..10_000).map(|i| i * 2).chain((0..10_000).map(|i| i * 2 + 1));
        let orders: [Vec<usize>; 3] =
            [(0..20_000).collect(), (0..20_000).rev().collect(), every_other.collect()];
        for order in orders {
            let mut pieces = Pieces::default();
            for at in order {
                assert!(!pieces.add(at as u64, &text[at..=at], 3));
            }
            assert!(pieces.map.len() < 12, "{}", pieces.map.len());
            assert_eq!(pieces.map.values().flat_map(|piece| &piece.data).count(), text.len());
            // Those that are not alike stay apart.
            pieces.add(6000, b"x", 2);
            pieces.add(5999, &text[5999..=6001], 1);
            pieces.add(5000, &text, 4);
            let near: Vec<_> =
                pieces.map.range(5999..6010).map(|(at, piece)| (at, piece.doubt)).collect();
            assert_eq!(near[..2], [(&5999, 1), (&6002, 3)]);
        }
    }

    #[test]
    fn the_first_pieces_are_needed_first() {
        let room = 16 * 1024;
        for (size, doubt) in [(1, 0), (100, 3), (1400, 5)] {
            let mut pieces = Pieces::default();
            for i in (0..10_000).rev() {
                // With holes, so that they stay apart.
                pieces.add(i * 2000, &vec![b'x'; size], doubt);
                pieces.shorten(room);
                assert!(pieces.memory() < room * 2);
            }
            assert_eq!(pieces.first(), Some(0));
            assert!(pieces.map.len() == 128 || pieces.bytes + size > room, "{size}");
            assert!(!pieces.exceeds(room));
        }
    }
}
