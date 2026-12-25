//! Finds many byte patterns in one pass (Aho-Corasick).
//!
//! This only says which rules are worth a closer look. It ignores case and
//! looks at the first `KEPT` bytes of a pattern, which keeps the table small.

use std::collections::VecDeque;

pub const KEPT: usize = 8;
const NONE: u32 = u32::MAX;

pub struct Matcher {
    /// Bytes that no pattern tells apart share a column.
    column: [u8; 256],
    columns: usize,
    /// `next[state * columns + column]`
    next: Vec<u32>,
    states: Vec<State>,
}

#[derive(Clone)]
struct State {
    /// Patterns that end here.
    found: Vec<u32>,
    /// The longest shorter match that ends at the same byte and has patterns.
    also: u32,
}

impl Matcher {
    /// `patterns` are bytes with the number to report for them.
    pub fn new(patterns: &[(&[u8], u32)]) -> Self {
        let mut column = [0u8; 256];
        let mut columns = 1usize;
        for byte in patterns.iter().flat_map(|(p, _)| p.iter().take(KEPT)) {
            if let Some(c) = column.get_mut(usize::from(byte.to_ascii_lowercase())) {
                if *c == 0 && columns < 256 {
                    *c = columns as u8;
                    columns += 1;
                }
            }
        }
        for upper in b'A'..=b'Z' {
            let lower = column.get(usize::from(upper.to_ascii_lowercase())).copied().unwrap_or(0);
            if let Some(c) = column.get_mut(usize::from(upper)) {
                *c = lower;
            }
        }
        let mut m = Matcher { column, columns, next: Vec::new(), states: Vec::new() };
        m.add_state();
        for (pattern, id) in patterns {
            let mut state = 0u32;
            for byte in pattern.iter().take(KEPT) {
                let cell = m.cell(state, *byte);
                state = match m.next.get(cell).copied() {
                    Some(NONE) | None => {
                        let new = m.add_state();
                        if let Some(n) = m.next.get_mut(cell) {
                            *n = new;
                        }
                        new
                    }
                    Some(known) => known,
                };
            }
            if let Some(s) = m.states.get_mut(state as usize) {
                s.found.push(*id);
            }
        }
        m.link();
        m
    }

    fn add_state(&mut self) -> u32 {
        self.next.resize(self.next.len() + self.columns, NONE);
        self.states.push(State { found: Vec::new(), also: NONE });
        (self.states.len() - 1) as u32
    }

    fn cell(&self, state: u32, byte: u8) -> usize {
        let column = self.column.get(usize::from(byte)).copied().unwrap_or(0);
        state as usize * self.columns + usize::from(column)
    }

    /// Fills in where to go when a pattern stops matching, breadth first.
    fn link(&mut self) {
        let mut fallback = vec![0u32; self.states.len()];
        let mut queue = VecDeque::from([0u32]);
        while let Some(state) = queue.pop_front() {
            let back = fallback.get(state as usize).copied().unwrap_or(0);
            for column in 0..self.columns {
                let cell = state as usize * self.columns + column;
                let shorter = if state == 0 {
                    0
                } else {
                    self.next.get(back as usize * self.columns + column).copied().unwrap_or(0)
                };
                let Some(target) = self.next.get_mut(cell) else { continue };
                if *target == NONE {
                    *target = shorter;
                    continue;
                }
                let target = *target;
                if let Some(f) = fallback.get_mut(target as usize) {
                    *f = shorter;
                }
                let also = match self.states.get(shorter as usize) {
                    Some(s) if !s.found.is_empty() => shorter,
                    Some(s) => s.also,
                    None => NONE,
                };
                if let Some(s) = self.states.get_mut(target as usize) {
                    s.also = also;
                }
                queue.push_back(target);
            }
        }
    }

    pub fn is_empty(&self) -> bool {
        self.states.len() <= 1
    }

    /// Goes on from `state` through `data`. Calls `found` with each pattern
    /// number and the position just after the bytes that matched. Returns the
    /// state for the next piece of data.
    pub fn scan(&self, mut state: u32, data: &[u8], mut found: impl FnMut(u32, usize)) -> u32 {
        if self.is_empty() {
            return 0;
        }
        for (i, byte) in data.iter().enumerate() {
            state = self.next.get(self.cell(state, *byte)).copied().unwrap_or(0);
            let mut hit = state;
            while let Some(s) = self.states.get(hit as usize) {
                for id in &s.found {
                    found(*id, i + 1);
                }
                hit = s.also;
            }
        }
        state
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn hits(m: &Matcher, pieces: &[&[u8]]) -> Vec<(u32, usize)> {
        let (mut state, mut before, mut out) = (0, 0, Vec::new());
        for piece in pieces {
            state = m.scan(state, piece, |id, end| out.push((id, before + end)));
            before += piece.len();
        }
        out.sort_unstable();
        out
    }

    #[test]
    fn overlapping_patterns() {
        let m = Matcher::new(&[(b"he", 0), (b"she", 1), (b"his", 2), (b"hers", 3)]);
        let expected = [(0, 4), (1, 4), (3, 6)];
        assert_eq!(hits(&m, &[b"ushers"]), expected);
        assert_eq!(hits(&m, &[b"us", b"h", b"ers"]), expected);
        assert_eq!(hits(&m, &[b"USHERS"]), expected);
    }

    #[test]
    fn no_patterns() {
        assert_eq!(hits(&Matcher::new(&[]), &[b"anything"]), []);
    }

    /// The table against a plain search, over a small alphabet.
    #[test]
    fn same_as_a_plain_search() {
        let mut seed = 7u32;
        let mut random = move |n: u32| {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (seed >> 16) % n
        };
        for _ in 0..300 {
            let word = |random: &mut dyn FnMut(u32) -> u32, max: u32| -> Vec<u8> {
                (0..=random(max)).map(|_| [b'a', b'B', b'b', 0][random(4) as usize]).collect()
            };
            let patterns: Vec<Vec<u8>> = (0..5).map(|_| word(&mut random, 10)).collect();
            let list: Vec<(&[u8], u32)> =
                patterns.iter().enumerate().map(|(i, p)| (p.as_slice(), i as u32)).collect();
            let text = word(&mut random, 200);
            let mut expected = Vec::new();
            for (pattern, id) in &list {
                let kept = &pattern[..pattern.len().min(KEPT)];
                for (i, w) in text.windows(kept.len()).enumerate() {
                    if w.eq_ignore_ascii_case(kept) {
                        expected.push((*id, i + kept.len()));
                    }
                }
            }
            expected.sort_unstable();
            let cut = text.len() / 2;
            assert_eq!(hits(&Matcher::new(&list), &[&text[..cut], &text[cut..]]), expected);
        }
    }
}
