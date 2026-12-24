//! Counting for `threshold` and `detection_filter`, and the output limits.

use std::collections::HashMap;
use std::net::IpAddr;

const SECOND: i64 = 1_000_000;
const MAX_ENTRIES: usize = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitKind {
    /// Alert for the first `count` matches in the period.
    Limit,
    /// Alert for every `count`th match in the period.
    Threshold,
    /// Alert once per period, at the `count`th match.
    Both,
    /// Alert for every match after the first `count` in the period.
    Filter,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Track {
    Source,
    Destination,
    Pair,
    Rule,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limit {
    pub kind: LimitKind,
    pub track: Track,
    pub count: u32,
    pub seconds: u32,
}

#[derive(PartialEq, Eq, Hash)]
struct Key {
    rule: u32,
    a: Option<IpAddr>,
    b: Option<IpAddr>,
}

struct Entry {
    start: i64,
    period: i64,
    count: u32,
}

#[derive(Default)]
pub struct Limiter {
    entries: HashMap<Key, Entry>,
    last_cleanup: i64,
    /// Matches that could not be counted because the table was full.
    pub full: u64,
}

impl Limiter {
    /// Counts a match. `true` if it should alert.
    pub fn allow(&mut self, rule: u32, limit: &Limit, src: IpAddr, dst: IpAddr, now: i64) -> bool {
        let (a, b) = match limit.track {
            Track::Source => (Some(src), None),
            Track::Destination => (None, Some(dst)),
            Track::Pair => (Some(src), Some(dst)),
            Track::Rule => (None, None),
        };
        let key = Key { rule, a, b };
        let period = i64::from(limit.seconds) * SECOND;
        if self.entries.len() >= MAX_ENTRIES && !self.entries.contains_key(&key) {
            if now - self.last_cleanup >= SECOND {
                self.last_cleanup = now;
                self.entries.retain(|_, e| now - e.start <= e.period);
            }
            if self.entries.len() >= MAX_ENTRIES {
                self.full += 1;
                // An alert too many is better than one too few.
                return limit.kind == LimitKind::Limit;
            }
        }
        let entry = self.entries.entry(key).or_insert(Entry { start: now, period, count: 0 });
        if now - entry.start > period {
            entry.start = now;
            entry.count = 0;
        }
        entry.count = entry.count.saturating_add(1);
        match limit.kind {
            LimitKind::Limit => entry.count <= limit.count,
            LimitKind::Both => entry.count == limit.count,
            LimitKind::Filter => entry.count > limit.count,
            LimitKind::Threshold => {
                let reached = entry.count >= limit.count;
                if reached {
                    entry.count = 0;
                }
                reached
            }
        }
    }
}

/// At most `per_second` events, so that a flood on the network does not turn
/// into a flood in the SIEM. What is held back is counted.
pub struct Budget {
    per_second: u32,
    second: i64,
    used: u32,
    pub held_back: u64,
}

impl Budget {
    pub fn new(per_second: u32) -> Self {
        Budget { per_second, second: i64::MIN, used: 0, held_back: 0 }
    }

    pub fn take(&mut self, now: i64) -> bool {
        let second = now.div_euclid(SECOND);
        if second != self.second {
            self.second = second;
            self.used = 0;
        }
        if self.used < self.per_second {
            self.used += 1;
            return true;
        }
        self.held_back += 1;
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Times (in seconds) of matches that alert.
    fn alerts(kind: LimitKind, count: u32, seconds: u32, times: &[i64]) -> Vec<i64> {
        let mut limiter = Limiter::default();
        let limit = Limit { kind, track: Track::Source, count, seconds };
        let ip = IpAddr::from([10, 0, 0, 1]);
        times.iter().copied().filter(|t| limiter.allow(1, &limit, ip, ip, t * SECOND)).collect()
    }

    #[test]
    fn the_four_kinds() {
        let times = [0, 1, 2, 3, 4, 5, 6, 11, 12, 13];
        assert_eq!(alerts(LimitKind::Limit, 2, 10, &times), [0, 1, 11, 12]);
        assert_eq!(alerts(LimitKind::Threshold, 3, 10, &times), [2, 5, 13]);
        assert_eq!(alerts(LimitKind::Both, 3, 10, &times), [2, 13]);
        assert_eq!(alerts(LimitKind::Filter, 3, 10, &times), [3, 4, 5, 6]);
    }

    #[test]
    fn sources_are_counted_separately() {
        let mut limiter = Limiter::default();
        let limit = Limit { kind: LimitKind::Both, track: Track::Source, count: 2, seconds: 10 };
        let dst = IpAddr::from([10, 0, 0, 1]);
        let hits: Vec<bool> = [1, 2, 1, 2]
            .map(|n| limiter.allow(1, &limit, IpAddr::from([192, 0, 2, n]), dst, 0))
            .into();
        assert_eq!(hits, [false, false, true, true]);
    }

    #[test]
    fn many_sources_do_not_use_unlimited_memory() {
        let mut limiter = Limiter::default();
        let limit = Limit { kind: LimitKind::Both, track: Track::Source, count: 2, seconds: 10 };
        let dst = IpAddr::from([10, 0, 0, 1]);
        for i in 0..100_000u32 {
            limiter.allow(1, &limit, IpAddr::from(i.to_be_bytes()), dst, 0);
        }
        assert_eq!(limiter.entries.len(), MAX_ENTRIES);
        assert_eq!(limiter.full, 100_000 - MAX_ENTRIES as u64);
        // Room again once the period is over.
        assert!(!limiter.allow(1, &limit, IpAddr::from([9, 9, 9, 9]), dst, 11 * SECOND));
        assert_eq!(limiter.entries.len(), 1);
    }

    #[test]
    fn output_is_capped_per_second() {
        let mut budget = Budget::new(3);
        let taken = (0..10).filter(|_| budget.take(5)).count();
        assert_eq!((taken, budget.held_back), (3, 7));
        assert!(budget.take(SECOND));
    }
}
