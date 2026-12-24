//! Counting for `threshold` and `detection_filter`, and the output limits.

use std::collections::{HashMap, VecDeque};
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

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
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
    /// The keys of all entries, more or less by age.
    queue: VecDeque<Key>,
    /// Counts that were lost because the table was full.
    pub lost: u64,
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
        if !self.entries.contains_key(&key) {
            if self.entries.len() >= MAX_ENTRIES {
                self.make_room(now);
            }
            self.queue.push_back(key);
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

impl Limiter {
    /// Removes one of the oldest entries: one that is over, or else the one with
    /// the lowest count. Whoever fills the table with made-up addresses has one
    /// match for each, so that does not hide an address with more.
    fn make_room(&mut self, now: i64) {
        let mut worst: Option<(Key, u32)> = None;
        for _ in 0..8 {
            let Some(key) = self.queue.pop_front() else { break };
            let count = match self.entries.get(&key) {
                Some(entry) if now - entry.start <= entry.period => entry.count,
                _ => 0,
            };
            if worst.is_some_and(|(_, least)| least <= count) {
                self.queue.push_back(key);
            } else {
                self.queue.extend(worst.replace((key, count)).map(|(better, _)| better));
            }
            if count == 0 {
                break;
            }
        }
        if let Some((key, count)) = worst {
            self.entries.remove(&key);
            self.lost += u64::from(count > 0);
        }
    }
}

/// At most `per_second` events, so that a flood on the network does not turn
/// into a flood in the SIEM. What is held back is counted.
pub struct Budget {
    per_second: u32,
    second: i64,
    used: u32,
}

impl Budget {
    pub fn new(per_second: u32) -> Self {
        Budget { per_second, second: i64::MIN, used: 0 }
    }

    pub fn has_room(&mut self, now: i64) -> bool {
        let second = now.div_euclid(SECOND);
        if second != self.second {
            // What was too much in one second is missing in the next.
            let passed = u32::try_from(second.saturating_sub(self.second)).unwrap_or(u32::MAX);
            self.used = self.used.saturating_sub(self.per_second.saturating_mul(passed));
            self.second = second;
        }
        self.used < self.per_second
    }

    pub fn spend(&mut self, amount: u32) {
        self.used = self.used.saturating_add(amount);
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
    fn many_sources_do_not_use_unlimited_memory_or_hide_one() {
        let mut limiter = Limiter::default();
        let limit = Limit { kind: LimitKind::Both, track: Track::Source, count: 5, seconds: 60 };
        let dst = IpAddr::from([10, 0, 0, 1]);
        let source = |i: u32| IpAddr::from(i.to_be_bytes());
        let attacker = IpAddr::from([192, 0, 2, 1]);
        let mut alerts = 0;
        for i in 0..500_000 {
            // Twice at first, since a single match looks like all the others.
            if i == 1 || i % 100_000 == 0 {
                alerts += u32::from(limiter.allow(1, &limit, attacker, dst, 0));
            }
            limiter.allow(1, &limit, source(i), dst, 0);
        }
        assert_eq!(alerts, 1);
        assert_eq!((limiter.entries.len(), limiter.queue.len()), (MAX_ENTRIES, MAX_ENTRIES));
        assert_eq!(limiter.lost, 500_001 - MAX_ENTRIES as u64);
        // Nothing is lost once the period is over.
        for i in 0..1000 {
            limiter.allow(2, &limit, source(i), dst, 99 * SECOND);
        }
        assert_eq!(limiter.lost, 500_001 - MAX_ENTRIES as u64);
        assert_eq!((limiter.entries.len(), limiter.queue.len()), (MAX_ENTRIES, MAX_ENTRIES));
    }

    #[test]
    fn output_is_capped_per_second() {
        let mut budget = Budget::new(3);
        let taken = (0..10).filter(|_| {
            let room = budget.has_room(5);
            budget.spend(u32::from(room));
            room
        });
        assert_eq!(taken.count(), 3);
        assert!(budget.has_room(SECOND));
        // Something large counts for the seconds after it as well.
        budget.spend(6);
        assert!(!budget.has_room(2 * SECOND));
        assert!(budget.has_room(3 * SECOND));
    }
}
