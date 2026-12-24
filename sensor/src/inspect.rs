//! Checks the conditions that a rule puts on the bytes of one buffer.

use crate::rules::{Content, Part, Test};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Match,
    NoMatch,
    /// Bytes that have not arrived yet decide.
    Unsure,
}

pub struct Input<'a> {
    pub data: &'a [u8],
    /// Bytes of the stream before `data`. Positions count from its start.
    pub before: u64,
    /// Nothing will follow `data`.
    pub complete: bool,
    /// The test that made the rule a candidate, and the first position where it
    /// can match, so that old bytes do not match again and again.
    pub fast: Option<(usize, u64)>,
}

/// The most that a single check may cost.
const MAX_CHECK: usize = 1 << 16;
/// What every check may cost, even if a sender has used up everything. It is
/// enough for a rule whose contents are close to each other.
const MIN_CHECK: usize = 1 << 10;
const BLOCK: usize = 32;

/// Work that is allowed, counted in bytes compared. It keeps a sender from
/// slowing the sensor down with bytes that almost match.
#[derive(Default)]
pub struct Effort {
    pub left: usize,
    /// The part of it that the current check may use.
    check: usize,
    /// Checks that were given up.
    pub given_up: u64,
}

impl Effort {
    fn begin(&mut self) {
        self.check = self.left.clamp(MIN_CHECK, MAX_CHECK);
    }

    fn spend(&mut self, bytes: usize) -> bool {
        self.left = self.left.saturating_sub(bytes);
        let enough = bytes <= self.check;
        self.check = self.check.saturating_sub(bytes);
        enough
    }
}

pub fn check(part: &Part, input: &Input<'_>, effort: &mut Effort) -> Verdict {
    effort.begin();
    if part.dot_prefix || part.lower_case {
        let mut data = Vec::with_capacity(input.data.len() + 1);
        if part.dot_prefix {
            data.push(b'.');
        }
        data.extend_from_slice(input.data);
        if part.lower_case {
            data.make_ascii_lowercase();
        }
        return check_bytes(part, &Input { data: &data, ..*input }, effort);
    }
    check_bytes(part, input, effort)
}

fn check_bytes(part: &Part, input: &Input<'_>, effort: &mut Effort) -> Verdict {
    if part.size.is_some_and(|size| !size.matches(input.data.len() as u32)) {
        return Verdict::NoMatch;
    }
    let mut search = Search {
        tests: &part.tests,
        input,
        known: vec![Known::default(); part.tests.len()],
        effort,
        short: false,
        unsure: false,
        gave_up: false,
    };
    // A content with a place of its own starts a new chain. Chains do not
    // depend on each other.
    let mut verdict = Verdict::Match;
    let mut start = 0;
    while start < part.tests.len() {
        let more = part.tests.iter().skip(start + 1).take_while(|t| t.follows()).count();
        let end = start + 1 + more;
        search.short = false;
        search.unsure = false;
        match search.chain(start, end, 0) {
            Outcome::Yes if search.unsure => verdict = Verdict::Unsure,
            Outcome::Yes => {}
            _ if search.gave_up => {
                search.effort.given_up += 1;
                // There may be more to spend later.
                return if input.complete { Verdict::NoMatch } else { Verdict::Unsure };
            }
            _ if search.short => verdict = Verdict::Unsure,
            _ => return Verdict::NoMatch,
        }
        start = end;
    }
    verdict
}

impl Test {
    /// Refers to the match before, or leaves it as it is for the next test.
    fn follows(&self) -> bool {
        match self {
            Test::Content(content) => content.negated || content.relative(),
            Test::DataAt { .. } => true,
        }
    }
}

enum Outcome {
    Yes,
    /// Another place for the test before may still do.
    No,
    /// No later place for any test before will do.
    Never,
}

/// What is known about where a content is: not at `from` or after it, up to
/// `until`, where it is if `hit`.
#[derive(Clone, Copy, Default)]
struct Known {
    from: usize,
    until: usize,
    hit: bool,
}

struct Search<'a> {
    tests: &'a [Test],
    input: &'a Input<'a>,
    known: Vec<Known>,
    effort: &'a mut Effort,
    /// A test failed for want of bytes.
    short: bool,
    /// A test that asks for something to be absent passed, but the bytes it is
    /// about are not all there.
    unsure: bool,
    gave_up: bool,
}

impl Search<'_> {
    /// Tests `index..end`. `previous` is where the last match ended.
    fn chain(&mut self, index: usize, end: usize, previous: i64) -> Outcome {
        let Some(test) = self.tests.get(index).filter(|_| index < end) else {
            return Outcome::Yes;
        };
        let before = self.input.before as i64;
        let data_end = before + self.input.data.len() as i64;
        let content = match test {
            Test::Content(content) => content,
            Test::DataAt { position, relative, negated } => {
                let wanted = i64::from(*position);
                let there = match relative {
                    true => previous + wanted <= data_end,
                    false => wanted < data_end,
                };
                if there != *negated {
                    self.unsure |= *negated && !self.input.complete;
                    return self.chain(index + 1, end, previous);
                }
                self.short |= !negated && !self.input.complete;
                return if *negated && *relative { Outcome::No } else { Outcome::Never };
            }
        };
        let length = content.bytes.len() as i64;
        let (mut low, high) = range(content, previous);
        // Bytes that have not arrived could still make a difference.
        let open = !self.input.complete && high.is_none_or(|h| h > data_end);
        if content.at_end {
            low = low.max(data_end - length);
        }
        let mut is_fast = false;
        if let Some((_, from)) = self.input.fast.filter(|(i, _)| *i == index) {
            is_fast = true;
            low = low.max(from as i64);
        }
        let last = high.map_or(data_end, |h| h.min(data_end)) - length - before;
        let mut low = (low - before).max(0);
        if content.negated {
            if self.find(index, content, low, last).is_some() {
                return if content.relative() { Outcome::No } else { Outcome::Never };
            }
            if self.gave_up {
                return Outcome::Never;
            }
            self.unsure |= open;
            return self.chain(index + 1, end, previous);
        }
        while let Some(at) = self.find(index, content, low, last) {
            // It is at the end for now.
            self.unsure |= content.at_end && open;
            match self.chain(index + 1, end, before + at + length) {
                Outcome::No => low = at + 1,
                other => return other,
            }
        }
        if open {
            // Later bytes that hold the fast content make a new candidate, so
            // only wait if it has already begun.
            self.short |= !is_fast || self.begins_at_end(content);
        }
        // Without an upper limit, starting later only leaves fewer bytes.
        match content.within {
            None => Outcome::Never,
            Some(_) => Outcome::No,
        }
    }

    /// First place from `low` to `last` where the content starts.
    fn find(&mut self, index: usize, content: &Content, low: i64, last: i64) -> Option<i64> {
        let (low, last) = (usize::try_from(low).ok()?, usize::try_from(last).ok()?);
        if low > last {
            return None;
        }
        let known = self.known.get_mut(index)?;
        let mut at = low;
        if known.from <= low && low <= known.until {
            if known.hit {
                return (known.until <= last).then_some(known.until as i64);
            }
            at = known.until;
        } else {
            known.from = low;
        }
        known.hit = false;
        let end = last + content.bytes.len();
        let found = self.input.data.get(at..end).and_then(|part| position(part, content));
        let scanned = found.map_or(end.saturating_sub(at), |n| n + content.bytes.len());
        known.until = found.map_or(at.max(last + 1), |n| at + n);
        known.hit = found.is_some();
        // The constant makes many short searches count as well.
        if !self.effort.spend(scanned + 16) {
            self.gave_up = true;
            return None;
        }
        found.map(|n| (at + n) as i64)
    }

    /// The data ends in the middle of what could be the content.
    fn begins_at_end(&self, content: &Content) -> bool {
        let data = self.input.data;
        let longest = (content.bytes.len() - 1).min(data.len());
        (1..=longest).any(|n| match (data.get(data.len() - n..), content.bytes.get(..n)) {
            (Some(tail), Some(head)) => same(tail, head, content.no_case),
            _ => false,
        })
    }
}

/// Where the content may start and must have ended, in stream positions.
fn range(content: &Content, previous: i64) -> (i64, Option<i64>) {
    if content.relative() {
        let low = previous + i64::from(content.distance.unwrap_or(0));
        (low, content.within.map(|n| low + i64::from(n)))
    } else {
        let low = i64::from(content.offset.unwrap_or(0));
        (low, content.depth.map(|n| low + i64::from(n)))
    }
}

fn same(a: &[u8], b: &[u8], no_case: bool) -> bool {
    match no_case {
        true => a.eq_ignore_ascii_case(b),
        false => a == b,
    }
}

fn position(data: &[u8], content: &Content) -> Option<usize> {
    let wanted = content.bytes.as_slice();
    let first = *wanted.first()?;
    let (one, other) = match content.no_case {
        true => (first.to_ascii_lowercase(), first.to_ascii_uppercase()),
        false => (first, first),
    };
    let mut at = 0;
    loop {
        at += either(data.get(at..)?, one, other)?;
        if same(data.get(at..at + wanted.len())?, wanted, content.no_case) {
            return Some(at);
        }
        at += 1;
    }
}

/// First place of one of two bytes.
fn either(data: &[u8], one: u8, other: u8) -> Option<usize> {
    let is = |b: &u8| *b == one || *b == other;
    // Looking at all bytes of a block at once is much faster than one by one.
    let without = |block: &&[u8]| !block.iter().fold(false, |any, b| any | is(b));
    let skip = BLOCK * data.chunks_exact(BLOCK).take_while(without).count();
    data.get(skip..)?.iter().position(is).map(|at| skip + at)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::rules::{parse_rule, Names};
    use Verdict::{Match, NoMatch, Unsure};

    fn verdict(options: &str, input: &Input<'_>) -> Verdict {
        let text = format!("alert tcp any any -> any any ({options} sid:1;)");
        let rule = parse_rule(&text, &Names::default()).unwrap();
        let mut effort = Effort { left: MAX_CHECK, ..Effort::default() };
        let verdict = check(rule.parts.first().unwrap(), input, &mut effort);
        assert_eq!(effort.given_up, 0);
        verdict
    }

    /// All the bytes there will ever be.
    fn whole(options: &str, data: &[u8]) -> bool {
        match verdict(options, &Input { data, before: 0, complete: true, fast: None }) {
            Match => true,
            NoMatch => false,
            Unsure => unreachable!(),
        }
    }

    /// The start of a stream that may go on.
    fn so_far(options: &str, data: &[u8]) -> Verdict {
        verdict(options, &Input { data, before: 0, complete: false, fast: None })
    }

    #[test]
    fn positions_from_the_start() {
        assert!(whole(r#"content:"abc";"#, b"xxabcxx"));
        assert!(!whole(r#"content:"abc";"#, b"xxaBcxx"));
        assert!(whole(r#"content:"abc"; nocase;"#, b"xxaBcxx"));
        assert!(whole(r#"content:"abc"; offset:2;"#, b"xxabcxx"));
        assert!(!whole(r#"content:"abc"; offset:3;"#, b"xxabcxx"));
        assert!(whole(r#"content:"abc"; depth:5;"#, b"xxabcxx"));
        assert!(!whole(r#"content:"abc"; depth:4;"#, b"xxabcxx"));
        // The depth counts from the offset.
        assert!(whole(r#"content:"abc"; offset:2; depth:3;"#, b"xxabcxx"));
        assert!(!whole(r#"content:"abc"; offset:1; depth:3;"#, b"xxabcxx"));
        assert!(whole(r#"content:"ab"; startswith;"#, b"abc"));
        assert!(!whole(r#"content:"ab"; startswith;"#, b"xabc"));
        assert!(whole(r#"content:"bc"; endswith;"#, b"bcabc"));
        assert!(!whole(r#"content:"bc"; endswith;"#, b"abcx"));
        assert!(whole(r#"content:"abc"; startswith; endswith;"#, b"abc"));
        assert!(!whole(r#"content:"abc"; startswith; endswith;"#, b"abcabc"));
    }

    #[test]
    fn positions_from_the_match_before() {
        assert!(whole(r#"content:"ab"; content:"cd"; distance:1;"#, b"ab.cd"));
        assert!(!whole(r#"content:"ab"; content:"cd"; distance:2;"#, b"ab.cd"));
        assert!(whole(r#"content:"ab"; content:"cd"; within:3;"#, b"ab.cd"));
        assert!(!whole(r#"content:"ab"; content:"cd"; within:2;"#, b"ab.cd"));
        assert!(whole(r#"content:"ab"; content:"cd"; distance:1; within:2;"#, b"ab.cd"));
        assert!(whole(r#"content:"ab"; content:"b"; distance:-1; within:1;"#, b"ab"));
        // Not relative: the order does not matter.
        assert!(whole(r#"content:"cd"; content:"ab";"#, b"ab.cd"));
        assert!(!whole(r#"content:"cd"; content:"ab"; distance:0;"#, b"ab.cd"));
    }

    #[test]
    fn tries_other_places_for_the_match_before() {
        assert!(whole(r#"content:"a"; content:"b"; within:1;"#, b"a.a.ab"));
        assert!(whole(
            r#"content:"a"; content:"b"; within:2; content:"c"; within:1;"#,
            b"ab.a.b.abbc"
        ));
        assert!(!whole(
            r#"content:"a"; content:"b"; within:2; content:"c"; within:1;"#,
            b"ab.a.b.ab.c"
        ));
        assert!(whole(r#"content:"a"; content:!"b"; within:1;"#, b"abababac"));
        assert!(!whole(r#"content:"a"; content:!"b"; within:1;"#, b"abababab"));
    }

    #[test]
    fn absent_content_and_length() {
        assert!(whole(r#"content:"ab"; content:!"x";"#, b"abc"));
        assert!(!whole(r#"content:"ab"; content:!"c";"#, b"abc"));
        assert!(whole(r#"content:"ab"; content:!"c"; depth:2;"#, b"abc"));
        assert!(whole(r#"content:"ab"; isdataat:2;"#, b"abc"));
        assert!(!whole(r#"content:"ab"; isdataat:3;"#, b"abc"));
        assert!(whole(r#"content:"ab"; isdataat:1,relative;"#, b"abc"));
        assert!(!whole(r#"content:"ab"; isdataat:2,relative;"#, b"abc"));
        assert!(whole(r#"content:"ab"; isdataat:!1,relative;"#, b"ab.ab"));
        assert!(!whole(r#"content:"ab"; isdataat:!1,relative;"#, b"ab."));
    }

    #[test]
    fn knows_when_more_bytes_could_change_the_answer() {
        assert_eq!(so_far(r#"content:"ab"; content:"cd";"#, b"ab"), Unsure);
        assert_eq!(so_far(r#"content:"ab"; content:"cd"; depth:4;"#, b"ab.."), NoMatch);
        assert_eq!(so_far(r#"content:"ab"; content:"cd"; within:3;"#, b"ab."), Unsure);
        assert_eq!(so_far(r#"content:"ab"; content:"cd"; depth:2;"#, b"abcd"), NoMatch);
        assert_eq!(so_far(r#"content:"ab"; content:!"cd";"#, b"ab"), Unsure);
        assert_eq!(so_far(r#"content:"ab"; content:!"cd"; depth:4;"#, b"ab.."), Match);
        assert_eq!(so_far(r#"content:"ab"; content:!"b";"#, b"ab"), NoMatch);
        assert_eq!(so_far(r#"content:"ab"; isdataat:9;"#, b"ab"), Unsure);
        assert_eq!(so_far(r#"content:"ab"; isdataat:!2,relative;"#, b"abc"), Unsure);
        assert_eq!(so_far(r#"content:"ab"; content:"c"; endswith;"#, b"abc"), Unsure);
        assert_eq!(so_far(r#"content:"ab"; content:"c"; endswith;"#, b"abcd"), Unsure);
    }

    #[test]
    fn the_fast_content_is_not_searched_in_old_bytes() {
        let at = |data, before, from| {
            let input = Input { data, before, complete: false, fast: Some((0, from)) };
            verdict(r#"content:"abcd";"#, &input)
        };
        assert_eq!(at(b"abcd....", 100, 100), Match);
        assert_eq!(at(b"abcd....", 100, 101), NoMatch);
        assert_eq!(at(b"abcd..ab", 100, 104), Unsure);
    }

    /// Bytes chosen to make every step fail late.
    #[test]
    fn almost_matching_bytes_are_not_slow() {
        let mut data = b"ab".repeat(8 * 1024);
        let rule = r#"content:"a"; content:"b"; within:200; content:"a"; within:200; content:"x"; within:200;"#;
        let input = Input { data: &data, before: 0, complete: true, fast: None };
        let text = format!("alert tcp any any -> any any ({rule} sid:1;)");
        let parsed = parse_rule(&text, &Names::default()).unwrap();
        let part = parsed.parts.first().unwrap();
        let mut effort = Effort { left: 9 << 20, ..Effort::default() };
        assert_eq!(check(part, &input, &mut effort), NoMatch);
        assert!(effort.left >= (9 << 20) - 2 * MAX_CHECK);
        // It may cost less if there is not much left.
        effort.left = 0;
        assert_eq!(check(part, &input, &mut effort), NoMatch);
        assert_eq!(effort.given_up, 2);
        assert_eq!(check(part, &Input { complete: false, ..input }, &mut effort), Unsure);
        // Without an upper limit there is nothing to try again.
        data.push(b'c');
        assert!(!whole(r#"content:"a"; content:"b"; distance:1; content:"d"; distance:1;"#, &data));
    }

    /// Against a plain search that tries every combination.
    #[test]
    fn same_as_trying_everything() {
        fn plain(tests: &[Test], data: &[u8], previous: i64) -> bool {
            let Some((Test::Content(content), rest)) = tests.split_first() else {
                return tests.is_empty();
            };
            let (low, high) = range(content, previous);
            let length = content.bytes.len() as i64;
            let high = high.unwrap_or(i64::MAX).min(data.len() as i64);
            let places: Vec<i64> = (low.max(0)..=high - length)
                .filter(|at| data.get(*at as usize..).unwrap().starts_with(&content.bytes))
                .collect();
            if content.negated {
                return places.is_empty() && plain(rest, data, previous);
            }
            places.iter().any(|at| plain(rest, data, at + length))
        }
        let mut seed = 11u32;
        let mut random = move |n: u32| {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (seed >> 16) % n
        };
        let mut matches = 0;
        for _ in 0..4000 {
            let mut tests = Vec::new();
            for i in 0..=random(4) {
                let bytes = (0..=random(2)).map(|_| b'a' + random(2) as u8).collect();
                let mut content = Content { bytes, ..Content::default() };
                let length = content.bytes.len() as u32;
                content.negated = i > 0 && random(4) == 0;
                match random(4) {
                    0 => content.offset = Some(random(6)),
                    1 => content.depth = Some(length + random(6)),
                    _ => {
                        content.distance = Some(random(5) as i32 - 1);
                        content.within = (random(3) > 0).then(|| length + random(4));
                    }
                }
                tests.push(Test::Content(content));
            }
            let data: Vec<u8> = (0..random(14)).map(|_| b'a' + random(2) as u8).collect();
            let expected = plain(&tests, &data, 0);
            let part = Part {
                buffer: crate::rules::Buffer::Payload,
                dot_prefix: false,
                lower_case: false,
                size: None,
                tests,
            };
            let mut effort = Effort { left: MAX_CHECK, ..Effort::default() };
            let input = Input { data: &data, before: 0, complete: true, fast: None };
            let got = check(&part, &input, &mut effort) == Match;
            assert_eq!(got, expected, "{part:?} {:?}", String::from_utf8_lossy(&data));
            matches += u32::from(got);
        }
        assert!((400..3600).contains(&matches), "{matches}");
    }
}
