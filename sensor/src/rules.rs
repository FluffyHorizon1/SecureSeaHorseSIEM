//! Suricata-style rules.
//!
//! A rule that uses something this program does not know is left out and
//! reported. It is never loaded in part: without one of its conditions it
//! would match traffic it was not written for.

use crate::decode::{ICMP, ICMPV6, TCP, UDP};
use crate::flow::{App, Direction};
use crate::limiter::{Limit, LimitKind, Track};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Alert,
    Drop,
    Reject,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    Any,
    Tcp,
    Udp,
    Icmp,
}

impl Proto {
    pub fn covers(self, number: u8) -> bool {
        match self {
            Proto::Any => true,
            Proto::Tcp => number == TCP,
            Proto::Udp => number == UDP,
            Proto::Icmp => number == ICMP || number == ICMPV6,
        }
    }
}

#[derive(Debug)]
pub struct Rule {
    pub sid: u32,
    pub gid: u32,
    pub rev: u32,
    pub message: String,
    pub category: String,
    /// 1 is the most severe.
    pub severity: u32,
    /// What the rule asks for. The sensor only ever reports.
    pub action: Action,
    pub proto: Proto,
    /// Set by rules for `dns`, `http` and `tls`.
    pub app: Option<App>,
    pub src: Set<Range<u128>>,
    pub src_port: Set<Range<u16>>,
    pub dst: Set<Range<u128>>,
    pub dst_port: Set<Range<u16>>,
    pub both_ways: bool,
    pub direction: Option<Direction>,
    pub established: Option<bool>,
    pub flags: Option<Flags>,
    pub payload_size: Option<Number>,
    pub icmp_type: Option<Number>,
    pub icmp_code: Option<Number>,
    pub limit: Option<Limit>,
    pub parts: Vec<Part>,
    pub kind: Kind,
}

/// When a rule is looked at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Addresses, ports and state: once per connection and direction.
    Connection,
    /// Something about a single packet: for every packet.
    Packet,
    /// Bytes in the TCP stream or in a datagram.
    Payload,
    /// Bytes that have to be in one packet, also for TCP.
    PacketPayload,
    /// Fields of a protocol message.
    Fields(App),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Buffer {
    Payload,
    DnsQuery,
    TlsSni,
    HttpMethod,
    HttpUri,
    HttpHost,
    HttpUserAgent,
}

impl Buffer {
    fn named(name: &str) -> Option<Buffer> {
        Some(match name {
            "pkt_data" => Buffer::Payload,
            "dns.query" | "dns_query" => Buffer::DnsQuery,
            "tls.sni" | "tls_sni" => Buffer::TlsSni,
            "http.method" => Buffer::HttpMethod,
            "http.uri" => Buffer::HttpUri,
            "http.host" => Buffer::HttpHost,
            "http.user_agent" => Buffer::HttpUserAgent,
            _ => return None,
        })
    }

    fn app(self) -> Option<App> {
        match self {
            Buffer::Payload => None,
            Buffer::DnsQuery => Some(App::Dns),
            Buffer::TlsSni => Some(App::Tls),
            _ => Some(App::Http),
        }
    }
}

/// The conditions on one buffer.
#[derive(Debug)]
pub struct Part {
    pub buffer: Buffer,
    /// Put a dot in front, so that ".a.example" also matches "a.example".
    pub dot_prefix: bool,
    pub lower_case: bool,
    pub size: Option<Number>,
    pub tests: Vec<Test>,
}

#[derive(Debug)]
pub enum Test {
    Content(Content),
    DataAt { position: u32, relative: bool, negated: bool },
}

#[derive(Debug, Default)]
pub struct Content {
    pub bytes: Vec<u8>,
    pub no_case: bool,
    pub negated: bool,
    pub offset: Option<u32>,
    /// Counted from `offset`.
    pub depth: Option<u32>,
    /// Both counted from the end of the content before.
    pub distance: Option<i32>,
    pub within: Option<u32>,
    pub at_end: bool,
    pub fast: bool,
}

impl Content {
    pub fn relative(&self) -> bool {
        self.distance.is_some() || self.within.is_some()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Range<T> {
    pub low: T,
    pub high: T,
}

/// An inclusive range, or everything outside it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Number {
    range: Range<u32>,
    negated: bool,
    not_zero: bool,
}

impl Number {
    pub fn matches(&self, value: u32) -> bool {
        let inside = self.range.low <= value && value <= self.range.high;
        inside != self.negated && !(self.not_zero && value == 0)
    }
}

/// TCP flags as in `flags:S,CE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Flags {
    wanted: u8,
    looked_at: u8,
    how: FlagsHow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FlagsHow {
    Exactly,
    AllOf,
    AnyOf,
    NotAllOf,
}

impl Flags {
    pub fn matches(&self, flags: u8) -> bool {
        if self.wanted == 0 {
            return (flags == 0) != (self.how == FlagsHow::NotAllOf);
        }
        let flags = flags & self.looked_at;
        match self.how {
            FlagsHow::Exactly => flags == self.wanted,
            FlagsHow::AllOf => flags & self.wanted == self.wanted,
            FlagsHow::AnyOf => flags & self.wanted != 0,
            FlagsHow::NotAllOf => flags & self.wanted != self.wanted,
        }
    }
}

/// `any`, a single range, or a list with exceptions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Set<T> {
    Any,
    One(T),
    /// In one of `include` (or anything if there is none), in none of `exclude`.
    List {
        include: Vec<Set<T>>,
        exclude: Vec<Set<T>>,
    },
}

impl<T: Copy + PartialOrd> Set<Range<T>> {
    pub fn contains(&self, value: T) -> bool {
        match self {
            Set::Any => true,
            Set::One(range) => range.low <= value && value <= range.high,
            Set::List { include, exclude } => {
                (include.is_empty() || include.iter().any(|s| s.contains(value)))
                    && !exclude.iter().any(|s| s.contains(value))
            }
        }
    }
}

/// IPv4 addresses are kept in the range for IPv4 inside IPv6.
pub fn number(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v4) => u128::from(v4.to_ipv6_mapped()),
        IpAddr::V6(v6) => u128::from(v6),
    }
}

/// What the configuration says about names that rules use.
#[derive(Default)]
pub struct Names {
    pub addresses: HashMap<String, String>,
    pub ports: HashMap<String, String>,
    /// Class to description and priority, from a `classification.config`.
    pub classes: HashMap<String, (String, u32)>,
}

impl Names {
    /// Lines such as `config classification: name,Description,1`.
    pub fn add_classes(&mut self, text: &str) {
        for line in text.lines() {
            let Some(rest) = line.trim().strip_prefix("config classification:") else { continue };
            let mut fields = rest.split(',').map(str::trim);
            if let (Some(name), Some(description), Some(Ok(priority))) =
                (fields.next(), fields.next(), fields.next().map(str::parse))
            {
                self.classes.insert(name.to_string(), (description.to_string(), priority));
            }
        }
    }
}

type Parsed<T> = Result<T, String>;

const MAX_NESTING: usize = 8;

fn parse_set<T>(
    text: &str,
    names: &HashMap<String, String>,
    item: &dyn Fn(&str) -> Parsed<Set<T>>,
    depth: usize,
) -> Parsed<Set<T>> {
    let text = text.trim();
    if depth > MAX_NESTING {
        return Err("address or port lists are nested too deeply".into());
    }
    if let Some(rest) = text.strip_prefix('!') {
        if rest.trim_start().starts_with('!') {
            return Err(format!("cannot read `{text}`"));
        }
        return match parse_set(rest, names, item, depth + 1)? {
            Set::Any => Err("`!any` matches nothing".into()),
            other => Ok(Set::List { include: vec![], exclude: vec![other] }),
        };
    }
    if text.eq_ignore_ascii_case("any") {
        return Ok(Set::Any);
    }
    if let Some(name) = text.strip_prefix('$') {
        let value = names.get(name).ok_or_else(|| format!("${name} is not set"))?;
        return parse_set(value, names, item, depth + 1);
    }
    let list = match text.strip_prefix('[') {
        Some(rest) => rest.strip_suffix(']').ok_or_else(|| format!("cannot read `{text}`"))?,
        // Values from the configuration may leave out the brackets.
        None if text.contains(',') => text,
        None => return item(text),
    };
    let (mut include, mut exclude) = (Vec::new(), Vec::new());
    for entry in split_outside_brackets(list, |c| c == ',') {
        let entry = entry.trim();
        if entry.is_empty() {
            return Err(format!("empty entry in `{text}`"));
        }
        match entry.strip_prefix('!') {
            Some(_) => match parse_set(entry, names, item, depth + 1)? {
                Set::List { exclude: inner, .. } => exclude.extend(inner),
                _ => return Err(format!("cannot read `{entry}`")),
            },
            None => include.push(parse_set(entry, names, item, depth + 1)?),
        }
    }
    Ok(Set::List { include, exclude })
}

fn split_outside_brackets(text: &str, separator: impl Fn(char) -> bool) -> Vec<&str> {
    let (mut depth, mut start, mut out) = (0usize, 0, Vec::new());
    for (i, c) in text.char_indices() {
        match c {
            '[' => depth += 1,
            ']' => depth = depth.saturating_sub(1),
            _ if depth == 0 && separator(c) => {
                out.push(text.get(start..i).unwrap_or_default());
                start = i + c.len_utf8();
            }
            _ => {}
        }
    }
    out.push(text.get(start..).unwrap_or_default());
    out
}

pub fn parse_addresses(text: &str, names: &Names) -> Parsed<Set<Range<u128>>> {
    parse_set(text, &names.addresses, &address, 0)
}

pub fn parse_ports(text: &str, names: &Names) -> Parsed<Set<Range<u16>>> {
    parse_set(text, &names.ports, &|text| port_range(text).map(Set::One), 0)
}

/// Where `number` puts the IPv4 addresses.
const IPV4: Range<u128> = Range { low: 0xffff << 32, high: (0xffff << 32) + u32::MAX as u128 };

fn address(text: &str) -> Parsed<Set<Range<u128>>> {
    let range = address_range(text)?;
    if !text.contains(':') || range.high < IPV4.low || range.low > IPV4.high {
        return Ok(Set::One(range));
    }
    if IPV4.low <= range.low && range.high <= IPV4.high {
        return Err(format!("write `{text}` as an IPv4 address"));
    }
    // `::/0` is every IPv6 address, but no IPv4 address.
    Ok(Set::List { include: vec![Set::One(range)], exclude: vec![Set::One(IPV4)] })
}

fn address_range(text: &str) -> Parsed<Range<u128>> {
    let wrong = || format!("`{text}` is not an address");
    let one = |t: &str| t.trim().parse::<IpAddr>().map_err(|_| wrong());
    if let Some((low, high)) = text.split_once('-') {
        let (low, high) = (one(low)?, one(high)?);
        if low.is_ipv4() != high.is_ipv4() || low > high {
            return Err(wrong());
        }
        return Ok(Range { low: number(low), high: number(high) });
    }
    let (ip, bits) = match text.split_once('/') {
        Some((ip, bits)) => (one(ip)?, Some(bits.parse::<u32>().map_err(|_| wrong())?)),
        None => (one(text)?, None),
    };
    let size = if ip.is_ipv4() { 32 } else { 128 };
    let free = size - bits.unwrap_or(size).min(size);
    if bits.is_some_and(|b| b > size) {
        return Err(wrong());
    }
    let hosts = if free == 128 { u128::MAX } else { (1u128 << free) - 1 };
    Ok(Range { low: number(ip) & !hosts, high: number(ip) | hosts })
}

fn port_range(text: &str) -> Parsed<Range<u16>> {
    let wrong = || format!("`{text}` is not a port");
    let one = |t: &str, open: u16| match t.trim() {
        "" => Ok(open),
        t => t.parse::<u16>().map_err(|_| wrong()),
    };
    let (low, high) = match text.split_once(':') {
        Some((low, high)) if !(low.is_empty() && high.is_empty()) => {
            (one(low, 0)?, one(high, u16::MAX)?)
        }
        Some(_) => return Err(wrong()),
        None => {
            let port = text.parse::<u16>().map_err(|_| wrong())?;
            (port, port)
        }
    };
    if low > high {
        return Err(wrong());
    }
    Ok(Range { low, high })
}

/// `5`, `!5`, `<5`, `>5`, `<=5`, `>=5` or `5<>9` (6 to 8).
fn number_range(keyword: &str, text: &str, max: u32) -> Parsed<Number> {
    let text = text.trim();
    let wrong = || format!("cannot read `{keyword}:{text}`");
    let value = |t: &str| match t.trim().parse::<u32>() {
        Ok(v) if v <= max => Ok(v),
        _ => Err(wrong()),
    };
    let mut negated = false;
    let (low, high) = if let Some((low, high)) = text.split_once("<>") {
        (value(low)? + 1, value(high)?.checked_sub(1).ok_or_else(wrong)?)
    } else if let Some(rest) = text.strip_prefix("<=") {
        (0, value(rest)?)
    } else if let Some(rest) = text.strip_prefix(">=") {
        (value(rest)?, u32::MAX)
    } else if let Some(rest) = text.strip_prefix('<') {
        (0, value(rest)?.checked_sub(1).ok_or_else(wrong)?)
    } else if let Some(rest) = text.strip_prefix('>') {
        (value(rest)? + 1, u32::MAX)
    } else {
        let rest = text.strip_prefix('!');
        negated = rest.is_some();
        let v = value(rest.unwrap_or(text))?;
        (v, v)
    };
    if low > high {
        return Err(wrong());
    }
    Ok(Number { range: Range { low, high }, negated, not_zero: false })
}

fn tcp_flags(text: &str) -> Parsed<Flags> {
    let wrong = || format!("cannot read `flags:{text}`");
    let bits = |t: &str| {
        t.trim().chars().try_fold(0u8, |bits, c| {
            Ok(bits
                | match c.to_ascii_uppercase() {
                    'F' => 0x01,
                    'S' => 0x02,
                    'R' => 0x04,
                    'P' => 0x08,
                    'A' => 0x10,
                    'U' => 0x20,
                    'E' | '2' => 0x40,
                    'C' | '1' => 0x80,
                    '0' => 0,
                    _ => return Err(wrong()),
                })
        })
    };
    let (wanted, ignored) = match text.split_once(',') {
        Some((wanted, ignored)) => (wanted.trim(), bits(ignored)?),
        None => (text.trim(), 0),
    };
    let (how, letters) = match wanted.chars().next() {
        Some('+') => (FlagsHow::AllOf, wanted.get(1..)),
        Some('*') => (FlagsHow::AnyOf, wanted.get(1..)),
        Some('!') => (FlagsHow::NotAllOf, wanted.get(1..)),
        _ => (FlagsHow::Exactly, Some(wanted)),
    };
    let letters = letters.filter(|l| !l.is_empty()).ok_or_else(wrong)?;
    Ok(Flags { wanted: bits(letters)?, looked_at: !ignored, how })
}

/// `type limit, track by_src, count 1, seconds 60`
fn limit(keyword: &str, text: &str) -> Parsed<Limit> {
    let wrong = || format!("cannot read `{keyword}:{text}`");
    let filter = keyword == "detection_filter";
    let mut kind = filter.then_some(LimitKind::Filter);
    let (mut track, mut count, mut seconds) = (None, None, None);
    for field in text.split(',') {
        let (name, value) = field.trim().split_once(' ').ok_or_else(wrong)?;
        let value = value.trim();
        match name {
            "type" if !filter => {
                kind = Some(match value {
                    "limit" => LimitKind::Limit,
                    "threshold" => LimitKind::Threshold,
                    "both" => LimitKind::Both,
                    _ => return Err(wrong()),
                })
            }
            "track" => {
                track = Some(match value {
                    "by_src" => Track::Source,
                    "by_dst" => Track::Destination,
                    "by_both" => Track::Pair,
                    "by_rule" => Track::Rule,
                    _ => return Err(format!("`{keyword}` with `track {value}` is not supported")),
                })
            }
            "count" => count = value.parse().ok().filter(|n| *n > 0),
            "seconds" => seconds = value.parse().ok().filter(|n| *n > 0),
            _ => return Err(wrong()),
        }
    }
    match (kind, track, count, seconds) {
        (Some(kind), Some(track), Some(count), Some(seconds)) => {
            Ok(Limit { kind, track, count, seconds })
        }
        _ => Err(wrong()),
    }
}

/// Text in quotes, with `\"`, `\;`, `\\` and `\:` undone.
fn quoted(text: &str) -> Option<&str> {
    text.trim().strip_prefix('"')?.strip_suffix('"')
}

fn unescape(text: &str) -> String {
    let mut out = String::new();
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        out.push(if c == '\\' { chars.next().unwrap_or(c) } else { c });
    }
    out
}

/// `"GET|20 2f|"`: text, with bytes in hexadecimal between bars.
fn content_bytes(text: &str) -> Parsed<Vec<u8>> {
    let wrong = || format!("cannot read `content:{text}`");
    let inner = quoted(text).ok_or_else(wrong)?;
    let mut out = Vec::new();
    let mut chars = inner.chars();
    let mut hex = false;
    let mut half: Option<u8> = None;
    let mut utf8 = [0u8; 4];
    while let Some(c) = chars.next() {
        match c {
            '|' if half.is_none() => hex = !hex,
            ' ' if hex && half.is_none() => {}
            _ if hex => {
                let digit = c.to_digit(16).ok_or_else(wrong)? as u8;
                half = match half {
                    None => Some(digit),
                    Some(high) => {
                        out.push(high << 4 | digit);
                        None
                    }
                };
            }
            '"' => return Err(wrong()),
            '\\' => match chars.next() {
                Some(c @ ('"' | ';' | '\\' | ':')) => out.push(c as u8),
                _ => return Err(wrong()),
            },
            _ => out.extend_from_slice(c.encode_utf8(&mut utf8).as_bytes()),
        }
    }
    if hex || out.is_empty() || out.len() > 1024 {
        return Err(wrong());
    }
    Ok(out)
}

/// Suricata looks at every one of them. Here only one has a place, and to
/// ignore the others would make the rule match more than it should.
fn once<T>(place: &mut Option<T>, value: T, name: &str) -> Parsed<()> {
    match place.replace(value) {
        None => Ok(()),
        Some(_) => Err(format!("a second `{name}` is not supported")),
    }
}

/// `name:value;` pairs. A `;` inside quotes or after a backslash does not end
/// an option.
fn options(text: &str) -> Parsed<Vec<(&str, Option<&str>)>> {
    let (mut out, mut start) = (Vec::new(), 0);
    let (mut in_quotes, mut escaped) = (false, false);
    for (i, c) in text.char_indices() {
        match c {
            _ if escaped => escaped = false,
            '\\' => escaped = true,
            '"' => in_quotes = !in_quotes,
            ';' if !in_quotes => {
                let option = text.get(start..i).unwrap_or_default().trim();
                start = i + 1;
                match option.split_once(':') {
                    Some((name, value)) => out.push((name.trim(), Some(value.trim()))),
                    None if option.is_empty() => {}
                    None => out.push((option, None)),
                }
            }
            _ => {}
        }
    }
    if !text.get(start..).unwrap_or_default().trim().is_empty() {
        return Err("an option does not end with `;`".into());
    }
    Ok(out)
}

pub fn parse_rule(line: &str, names: &Names) -> Parsed<Rule> {
    let (header, body) = line.split_once('(').ok_or("the options in brackets are missing")?;
    let body = body.trim_end().strip_suffix(')').ok_or("the closing bracket is missing")?;
    let words: Vec<&str> = split_outside_brackets(header, char::is_whitespace)
        .into_iter()
        .filter(|w| !w.is_empty())
        .collect();
    let [action, proto, src, src_port, arrow, dst, dst_port] = words.as_slice() else {
        return Err("the part before the brackets needs seven words".into());
    };
    let action = match *action {
        "alert" => Action::Alert,
        "drop" => Action::Drop,
        "reject" | "rejectsrc" | "rejectdst" | "rejectboth" => Action::Reject,
        other => return Err(format!("the action `{other}` is not supported")),
    };
    let (proto, app) = match *proto {
        "ip" => (Proto::Any, None),
        "tcp" => (Proto::Tcp, None),
        "udp" => (Proto::Udp, None),
        "icmp" => (Proto::Icmp, None),
        "dns" => (Proto::Udp, Some(App::Dns)),
        "http" | "http1" => (Proto::Tcp, Some(App::Http)),
        "tls" => (Proto::Tcp, Some(App::Tls)),
        other => return Err(format!("the protocol `{other}` is not supported")),
    };
    let both_ways = match *arrow {
        "->" => false,
        "<>" => true,
        other => return Err(format!("cannot read the direction `{other}`")),
    };
    let mut rule = Rule {
        sid: 0,
        gid: 1,
        rev: 0,
        message: String::new(),
        category: String::new(),
        severity: 3,
        action,
        proto,
        app,
        src: parse_addresses(src, names)?,
        src_port: parse_ports(src_port, names)?,
        dst: parse_addresses(dst, names)?,
        dst_port: parse_ports(dst_port, names)?,
        both_ways,
        direction: None,
        established: None,
        flags: None,
        payload_size: None,
        icmp_type: None,
        icmp_code: None,
        limit: None,
        parts: Vec::new(),
        kind: Kind::Connection,
    };
    if matches!(proto, Proto::Any | Proto::Icmp)
        && (rule.src_port != Set::Any || rule.dst_port != Set::Any)
    {
        return Err("ports need the protocol `tcp` or `udp`".into());
    }
    read_options(&mut rule, body, names)?;
    check(&mut rule)?;
    Ok(rule)
}

fn read_options(rule: &mut Rule, body: &str, names: &Names) -> Parsed<()> {
    let mut parts: Vec<Part> = Vec::new();
    let mut priority = None;
    for (name, value) in options(body)? {
        let text = value.unwrap_or_default();
        let wrong = || format!("cannot read `{name}:{text}`");
        let whole = || text.parse::<u32>().map_err(|_| wrong());
        if let Some(buffer) = Buffer::named(name) {
            parts.push(Part::new(buffer));
            continue;
        }
        match name {
            "msg" => rule.message = unescape(quoted(text).ok_or_else(wrong)?),
            "sid" => rule.sid = whole()?,
            "gid" => rule.gid = whole()?,
            "rev" => rule.rev = whole()?,
            "priority" => priority = Some(whole()?),
            "classtype" => match names.classes.get(text) {
                Some((description, severity)) => {
                    rule.category = description.clone();
                    rule.severity = *severity;
                }
                None => rule.category = text.to_string(),
            },
            "reference" | "metadata" | "target" => {}
            "flow" => rule.read_flow(text)?,
            "flags" => once(&mut rule.flags, tcp_flags(text)?, name)?,
            "dsize" => {
                let mut size = number_range(name, text, 65_535)?;
                // As in Suricata, `dsize:!5` is not about packets without data.
                size.not_zero = size.negated;
                once(&mut rule.payload_size, size, name)?;
            }
            "itype" => once(&mut rule.icmp_type, number_range(name, text, 255)?, name)?,
            "icode" => once(&mut rule.icmp_code, number_range(name, text, 255)?, name)?,
            "threshold" | "detection_filter" => {
                once(&mut rule.limit, limit(name, text)?, "threshold` or `detection_filter")?;
            }
            "content" | "isdataat" | "bsize" | "dotprefix" | "to_lowercase" => {
                if parts.is_empty() {
                    parts.push(Part::new(Buffer::Payload));
                }
                parts.last_mut().ok_or_else(wrong)?.read(name, text)?;
            }
            "nocase" | "offset" | "depth" | "distance" | "within" | "startswith" | "endswith"
            | "fast_pattern" | "rawbytes" => {
                match parts.last_mut().and_then(|part| part.tests.last_mut()) {
                    Some(Test::Content(content)) => content.read(name, text)?,
                    _ => return Err(format!("`{name}` does not follow a `content`")),
                }
            }
            other => return Err(format!("`{other}` is not supported")),
        }
    }
    if let Some(priority) = priority {
        rule.severity = priority;
    }
    parts.into_iter().try_for_each(|part| rule.add(part))
}

impl Rule {
    /// The conditions on a buffer are kept together, even if the rule goes
    /// back and forth, because a position may count from the content before.
    fn add(&mut self, part: Part) -> Parsed<()> {
        let same = |p: &&mut Part| {
            (p.buffer, p.dot_prefix, p.lower_case)
                == (part.buffer, part.dot_prefix, part.lower_case)
        };
        match self.parts.iter_mut().find(same) {
            Some(known) => {
                known.tests.extend(part.tests);
                part.size.map_or(Ok(()), |size| once(&mut known.size, size, "bsize"))
            }
            None => {
                self.parts.push(part);
                Ok(())
            }
        }
    }

    fn read_flow(&mut self, text: &str) -> Parsed<()> {
        for word in text.split(',').map(str::trim) {
            let direction = match word {
                "to_server" | "from_client" => Direction::ToServer,
                "to_client" | "from_server" => Direction::ToClient,
                "established" | "not_established" => {
                    once(&mut self.established, word == "established", "established")?;
                    continue;
                }
                "stateless" => continue,
                other => return Err(format!("`flow:{other}` is not supported")),
            };
            once(
                &mut self.direction,
                direction,
                "flow` with a direction, `to_server` or `to_client",
            )?;
        }
        Ok(())
    }
}

impl Part {
    fn new(buffer: Buffer) -> Part {
        Part { buffer, dot_prefix: false, lower_case: false, size: None, tests: Vec::new() }
    }

    fn read(&mut self, name: &str, text: &str) -> Parsed<()> {
        match name {
            "content" => {
                let (negated, text) = match text.strip_prefix('!') {
                    Some(rest) => (true, rest),
                    None => (false, text),
                };
                let bytes = content_bytes(text)?;
                self.tests.push(Test::Content(Content { bytes, negated, ..Content::default() }));
            }
            "isdataat" => {
                let (negated, text) = match text.strip_prefix('!') {
                    Some(rest) => (true, rest),
                    None => (false, text),
                };
                let mut words = text.split(',').map(str::trim);
                let position = words.next().and_then(|w| w.parse().ok());
                let position = position.ok_or_else(|| format!("cannot read `isdataat:{text}`"))?;
                let mut relative = false;
                for word in words {
                    match word {
                        "relative" => relative = true,
                        "rawbytes" => {}
                        _ => return Err(format!("cannot read `isdataat:{text}`")),
                    }
                }
                self.tests.push(Test::DataAt { position, relative, negated });
            }
            _ if self.buffer == Buffer::Payload => {
                return Err(format!("`{name}` needs a field such as `dns.query` before it"));
            }
            "bsize" => once(&mut self.size, number_range(name, text, u32::MAX - 1)?, name)?,
            _ if !self.tests.is_empty() => {
                return Err(format!("`{name}` has to come before the `content`"));
            }
            "dotprefix" => self.dot_prefix = true,
            _ => self.lower_case = true,
        }
        Ok(())
    }

    fn check(&self) -> Parsed<()> {
        let small_letters = self.lower_case || self.buffer == Buffer::HttpHost;
        for test in &self.tests {
            let Test::Content(content) = test else { continue };
            content.check()?;
            let capitals = content.bytes.iter().any(u8::is_ascii_uppercase);
            if small_letters && capitals && !content.no_case {
                return Err("capital letters in a `content` for text in small letters".into());
            }
        }
        Ok(())
    }
}

impl Content {
    fn read(&mut self, name: &str, text: &str) -> Parsed<()> {
        let wrong = || format!("cannot read `{name}:{text}`");
        let whole = || text.parse::<u32>().ok().filter(|n| *n <= 1 << 20).ok_or_else(wrong);
        match name {
            "nocase" => self.no_case = true,
            "fast_pattern" => self.fast = true,
            "offset" => once(&mut self.offset, whole()?, "offset` or `startswith")?,
            "depth" => once(&mut self.depth, whole()?, "depth` or `startswith")?,
            "within" => once(&mut self.within, whole()?, name)?,
            "distance" => {
                let n = text.parse::<i32>().ok().filter(|n| n.unsigned_abs() <= 1 << 20);
                once(&mut self.distance, n.ok_or_else(wrong)?, name)?;
            }
            "startswith" => {
                once(&mut self.offset, 0, "offset` or `startswith")?;
                once(&mut self.depth, self.bytes.len() as u32, "depth` or `startswith")?;
            }
            "endswith" => self.at_end = true,
            _ => {}
        }
        Ok(())
    }

    fn check(&self) -> Parsed<()> {
        let length = self.bytes.len() as u32;
        if self.relative() && (self.offset.is_some() || self.depth.is_some()) {
            return Err("`offset` or `depth` together with `distance` or `within`".into());
        }
        if self.at_end && (self.relative() || self.offset.is_some_and(|o| o > 0)) {
            return Err("`endswith` together with a position".into());
        }
        if self.depth.or(self.within).is_some_and(|n| n < length) {
            return Err("a `content` is longer than its `depth` or `within`".into());
        }
        Ok(())
    }
}

/// Decides when the rule is looked at, and refuses combinations that this
/// program would get wrong.
fn check(rule: &mut Rule) -> Parsed<()> {
    if rule.sid == 0 {
        return Err("`sid` is missing".into());
    }
    let contents = || {
        rule.parts.iter().flat_map(|p| &p.tests).filter_map(|t| match t {
            Test::Content(c) => Some(c),
            Test::DataAt { .. } => None,
        })
    };
    rule.parts.iter().try_for_each(Part::check)?;
    let has_content = contents().any(|c| !c.negated);
    // A stream is only read once the connection is established.
    let one_packet = rule.flags.is_some()
        || rule.payload_size.is_some()
        || rule.established == Some(false)
        || rule.icmp_type.is_some()
        || rule.icmp_code.is_some();
    if rule.flags.is_some() && rule.proto != Proto::Tcp {
        return Err("`flags` needs the protocol `tcp`".into());
    }
    if (rule.icmp_type.is_some() || rule.icmp_code.is_some()) && rule.proto != Proto::Icmp {
        return Err("`itype` and `icode` need the protocol `icmp`".into());
    }
    let mut fields = rule.parts.iter().map(|p| p.buffer.app());
    let kind = match fields.next() {
        None if rule.app.is_some() => {
            return Err("a rule for an application protocol needs a `content`".into())
        }
        None if one_packet || rule.limit.is_some() => Kind::Packet,
        None => Kind::Connection,
        Some(first) if fields.any(|other| other != first) => {
            return Err("mixes the payload or fields of different protocols".into())
        }
        // Suricata looks for such a `content` in connections of that protocol
        // only.
        Some(None) if rule.app.is_some() => {
            return Err("a rule for an application protocol needs a field such as `http.uri`".into())
        }
        Some(_) if !has_content => return Err("has no `content` to look for".into()),
        Some(None) if one_packet => Kind::PacketPayload,
        Some(None) => Kind::Payload,
        Some(Some(_)) if one_packet => {
            return Err("mixes protocol fields with conditions on a packet".into())
        }
        Some(Some(app)) => Kind::Fields(app),
    };
    if let Kind::Fields(app) = kind {
        let transport = if app == App::Dns { Proto::Udp } else { Proto::Tcp };
        if rule.app.is_some_and(|a| a != app)
            || (rule.proto != transport && rule.proto != Proto::Any)
        {
            return Err("the protocol does not go with the field".into());
        }
        // The names are in requests only.
        if rule.direction == Some(Direction::ToClient) {
            return Err("the field is only read in requests to a server".into());
        }
    }
    rule.kind = kind;
    Ok(())
}

pub struct Skipped {
    pub place: String,
    pub reason: String,
}

#[derive(Default)]
pub struct RuleSet {
    pub rules: Vec<Rule>,
    pub skipped: Vec<Skipped>,
    known: HashSet<(u32, u32)>,
}

impl RuleSet {
    /// Adds the rules in `text`. `file` is used in messages.
    pub fn add(&mut self, file: &str, text: &[u8], names: &Names) {
        let mut whole = String::new();
        let mut first = 0;
        for (i, line) in text.split(|b| *b == b'\n').enumerate() {
            if whole.is_empty() {
                first = i + 1;
            }
            let line = match std::str::from_utf8(line) {
                Ok(line) => line.trim(),
                Err(_) => {
                    self.skip(file, i + 1, "is not UTF-8 text".into());
                    whole.clear();
                    continue;
                }
            };
            // A backslash at the end joins the next line.
            if let Some(start) = line.strip_suffix('\\') {
                whole.push_str(start);
                continue;
            }
            whole.push_str(line);
            let rule = std::mem::take(&mut whole);
            if !rule.is_empty() && !rule.starts_with('#') {
                self.add_rule(file, first, &rule, names);
            }
        }
        if !whole.is_empty() {
            self.skip(file, first, "the last line ends with a backslash".into());
        }
    }

    fn add_rule(&mut self, file: &str, line: usize, text: &str, names: &Names) {
        match parse_rule(text, names) {
            Ok(rule) if self.known.insert((rule.gid, rule.sid)) => self.rules.push(rule),
            Ok(rule) => self.skip(file, line, format!("sid {} is used twice", rule.sid)),
            Err(reason) => self.skip(file, line, reason),
        }
    }

    fn skip(&mut self, file: &str, line: usize, reason: String) {
        self.skipped.push(Skipped { place: format!("{file}:{line}"), reason });
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn names() -> Names {
        let mut names = Names::default();
        for (name, value) in [
            ("HOME_NET", "[10.0.0.0/8,!10.9.0.0/16]"),
            ("EXTERNAL_NET", "!$HOME_NET"),
            ("LOOP", "[$LOOP]"),
        ] {
            names.addresses.insert(name.into(), value.into());
        }
        names.ports.insert("HTTP_PORTS".into(), "80,8000:8080".into());
        names.add_classes("# classes\nconfig classification: web-attack,Web Attack,1\nnonsense\n");
        names
    }

    fn parse(header: &str, options: &str) -> Parsed<Rule> {
        parse_rule(&format!("alert {header} ({options} sid:7;)"), &names())
    }

    #[test]
    fn reads_every_part_of_a_rule() {
        let rule = parse_rule(
            r#"drop tcp $EXTERNAL_NET any -> $HOME_NET $HTTP_PORTS (msg:"A \"b\"\; c:\\d"; \
            flow:established,to_server; content:"G|45 5420|/\;"; offset:1; depth:9; nocase; \
            content:!"x"; distance:-2; within:5; isdataat:!4,relative; classtype:web-attack; \
            reference:url,example.com/a; metadata:created_at 2026; \
            threshold:type both, track by_src, count 5, seconds 60; sid:10; gid:2; rev:3;)"#
                .replace("\\\n", "")
                .as_str(),
            &names(),
        )
        .unwrap();
        assert_eq!((rule.sid, rule.gid, rule.rev), (10, 2, 3));
        assert_eq!(rule.message, r#"A "b"; c:\d"#);
        assert_eq!((rule.category.as_str(), rule.severity), ("Web Attack", 1));
        assert_eq!((rule.action, rule.proto, rule.kind), (Action::Drop, Proto::Tcp, Kind::Payload));
        assert_eq!((rule.direction, rule.established), (Some(Direction::ToServer), Some(true)));
        assert!(!rule.both_ways && rule.app.is_none() && rule.flags.is_none());
        let limit = rule.limit.unwrap();
        assert_eq!((limit.count, limit.seconds), (5, 60));
        assert!(limit.kind == LimitKind::Both && limit.track == Track::Source);
        let [part] = rule.parts.as_slice() else { panic!("{:?}", rule.parts) };
        let [Test::Content(a), Test::Content(b), Test::DataAt { position, relative, negated }] =
            part.tests.as_slice()
        else {
            panic!("{:?}", part.tests)
        };
        assert_eq!(a.bytes, b"GET /;");
        assert_eq!((a.offset, a.depth, a.no_case, a.negated), (Some(1), Some(9), true, false));
        assert_eq!((b.distance, b.within, b.no_case, b.negated), (Some(-2), Some(5), false, true));
        assert_eq!((*position, *relative, *negated), (4, true, true));
    }

    #[test]
    fn a_priority_wins_over_the_class() {
        for options in ["priority:2; classtype:web-attack;", "classtype:web-attack; priority:2;"] {
            assert_eq!(parse("tcp any any -> any any", options).unwrap().severity, 2);
        }
        let rule = parse("tcp any any -> any any", "classtype:unknown-class;").unwrap();
        assert_eq!((rule.category.as_str(), rule.severity), ("unknown-class", 3));
    }

    #[test]
    fn addresses() {
        let table = [
            ("any", "1.2.3.4 ::1", ""),
            ("1.2.3.4", "1.2.3.4", "1.2.3.5 ::102:304"),
            ("1.2.3.4/24", "1.2.3.0 1.2.3.255", "1.2.4.0 1.2.2.255"),
            ("0.0.0.0/0", "0.0.0.0 255.255.255.255", "::1 fe80::1"),
            ("::/0", "::1 ::fffe:ffff:ffff ::1:0:0:0", "1.2.3.4 0.0.0.0 255.255.255.255"),
            ("!::/0", "1.2.3.4", "::1"),
            ("[::/0,!fe80::/10]", "::1", "fe80::1 1.2.3.4"),
            ("::-1::", "::1 1::", "1.2.3.4 1::1"),
            ("fe80::/10", "fe80::1 febf::1", "fec0::1 1.2.3.4"),
            ("1.1.1.1-1.1.1.3", "1.1.1.1 1.1.1.3", "1.1.1.0 1.1.1.4"),
            ("!1.2.3.4", "1.2.3.5 ::1", "1.2.3.4"),
            ("[1.1.1.1, 2.2.2.0/24]", "1.1.1.1 2.2.2.9", "1.1.1.2"),
            ("[1.1.1.0/24,!1.1.1.7]", "1.1.1.1", "1.1.1.7 2.2.2.2"),
            ("[1.1.0.0/16,![1.1.1.0/24,!1.1.1.7]]", "1.1.2.1 1.1.1.7", "1.1.1.1 2.2.2.2"),
            ("![1.1.1.1,2.2.2.2]", "3.3.3.3", "1.1.1.1 2.2.2.2"),
            ("$HOME_NET", "10.1.1.1", "10.9.1.1 11.1.1.1"),
            ("$EXTERNAL_NET", "10.9.1.1 11.1.1.1", "10.1.1.1"),
            ("[$HOME_NET,1.1.1.1]", "10.1.1.1 1.1.1.1", "10.9.1.1"),
        ];
        for (text, inside, outside) in table {
            let set = parse_addresses(text, &names()).unwrap();
            for (list, expected) in [(inside, true), (outside, false)] {
                for ip in list.split(' ').filter(|ip| !ip.is_empty()) {
                    assert_eq!(set.contains(number(ip.parse().unwrap())), expected, "{ip} {text}");
                }
            }
        }
        for text in [
            "",
            "1.2.3",
            "1.2.3.4/33",
            "::1/129",
            "1.2.3.4/-1",
            "1.1.1.3-1.1.1.1",
            "1.1.1.1-::1",
            "[1.1.1.1",
            "[]",
            "[1.1.1.1,]",
            "!any",
            "!!1.1.1.1",
            "$NOBODY",
            "$LOOP",
            "example.com",
            "::ffff:1.2.3.4",
        ] {
            assert!(parse_addresses(text, &names()).is_err(), "{text}");
        }
    }

    #[test]
    fn ports() {
        let table: [(&str, &[u16], &[u16]); 7] = [
            ("any", &[0, 65535], &[]),
            ("80", &[80], &[79, 81]),
            ("80:82", &[80, 82], &[79, 83]),
            (":80", &[0, 80], &[81]),
            ("1024:", &[1024, 65535], &[1023]),
            ("[20:25,!22]", &[20, 25], &[22, 26]),
            ("!$HTTP_PORTS", &[81, 443], &[80, 8000, 8080]),
        ];
        for (text, inside, outside) in table {
            let rule = parse(&format!("tcp any any -> any {text}"), "").unwrap();
            assert!(inside.iter().all(|p| rule.dst_port.contains(*p)), "{text}");
            assert!(!outside.iter().any(|p| rule.dst_port.contains(*p)), "{text}");
        }
        for text in ["65536", ":", "82:80", "http", "80-90", "-1"] {
            assert!(parse(&format!("tcp any any -> any {text}"), "").is_err(), "{text}");
        }
    }

    #[test]
    fn numbers() {
        let table: [(&str, &[u32], &[u32]); 8] = [
            ("5", &[5], &[0, 4, 6]),
            ("0", &[0], &[1]),
            ("!5", &[1, 4, 6], &[0, 5]),
            ("<5", &[0, 4], &[5]),
            ("> 5", &[6, 65535], &[0, 5]),
            ("<=5", &[0, 5], &[6]),
            (">=5", &[5, 65535], &[4]),
            ("5<>9", &[6, 8], &[5, 9]),
        ];
        for (text, inside, outside) in table {
            let rule = parse("udp any any -> any any", &format!("dsize:{text};")).unwrap();
            let size = rule.payload_size.unwrap();
            assert!(inside.iter().all(|n| size.matches(*n)), "{text}");
            assert!(!outside.iter().any(|n| size.matches(*n)), "{text}");
        }
        for text in ["", "x", "<0", "5<>6", "-1", "65536", "!<5", "4294967296"] {
            let rule = parse("udp any any -> any any", &format!("dsize:{text};"));
            assert!(rule.is_err(), "{text}");
        }
        // No code may be 0 as well.
        let rule = parse("icmp any any -> any any", "itype:8; icode:!1;").unwrap();
        assert!(rule.icmp_code.unwrap().matches(0));
    }

    #[test]
    fn flags() {
        const SYN: u8 = 0x02;
        const RST: u8 = 0x04;
        const ACK: u8 = 0x10;
        const CWR: u8 = 0x80;
        let table: [(&str, &[u8], &[u8]); 9] = [
            ("S", &[SYN], &[0, SYN | ACK, SYN | CWR]),
            ("SA", &[SYN | ACK], &[SYN, ACK]),
            ("+S", &[SYN, SYN | ACK], &[ACK]),
            ("*SR", &[SYN, RST | ACK], &[ACK, 0]),
            ("!A", &[0, SYN], &[ACK, SYN | ACK]),
            ("0", &[0], &[SYN]),
            ("!0", &[SYN], &[0]),
            ("S,CE", &[SYN, SYN | CWR], &[SYN | ACK]),
            ("S,12", &[SYN, SYN | CWR], &[SYN | ACK]),
        ];
        for (text, inside, outside) in table {
            let rule = parse("tcp any any -> any any", &format!("flags:{text};")).unwrap();
            let flags = rule.flags.unwrap();
            assert!(inside.iter().all(|f| flags.matches(*f)), "{text}");
            assert!(!outside.iter().any(|f| flags.matches(*f)), "{text}");
        }
    }

    #[test]
    fn when_a_rule_is_looked_at() {
        let table = [
            ("tcp any any -> any 23", "", Kind::Connection),
            ("tcp any any -> any 23", "flow:to_server,established;", Kind::Connection),
            ("tcp any any -> any 23", "flags:S;", Kind::Packet),
            ("udp any any -> any any", "dsize:>1000;", Kind::Packet),
            (
                "tcp any any -> any 22",
                "threshold:type both, track by_src, count 9, seconds 9;",
                Kind::Packet,
            ),
            ("tcp any any -> any any", r#"content:"a";"#, Kind::Payload),
            ("tcp any any -> any any", r#"content:"a"; dsize:<9;"#, Kind::PacketPayload),
            (
                "tcp any any -> any any",
                r#"flow:not_established; content:"a";"#,
                Kind::PacketPayload,
            ),
            ("icmp any any -> any any", r#"itype:8; content:"a";"#, Kind::PacketPayload),
            ("dns any any -> any any", r#"dns.query; content:"a";"#, Kind::Fields(App::Dns)),
            ("udp any any -> any 53", r#"dns.query; content:"a";"#, Kind::Fields(App::Dns)),
            ("tls any any -> any any", r#"tls.sni; content:"a";"#, Kind::Fields(App::Tls)),
            (
                "http any any -> any any",
                r#"http.uri; content:"a"; http.host; content:!"b"; http.uri; content:"c";"#,
                Kind::Fields(App::Http),
            ),
        ];
        for (header, options, kind) in table {
            let rule = parse(header, options).unwrap_or_else(|e| panic!("{options}: {e}"));
            assert_eq!(rule.kind, kind, "{header} {options}");
        }
    }

    #[test]
    fn refuses_what_it_would_get_wrong() {
        let table = [
            (r#"content:"a"; pcre:"/a/";"#, "`pcre` is not supported"),
            (r#"content:"a"; flowbits:set,x;"#, "`flowbits` is not supported"),
            (r#"content:"a"; http_uri;"#, "`http_uri` is not supported"),
            (r#"flow:established,only_stream; content:"a";"#, "`flow:only_stream`"),
            (r#"content:"";"#, "cannot read `content"),
            (r#"content:a;"#, "cannot read `content"),
            (r#"content:"|4|";"#, "cannot read `content"),
            (r#"content:"|41";"#, "cannot read `content"),
            (r#"content:"|4g|";"#, "cannot read `content"),
            (r#"content:"a\b";"#, "cannot read `content"),
            (r#"content:!"a";"#, "no `content` to look for"),
            (r#"isdataat:4;"#, "no `content` to look for"),
            ("offset:4;", "does not follow a `content`"),
            (r#"content:"abc"; depth:2;"#, "longer than its `depth`"),
            (r#"content:"abc"; content:"abc"; within:2;"#, "longer than its `depth`"),
            (r#"content:"a"; offset:1; distance:1;"#, "together with"),
            (r#"content:"a"; startswith; within:4;"#, "together with"),
            (r#"content:"a"; startswith; offset:1;"#, "a second `offset` or `startswith`"),
            (r#"content:"a"; startswith; depth:9;"#, "a second `depth` or `startswith`"),
            (r#"content:"a"; depth:9; startswith;"#, "a second `depth` or `startswith`"),
            (r#"content:"a"; offset:1; offset:2;"#, "a second `offset`"),
            (r#"content:"a"; within:1; within:2;"#, "a second `within`"),
            (r#"content:"a"; distance:1; distance:2;"#, "a second `distance`"),
            ("flags:+S; flags:!A;", "a second `flags`"),
            ("dsize:>10; dsize:<20;", "a second `dsize`"),
            ("flow:to_server; flow:to_client;", "a second `flow` with a direction"),
            ("flow:established,not_established;", "a second `established`"),
            (r#"dns.query; bsize:>2; content:"a"; dns.query; bsize:<9;"#, "a second `bsize`"),
            (r#"http.host; content:"A.example";"#, "capital letters"),
            (r#"dns.query; to_lowercase; content:!"A"; content:"b";"#, "capital letters"),
            (r#"content:"a"; offset:x;"#, "cannot read `offset:x`"),
            (r#"content:"a"; distance:99999999;"#, "cannot read `distance"),
            (r#"content:"a"; bsize:4;"#, "needs a field"),
            (r#"dns.query; content:"a"; dotprefix;"#, "before the `content`"),
            (r#"dns.query; content:"a"; tls.sni; content:"a";"#, "different protocols"),
            (r#"dns.query; content:"a"; dsize:4;"#, "conditions on a packet"),
            (r#"http.uri; content:"a"; flow:to_client;"#, "only read in requests"),
            ("threshold:type limit, track by_src, count 0, seconds 1;", "cannot read `threshold"),
            ("threshold:type limit, track by_src, count 1;", "cannot read `threshold"),
            ("detection_filter:track by_rule_x, count 1, seconds 1;", "is not supported"),
            ("flags:X;", "cannot read `flags"),
            ("flags:+;", "cannot read `flags"),
            ("itype:8;", "need the protocol `icmp`"),
            ("itype:>2; itype:<9;", "a second `itype`"),
            ("icode:1; icode:1;", "a second `icode`"),
            ("sid:x;", "cannot read `sid:x`"),
            ("msg:text;", "cannot read `msg"),
            ("flags:S", "`flags:S sid:7`"),
        ];
        for (options, reason) in table {
            let error = parse("ip any any -> any any", options)
                .or_else(|_| parse("tcp any any -> any any", options))
                .err()
                .unwrap_or_else(|| panic!("{options} was read"));
            assert!(error.contains(reason), "{options}: {error}");
        }
        for (line, reason) in [
            ("alert tcp any any -> any any", "brackets are missing"),
            ("alert tcp any any -> any any (sid:1;", "closing bracket"),
            ("alert tcp any any -> any any (sid:1)", "does not end with"),
            ("alert tcp any any -> any any (msg:\"x\";)", "`sid` is missing"),
            ("alert tcp any any -> any (sid:1;)", "seven words"),
            ("alert tcp any any <- any any (sid:1;)", "the direction"),
            ("pass tcp any any -> any any (sid:1;)", "the action `pass`"),
            ("alert smb any any -> any any (sid:1;)", "the protocol `smb`"),
            ("alert ip any 80 -> any any (sid:1;)", "ports need"),
            ("alert dns any any -> any any (sid:1;)", "needs a `content`"),
            ("alert http any any -> any any (content:\"a\"; sid:1;)", "needs a field such as"),
            ("alert udp any any -> any any (flags:S; sid:1;)", "`flags` needs"),
            ("alert tcp any any -> any any (dns.query; content:\"a\"; sid:1;)", "does not go with"),
        ] {
            let error = parse_rule(line, &names()).err().unwrap_or_else(|| panic!("{line}"));
            assert!(error.contains(reason), "{line}: {error}");
        }
    }

    #[test]
    fn fields_that_come_again() {
        let options = r#"dns.query; dotprefix; content:".evil.example"; endswith;
            dns.query; content:!"good.evil.example"; startswith; endswith;
            dns.query; dotprefix; to_lowercase; content:"x";
            dns.query; bsize:>4;
            dns.query; dotprefix; content:".a."; distance:0;
            dns.query; to_lowercase; content:"E"; nocase;"#;
        let rule = parse("dns any any -> any any", options).unwrap();
        let parts: Vec<_> = rule.parts.iter().map(|p| (p.dot_prefix, p.lower_case)).collect();
        assert_eq!(parts, [(true, false), (false, false), (true, true), (false, true)]);
        let tests: Vec<_> = rule.parts.iter().map(|p| p.tests.len()).collect();
        assert_eq!(tests, [2, 1, 1, 1]);
        assert!(rule.parts[1].size.is_some());
        assert!(matches!(&rule.parts[0].tests[1], Test::Content(c) if c.distance == Some(0)));
    }

    #[test]
    fn reads_a_file() {
        let text = b"# a comment\r\n\r\n\
            alert tcp any any -> any 1 (msg:\"one\"; \\\r\n   sid:1;)\r\n\
            # alert tcp any any -> any 1 (sid:9;)\n\
            alert tcp any any -> any 2 (sid:1;)\n\
            alert tcp any any -> any 3 (sid:1; gid:2;)\n\
            alert tcp any any -> any 4 (msg:\"\xff\"; sid:4;)\n\
            nonsense\n\
            alert tcp any any -> any 5 (sid:5;) \\";
        let mut set = RuleSet::default();
        set.add("a.rules", text, &names());
        let loaded: Vec<_> = set.rules.iter().map(|r| (r.gid, r.sid)).collect();
        assert_eq!(loaded, [(1, 1), (2, 1)]);
        assert_eq!(set.rules[0].message, "one");
        let skipped: Vec<_> = set.skipped.iter().map(|s| s.place.as_str()).collect();
        assert_eq!(skipped, ["a.rules:6", "a.rules:8", "a.rules:9", "a.rules:10"]);
        assert!(set.skipped[0].reason.contains("used twice"));
    }
}
