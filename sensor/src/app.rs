//! The few protocol fields that rules and flow records use: DNS names, the
//! server name in a TLS handshake, and the head of an HTTP request.
//!
//! TLS and HTTP come in pieces of any size. The readers here take each piece
//! once and keep only what they still need, so that nobody can make them read
//! the same bytes again and again.

use crate::reader::Reader;

/// Names kept per message. Real messages ask for one.
const MAX_NAMES: usize = 4;
/// No server takes a longer ClientHello, because its lists have to fit into it.
const MAX_HELLO: usize = 136 * 1024;
/// Empty TLS records in a row. OpenSSL allows 32.
const MAX_EMPTY: u8 = 64;
/// Bytes of an HTTP line that are looked at.
const MAX_LINE: usize = 64 * 1024;
/// A head this long is reported before it is complete, and again at the end if
/// there is more to say.
const LONG_HEAD: usize = 64 * 1024;

pub struct Dns {
    pub response: bool,
    /// 3 means that the name does not exist.
    pub code: u8,
    pub names: Vec<Vec<u8>>,
}

pub fn dns(message: &[u8]) -> Option<Dns> {
    let mut r = Reader::new(message);
    let _id = r.be16()?;
    let [high, low] = r.array()?;
    let questions = r.be16()?;
    r.take(6)?;
    // Standard queries only, which also keeps out most things that are not DNS.
    if high & 0x78 != 0 || questions == 0 {
        return None;
    }
    let mut names = Vec::new();
    for _ in 0..usize::from(questions).min(MAX_NAMES) {
        names.push(dns_name(message, &mut r)?);
        r.take(4)?;
    }
    Some(Dns { response: high & 0x80 != 0, code: low & 0x0f, names })
}

/// Labels joined with dots, as they are on the wire.
fn dns_name<'a>(message: &'a [u8], r: &mut Reader<'a>) -> Option<Vec<u8>> {
    let mut name = Vec::new();
    let mut jumped: Option<Reader<'_>> = None;
    for _ in 0..128 {
        let at = jumped.as_mut().unwrap_or(r);
        let length = at.u8()?;
        match length >> 6 {
            0 if length == 0 => return Some(name),
            0 => {
                let label = at.take(usize::from(length))?;
                if name.len() + label.len() > 255 {
                    return None;
                }
                if !name.is_empty() {
                    name.push(b'.');
                }
                name.extend_from_slice(label);
            }
            3 => {
                let offset = usize::from(length & 0x3f) << 8 | usize::from(at.u8()?);
                jumped = Some(Reader::new(message.get(offset..)?));
            }
            _ => return None,
        }
    }
    None
}

/// Finds its way through TLS records. Their headers are never encrypted.
#[derive(Default)]
pub struct Records {
    /// Type, version and length of the record, as far as they have arrived.
    header: [u8; 5],
    have: usize,
    /// Bytes of the record that have not arrived.
    left: usize,
    /// Empty records in a row.
    empty: u8,
}

impl Records {
    /// Reads on, and calls `found` with the type and the content of each record
    /// or a part of it. Returns `false` if something is not a record. Then the
    /// next piece is expected to start with one.
    pub fn read(&mut self, mut data: &[u8], mut found: impl FnMut(u8, &[u8])) -> bool {
        while let Some((first, rest)) = data.split_first() {
            if self.left > 0 {
                let (part, rest) = data.split_at(self.left.min(data.len()));
                self.left -= part.len();
                data = rest;
                found(self.header.first().copied().unwrap_or(0), part);
                continue;
            }
            if self.have >= self.header.len() {
                self.have = 0;
            }
            if let Some(byte) = self.header.get_mut(self.have) {
                *byte = *first;
            }
            self.have += 1;
            data = rest;
            let [kind, version, _, high, low] = self.header;
            let length = usize::from(u16::from_be_bytes([high, low]));
            let good = match self.have {
                1 => (20..=24).contains(&kind),
                2 => version == 3,
                5 => {
                    self.left = length;
                    self.empty = if length == 0 { self.empty + 1 } else { 0 };
                    // Encryption may add up to 2 KiB to the 16.
                    length <= (16 + 2) * 1024 && self.empty < MAX_EMPTY
                }
                _ => true,
            };
            if !good {
                *self = Records::default();
                return false;
            }
        }
        true
    }

    /// Goes on after bytes that are missing.
    pub fn skip(&mut self, missing: u64) {
        match (self.left as u64).checked_sub(missing) {
            Some(left) => self.left = left as usize,
            None => *self = Records::default(),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Hello {
    NotTls,
    /// Looks like TLS so far, but the message is not complete.
    More,
    /// The server name, if there is one.
    Done(Option<Vec<u8>>),
}

/// Reads on in the first message of a client. `message` holds what has come
/// before of it.
pub fn client_hello(records: &mut Records, message: &mut Vec<u8>, data: &[u8]) -> Hello {
    let mut handshake = true;
    let good = records.read(data, |kind, part| {
        handshake &= kind == 22 || is_whole(message);
        if handshake && message.len() < MAX_HELLO {
            message.extend_from_slice(part);
        }
    });
    // Type 1 is a ClientHello.
    if is_whole(message) || message.len() >= MAX_HELLO {
        Hello::Done(server_name(message))
    } else if !good || !handshake || message.first().is_some_and(|kind| *kind != 1) {
        Hello::NotTls
    } else {
        Hello::More
    }
}

fn is_whole(message: &[u8]) -> bool {
    let mut r = Reader::new(message);
    r.u8() == Some(1) && r.be24().is_some_and(|length| r.len() >= length as usize)
}

/// The name in a ClientHello, which need not be complete.
pub fn server_name(hello: &[u8]) -> Option<Vec<u8>> {
    let mut r = Reader::new(hello);
    // Type and length of the message, version, random bytes.
    r.take(4 + 2 + 32)?;
    let session = r.u8()?;
    r.take(usize::from(session))?;
    let ciphers = r.be16()?;
    r.take(usize::from(ciphers))?;
    let compression = r.u8()?;
    r.take(usize::from(compression))?;
    let length = r.be16()?;
    // Fewer bytes if the message was not complete.
    let mut extensions = Reader::new(r.take(usize::from(length).min(r.len()))?);
    while !extensions.is_empty() {
        let kind = extensions.be16()?;
        let length = extensions.be16()?;
        let mut body = Reader::new(extensions.take(usize::from(length))?);
        if kind == 0 {
            body.be16()?;
            // Type 0 is a host name, the only type there is.
            if body.u8()? != 0 {
                return None;
            }
            let length = body.be16()?;
            let name = body.take(usize::from(length))?;
            return (!name.is_empty() && name.len() <= 255).then(|| name.to_vec());
        }
    }
    None
}

/// Does this look like the first thing that a client says, in TLS or HTTP?
pub fn is_from_client(data: &[u8]) -> bool {
    if let [22, 3, _, _, _, 1, ..] = data {
        return true;
    }
    let (method, target) = split_method(data);
    let target = target.trim_ascii_start();
    let full = target.get(..4).is_some_and(|scheme| scheme.eq_ignore_ascii_case(b"http"));
    method.len() >= 3
        && method.first().is_some_and(u8::is_ascii_alphabetic)
        && is_method(method)
        && (target.starts_with(b"/") || full)
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Request {
    pub method: Vec<u8>,
    /// In its plain form; see `plain_uri`.
    pub uri: Vec<u8>,
    /// Lower case and without a port, as Suricata has it. A request can name
    /// more than one, and servers differ in which one they use.
    pub hosts: Vec<Vec<u8>>,
    pub user_agent: Vec<u8>,
}

/// The fields that matter here.
#[derive(Clone, Copy)]
enum Field {
    Host,
    UserAgent,
    ContentLength,
    TransferEncoding,
}

const FIELDS: [(&[u8], Field); 4] = [
    (b"host", Field::Host),
    (b"user-agent", Field::UserAgent),
    (b"content-length", Field::ContentLength),
    (b"transfer-encoding", Field::TransferEncoding),
];

/// Where the client is.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// In the first line of a request, or before it.
    #[default]
    First,
    Fields,
    /// Bytes left of the body.
    Body(u64),
    /// In the line with the size of a chunk.
    Size,
    /// Bytes left of a chunk.
    Chunk(u64),
    /// At the line end after a chunk.
    ChunkEnd,
    /// In the lines after the last chunk.
    Trailer,
    /// This is not HTTP, or it is not known where the next request starts.
    Lost,
}

/// Follows the requests of an HTTP client.
///
/// Servers are more or less strict. This takes what any of them might accept,
/// since a request that is not recognised here would get past the rules.
#[derive(Default)]
pub struct Http {
    step: Step,
    /// The start of a line whose end has not arrived.
    line: Vec<u8>,
    /// The rest of a line that was too long is skipped.
    cut: bool,
    /// Bytes of the head.
    head: usize,
    /// What the head has said so far.
    request: Request,
    /// The latest field. The next line may still belong to it.
    field: Option<(Field, Vec<u8>)>,
    length: Option<u64>,
    chunked: bool,
    /// It cannot be told where the body ends.
    unclear: bool,
    /// Number of hosts and size of the user agent at the last report.
    reported: Option<(usize, usize)>,
    /// The server has answered before the body was complete.
    answered: bool,
}

impl Http {
    pub fn memory(&self) -> usize {
        let field = self.field.iter().map(|(_, value)| value);
        let request = [&self.line, &self.request.uri, &self.request.user_agent];
        field.chain(&self.request.hosts).chain(request).map(Vec::capacity).sum()
    }

    /// Reads on and adds each request whose head is complete to `requests`.
    pub fn read(&mut self, mut data: &[u8], requests: &mut Vec<Request>) {
        if std::mem::take(&mut self.answered) && is_from_client(data) {
            self.start(Step::First);
        }
        while !data.is_empty() && self.step != Step::Lost {
            if let (Step::Body(left) | Step::Chunk(left), false) = (self.step, self.cut) {
                let used = usize::try_from(left).unwrap_or(usize::MAX).min(data.len());
                self.skip(used as u64);
                data = data.get(used..).unwrap_or_default();
                continue;
            }
            let end = data.iter().position(|b| *b == b'\n');
            let (part, rest) = data.split_at(end.unwrap_or(data.len()));
            data = rest.get(1..).unwrap_or_default();
            self.head += part.len();
            if self.cut {
                self.cut = end.is_none();
            } else if end.is_some() && self.line.is_empty() && part.len() < MAX_LINE {
                // Most lines are not split, so there is nothing to keep.
                self.line(part, requests);
            } else {
                let room = MAX_LINE - self.line.len();
                self.line.extend_from_slice(part.get(..room).unwrap_or(part));
                if end.is_some() || self.line.len() == MAX_LINE {
                    let line = std::mem::take(&mut self.line);
                    self.line(&line, requests);
                    self.cut = end.is_none();
                } else if self.step == Step::First && !could_be_request(&self.line) {
                    self.start(Step::Lost);
                }
            }
            if self.step == Step::Fields && self.head > LONG_HEAD && self.reported.is_none() {
                self.report(requests);
            }
        }
    }

    /// Goes on after bytes that are missing.
    pub fn miss(&mut self, bytes: u64, requests: &mut Vec<Request>) {
        match self.step {
            Step::Body(left) | Step::Chunk(left) if left >= bytes && !self.cut => self.skip(bytes),
            _ => self.end(requests),
        }
    }

    /// No more bytes will come. Reports a head that is not complete.
    pub fn end(&mut self, requests: &mut Vec<Request>) {
        if self.step == Step::First {
            if let Some((request, _)) = first_line(&self.line, false) {
                self.request = request;
                self.step = Step::Fields;
            }
        }
        if self.step == Step::Fields {
            self.end_field();
            self.report(requests);
        }
        self.start(Step::Lost);
    }

    /// The server has said something, most likely an answer. If it is not known
    /// where the client is, it most likely starts anew.
    pub fn answer(&mut self, answer: &[u8]) {
        match self.step {
            Step::Lost => self.start(Step::First),
            Step::First | Step::Fields => {}
            // The server may not care about the rest of the body. An answer
            // such as "100 Continue" asks for it.
            _ => self.answered = !answer.starts_with(b"HTTP/1.1 1"),
        }
    }

    fn start(&mut self, step: Step) {
        *self = Http { step, ..Http::default() };
    }

    fn skip(&mut self, bytes: u64) {
        match self.step {
            Step::Body(left) if left > bytes => self.step = Step::Body(left - bytes),
            Step::Chunk(left) if left > bytes => self.step = Step::Chunk(left - bytes),
            Step::Chunk(_) => self.start(Step::ChunkEnd),
            _ => self.start(Step::First),
        }
    }

    /// Takes one line, without its end.
    fn line(&mut self, line: &[u8], requests: &mut Vec<Request>) {
        let complete = line.len() < MAX_LINE;
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        match self.step {
            Step::First if line.trim_ascii().is_empty() => self.start(Step::First),
            Step::First => match first_line(line, complete) {
                None => self.start(Step::Lost),
                Some((request, has_fields)) => {
                    self.request = request;
                    self.step = Step::Fields;
                    if !has_fields {
                        self.end(requests);
                    }
                }
            },
            Step::Fields if line.is_empty() => {
                self.end_field();
                self.report(requests);
                self.start(match self.length {
                    _ if self.unclear => Step::Lost,
                    _ if self.chunked => Step::Size,
                    Some(length) if length > 0 => Step::Body(length),
                    _ => Step::First,
                });
            }
            Step::Fields => self.field(line),
            Step::ChunkEnd if line.is_empty() => self.start(Step::Size),
            Step::ChunkEnd | Step::Size => {
                let digits = line.iter().take_while(|b| b.is_ascii_hexdigit()).count();
                let size = std::str::from_utf8(line.get(..digits).unwrap_or_default())
                    .ok()
                    .and_then(|text| u64::from_str_radix(text, 16).ok());
                self.start(match size {
                    None => Step::Lost,
                    Some(0) => Step::Trailer,
                    Some(size) => Step::Chunk(size),
                });
            }
            Step::Trailer if line.is_empty() => self.start(Step::First),
            Step::Trailer | Step::Body(_) | Step::Chunk(_) | Step::Lost => {}
        }
    }

    fn field(&mut self, line: &[u8]) {
        if line.first().is_some_and(blank) {
            // The line before goes on.
            if let Some((_, value)) = &mut self.field {
                if value.len() < MAX_LINE {
                    value.push(b' ');
                    value.extend_from_slice(line.trim_ascii());
                }
            }
            return;
        }
        self.end_field();
        let Some(colon) = line.iter().position(|b| *b == b':') else { return };
        let (name, value) = line.split_at(colon);
        let name = name.trim_ascii();
        self.field = FIELDS
            .iter()
            .find(|(known, _)| name.eq_ignore_ascii_case(known))
            .map(|(_, field)| (*field, value.get(1..).unwrap_or_default().trim_ascii().to_vec()));
    }

    fn end_field(&mut self) {
        let Some((field, value)) = self.field.take() else { return };
        let value = value.trim_ascii();
        let request = &mut self.request;
        match field {
            Field::Host => {
                let host = host_name(value);
                if request.hosts.len() < 4 && !host.is_empty() && !request.hosts.contains(&host) {
                    request.hosts.push(host);
                }
            }
            Field::UserAgent if request.user_agent.len() < MAX_LINE => {
                if !request.user_agent.is_empty() {
                    request.user_agent.extend_from_slice(b", ");
                }
                request.user_agent.extend_from_slice(value);
            }
            Field::UserAgent => {}
            Field::ContentLength => {
                let number = std::str::from_utf8(value).ok().and_then(|v| v.parse::<u64>().ok());
                self.unclear |= number.is_none() || self.length.is_some_and(|n| Some(n) != number);
                self.length = number;
            }
            Field::TransferEncoding => {
                self.chunked = value.to_ascii_lowercase().ends_with(b"chunked");
                self.unclear |= !self.chunked;
            }
        }
    }

    fn report(&mut self, requests: &mut Vec<Request>) {
        let state = Some((self.request.hosts.len(), self.request.user_agent.len()));
        if self.reported != state {
            self.reported = state;
            requests.push(self.request.clone());
        }
    }
}

fn blank(byte: &u8) -> bool {
    matches!(byte, b' ' | b'\t')
}

fn split_method(line: &[u8]) -> (&[u8], &[u8]) {
    line.split_at(line.iter().position(blank).unwrap_or(line.len()))
}

fn is_method(text: &[u8]) -> bool {
    text.len() <= 32 && text.iter().all(|b| b.is_ascii_alphanumeric() || b"-_".contains(b))
}

/// So that other protocols are recognised at once, before a line is complete.
fn could_be_request(line: &[u8]) -> bool {
    let start = line.trim_ascii_start();
    is_method(split_method(start.get(..33).unwrap_or(start)).0)
}

/// Reads a line such as "GET /path HTTP/1.1". Also returns whether fields
/// follow.
fn first_line(line: &[u8], complete: bool) -> Option<(Request, bool)> {
    let (method, target) = split_method(line.trim_ascii_start());
    if !is_method(method) {
        return None;
    }
    // The path itself may hold spaces.
    let target = target.trim_ascii();
    let version = target.windows(6).rposition(|w| {
        w.split_first().is_some_and(|(b, name)| blank(b) && name.eq_ignore_ascii_case(b"http/"))
    });
    let target = match version {
        Some(at) => target.get(..at).unwrap_or_default().trim_ascii_end(),
        // HTTP/0.9 has no version, and a line that is cut short has none yet.
        None if target.starts_with(b"/") && (!complete || method.eq_ignore_ascii_case(b"GET")) => {
            target
        }
        None => return None,
    };
    let (host, uri) = split_target(method, target);
    let request = Request {
        method: method.to_vec(),
        uri: plain_uri(uri),
        hosts: host.into_iter().collect(),
        user_agent: Vec::new(),
    };
    Some((request, version.is_some() || !complete))
}

/// Takes the host out of `http://user@host:port/path`. A `CONNECT` is only about
/// `host:port`.
fn split_target<'a>(method: &[u8], target: &'a [u8]) -> (Option<Vec<u8>>, &'a [u8]) {
    let (address, path) = if method.eq_ignore_ascii_case(b"CONNECT") {
        (target, &b""[..])
    } else {
        let scheme = target.iter().take_while(|b| b.is_ascii_alphanumeric()).count();
        let Some(rest) = target.get(scheme..).and_then(|t| t.strip_prefix(b"://")) else {
            return (None, target);
        };
        rest.split_at(rest.iter().position(|b| b"/\\?#".contains(b)).unwrap_or(rest.len()))
    };
    let host = address.rsplit(|b| *b == b'@').next().unwrap_or_default();
    (Some(host_name(host)).filter(|h| !h.is_empty()), path)
}

/// Undoes the ways to write the same path differently: `%41` for `A`, `\\` for
/// `/`, doubled slashes, and `/./` and `/../`.
fn plain_uri(uri: &[u8]) -> Vec<u8> {
    // A question mark that is written as `%3f` belongs to the path.
    let path_end = uri.iter().position(|b| *b == b'?').unwrap_or(uri.len());
    let (path, query) = uri.split_at(path_end);
    let path = percent_decode(path);
    let mut out: Vec<u8> = Vec::with_capacity(uri.len());
    let mut parts = path.split(|b| matches!(b, b'/' | b'\\')).peekable();
    // Whatever comes before the first slash, usually nothing.
    out.extend_from_slice(parts.next().unwrap_or_default());
    let root = out.len();
    while let Some(part) = parts.next() {
        let last = parts.peek().is_none();
        match part {
            b".." => {
                let up = out.get(root..).and_then(|o| o.iter().rposition(|b| *b == b'/'));
                out.truncate(root + up.unwrap_or(0));
            }
            b"." => {}
            b"" if !last => {}
            _ => {
                out.push(b'/');
                out.extend_from_slice(part);
                continue;
            }
        }
        if last {
            out.push(b'/');
        }
    }
    out.extend_from_slice(&percent_decode(query));
    out
}

fn hex(digits: Option<&[u8]>) -> Option<u32> {
    digits?.iter().try_fold(0, |n, b| Some(n << 4 | char::from(*b).to_digit(16)?))
}

/// Undoes `%41`, and what only some servers understand: `%u0041` and characters
/// written with more bytes than they need, such as `%c0%af` for `/`.
fn percent_decode(text: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(text.len());
    let mut rest = text;
    while let Some((first, tail)) = rest.split_first() {
        let (byte, used) = match (first, tail.first()) {
            (b'%', Some(b'u' | b'U')) => match hex(tail.get(1..5)) {
                Some(code @ 0..=0xff) => (code as u8, 6),
                // The wide forms of the same characters.
                Some(code @ 0xff01..=0xff5e) => ((code - 0xfee0) as u8, 6),
                Some(_) => (b'?', 6),
                None => (*first, 1),
            },
            (b'%', Some(_)) => hex(tail.get(..2)).map_or((*first, 1), |code| (code as u8, 3)),
            _ => (*first, 1),
        };
        bytes.push(byte);
        rest = rest.get(used..).unwrap_or_default();
    }
    if bytes.is_ascii() {
        return bytes;
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut rest = bytes.as_slice();
    while let Some(first) = rest.first() {
        let (byte, used) = too_long(rest).unwrap_or((*first, 1));
        out.push(byte);
        rest = rest.get(used..).unwrap_or_default();
    }
    out
}

/// An ASCII character in two to four bytes of UTF-8, and how many they are.
fn too_long(bytes: &[u8]) -> Option<(u8, usize)> {
    let low = |b: &u8| (b & 0xc0 == 0x80).then_some(b & 0x3f);
    match bytes {
        [a @ (0xc0 | 0xc1), b, ..] => Some(((a & 1) << 6 | low(b)?, 2)),
        [0xe0, a @ (0x80 | 0x81), b, ..] => Some(((a & 1) << 6 | low(b)?, 3)),
        [0xf0, 0x80, a @ (0x80 | 0x81), b, ..] => Some(((a & 1) << 6 | low(b)?, 4)),
        _ => None,
    }
}

fn host_name(value: &[u8]) -> Vec<u8> {
    // A port, but not the colons inside [an IPv6 address].
    let end = match value.iter().rposition(|b| *b == b':') {
        Some(at) if !value.get(at..).unwrap_or_default().contains(&b']') => at,
        _ => value.len(),
    };
    value.get(..end).unwrap_or_default().to_ascii_lowercase()
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::panic)]
pub(crate) mod tests {
    use super::*;

    pub fn dns_query(name: &str, flags: [u8; 2]) -> Vec<u8> {
        let mut m = vec![0x12, 0x34, flags[0], flags[1], 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            m.push(label.len() as u8);
            m.extend_from_slice(label.as_bytes());
        }
        m.extend_from_slice(&[0, 0, 1, 0, 1]);
        m
    }

    /// A ClientHello in records of at most `record` bytes.
    pub fn hello(name: Option<&str>, padding: usize, record: usize) -> Vec<u8> {
        let be = |n: usize| (n as u16).to_be_bytes();
        let mut ext = Vec::new();
        ext.extend_from_slice(&be(21));
        ext.extend_from_slice(&be(padding));
        ext.resize(ext.len() + padding, 0);
        if let Some(name) = name {
            ext.extend_from_slice(&be(0));
            ext.extend_from_slice(&be(name.len() + 5));
            ext.extend_from_slice(&be(name.len() + 3));
            ext.push(0);
            ext.extend_from_slice(&be(name.len()));
            ext.extend_from_slice(name.as_bytes());
        }
        let mut body = vec![3, 3];
        body.extend_from_slice(&[7; 32]);
        body.extend_from_slice(&[4, 1, 2, 3, 4, 0, 2, 0x13, 1, 1, 0]);
        body.extend_from_slice(&be(ext.len()));
        body.extend_from_slice(&ext);
        let mut message = vec![1, 0];
        message.extend_from_slice(&be(body.len()));
        message.extend_from_slice(&body);
        let mut out = Vec::new();
        for part in message.chunks(record) {
            out.extend_from_slice(&[22, 3, 1]);
            out.extend_from_slice(&be(part.len()));
            out.extend_from_slice(part);
        }
        out
    }

    #[test]
    fn dns_names() {
        let q = dns(&dns_query("www.Example.com", [1, 0])).unwrap();
        assert_eq!((q.response, q.code), (false, 0));
        assert_eq!(q.names, [b"www.Example.com"]);
        let a = dns(&dns_query("nope.example", [0x81, 0x83])).unwrap();
        assert_eq!((a.response, a.code), (true, 3));
    }

    #[test]
    fn dns_that_points_at_itself() {
        let mut m = dns_query("a", [1, 0]);
        m.splice(12.., [0xc0, 12, 0, 1, 0, 1]);
        assert!(dns(&m).is_none());
        // A pointer to a name elsewhere is fine.
        let mut m = dns_query("a", [1, 0]);
        m.splice(12.., [0xc0, 18, 0, 1, 0, 1, 2, b'o', b'k', 0]);
        assert_eq!(dns(&m).unwrap().names, [b"ok"]);
    }

    /// Reads a ClientHello in pieces, up to the first one that decides.
    fn read_hello(bytes: &[u8], piece: usize) -> Hello {
        let (mut records, mut message) = (Records::default(), Vec::new());
        let mut result = Hello::More;
        for part in bytes.chunks(piece) {
            result = client_hello(&mut records, &mut message, part);
            if result != Hello::More {
                break;
            }
        }
        result
    }

    #[test]
    fn tls_server_name() {
        let name = Hello::Done(Some(b"mail.example.org".to_vec()));
        for (padding, record) in [(0, 9999), (1500, 9999), (1500, 100), (0, 1), (60_000, 16_000)] {
            let bytes = hello(Some("mail.example.org"), padding, record);
            for piece in [1, 2, 5, 7, 1400, bytes.len()] {
                assert_eq!(read_hello(&bytes, piece), name);
                assert_eq!(read_hello(&bytes[..bytes.len() - 1], piece), Hello::More);
            }
        }
        assert_eq!(read_hello(&hello(None, 0, 9999), 9999), Hello::Done(None));
        assert_eq!(read_hello(b"GET / HTTP/1.1", 1), Hello::NotTls);
        assert_eq!(read_hello(b"\x16\x05", 1), Hello::NotTls);
        // A ServerHello.
        assert_eq!(read_hello(b"\x16\x03\x01\x00\x04\x02\x00\x00\x00", 1), Hello::NotTls);
        // Data where the hello should go on.
        let mut bytes = hello(Some("mail.example.org"), 100, 50);
        bytes[55] = 23;
        assert_eq!(read_hello(&bytes, 9999), Hello::NotTls);
        // Empty records in front, which common servers accept.
        let mut bytes = [22, 3, 1, 0, 0].repeat(32);
        assert_eq!(read_hello(&bytes, 3), Hello::More);
        bytes.extend_from_slice(&hello(None, 0, 9999));
        assert_eq!(read_hello(&bytes, 3), Hello::Done(None));
        assert_eq!(read_hello(&[22, 3, 1, 0, 0].repeat(99), 3), Hello::NotTls);
    }

    #[test]
    fn tls_message_that_never_ends() {
        let mut bytes = hello(Some("mail.example.org"), 10, 9999);
        // It announces 16 MiB, and goes on for ever.
        bytes[6] = 0xff;
        assert_eq!(read_hello(&bytes, 9999), Hello::More);
        let (mut records, mut message) = (Records::default(), Vec::new());
        client_hello(&mut records, &mut message, &bytes);
        let more = [&[22, 3, 1, 0x40, 0][..], &[0; 0x4000]].concat();
        let rounds =
            (0..99).take_while(|_| client_hello(&mut records, &mut message, &more) == Hello::More);
        assert_eq!(rounds.count(), MAX_HELLO / 0x4000);
        assert_eq!(server_name(&message), Some(b"mail.example.org".to_vec()));
    }

    #[test]
    fn way_through_tls_records() {
        let mut stream = Vec::new();
        for length in [5, 0, 18_432, 1] {
            stream.extend_from_slice(&[23, 3, 3]);
            stream.extend_from_slice(&(length as u16).to_be_bytes());
            stream.resize(stream.len() + length, 7);
        }
        for piece in [1, 4, 1400, 99_999] {
            let (mut records, mut inside) = (Records::default(), 0);
            for part in stream.chunks(piece) {
                assert!(records.read(part, |kind, part| {
                    assert!(kind == 23 && part.iter().all(|b| *b == 7));
                    inside += part.len();
                }));
            }
            assert_eq!(inside, 5 + 18_432 + 1);
        }
        for bad in [&[23, 3, 3, 0x48, 1][..], b"\x17\x02", b"\x19", b"\x17\x03\x03\0\x01xid=0"] {
            assert!(!Records::default().read(bad, |_, _| {}), "{bad:?}");
        }
        // Some bytes are missing, and the next record starts where it should.
        let mut records = Records::default();
        assert!(records.read(&stream[..7], |_, _| {}));
        records.skip(3);
        assert!(records.read(&stream[10..99], |_, _| {}));
        // A header is among the missing bytes.
        records.skip(99_999);
        assert!(!records.read(&[7; 9], |_, _| {}));
    }

    #[test]
    fn paths_in_plain_form() {
        let plain = |uri: &str| String::from_utf8(plain_uri(uri.as_bytes())).unwrap();
        for (uri, expected) in [
            ("/a/b?x=1", "/a/b?x=1"),
            ("/%61/%2e%2e/b", "/b"),
            ("/a//b/./c/", "/a/b/c/"),
            ("/a/b/..", "/a/"),
            ("/../../etc/passwd", "/etc/passwd"),
            ("/a\\b", "/a/b"),
            ("/a?x=/../b//c", "/a?x=/../b//c"),
            ("/100%", "/100%"),
            ("/%zz%4", "/%zz%4"),
            ("/", "/"),
            ("", ""),
            ("*", "*"),
            ("/%u0061%U002fb%uff0fc%uffff%u12", "/a/b/c?%u12"),
            ("/a%c0%af..%e0%80%af%f0%80%80%aeb", "/.b"),
            ("/%c3%a4", "/\u{e4}"),
        ] {
            assert_eq!(plain(uri), expected, "{uri}");
        }
    }

    #[test]
    fn long_paths_do_not_take_long() {
        let start = std::time::Instant::now();
        let mut path = vec![b'a'; 30_000];
        path.extend(b"/..".repeat(10_000));
        assert_eq!(plain_uri(&path).len(), 30_001);
        path.extend(b"/b/..".repeat(10_000));
        assert_eq!(plain_uri(&path).len(), 30_001);
        assert!(start.elapsed().as_secs() < 1);
    }

    /// Reads requests that come in pieces, up to the end of the connection.
    fn read_pieces(text: &[u8], piece: usize) -> Vec<Request> {
        let (mut http, mut requests) = (Http::default(), Vec::new());
        for part in text.chunks(piece) {
            http.read(part, &mut requests);
        }
        http.end(&mut requests);
        requests
    }

    /// The same, however they are split.
    fn read_all(text: &[u8]) -> Vec<Request> {
        let all = read_pieces(text, text.len().max(1));
        for piece in 1..text.len().min(50) {
            assert_eq!(read_pieces(text, piece), all, "{piece}");
        }
        all
    }

    fn uris(requests: &[Request]) -> Vec<String> {
        requests.iter().map(|r| String::from_utf8_lossy(&r.uri).into_owned()).collect()
    }

    #[test]
    fn http_requests() {
        let text =
            b"GET /a b?c=1 HTTP/1.1\r\nHOST: Example.com:8080\r\nUser-Agent:  curl/8 \r\n\r\n\
            POST /x HTTP/1.0\nHost: [2001:db8::1]\nContent-Length: 12\n\nhello world!\
            PUT /y HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n\
            1f;x=y\r\n0123456789\n\n0123456789012345678\r\n3\r\nabc\r\n0\r\nA: b\r\n\r\n\
            GET /z HTTP/1.1\r\nUser-Agent: a\r\nUser-Agent: b\r\n\r\n";
        let requests = read_all(text);
        assert_eq!(uris(&requests), ["/a b?c=1", "/x", "/y", "/z"]);
        assert_eq!(requests[0].method, b"GET");
        assert_eq!(requests[0].hosts, [b"example.com"]);
        assert_eq!(requests[0].user_agent, b"curl/8");
        assert_eq!(requests[1].hosts, [b"[2001:db8::1]"]);
        assert_eq!(requests[3].user_agent, b"a, b");
        // Nothing is reported before the head is complete.
        let end = text.iter().zip(1..).filter(|(b, _)| **b == b'\n').nth(3).unwrap().1;
        let (mut http, mut requests) = (Http::default(), Vec::new());
        http.read(&text[..end - 1], &mut requests);
        assert_eq!(requests, []);
        http.read(&text[end - 1..end], &mut requests);
        assert_eq!(requests.len(), 1);
    }

    #[test]
    fn http_that_never_finishes() {
        let requests = read_all(b"GET /evil HTTP/1.1\r\nHost: a.example\r\nX: ");
        assert_eq!(
            (uris(&requests), &requests[0].hosts),
            (vec!["/evil".into()], &vec![b"a.example".to_vec()])
        );
        assert_eq!(uris(&read_all(b"GET /ev")), ["/ev"]);
        assert_eq!(uris(&read_all(b"POST /evil HTT")), ["/evil HTT"]);
        assert_eq!(read_all(b"GET "), []);
    }

    #[test]
    fn long_http_heads() {
        let filler = |n| [b"X: ", vec![b'x'; n].as_slice(), b"\r\n"].concat();
        let after = b"\r\nGET /next HTTP/1.1\r\n\r\n";
        // The host is reported even if it comes late.
        let text = [b"GET /a HTTP/1.1\r\n", &filler(3000).repeat(50)[..], b"Host: b\r\n", after];
        let requests = read_pieces(&text.concat(), 1400);
        assert_eq!(uris(&requests), ["/a", "/a", "/next"]);
        assert_eq!((requests[0].hosts.len(), requests[1].hosts.len()), (0, 1));
        // What comes after 64 KiB of a line does not count as a line.
        let long = [vec![b'x'; MAX_LINE - 3].as_slice(), b"Content-Length: 99\r\n"].concat();
        let text = [b"GET /a HTTP/1.1\r\nX: ", long.as_slice(), after].concat();
        assert_eq!(uris(&read_pieces(&text, 1400)), ["/a", "/next"]);
        // The same for a very long first line, of which the start is reported.
        let text = [b"POST /a?", long.as_slice(), after].concat();
        let requests = read_pieces(&text, 1400);
        assert_eq!((requests.len(), &requests[0].uri[..4]), (2, &b"/a?x"[..]));
        // Memory is limited, also when nothing ever ends.
        for text in ["GET /", "GET / HTTP/1.1\r\nHost:", "GET / HTTP/1.1\r\nHost: a\r\n "] {
            let (mut http, mut requests) = (Http::default(), Vec::new());
            http.read(text.as_bytes(), &mut requests);
            for i in 0..2000 {
                http.read(&[b'a' + (i % 7) as u8; 1400], &mut requests);
                http.read(if text.ends_with(' ') { b"\r\n " } else { b"" }, &mut requests);
            }
            assert!(http.memory() < 5 * MAX_LINE && requests.len() < 3, "{}", http.memory());
        }
    }

    #[test]
    fn other_protocols_are_not_http() {
        for data in [
            &b"SSH-2.0-x\r\n"[..],
            b"HELO /there\r\n",
            b"\x16\x03\x01",
            b"MAIL FROM:<a>\r\n",
            b"login root",
        ] {
            let text = [data, b"\r\nGET /a HTTP/1.1\r\n\r\n"].concat();
            assert_eq!(read_all(&text), [], "{data:?}");
        }
        // Known at once.
        for data in [&b"\x00"[..], b"SSH-2.0", b" (", &[b'a'; 40]] {
            let mut http = Http::default();
            http.read(data, &mut Vec::new());
            assert_eq!(http.step, Step::Lost, "{data:?}");
        }
    }

    /// What Suricata reads from the same requests, unless noted otherwise.
    #[test]
    fn unusual_requests() {
        let table = [
            ("GET http://c.example/a HTTP/1.1\r\n\r\n", "/a", "c.example"),
            ("GET HTTP://u:p@C.example:80?b HTTP/1.1\r\n\r\n", "?b", "c.example"),
            // Suricata only has the first host.
            ("GET http://a/b HTTP/1.1\r\nHost: c\r\nHost: a\r\n\r\n", "/b", "a c"),
            ("CONNECT c.example:443 HTTP/1.1\r\nHost: c.example\r\n\r\n", "", "c.example"),
            ("\r\n\r\n GET /a HTTP/1.1\r\nHost: b\r\n\r\n", "/a", "b"),
            ("GET\t/a\tHTTP/1.1\nHost\t:\tb\n\n", "/a", "b"),
            ("GET   /a   HTTP/1.1\r\nHost:\r\n b\r\n\r\n", "/a", "b"),
            ("get /a HTTP/1.1\r\nHost:\r\n\r\n", "/a", ""),
            ("M-SEARCH * HTTP/1.1\r\nHost: b:1900\r\n\r\n", "*", "b"),
            ("GET /a?u=http://b/ HTTP/1.1\r\n\r\n", "/a?u=http://b/", ""),
            ("GET /a\r\n", "/a", ""),
        ];
        for (text, uri, hosts) in table {
            let requests = read_all(text.as_bytes());
            assert_eq!(uris(&requests), [uri], "{text}");
            assert_eq!(String::from_utf8_lossy(&requests[0].hosts.join(&b' ')), hosts, "{text}");
        }
    }

    #[test]
    fn where_the_next_request_starts() {
        for (fields, found) in [
            ("\r\n", true),
            ("Content-Length: 5\r\ncontent-length: 5\r\n\r\nGET /", true),
            ("Content-Length:\r\n 5\r\n\r\nGET /", true),
            ("Transfer-Encoding: gzip, Chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n", true),
            ("Content-Length: 6\r\n\r\nGET /", false),
            ("Content-Length: 5\r\nContent-Length: 6\r\n\r\nGET /", false),
            ("Content-Length: five\r\n\r\n", false),
            ("Transfer-Encoding: gzip\r\n\r\n", false),
            ("Transfer-Encoding: chunked\r\n\r\nx\r\n", false),
            ("Transfer-Encoding: chunked\r\n\r\n11112222333344445\r\n", false),
            ("Transfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\n", false),
        ] {
            let text = format!("POST /a HTTP/1.1\r\n{fields}GET /b HTTP/1.1\r\n\r\n");
            let requests = read_all(text.as_bytes());
            let next = requests.get(1).is_some_and(|r| r.method == b"GET" && r.uri == b"/b");
            assert_eq!(next, found, "{text}");
        }
    }

    #[test]
    fn answers_and_missing_bytes() {
        let next = b"GET /b HTTP/1.1\r\n\r\n";
        let upload = b"PUT /a HTTP/1.1\r\nContent-Length: 50\r\n\r\n";
        let play = |steps: &dyn Fn(&mut Http, &mut Vec<Request>)| {
            let (mut http, mut requests) = (Http::default(), Vec::new());
            steps(&mut http, &mut requests);
            uris(&requests)
        };
        // The body looks like a request.
        for answer in [&b"HTTP/1.1 100 Continue"[..], b"HTTP/1.1 400 Bad Request"] {
            let found = play(&|http, requests| {
                http.read(upload, requests);
                http.answer(answer);
                http.read(next, requests);
            });
            assert_eq!(found.len(), if answer.contains(&b'4') { 2 } else { 1 });
        }
        // It is not known where the next request starts, until there is an
        // answer.
        let found = play(&|http, requests| {
            http.read(b"SSH-2.0\r\n", requests);
            http.read(next, requests);
            assert_eq!(uris(requests).len(), 0);
            http.answer(b"what?");
            http.read(&next[..9], requests);
            http.answer(b"what?");
            http.read(&next[9..], requests);
        });
        assert_eq!(found, ["/b"]);
        let found = play(&|http, requests| {
            http.read(upload, requests);
            http.miss(50, requests);
            http.read(next, requests);
            http.read(&next[..18], requests);
            http.miss(1, requests);
            http.read(next, requests);
        });
        assert_eq!(found, ["/a", "/b", "/b"]);
    }

    #[test]
    fn the_first_words_of_a_client() {
        for text in ["GET /", "POST http://a", "PROPFIND  /x HTTP/1.1", "\x16\x03\x01\x02\0\x01"] {
            assert!(is_from_client(text.as_bytes()), "{text}");
        }
        for text in ["", "GET", "HTTP/1.1 200 OK", "SSH-2.0", "220 /", "\x16\x03\x01\x02\0\x02"] {
            assert!(!is_from_client(text.as_bytes()), "{text}");
        }
    }
}
