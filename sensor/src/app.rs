//! The few protocol fields that rules and flow records use: DNS names, the
//! server name in a TLS handshake, and the start of an HTTP request.

use crate::reader::Reader;

/// Names kept per message. Real messages ask for one.
const MAX_NAMES: usize = 4;
/// Bytes of a TLS or HTTP message to wait for. What is longer is read as far
/// as this.
const MAX_HEAD: usize = crate::stream::WINDOW;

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

#[derive(Debug, PartialEq, Eq)]
pub enum Hello {
    NotTls,
    /// Looks like TLS so far, but the message is not complete.
    More,
    /// A complete ClientHello, with its server name if it has one.
    Done(Option<Vec<u8>>),
}

/// Reads the ClientHello at the start of what a client sends. With `last`, no
/// more bytes will come and what is there is used.
pub fn client_hello(stream: &[u8], last: bool) -> Hello {
    let last = last || stream.len() >= MAX_HEAD;
    let mut r = Reader::new(stream);
    let mut message = Vec::new();
    loop {
        // Record header: handshake (22), version 3.x, length.
        let head = r.rest();
        if head.first().is_some_and(|b| *b != 22) || head.get(1).is_some_and(|b| *b != 3) {
            return Hello::NotTls;
        }
        let part = r.array().and_then(|[_, _, _, a, b]| {
            let length = usize::from(u16::from_be_bytes([a, b]));
            let part = r.take(length);
            message.extend_from_slice(part.unwrap_or(r.rest()));
            part
        });
        let mut m = Reader::new(&message);
        if m.u8().is_some_and(|kind| kind != 1) {
            return Hello::NotTls;
        }
        let size = m.be24();
        if let Some(body) = size.and_then(|size| m.take(size as usize)) {
            return Hello::Done(server_name(body));
        }
        if part.is_none() {
            return match last {
                false => Hello::More,
                true if size.is_some() => Hello::Done(server_name(m.rest())),
                true => Hello::NotTls,
            };
        }
    }
}

fn server_name(hello: &[u8]) -> Option<Vec<u8>> {
    let mut r = Reader::new(hello);
    r.take(2 + 32)?;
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

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Request {
    pub method: Vec<u8>,
    /// In its plain form; see `plain_uri`.
    pub uri: Vec<u8>,
    /// Lower case and without a port, as Suricata has it. A request can name
    /// more than one, and servers differ in which one they use.
    pub hosts: Vec<Vec<u8>>,
    pub user_agent: Vec<u8>,
    /// Bytes up to the next request, or up to the first chunk of the body.
    /// `None` if that cannot be told from the head.
    pub length: Option<u64>,
    pub chunked: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Http {
    NotHttp,
    More,
    Request(Request),
}

fn blank(byte: &u8) -> bool {
    matches!(byte, b' ' | b'\t')
}

/// Reads a request head. With `last`, no more bytes will come and what is
/// there is used.
///
/// Servers are more or less strict. This takes what any of them might accept,
/// since a request that is not recognised here would get past the rules.
pub fn http_request(data: &[u8], last: bool) -> Http {
    let limited = data.get(..data.len().min(MAX_HEAD)).unwrap_or_default();
    let more = !last && data.len() < MAX_HEAD;
    let front = limited.iter().take_while(|b| b.is_ascii_whitespace()).count();
    let mut lines = Lines { rest: limited.get(front..).unwrap_or_default() };
    let (first, complete) = match lines.next_line() {
        Some(line) => (line, true),
        None => (lines.rest, false),
    };
    let (method, target) = first.split_at(first.iter().position(blank).unwrap_or(first.len()));
    if method.len() > 32 || !method.iter().all(|b| b.is_ascii_alphanumeric() || b"-_".contains(b)) {
        return Http::NotHttp;
    }
    if !complete && more {
        return Http::More;
    }
    // "GET /path HTTP/1.1". The path itself may hold spaces.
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
        None => return Http::NotHttp,
    };
    let (host, uri) = split_target(method, target);
    let mut request = Request {
        method: method.to_vec(),
        uri: plain_uri(uri),
        hosts: host.into_iter().collect(),
        ..Request::default()
    };
    if version.is_none() {
        return Http::Request(request);
    }
    let mut fields: Vec<(&[u8], Vec<u8>)> = Vec::new();
    let whole = loop {
        let Some(line) = lines.next_line() else {
            if more {
                return Http::More;
            }
            break false;
        };
        if line.is_empty() {
            break true;
        }
        if line.first().is_some_and(blank) {
            // The line before goes on.
            if let Some((_, value)) = fields.last_mut() {
                value.push(b' ');
                value.extend_from_slice(line.trim_ascii());
            }
        } else if let Some(colon) = line.iter().position(|b| *b == b':') {
            let (name, value) = line.split_at(colon);
            let value = value.get(1..).unwrap_or_default().trim_ascii();
            fields.push((name.trim_ascii(), value.to_vec()));
        }
    };
    let (mut body, mut known) = (None, true);
    for (name, value) in &fields {
        let value = value.trim_ascii();
        match name.to_ascii_lowercase().as_slice() {
            b"host" => {
                let host = host_name(value);
                if request.hosts.len() < 4 && !host.is_empty() && !request.hosts.contains(&host) {
                    request.hosts.push(host);
                }
            }
            b"user-agent" => {
                if !request.user_agent.is_empty() {
                    request.user_agent.extend_from_slice(b", ");
                }
                request.user_agent.extend_from_slice(value);
            }
            b"content-length" => {
                let number = std::str::from_utf8(value).ok().and_then(|v| v.parse::<u64>().ok());
                known &= number.is_some() && (body.is_none() || body == number);
                body = number;
            }
            b"transfer-encoding" => {
                request.chunked = value.to_ascii_lowercase().ends_with(b"chunked");
                known &= request.chunked;
            }
            _ => {}
        }
    }
    if request.chunked {
        body = None;
    }
    let head = (limited.len() - lines.rest.len()) as u64;
    request.length = (whole && known).then(|| head.saturating_add(body.unwrap_or(0)));
    Http::Request(request)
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

#[derive(Debug, PartialEq, Eq)]
pub enum Chunk {
    Broken,
    More,
    /// The bytes up to the next chunk.
    Next(u64),
    /// The bytes up to the next request.
    Last(u64),
}

/// Reads the start of a chunk of a request's body: the line with its size and,
/// after the last one, the lines up to an empty one.
pub fn chunk(data: &[u8]) -> Chunk {
    let missing = if data.len() < MAX_HEAD { Chunk::More } else { Chunk::Broken };
    // The line end of the chunk before.
    let end = data.strip_prefix(b"\r").unwrap_or(data);
    let mut lines = Lines { rest: end.strip_prefix(b"\n").unwrap_or(end) };
    let Some(line) = lines.next_line() else { return missing };
    let digits = line.iter().take_while(|b| b.is_ascii_hexdigit()).count();
    let size = std::str::from_utf8(line.get(..digits).unwrap_or_default())
        .ok()
        .and_then(|text| u64::from_str_radix(text, 16).ok());
    let used = |lines: &Lines<'_>| (data.len() - lines.rest.len()) as u64;
    match size {
        None => Chunk::Broken,
        Some(0) => loop {
            match lines.next_line() {
                None => return missing,
                Some([]) => return Chunk::Last(used(&lines)),
                Some(_) => {}
            }
        },
        Some(size) => Chunk::Next(used(&lines).saturating_add(size)),
    }
}

/// Undoes the ways to write the same path differently: `%41` for `A`, `\\` for
/// `/`, doubled slashes, and `/./` and `/../`.
fn plain_uri(uri: &[u8]) -> Vec<u8> {
    let decoded = percent_decode(uri);
    let path_end = decoded.iter().position(|b| *b == b'?').unwrap_or(decoded.len());
    let (path, query) = decoded.split_at_checked(path_end).unwrap_or_default();
    let mut out: Vec<u8> = Vec::with_capacity(decoded.len());
    let mut parts = path.split(|b| matches!(b, b'/' | b'\\')).peekable();
    // Whatever comes before the first slash, usually nothing.
    out.extend_from_slice(parts.next().unwrap_or_default());
    while let Some(part) = parts.next() {
        let last = parts.peek().is_none();
        match part {
            b".." => {
                let up = out.iter().rposition(|b| *b == b'/').unwrap_or(out.len());
                out.truncate(up);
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
    out.extend_from_slice(query);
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

struct Lines<'a> {
    rest: &'a [u8],
}

impl<'a> Lines<'a> {
    /// The next complete line, without its line end.
    fn next_line(&mut self) -> Option<&'a [u8]> {
        let end = self.rest.iter().position(|b| *b == b'\n')?;
        let line = self.rest.get(..end)?;
        self.rest = self.rest.get(end + 1..)?;
        Some(line.strip_suffix(b"\r").unwrap_or(line))
    }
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

    #[test]
    fn tls_server_name() {
        let name = Some(b"mail.example.org".to_vec());
        for (padding, record) in [(0, 9999), (1500, 9999), (1500, 100), (0, 1)] {
            let bytes = hello(Some("mail.example.org"), padding, record);
            assert_eq!(client_hello(&bytes, false), Hello::Done(name.clone()));
            for cut in 0..bytes.len() {
                assert_eq!(client_hello(&bytes[..cut], false), Hello::More, "{cut}");
            }
        }
        assert_eq!(client_hello(&hello(None, 0, 9999), false), Hello::Done(None));
        assert_eq!(client_hello(b"GET / HTTP/1.1", false), Hello::NotTls);
        assert_eq!(client_hello(b"\x16\x05", false), Hello::NotTls);
        assert_eq!(client_hello(b"\x16\x03\x01", true), Hello::NotTls);
        // Empty records in front, which common servers accept.
        let mut bytes = [22, 3, 1, 0, 0].repeat(9);
        assert_eq!(client_hello(&bytes, false), Hello::More);
        bytes.extend_from_slice(&hello(None, 0, 9999));
        assert_eq!(client_hello(&bytes, false), Hello::Done(None));
    }

    #[test]
    fn tls_message_that_is_too_long() {
        // The name comes after the padding here, so it is out of reach.
        let long = hello(Some("mail.example.org"), 60_000, 16_000);
        assert_eq!(client_hello(&long[..MAX_HEAD], false), Hello::Done(None));
        // A name near the start is found although the message is not complete.
        let bytes = hello(Some("mail.example.org"), 10, 9999);
        let mut cut = bytes[..bytes.len() - 1].to_vec();
        assert_eq!(client_hello(&cut, true), Hello::Done(None));
        cut.push(b'g');
        cut[3] = 0x3f;
        cut[7] = 0x3f;
        assert_eq!(client_hello(&cut, false), Hello::More);
        assert_eq!(client_hello(&cut, true), Hello::Done(Some(b"mail.example.org".to_vec())));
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
    fn http_requests() {
        let get =
            b"GET /a b?c=1 HTTP/1.1\r\nHOST: Example.com:8080\r\nUser-Agent:  curl/8 \r\n\r\nrest";
        let Http::Request(r) = http_request(get, false) else { panic!() };
        assert_eq!(r.method, b"GET");
        assert_eq!(r.uri, b"/a b?c=1");
        assert_eq!(r.hosts, [b"example.com"]);
        assert_eq!(r.user_agent, b"curl/8");
        assert_eq!(r.length, Some(get.len() as u64 - 4));
        for cut in 0..get.len() - 4 {
            assert_eq!(http_request(&get[..cut], false), Http::More, "{cut}");
        }
        let post = b"POST /x HTTP/1.0\nHost: [2001:db8::1]\nContent-Length: 12\n\n";
        let Http::Request(r) = http_request(post, false) else { panic!() };
        assert_eq!(r.hosts, [b"[2001:db8::1]"]);
        assert_eq!(r.length, Some(post.len() as u64 + 12));
    }

    #[test]
    fn http_that_never_finishes() {
        let slow = b"GET /evil HTTP/1.1\r\nHost: a.example\r\nX: ";
        assert_eq!(http_request(slow, false), Http::More);
        let Http::Request(r) = http_request(slow, true) else { panic!() };
        assert_eq!((r.uri.as_slice(), r.length), (&b"/evil"[..], None));
        assert_eq!(r.hosts, [b"a.example"]);
        let mut long = b"GET /".to_vec();
        long.resize(MAX_HEAD, b'a');
        assert!(matches!(http_request(&long, false), Http::Request(_)));
    }

    #[test]
    fn other_protocols_are_not_http() {
        for data in
            [&b"SSH-2.0-x\r\n"[..], b"HELO /there\r\n", b"\x16\x03\x01", b"MAIL FROM:<a>\r\n"]
        {
            assert_eq!(http_request(data, false), Http::NotHttp, "{data:?}");
        }
        assert_eq!(http_request(b"login root", true), Http::NotHttp);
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
            let Http::Request(r) = http_request(text.as_bytes(), false) else { panic!("{text}") };
            assert_eq!(String::from_utf8_lossy(&r.uri), uri, "{text}");
            assert_eq!(String::from_utf8_lossy(&r.hosts.join(&b' ')), hosts, "{text}");
        }
    }

    #[test]
    fn where_the_next_request_starts() {
        let head = "POST /a HTTP/1.1\r\n";
        for (fields, body, chunked) in [
            ("", Some(0), false),
            ("Content-Length: 5\r\ncontent-length: 5\r\n", Some(5), false),
            ("Content-Length: 5\r\nContent-Length: 6\r\n", None, false),
            ("Content-Length: five\r\n", None, false),
            ("Transfer-Encoding: gzip\r\n", None, false),
            ("Transfer-Encoding: gzip, Chunked\r\nContent-Length: 5\r\n", Some(0), true),
        ] {
            let text = format!("{head}{fields}\r\n");
            let Http::Request(r) = http_request(text.as_bytes(), false) else { panic!("{text}") };
            assert_eq!(r.length, body.map(|n| n + text.len() as u64), "{text}");
            assert_eq!(r.chunked, chunked, "{text}");
        }
        assert_eq!(chunk(b"1f;x=y\r\nabc"), Chunk::Next(8 + 31));
        assert_eq!(chunk(b"\r\n5\n"), Chunk::Next(4 + 5));
        assert_eq!(chunk(b"\r\n0\r\nA: b\r\n\r\nGET"), Chunk::Last(13));
        assert_eq!(chunk(b"0\r\nA: b\r\n"), Chunk::More);
        assert_eq!(chunk(b"\r\n5"), Chunk::More);
        assert_eq!(chunk(b"x\r\n"), Chunk::Broken);
        assert_eq!(chunk(b"11112222333344445\r\n"), Chunk::Broken);
        assert_eq!(chunk(b"ffffffffffffffff\r\n"), Chunk::Next(u64::MAX));
    }
}
