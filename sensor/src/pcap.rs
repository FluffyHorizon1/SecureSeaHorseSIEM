//! Capture files in the classic pcap format, as written by `tcpdump -w`.

use std::io::{self, Read};

/// Longer records than this are treated as a damaged file. Linux hands out
/// merged packets of up to 64 KiB, so this leaves room.
const MAX_RECORD: u32 = 256 * 1024;

pub struct PcapReader<R> {
    input: R,
    big_endian: bool,
    nanoseconds: bool,
    pub link_type: u32,
    buffer: Vec<u8>,
}

pub struct Record<'a> {
    /// Microseconds since 1970.
    pub time: i64,
    /// Length on the wire. The capture may hold less.
    pub wire_len: u32,
    pub data: &'a [u8],
}

fn bad(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Fills `buf`. `Ok(false)` is a clean end of file before the first byte.
fn read_full(input: &mut impl Read, buf: &mut [u8]) -> io::Result<bool> {
    let mut filled = 0;
    while let Some(rest) = buf.get_mut(filled..).filter(|r| !r.is_empty()) {
        match input.read(rest) {
            Ok(0) if filled == 0 => return Ok(false),
            Ok(0) => return Err(bad("the file ends in the middle of a packet")),
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

impl<R: Read> PcapReader<R> {
    pub fn new(mut input: R) -> io::Result<Self> {
        let mut magic = [0u8; 4];
        let mut rest = [[0u8; 4]; 5];
        if !read_full(&mut input, &mut magic)? {
            return Err(bad("the file is empty"));
        }
        for word in &mut rest {
            if !read_full(&mut input, word)? {
                return Err(bad("the file header is cut short"));
            }
        }
        let (big_endian, nanoseconds) =
            match magic {
                [0xa1, 0xb2, 0xc3, 0xd4] => (true, false),
                [0xd4, 0xc3, 0xb2, 0xa1] => (false, false),
                [0xa1, 0xb2, 0x3c, 0x4d] => (true, true),
                [0x4d, 0x3c, 0xb2, 0xa1] => (false, true),
                [0x0a, 0x0d, 0x0d, 0x0a] => return Err(bad(
                    "this is a pcapng file; convert it with: editcap -F pcap in.pcapng out.pcap",
                )),
                _ => return Err(bad("this is not a pcap file")),
            };
        let [_version, _zone, _accuracy, _snap_len, link] = rest;
        let link = if big_endian { u32::from_be_bytes(link) } else { u32::from_le_bytes(link) };
        Ok(PcapReader {
            input,
            big_endian,
            nanoseconds,
            // The upper bits say whether frames carry a checksum.
            link_type: link & 0xffff,
            buffer: Vec::new(),
        })
    }

    pub fn next_record(&mut self) -> io::Result<Option<Record<'_>>> {
        let mut words = [[0u8; 4]; 4];
        for (i, word) in words.iter_mut().enumerate() {
            if !read_full(&mut self.input, word)? {
                if i == 0 {
                    return Ok(None);
                }
                return Err(bad("the file ends in the middle of a packet"));
            }
        }
        let [seconds, fraction, captured, wire_len] =
            words.map(
                |w| if self.big_endian { u32::from_be_bytes(w) } else { u32::from_le_bytes(w) },
            );
        if captured > MAX_RECORD {
            return Err(bad("a packet length in the file is not plausible"));
        }
        self.buffer.resize(captured as usize, 0);
        if captured > 0 && !read_full(&mut self.input, &mut self.buffer)? {
            return Err(bad("the file ends in the middle of a packet"));
        }
        let micros = if self.nanoseconds { fraction / 1000 } else { fraction };
        Ok(Some(Record {
            time: i64::from(seconds) * 1_000_000 + i64::from(micros),
            wire_len: wire_len.max(captured),
            data: &self.buffer,
        }))
    }
}
