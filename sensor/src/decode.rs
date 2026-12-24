//! Link, IP, TCP, UDP and ICMP headers.

use crate::reader::Reader;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const ICMP: u8 = 1;
pub const TCP: u8 = 6;
pub const UDP: u8 = 17;
pub const ICMPV6: u8 = 58;

pub const FIN: u8 = 0x01;
pub const SYN: u8 = 0x02;
pub const RST: u8 = 0x04;
pub const ACK: u8 = 0x10;
pub const URG: u8 = 0x20;

/// Reasons why a packet may be dropped by its receiver or on the way there. A
/// wrong checksum is also what a network card has not filled in yet.
pub const BAD_SUM: u8 = 1;
/// A signature, which has to be agreed on beforehand.
pub const SIGNED: u8 = 2;
/// IP options or extension headers.
pub const EXTRAS: u8 = 4;

/// Link types from the pcap registry.
pub const LINK_ETHERNET: u32 = 1;

/// A packet as it was captured.
#[derive(Clone, Copy)]
pub struct Frame<'a> {
    pub link_type: u32,
    /// Its length on the wire. The capture may hold less.
    pub wire_len: u32,
    /// Is it up to the sensor to find out whether the checksums are right? The
    /// system may know that they are, or that they are filled in later.
    pub check_sums: bool,
    pub data: &'a [u8],
}

pub struct Packet<'a> {
    pub src: IpAddr,
    pub dst: IpAddr,
    /// IP protocol number, after any IPv6 extension headers.
    pub proto: u8,
    pub transport: Transport<'a>,
}

pub enum Transport<'a> {
    Tcp(Tcp<'a>),
    Udp {
        src_port: u16,
        dst_port: u16,
        payload: &'a [u8],
    },
    Icmp {
        kind: u8,
        code: u8,
        payload: &'a [u8],
    },
    Other {
        payload: &'a [u8],
    },
    /// Part of a fragmented packet. Fragments are counted, not put together.
    Fragment,
}

pub struct Tcp<'a> {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    /// As it is on the wire, without `scale`.
    pub window: u16,
    /// How far later windows are to be shifted. Only a SYN says so.
    pub scale: Option<u8>,
    /// How far after `seq` the urgent byte is, if there is one. It may come in
    /// a later packet.
    pub urgent: Option<u16>,
    /// The sender's time stamp.
    pub stamp: Option<u32>,
    /// Routers that the packet may still pass.
    pub hops: u8,
    /// `BAD_SUM` and so on.
    pub odd: u8,
    pub payload: &'a [u8],
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Skip {
    /// ARP and other traffic that is not IP.
    NotIp,
    /// The headers promise more bytes than there are.
    Truncated,
    /// A header contradicts itself.
    Malformed,
    /// A capture of a kind this program does not read.
    UnknownLink,
}

pub fn link_supported(link_type: u32) -> bool {
    matches!(link_type, 0 | LINK_ETHERNET | 12 | 14 | 101 | 108 | 113 | 228 | 229 | 276)
}

pub fn decode<'a>(frame: &Frame<'a>) -> Result<Packet<'a>, Skip> {
    let r = link(frame.link_type, Reader::new(frame.data))?;
    match r.rest().first().map(|b| b >> 4) {
        Some(4) => ipv4(r, frame.check_sums),
        Some(6) => ipv6(r, frame.check_sums),
        Some(_) => Err(Skip::Malformed),
        None => Err(Skip::Truncated),
    }
}

/// What comes after the link layer, if it is IP.
fn link(link_type: u32, mut r: Reader<'_>) -> Result<Reader<'_>, Skip> {
    let before = match link_type {
        LINK_ETHERNET => 12,
        // Raw IP, and BSD loopback with a 4-byte family in front.
        12 | 14 | 101 | 228 | 229 => return Ok(r),
        0 | 108 => {
            r.take(4).ok_or(Skip::Truncated)?;
            return Ok(r);
        }
        // Linux "any" device, versions 1 and 2.
        113 => 14,
        276 => {
            let kind = r.be16().ok_or(Skip::Truncated)?;
            r.take(18).ok_or(Skip::Truncated)?;
            return by_ethertype(kind, r);
        }
        _ => return Err(Skip::UnknownLink),
    };
    r.take(before).ok_or(Skip::Truncated)?;
    let kind = r.be16().ok_or(Skip::Truncated)?;
    by_ethertype(kind, r)
}

fn by_ethertype(mut kind: u16, mut r: Reader<'_>) -> Result<Reader<'_>, Skip> {
    // At most two VLAN tags are in use; a third is allowed for.
    for _ in 0..4 {
        match kind {
            0x0800 | 0x86dd => return Ok(r),
            0x8100 | 0x88a8 | 0x9100 => {
                r.be16().ok_or(Skip::Truncated)?;
                kind = r.be16().ok_or(Skip::Truncated)?;
            }
            // PPPoE session, as on many DSL and fibre lines.
            0x8864 => {
                r.take(6).ok_or(Skip::Truncated)?;
                return match r.be16().ok_or(Skip::Truncated)? {
                    0x0021 | 0x0057 => Ok(r),
                    _ => Err(Skip::NotIp),
                };
            }
            _ => return Err(Skip::NotIp),
        }
    }
    Err(Skip::Malformed)
}

/// Cuts link-layer padding. Length 0 means the network card filled in the
/// length later, so everything that was captured belongs to the packet.
fn cut(r: &mut Reader<'_>, length: usize) -> Result<(), Skip> {
    if length > 0 {
        *r = Reader::new(r.take(length).ok_or(Skip::Truncated)?);
    }
    Ok(())
}

fn ipv4(mut r: Reader<'_>, check_sums: bool) -> Result<Packet<'_>, Skip> {
    let whole = r;
    let [version, _tos] = r.array().ok_or(Skip::Truncated)?;
    let header = usize::from(version & 0x0f) * 4;
    let total = usize::from(r.be16().ok_or(Skip::Truncated)?);
    r.be16().ok_or(Skip::Truncated)?;
    let fragment = r.be16().ok_or(Skip::Truncated)?;
    let [hops, proto, _sum1, _sum2] = r.array().ok_or(Skip::Truncated)?;
    let src: [u8; 4] = r.array().ok_or(Skip::Truncated)?;
    let dst: [u8; 4] = r.array().ok_or(Skip::Truncated)?;
    if header < 20 || (total != 0 && total < header) {
        return Err(Skip::Malformed);
    }
    let mut body = whole;
    cut(&mut body, total)?;
    let header = body.take(header).ok_or(Skip::Truncated)?;
    // More-fragments flag or an offset.
    let mut transport =
        if fragment & 0x3fff != 0 { Transport::Fragment } else { transport(proto, body)? };
    if let Transport::Tcp(tcp) = &mut transport {
        tcp.hops = hops;
        tcp.odd |= if header.len() > 20 { EXTRAS } else { 0 };
        let right = || fold(sum(header)) == 0xffff && tcp_sum_is_right(&src, &dst, body.rest());
        if check_sums && !right() {
            tcp.odd |= BAD_SUM;
        }
    }
    Ok(Packet {
        src: Ipv4Addr::from(src).into(),
        dst: Ipv4Addr::from(dst).into(),
        proto,
        transport,
    })
}

fn ipv6(mut r: Reader<'_>, check_sums: bool) -> Result<Packet<'_>, Skip> {
    r.be32().ok_or(Skip::Truncated)?;
    let length = usize::from(r.be16().ok_or(Skip::Truncated)?);
    let [mut next, hops] = r.array().ok_or(Skip::Truncated)?;
    let src: [u8; 16] = r.array().ok_or(Skip::Truncated)?;
    let dst: [u8; 16] = r.array().ok_or(Skip::Truncated)?;
    cut(&mut r, length)?;
    let ends = (src, dst);
    let src = Ipv6Addr::from(src).into();
    let dst = Ipv6Addr::from(dst).into();
    let mut odd = 0;
    // Every header takes some of the packet, so this ends.
    loop {
        // How many bytes one step of the length field stands for.
        let unit = match next {
            0 | 43 | 60 | 135 => 8,
            51 => 4,
            44 => {
                let [after, _, a, b] = r.array().ok_or(Skip::Truncated)?;
                r.be32().ok_or(Skip::Truncated)?;
                // An "atomic" fragment is a whole packet with the header left in.
                if u16::from_be_bytes([a, b]) & 0xfff9 != 0 {
                    return Ok(Packet { src, dst, proto: after, transport: Transport::Fragment });
                }
                next = after;
                continue;
            }
            _ => {
                let mut transport = transport(next, r)?;
                if let Transport::Tcp(tcp) = &mut transport {
                    tcp.hops = hops;
                    tcp.odd |= odd;
                    if check_sums && !tcp_sum_is_right(&ends.0, &ends.1, r.rest()) {
                        tcp.odd |= BAD_SUM;
                    }
                }
                return Ok(Packet { src, dst, proto: next, transport });
            }
        };
        odd = EXTRAS;
        let [after, length] = r.array().ok_or(Skip::Truncated)?;
        let units = usize::from(length) + if unit == 8 { 1 } else { 2 };
        r.take(units * unit - 2).ok_or(Skip::Truncated)?;
        next = after;
    }
}

fn transport(proto: u8, mut r: Reader<'_>) -> Result<Transport<'_>, Skip> {
    match proto {
        TCP => {
            let whole = r;
            let src_port = r.be16().ok_or(Skip::Truncated)?;
            let dst_port = r.be16().ok_or(Skip::Truncated)?;
            let seq = r.be32().ok_or(Skip::Truncated)?;
            let ack = r.be32().ok_or(Skip::Truncated)?;
            let [offset, flags] = r.array().ok_or(Skip::Truncated)?;
            let window = r.be16().ok_or(Skip::Truncated)?;
            r.be16().ok_or(Skip::Truncated)?;
            let pointer = r.be16().ok_or(Skip::Truncated)?;
            let header = usize::from(offset >> 4) * 4;
            if header < 20 {
                return Err(Skip::Malformed);
            }
            let mut payload = whole;
            payload.take(header).ok_or(Skip::Truncated)?;
            let payload = payload.rest();
            let options = read_options(r.take(header - 20).unwrap_or_default());
            // The pointer is to the byte after the urgent one.
            let urgent = (flags & URG != 0).then_some(pointer.saturating_sub(1));
            Ok(Transport::Tcp(Tcp {
                src_port,
                dst_port,
                seq,
                ack,
                flags,
                window,
                scale: options.scale.filter(|_| flags & SYN != 0),
                urgent,
                stamp: options.stamp,
                hops: 0,
                odd: if options.signed { SIGNED } else { 0 },
                payload,
            }))
        }
        UDP => {
            let src_port = r.be16().ok_or(Skip::Truncated)?;
            let dst_port = r.be16().ok_or(Skip::Truncated)?;
            let length = usize::from(r.be16().ok_or(Skip::Truncated)?);
            r.be16().ok_or(Skip::Truncated)?;
            if length != 0 && length < 8 {
                return Err(Skip::Malformed);
            }
            cut(&mut r, length.saturating_sub(8))?;
            // A length of exactly 8 is an empty datagram, not "unknown".
            let payload = if length == 8 { &[] } else { r.rest() };
            Ok(Transport::Udp { src_port, dst_port, payload })
        }
        ICMP | ICMPV6 => {
            let [kind, code] = r.array().ok_or(Skip::Truncated)?;
            // Checksum, then four bytes whose meaning depends on the type.
            r.take(6.min(r.len()));
            Ok(Transport::Icmp { kind, code, payload: r.rest() })
        }
        _ => Ok(Transport::Other { payload: r.rest() }),
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Options {
    scale: Option<u8>,
    stamp: Option<u32>,
    signed: bool,
}

fn read_options(bytes: &[u8]) -> Options {
    let mut found = Options::default();
    let mut r = Reader::new(bytes);
    while let Some(kind) = r.u8() {
        match kind {
            0 => break,
            1 => continue,
            _ => {}
        }
        let length = r.u8().and_then(|n| usize::from(n).checked_sub(2));
        match (kind, length.and_then(|n| r.take(n))) {
            (_, None) => break,
            // 14 is the most that is allowed. Receivers take more for 14.
            (3, Some([shift])) => found.scale = Some((*shift).min(14)),
            (8, Some([a, b, c, d, _, _, _, _])) => {
                found.stamp = Some(u32::from_be_bytes([*a, *b, *c, *d]));
            }
            // MD5, and what has come after it.
            (19 | 29, _) => found.signed = true,
            _ => {}
        }
    }
    found
}

fn sum(data: &[u8]) -> u64 {
    let mut words = data.chunks_exact(4);
    let word = |w: &[u8]| w.first_chunk().map_or(0, |w| u64::from(u32::from_be_bytes(*w)));
    let whole = words.by_ref().fold(0u64, |sum, w| sum.wrapping_add(word(w)));
    let mut last = [0; 4];
    last.iter_mut().zip(words.remainder()).for_each(|(to, from)| *to = *from);
    whole.wrapping_add(word(&last))
}

/// The sum in 16 bits. All of them are set if a checksum in the data is right.
fn fold(mut sum: u64) -> u64 {
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum
}

/// The checksum also covers the addresses.
fn tcp_sum_is_right(src: &[u8], dst: &[u8], segment: &[u8]) -> bool {
    let length = segment.len() as u64;
    fold(sum(src) + sum(dst) + u64::from(TCP) + length + sum(segment)) == 0xffff
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_the_options_say() {
        let stamp = [8, 10, 1, 2, 3, 4, 0, 0, 0, 0];
        for (options, scale, stamp, signed) in [
            (&[2, 4, 5, 0xb4, 1, 3, 3, 7][..], Some(7), None, false),
            (&[4, 2, 3, 3, 200], Some(14), None, false),
            (&[&[1, 1], &stamp[..], &[3, 3, 0]].concat(), Some(0), Some(0x0102_0304), false),
            (&[&[19, 18][..], &[0; 16], &stamp].concat(), None, Some(0x0102_0304), true),
            (&[2, 4, 5, 0xb4], None, None, false),
            (&[0, 3, 3, 7], None, None, false),
            // Lengths that make no sense.
            (&[5, 0, 3, 3, 7], None, None, false),
            (&[5, 9, 3, 3, 7], None, None, false),
            (&stamp[..9], None, None, false),
            (&[3], None, None, false),
            (&[], None, None, false),
        ] {
            assert_eq!(read_options(options), Options { scale, stamp, signed }, "{options:?}");
        }
    }

    #[test]
    fn checksums() {
        // A SYN from 10.0.0.1:1000 to 10.0.0.2:80, and the same with IPv6.
        let segment = |sum: [u8; 2], data: &[u8]| {
            let mut tcp = vec![3, 0xe8, 0, 80, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 2, 0xff, 0xff];
            tcp.extend(sum);
            tcp.extend([0, 0]);
            tcp.extend(data);
            tcp
        };
        let look = |data: &[u8], check_sums| {
            let frame = Frame { link_type: 101, wire_len: 0, check_sums, data };
            match decode(&frame).map(|p| p.transport) {
                Ok(Transport::Tcp(tcp)) => Some((tcp.hops, tcp.odd)),
                _ => None,
            }
        };
        let odd = |packet: &[u8]| look(packet, true);
        let v4 = |header_sum: [u8; 2], segment: Vec<u8>| {
            let mut ip = vec![0x45, 0, 0, 20 + segment.len() as u8, 0, 0, 0, 0, 63, 6];
            ip.extend(header_sum);
            ip.extend([10, 0, 0, 1, 10, 0, 0, 2]);
            ip.extend(segment);
            ip
        };
        // The right ones come from another program.
        assert_eq!(odd(&v4([0x67, 0xce], segment([0x97, 0xa7], b""))), Some((63, 0)));
        assert_eq!(odd(&v4([0x67, 0xcb], segment([0xd3, 0x41], b"abc"))), Some((63, 0)));
        assert_eq!(odd(&v4([0x67, 0xcb], segment([0xd3, 0x41], b"abd"))), Some((63, BAD_SUM)));
        assert_eq!(odd(&v4([0, 0], segment([0x97, 0xa7], b""))), Some((63, BAD_SUM)));
        assert_eq!(look(&v4([0, 0], segment([0, 0], b"")), false), Some((63, 0)));
        let v6 = |extra: &[u8], segment: Vec<u8>| {
            let length = (extra.len() + segment.len()) as u8;
            let first = if extra.is_empty() { 6 } else { 60 };
            let mut ip = vec![0x60, 0, 0, 0, 0, length, first, 9];
            ip.extend(Ipv6Addr::LOCALHOST.octets().repeat(2));
            ip.extend(extra);
            ip.extend(segment);
            ip
        };
        assert_eq!(odd(&v6(&[], segment([0xab, 0xa8], b""))), Some((9, 0)));
        let extra = [6, 0, 1, 4, 0, 0, 0, 0];
        assert_eq!(odd(&v6(&extra, segment([0xab, 0xa8], b""))), Some((9, EXTRAS)));
        assert_eq!(odd(&v6(&extra, segment([0, 0], b""))), Some((9, EXTRAS | BAD_SUM)));
        assert_eq!(look(&v6(&extra, segment([0, 0], b"")), false), Some((9, EXTRAS)));
    }
}
