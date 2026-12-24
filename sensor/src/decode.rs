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

/// Link types from the pcap registry.
pub const LINK_ETHERNET: u32 = 1;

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

pub fn decode(link_type: u32, frame: &[u8]) -> Result<Packet<'_>, Skip> {
    let mut r = Reader::new(frame);
    match link_type {
        LINK_ETHERNET => {
            r.take(12).ok_or(Skip::Truncated)?;
            ethertype(r)
        }
        // Raw IP, and BSD loopback with a 4-byte family in front.
        12 | 14 | 101 | 228 | 229 => ip(r),
        0 | 108 => {
            r.take(4).ok_or(Skip::Truncated)?;
            ip(r)
        }
        // Linux "any" device, versions 1 and 2.
        113 => {
            r.take(14).ok_or(Skip::Truncated)?;
            ethertype(r)
        }
        276 => {
            let kind = r.be16().ok_or(Skip::Truncated)?;
            r.take(18).ok_or(Skip::Truncated)?;
            by_ethertype(kind, r)
        }
        _ => Err(Skip::UnknownLink),
    }
}

fn ethertype(mut r: Reader<'_>) -> Result<Packet<'_>, Skip> {
    let kind = r.be16().ok_or(Skip::Truncated)?;
    by_ethertype(kind, r)
}

fn by_ethertype(mut kind: u16, mut r: Reader<'_>) -> Result<Packet<'_>, Skip> {
    // At most two VLAN tags are in use; a third is allowed for.
    for _ in 0..4 {
        match kind {
            0x0800 | 0x86dd => return ip(r),
            0x8100 | 0x88a8 | 0x9100 => {
                r.be16().ok_or(Skip::Truncated)?;
                kind = r.be16().ok_or(Skip::Truncated)?;
            }
            // PPPoE session, as on many DSL and fibre lines.
            0x8864 => {
                r.take(6).ok_or(Skip::Truncated)?;
                return match r.be16().ok_or(Skip::Truncated)? {
                    0x0021 | 0x0057 => ip(r),
                    _ => Err(Skip::NotIp),
                };
            }
            _ => return Err(Skip::NotIp),
        }
    }
    Err(Skip::Malformed)
}

fn ip(r: Reader<'_>) -> Result<Packet<'_>, Skip> {
    match r.rest().first().map(|b| b >> 4) {
        Some(4) => ipv4(r),
        Some(6) => ipv6(r),
        Some(_) => Err(Skip::Malformed),
        None => Err(Skip::Truncated),
    }
}

/// Cuts link-layer padding. Length 0 means the network card filled in the
/// length later, so everything that was captured belongs to the packet.
fn cut(r: &mut Reader<'_>, length: usize) -> Result<(), Skip> {
    if length > 0 {
        *r = Reader::new(r.take(length).ok_or(Skip::Truncated)?);
    }
    Ok(())
}

fn ipv4(mut r: Reader<'_>) -> Result<Packet<'_>, Skip> {
    let whole = r;
    let [version, _tos] = r.array().ok_or(Skip::Truncated)?;
    let header = usize::from(version & 0x0f) * 4;
    let total = usize::from(r.be16().ok_or(Skip::Truncated)?);
    r.be16().ok_or(Skip::Truncated)?;
    let fragment = r.be16().ok_or(Skip::Truncated)?;
    let [_ttl, proto, _sum1, _sum2] = r.array().ok_or(Skip::Truncated)?;
    let src: [u8; 4] = r.array().ok_or(Skip::Truncated)?;
    let dst: [u8; 4] = r.array().ok_or(Skip::Truncated)?;
    if header < 20 || (total != 0 && total < header) {
        return Err(Skip::Malformed);
    }
    let mut body = whole;
    cut(&mut body, total)?;
    body.take(header).ok_or(Skip::Truncated)?;
    // More-fragments flag or an offset.
    let transport =
        if fragment & 0x3fff != 0 { Transport::Fragment } else { transport(proto, body)? };
    Ok(Packet {
        src: Ipv4Addr::from(src).into(),
        dst: Ipv4Addr::from(dst).into(),
        proto,
        transport,
    })
}

fn ipv6(mut r: Reader<'_>) -> Result<Packet<'_>, Skip> {
    r.be32().ok_or(Skip::Truncated)?;
    let length = usize::from(r.be16().ok_or(Skip::Truncated)?);
    let [mut next, _hops] = r.array().ok_or(Skip::Truncated)?;
    let src: [u8; 16] = r.array().ok_or(Skip::Truncated)?;
    let dst: [u8; 16] = r.array().ok_or(Skip::Truncated)?;
    cut(&mut r, length)?;
    let src = Ipv6Addr::from(src).into();
    let dst = Ipv6Addr::from(dst).into();
    for _ in 0..8 {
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
            _ => return Ok(Packet { src, dst, proto: next, transport: transport(next, r)? }),
        };
        let [after, length] = r.array().ok_or(Skip::Truncated)?;
        let units = usize::from(length) + if unit == 8 { 1 } else { 2 };
        r.take(units * unit - 2).ok_or(Skip::Truncated)?;
        next = after;
    }
    Err(Skip::Malformed)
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
            let header = usize::from(offset >> 4) * 4;
            if header < 20 {
                return Err(Skip::Malformed);
            }
            let mut payload = whole;
            payload.take(header).ok_or(Skip::Truncated)?;
            let payload = payload.rest();
            Ok(Transport::Tcp(Tcp { src_port, dst_port, seq, ack, flags, payload }))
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
