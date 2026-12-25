//! Live capture on Linux. The only file with `unsafe` code.
//!
//! It uses a packet socket and only ever receives on it. Declaring the few
//! system calls here avoids a dependency. The numbers are those of x86-64 and
//! arm64; other processors have different ones for some.

#![allow(unsafe_code)]

use crate::decode::LINK_ETHERNET;
use std::ffi::{c_char, c_int, c_uint, c_ulong, c_void, CString};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};

const AF_PACKET: c_int = 17;
const SOCK_RAW: c_int = 3;
const SOCK_CLOEXEC: c_int = 0o2_000_000;
const SOL_SOCKET: c_int = 1;
const SO_RCVBUF: c_int = 8;
const SO_RCVTIMEO: c_int = 20;
const SOL_PACKET: c_int = 263;
const PACKET_ADD_MEMBERSHIP: c_int = 1;
const PACKET_STATISTICS: c_int = 6;
const PACKET_AUXDATA: c_int = 8;
const PACKET_MR_PROMISC: u16 = 1;
const ETH_P_ALL: u16 = 3;
const PACKET_OUTGOING: u8 = 4;
/// The network card fills in the checksum later, or it is no longer right
/// because the system has made one packet out of several.
const TP_STATUS_CSUMNOTREADY: u32 = 1 << 3;
const TP_STATUS_CSUM_VALID: u32 = 1 << 7;
const MSG_TRUNC: c_int = 0x20;
const EINTR: i32 = 4;
const EAGAIN: i32 = 11;
const SIGINT: c_int = 2;
const SIGTERM: c_int = 15;
const PR_SET_NO_NEW_PRIVS: c_int = 38;
const CAPABILITY_VERSION_3: u32 = 0x2008_0522;

/// Types of interface.
const ARPHRD_ETHER: u16 = 1;
const ARPHRD_LOOPBACK: u16 = 772;
/// Any link type of `decode` that means "starts with the IP header".
const LINK_RAW: u32 = 101;

#[repr(C)]
#[derive(Default)]
struct SockaddrLl {
    family: u16,
    protocol: u16,
    interface: c_int,
    hardware_type: u16,
    packet_type: u8,
    address_length: u8,
    address: [u8; 8],
}

#[repr(C)]
struct Iovec {
    base: *mut c_void,
    length: usize,
}

#[repr(C)]
struct Message {
    name: *mut SockaddrLl,
    name_length: c_uint,
    parts: *mut Iovec,
    part_count: usize,
    control: *mut Control,
    control_length: usize,
    flags: c_int,
}

/// The header of a control message, and what PACKET_AUXDATA puts into it.
#[repr(C)]
#[derive(Default)]
struct Control {
    length: usize,
    level: c_int,
    kind: c_int,
    status: u32,
    lengths: [u32; 2],
    offsets: [u16; 2],
    vlan: [u16; 2],
}

#[repr(C)]
struct PacketMreq {
    interface: c_int,
    kind: u16,
    address_length: u16,
    address: [u8; 8],
}

#[repr(C)]
struct Timeval {
    seconds: i64,
    microseconds: i64,
}

#[repr(C)]
#[derive(Default)]
struct PacketStats {
    packets: c_uint,
    drops: c_uint,
}

#[repr(C)]
struct CapHeader {
    version: u32,
    pid: c_int,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

extern "C" {
    fn socket(domain: c_int, kind: c_int, protocol: c_int) -> c_int;
    fn bind(fd: c_int, address: *const SockaddrLl, length: c_uint) -> c_int;
    fn setsockopt(fd: c_int, level: c_int, name: c_int, value: *const c_void, n: c_uint) -> c_int;
    fn getsockopt(
        fd: c_int,
        level: c_int,
        name: c_int,
        value: *mut c_void,
        n: *mut c_uint,
    ) -> c_int;
    fn recvmsg(fd: c_int, message: *mut Message, flags: c_int) -> isize;
    fn if_nametoindex(name: *const c_char) -> c_uint;
    fn signal(number: c_int, handler: usize) -> usize;
    fn capset(header: *mut CapHeader, data: *const CapData) -> c_int;
    fn prctl(option: c_int, a: c_ulong, b: c_ulong, c: c_ulong, d: c_ulong) -> c_int;
    fn geteuid() -> c_uint;
}

fn check(result: c_int) -> io::Result<c_int> {
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result)
    }
}

pub struct Socket {
    fd: OwnedFd,
}

pub struct Received {
    pub link_type: u32,
    pub wire_len: u32,
    /// The system does not know whether the checksums are right.
    pub check_sums: bool,
    /// Bytes in the buffer.
    pub length: usize,
}

impl Socket {
    pub fn open(interface: &str) -> io::Result<Socket> {
        let name = CString::new(interface)?;
        // SAFETY: `name` is a C string that lives past the call.
        let index = unsafe { if_nametoindex(name.as_ptr()) };
        if index == 0 {
            return Err(io::Error::last_os_error());
        }
        let index = index as c_int;
        // Protocol 0 receives nothing, so there are no packets of other
        // interfaces before `bind`.
        // SAFETY: no pointers. The descriptor is new and nobody else has it.
        let fd =
            unsafe { OwnedFd::from_raw_fd(check(socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, 0))?) };
        let socket = Socket { fd };
        // Room for bursts. The system may allow less, which is no error.
        let _ = socket.set(SOL_SOCKET, SO_RCVBUF, &(32 * 1024 * 1024 as c_int));
        let timeout = Timeval { seconds: 0, microseconds: 200_000 };
        socket.set(SOL_SOCKET, SO_RCVTIMEO, &timeout)?;
        // Ends by itself when the socket is closed.
        let promiscuous = PacketMreq {
            interface: index,
            kind: PACKET_MR_PROMISC,
            address_length: 0,
            address: [0; 8],
        };
        socket.set(SOL_PACKET, PACKET_ADD_MEMBERSHIP, &promiscuous)?;
        socket.set(SOL_PACKET, PACKET_AUXDATA, &(1 as c_int))?;
        let address = SockaddrLl {
            family: AF_PACKET as u16,
            protocol: ETH_P_ALL.to_be(),
            interface: index,
            ..SockaddrLl::default()
        };
        // SAFETY: `address` is a sockaddr_ll and the length is its size.
        check(unsafe { bind(socket.fd.as_raw_fd(), &address, size_of::<SockaddrLl>() as c_uint) })?;
        Ok(socket)
    }

    fn set<T>(&self, level: c_int, name: c_int, value: &T) -> io::Result<()> {
        let pointer: *const T = value;
        // SAFETY: the pointer and the length describe `value`, which the kernel
        // only reads.
        check(unsafe {
            setsockopt(self.fd.as_raw_fd(), level, name, pointer.cast(), size_of::<T>() as c_uint)
        })?;
        Ok(())
    }

    /// Waits for a packet, but not longer than about 0.2 seconds.
    pub fn receive(&self, buffer: &mut [u8]) -> io::Result<Option<Received>> {
        let mut from = SockaddrLl::default();
        let mut part = Iovec { base: buffer.as_mut_ptr().cast(), length: buffer.len() };
        let mut control = Control::default();
        let mut message = Message {
            name: &mut from,
            name_length: size_of::<SockaddrLl>() as c_uint,
            parts: &mut part,
            part_count: 1,
            control: &mut control,
            control_length: size_of::<Control>(),
            flags: 0,
        };
        // SAFETY: every pointer in `message` stands next to the size of what it
        // points to, and all of that lives longer than the call. The kernel
        // writes only bytes and numbers, any of which are valid.
        let length = unsafe { recvmsg(self.fd.as_raw_fd(), &mut message, MSG_TRUNC) };
        let Ok(length) = usize::try_from(length) else {
            let error = io::Error::last_os_error();
            return match error.raw_os_error() {
                Some(EAGAIN | EINTR) => Ok(None),
                _ => Err(error),
            };
        };
        // Every packet on the loopback interface goes out and comes in.
        if from.hardware_type == ARPHRD_LOOPBACK && from.packet_type == PACKET_OUTGOING {
            return Ok(None);
        }
        let known = (control.level, control.kind) == (SOL_PACKET, PACKET_AUXDATA)
            && control.status & (TP_STATUS_CSUMNOTREADY | TP_STATUS_CSUM_VALID) != 0;
        Ok(Some(Received {
            check_sums: !known,
            link_type: match from.hardware_type {
                ARPHRD_ETHER | ARPHRD_LOOPBACK => LINK_ETHERNET,
                // Tunnels such as WireGuard have no link header.
                _ => LINK_RAW,
            },
            wire_len: u32::try_from(length).unwrap_or(u32::MAX),
            length: length.min(buffer.len()),
        }))
    }

    /// Packets for this socket since the last call, and how many of them were
    /// dropped because the program was too slow.
    pub fn statistics(&self) -> io::Result<(u64, u64)> {
        let mut stats = PacketStats::default();
        let mut length = size_of::<PacketStats>() as c_uint;
        let pointer: *mut PacketStats = &mut stats;
        // SAFETY: the pointer and the length describe `stats`, which is made of
        // plain numbers.
        check(unsafe {
            getsockopt(
                self.fd.as_raw_fd(),
                SOL_PACKET,
                PACKET_STATISTICS,
                pointer.cast(),
                &mut length,
            )
        })?;
        Ok((stats.packets.into(), stats.drops.into()))
    }
}

/// Gives up the right to open more packet sockets, and any other special
/// right, for good. Whoever takes over this process through a packet gets no
/// more than it has left.
pub fn drop_privileges() -> io::Result<()> {
    let mut header = CapHeader { version: CAPABILITY_VERSION_3, pid: 0 };
    let none = [CapData::default(); 2];
    // SAFETY: version 3 of the call reads two CapData.
    unsafe {
        check(capset(&mut header, none.as_ptr()))?;
        check(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))?;
    }
    Ok(())
}

pub fn is_root() -> bool {
    // SAFETY: takes nothing and cannot fail.
    unsafe { geteuid() == 0 }
}

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: c_int) {
    STOP.store(true, Ordering::Relaxed);
}

/// From now on, SIGTERM and Ctrl-C make `stopping` true.
pub fn catch_signals() {
    let handler: extern "C" fn(c_int) = on_signal;
    // SAFETY: the handler only sets an atomic flag, which is allowed there.
    unsafe {
        signal(SIGTERM, handler as usize);
        signal(SIGINT, handler as usize);
    }
}

pub fn stopping() -> bool {
    STOP.load(Ordering::Relaxed)
}
