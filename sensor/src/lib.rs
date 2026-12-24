//! Passive network sensor.
//!
//! Reads packets from a network interface or a capture file, follows
//! connections, checks them against Suricata-style rules and writes alerts and
//! flow records as JSON lines. It only watches: nothing in this crate sends,
//! changes or drops a packet.

pub mod app;
pub mod config;
pub mod decode;
pub mod engine;
pub mod eve;
pub mod flow;
pub mod inspect;
pub mod limiter;
#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
pub mod linux;
pub mod matcher;
pub mod output;
pub mod pcap;
pub mod pieces;
pub mod reader;
pub mod rules;
pub mod stream;
pub mod tcp;
