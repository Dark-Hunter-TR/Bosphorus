//! Linux platform integration for Bosphorus.
//!
//! Network identity, route-change monitoring, NFQUEUE verdict handling,
//! marked raw packet reinjection, and IPv4/IPv6 TCP/UDP checksum repair.

#[cfg(target_os = "linux")]
pub mod checksum;

#[cfg(target_os = "linux")]
pub mod netkey;

#[cfg(target_os = "linux")]
pub mod nfqueue;

#[cfg(target_os = "linux")]
pub mod raw_send;

#[cfg(target_os = "linux")]
pub mod netwatch;
