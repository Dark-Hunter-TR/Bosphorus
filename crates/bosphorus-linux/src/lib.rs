//! Linux platform integration for Bosphorus.
//!
//! Network identity, route-change monitoring, and the initial NFQUEUE
//! original-packet verdict backend live here. Raw batch reinjection and
//! checksum repair remain explicit follow-up work.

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
