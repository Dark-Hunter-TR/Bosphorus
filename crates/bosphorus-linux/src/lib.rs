//! Linux platform integration for Bosphorus.
//!
//! Network identity and route-change monitoring live here. Packet capture is
//! intentionally kept separate until the NFQUEUE verdict/reinjection backend
//! can satisfy the core's exactly-once packet contract.

#[cfg(target_os = "linux")]
pub mod netkey;

#[cfg(target_os = "linux")]
pub mod netwatch;
