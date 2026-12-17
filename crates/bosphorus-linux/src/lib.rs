//! Linux platform integration for Bosphorus.
//!
//! This crate starts with network identity discovery. Packet interception is
//! a separate backend and is not implied by this module.

#[cfg(target_os = "linux")]
pub mod netkey;
