//! Linux platform integration for Bosphorus.
//!
//! This crate starts with network identity discovery. Packet interception is
//! a separate backend and is not implied by this module.

#[cfg(target_os = "linux")]
pub mod netkey;

#[cfg(not(target_os = "linux"))]
compile_error!("bosphorus-linux can only be built for Linux targets");
