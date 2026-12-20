//! Shared terminal UI, profile scanner, IPC and ISP label lookup.
//!
//! The Windows CLI/service and the Linux runtime both depend on this crate so
//! the user-facing behavior stays identical across platforms.

pub mod about_screen;
pub mod action_report;
pub mod components;
pub mod event_ring;
pub mod filter_check_screen;
pub mod i18n;
pub mod ipc;
pub mod isp_lookup;
pub mod keymap;
pub mod launcher_inline;
pub mod launcher_menu;
pub mod paths;
pub mod profiles;
pub mod snapshot;
pub mod status_screen;
pub mod theme;
pub mod tui;
pub mod util;
pub mod view;
pub mod wait_policy;
