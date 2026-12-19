//! `bosphorus tui` entry point.

use std::path::PathBuf;
use std::sync::Arc;

use bosphorus_ui::tui::{run_profiles, ElevationFn, TuiOptions};

use crate::launcher;
use crate::service;

pub fn run(args: &[String]) -> anyhow::Result<()> {
    let ascii =
        args.iter().any(|a| a == "--ascii") || std::env::var_os("BOSPHORUS_ASCII").is_some();
    let plain =
        args.iter().any(|a| a == "--plain") || std::env::var_os("BOSPHORUS_PLAIN").is_some();
    let mask_cli = args.iter().any(|a| a == "--mask-public-ip").then_some(true);
    let mask_public_ip = bosphorus_ui::paths::resolve_mask_public_ip(
        mask_cli,
        &bosphorus_ui::paths::user_data_dir(),
    );
    let profile_dir = args
        .iter()
        .position(|a| a == "--profile-dir")
        .and_then(|i| args.get(i + 1))
        .map(PathBuf::from);
    let service_installed = service::is_installed();
    let elevated = launcher::is_elevated();

    let request_elevation: Option<ElevationFn> = if !elevated {
        let mut reexec: Vec<String> = vec!["tui".to_string()];
        if ascii {
            reexec.push("--ascii".to_string());
        }
        if mask_public_ip {
            reexec.push("--mask-public-ip".to_string());
        }
        if let Some(dir) = &profile_dir {
            reexec.push("--profile-dir".to_string());
            reexec.push(dir.to_string_lossy().into_owned());
        }
        Some(Arc::new(move || launcher::try_elevate_tui(&reexec)))
    } else {
        None
    };

    let opts = TuiOptions {
        ascii,
        plain,
        mask_public_ip,
        profile_dir_override: profile_dir,
        service_installed,
        elevated,
        request_elevation,
    };
    run_profiles(opts)
}
