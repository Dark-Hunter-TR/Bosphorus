//! `bosphorus service <install|uninstall|run|status|start|stop|restart>` — Windows Service host.

use std::path::PathBuf;

pub(crate) mod actions;
pub(crate) mod authority;
pub(crate) mod driver;
pub(crate) mod install;
pub(crate) mod install_path;
mod runner;
pub(crate) mod security;
pub(crate) mod source_verify;
pub(crate) mod status;
pub(crate) mod uninstall;

pub const SERVICE_NAME: &str = "Bosphorus";
pub const SERVICE_DISPLAY: &str = "Bosphorus DPI Bypass";

/// `%ProgramData%\Bosphorus` root for service state (profiles/logs).
///
/// The service must not use `%LOCALAPPDATA%` (that resolves under
/// `C:\Windows\System32\config\systemprofile` for the SYSTEM account).
/// When using this default tree, callers must harden its ACL (see
/// [`security`]) because profile/log data may contain sensitive target/SNI
/// metadata and can influence service behavior.
fn data_dir_under(root: &std::path::Path) -> PathBuf {
    root.join("Bosphorus")
}

pub fn data_dir() -> PathBuf {
    let root = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    data_dir_under(&root)
}
pub fn profiles_dir() -> PathBuf {
    data_dir().join("profiles")
}
pub fn logs_dir() -> PathBuf {
    data_dir().join("logs")
}

/// True if the `Bosphorus` service is registered with the SCM. No elevation
/// needed — a plain `CONNECT` + `QUERY_STATUS` open, same as `service status`.
/// Used by the double-click launcher to decide install vs. "already there".
pub fn is_installed() -> bool {
    use std::ffi::OsStr;
    use windows_service::service::ServiceAccess;
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    ServiceManager::local_computer(None::<&OsStr>, ServiceManagerAccess::CONNECT)
        .and_then(|m| m.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS))
        .is_ok()
}

/// `args` is `std::env::args().skip(1)` — so `args[0] == "service"`.
pub fn dispatch(args: &[String]) -> anyhow::Result<()> {
    match args.get(1).map(String::as_str) {
        Some("install") | Some("uninstall") | Some("start") | Some("stop") | Some("restart") => {
            if let Some(pipe) = actions::result_pipe_from_args(args) {
                actions::run_child(args, pipe)
            } else {
                actions::run_command(args)
            }
        }
        Some("run") => runner::run(),
        Some("status") => status::run(args),
        other => {
            eprintln!("{}", crate::i18n::t(crate::i18n::Msg::SvcUsage));
            if other.is_some() {
                std::process::exit(2);
            }
            Ok(())
        }
    }
}

/// Translate a `windows_service` error, surfacing the "not elevated" case.
pub(crate) fn map_scm_err(e: windows_service::Error) -> anyhow::Error {
    if let windows_service::Error::Winapi(io) = &e {
        if io.raw_os_error() == Some(5) {
            return anyhow::anyhow!("{}", crate::i18n::t(crate::i18n::Msg::NeedAdmin));
        }
    }
    anyhow::anyhow!("SCM: {e}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_dirs_are_nested_under_bosphorus() {
        let d = data_dir_under(std::path::Path::new(r"D:\DataRoot"));
        assert_eq!(d, PathBuf::from(r"D:\DataRoot\Bosphorus"));
        assert!(d.ends_with("Bosphorus"), "data_dir = {d:?}");
        assert_eq!(
            d.join("profiles"),
            PathBuf::from(r"D:\DataRoot\Bosphorus\profiles")
        );
        assert_eq!(d.join("logs"), PathBuf::from(r"D:\DataRoot\Bosphorus\logs"));
    }

    #[test]
    fn dispatch_without_a_subcommand_prints_usage_and_returns_ok() {
        // `args[0] == "service"`, nothing after it -> usage, no SCM call, Ok.
        assert!(dispatch(&["service".to_string()]).is_ok());
    }
}
