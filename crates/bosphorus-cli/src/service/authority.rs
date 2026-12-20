//! Authoritative SCM state checks and best-effort IPC inspection.
//!
//! The SCM check is authoritative for post-action verification and is polled
//! with a timeout to cover pending start/stop states. Service IPC is
//! best-effort because the service pipe DACL is SYSTEM/Administrators only.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use bosphorus_ui::i18n::{self, Msg};
use bosphorus_ui::ipc::{self, IpcError};
use windows::core::PCWSTR;
use windows::Win32::Foundation::HLOCAL;
use windows::Win32::System::Memory::LocalFree;
use windows::Win32::UI::Shell::CommandLineToArgvW;
use windows_service::service::{ServiceAccess, ServiceState};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::Error as WindowsServiceError;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScmState {
    NotInstalled,
    Stopped,
    Running,
    Transitioning(String),
}

impl ScmState {
    pub fn label(&self) -> String {
        match self {
            ScmState::NotInstalled => i18n::t(Msg::ServiceStateNotInstalled).to_string(),
            ScmState::Stopped => i18n::t(Msg::ServiceStateStopped).to_string(),
            ScmState::Running => i18n::t(Msg::ServiceStateRunning).to_string(),
            ScmState::Transitioning(raw) => i18n::action_scm_pending(raw),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScmTarget {
    NotInstalled,
    Stopped,
    Running,
}

impl ScmTarget {
    pub fn matches(self, state: &ScmState) -> bool {
        matches!(
            (self, state),
            (ScmTarget::NotInstalled, ScmState::NotInstalled)
                | (ScmTarget::Stopped, ScmState::Stopped)
                | (ScmTarget::Running, ScmState::Running)
        )
    }
}

pub struct ScmPoll {
    pub state: Result<ScmState, String>,
    pub matched: bool,
}

pub fn is_service_missing_error(err: &WindowsServiceError) -> bool {
    matches!(err, WindowsServiceError::Winapi(io) if io.raw_os_error() == Some(1060))
}

pub fn query_scm_state() -> anyhow::Result<ScmState> {
    let mgr = ServiceManager::local_computer(None::<&OsStr>, ServiceManagerAccess::CONNECT)
        .map_err(super::map_scm_err)?;
    match mgr.open_service(super::SERVICE_NAME, ServiceAccess::QUERY_STATUS) {
        Ok(svc) => {
            let status = svc.query_status().map_err(super::map_scm_err)?;
            Ok(match status.current_state {
                ServiceState::Running => ScmState::Running,
                ServiceState::Stopped => ScmState::Stopped,
                other => ScmState::Transitioning(format!("{other:?}")),
            })
        }
        Err(e) if is_service_missing_error(&e) => Ok(ScmState::NotInstalled),
        Err(e) => Err(super::map_scm_err(e)),
    }
}

pub fn poll_scm_state(target: ScmTarget, timeout: Duration) -> ScmPoll {
    let deadline = Instant::now() + timeout;
    loop {
        let state = query_scm_state().map_err(|e| e.to_string());
        match &state {
            Ok(current) if target.matches(current) => {
                return ScmPoll {
                    state,
                    matched: true,
                };
            }
            Err(_) => {
                return ScmPoll {
                    state,
                    matched: false,
                };
            }
            Ok(_) => {}
        }
        let now = Instant::now();
        if now >= deadline {
            return ScmPoll {
                state,
                matched: false,
            };
        }
        let remaining = deadline.saturating_duration_since(now);
        std::thread::sleep(remaining.min(Duration::from_millis(250)));
    }
}

fn argv_wide(cmdline: &str) -> Option<Vec<String>> {
    let wide: Vec<u16> = cmdline.encode_utf16().chain(std::iter::once(0)).collect();
    let mut argc = 0i32;
    let argv = unsafe { CommandLineToArgvW(PCWSTR(wide.as_ptr()), &mut argc) };
    if argv.is_null() || argc <= 0 {
        return None;
    }
    let mut args = Vec::with_capacity(argc as usize);
    for index in 0..argc as usize {
        let ptr = unsafe { *argv.add(index) };
        if let Ok(s) = unsafe { ptr.to_string() } {
            args.push(s);
        }
    }
    unsafe {
        let _ = LocalFree(HLOCAL(argv as isize));
    }
    Some(args)
}

/// Parse the executable path out of `lpBinaryPathName` (quoted path, or
/// unquoted path with `.exe` and arguments).
pub fn parse_service_executable(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('"') {
        if let Some(end) = rest.find('"') {
            return PathBuf::from(&rest[..end]);
        }
        return PathBuf::from(rest);
    }
    let lower = trimmed.to_ascii_lowercase();
    if let Some(pos) = lower.find(".exe") {
        return PathBuf::from(&trimmed[..pos + 4]);
    }
    let end = trimmed.find(char::is_whitespace).unwrap_or(trimmed.len());
    PathBuf::from(&trimmed[..end])
}

/// Split `lpBinaryPathName` into executable path and preserved launch
/// arguments.
pub fn split_service_command_line(raw: &str) -> (PathBuf, Vec<OsString>) {
    let trimmed = raw.trim();
    if trimmed.starts_with('"') {
        if let Some(args) = argv_wide(trimmed) {
            if !args.is_empty() {
                return (
                    PathBuf::from(&args[0]),
                    args[1..].iter().map(OsString::from).collect(),
                );
            }
        }
    }
    let exe = parse_service_executable(raw);
    let exe_text = exe.to_string_lossy().to_string();
    if exe_text.contains(char::is_whitespace) {
        if let Some(rest) = trimmed.strip_prefix(&exe_text) {
            let rest = rest.trim_start();
            if rest.is_empty() {
                return (exe, Vec::new());
            }
            if let Some(mut args) = argv_wide(&format!("dummy.exe {rest}")) {
                args.remove(0);
                return (exe, args.into_iter().map(OsString::from).collect());
            }
        }
    }
    if let Some(args) = argv_wide(trimmed) {
        if !args.is_empty() {
            return (
                PathBuf::from(&args[0]),
                args[1..].iter().map(OsString::from).collect(),
            );
        }
    }
    (exe, Vec::new())
}

pub fn query_service_executable() -> anyhow::Result<PathBuf> {
    let mgr = ServiceManager::local_computer(None::<&OsStr>, ServiceManagerAccess::CONNECT)
        .map_err(super::map_scm_err)?;
    let svc = mgr
        .open_service(super::SERVICE_NAME, ServiceAccess::QUERY_CONFIG)
        .map_err(super::map_scm_err)?;
    let cfg = svc.query_config().map_err(super::map_scm_err)?;
    Ok(parse_service_executable(
        &cfg.executable_path.to_string_lossy(),
    ))
}

fn normalize_path(path: &Path) -> String {
    let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let text = canonical.to_string_lossy().to_string();
    let text = text.strip_prefix(r"\\?\").unwrap_or(&text);
    text.to_ascii_lowercase()
}

pub fn is_protected_install_path_with_roots(path: &Path, roots: &[PathBuf]) -> bool {
    if path
        .components()
        .any(|component| matches!(component, std::path::Component::ParentDir))
    {
        return false;
    }
    let path = normalize_path(path);
    roots.iter().any(|root| {
        let root = normalize_path(root);
        let root = root.trim_end_matches(['\\', '/']);
        if root.is_empty() {
            return false;
        }
        path == root
            || path.starts_with(&format!("{root}\\"))
            || path.starts_with(&format!("{root}/"))
    })
}

pub fn protected_install_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    for key in ["ProgramFiles", "ProgramFiles(x86)", "SystemRoot"] {
        if let Some(v) = std::env::var_os(key) {
            if !v.is_empty() {
                roots.push(PathBuf::from(v));
            }
        }
    }
    roots
}

pub fn is_protected_install_path(path: &Path) -> bool {
    is_protected_install_path_with_roots(path, &protected_install_roots())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IpcCheck {
    PermissionRequired,
    Reachable {
        service_mode: bool,
        ready: bool,
        app_version: String,
        core_version: String,
    },
    NotReachable,
}

impl IpcCheck {
    pub fn detail_text(&self) -> String {
        match self {
            IpcCheck::PermissionRequired => i18n::t(Msg::ServiceNeedsAdmin).to_string(),
            IpcCheck::Reachable { .. } => i18n::t(Msg::ServiceIpcConnected).to_string(),
            IpcCheck::NotReachable => i18n::t(Msg::ServiceIpcNotReachable).to_string(),
        }
    }

    /// Only a readable IPC endpoint can disagree. Access denied is shown as
    /// "administrator permission required" and never treated as mismatch.
    pub fn disagrees(&self, expected_running: bool) -> bool {
        match self {
            IpcCheck::PermissionRequired | IpcCheck::NotReachable => false,
            IpcCheck::Reachable {
                service_mode,
                ready,
                ..
            } => {
                if expected_running {
                    !(*service_mode && *ready)
                } else {
                    true
                }
            }
        }
    }
}

pub fn check_ipc_best_effort() -> IpcCheck {
    let endpoint = ipc::service_endpoint();
    match ipc::call_hello(&endpoint, Duration::from_millis(600)) {
        Ok(hello) => IpcCheck::Reachable {
            service_mode: hello.service_mode,
            ready: hello.ready,
            app_version: hello.app_version,
            core_version: hello.core_version,
        },
        Err(IpcError::AccessDenied(_)) => IpcCheck::PermissionRequired,
        Err(_) => IpcCheck::NotReachable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_binary_path_parser_handles_quoted_and_unquoted_args() {
        assert_eq!(
            parse_service_executable(
                r"C:\Program Files\Bosphorus\bosphorus.exe service run --lang tr"
            ),
            PathBuf::from(r"C:\Program Files\Bosphorus\bosphorus.exe")
        );
        assert_eq!(
            parse_service_executable(r#""C:\Program Files\Bosphorus\bosphorus.exe" service run"#),
            PathBuf::from(r"C:\Program Files\Bosphorus\bosphorus.exe")
        );
        assert_eq!(
            parse_service_executable(r"C:\Tools\bosphorus.exe"),
            PathBuf::from(r"C:\Tools\bosphorus.exe")
        );
    }

    #[test]
    fn split_command_line_preserves_existing_service_arguments() {
        let (path, args) = split_service_command_line(
            r"C:\dist\bosphorus.exe service run --lang tr --quic blocked --isp-lookup off",
        );
        assert_eq!(path, PathBuf::from(r"C:\dist\bosphorus.exe"));
        assert_eq!(
            args,
            vec![
                OsString::from("service"),
                OsString::from("run"),
                OsString::from("--lang"),
                OsString::from("tr"),
                OsString::from("--quic"),
                OsString::from("blocked"),
                OsString::from("--isp-lookup"),
                OsString::from("off"),
            ]
        );
        let (path, args) = split_service_command_line(
            r#""C:\Program Files\Bosphorus\bosphorus.exe" service run --profile-dir "C:\ProgramData\Bosphorus Data""#,
        );
        assert_eq!(
            path,
            PathBuf::from(r"C:\Program Files\Bosphorus\bosphorus.exe")
        );
        assert_eq!(
            args,
            vec![
                OsString::from("service"),
                OsString::from("run"),
                OsString::from("--profile-dir"),
                OsString::from(r"C:\ProgramData\Bosphorus Data"),
            ]
        );
    }

    #[test]
    fn protected_paths_only_accept_protected_roots() {
        let roots = vec![
            PathBuf::from(r"C:\ProtectedRoot"),
            PathBuf::from(r"C:\WindowsRoot"),
        ];
        assert!(is_protected_install_path_with_roots(
            Path::new(r"C:\ProtectedRoot\Bosphorus\bosphorus.exe"),
            &roots
        ));
        assert!(is_protected_install_path_with_roots(
            Path::new(r"C:\WindowsRoot\System32\bosphorus.exe"),
            &roots
        ));
        assert!(!is_protected_install_path_with_roots(
            Path::new(r"C:\Users\alice\Desktop\Bosphorus\bosphorus.exe"),
            &roots
        ));
        assert!(!is_protected_install_path_with_roots(
            Path::new(r"C:\ProtectedRootEvil\bosphorus.exe"),
            &roots
        ));
        assert!(!is_protected_install_path_with_roots(
            Path::new(r"C:\Temp\..\ProtectedRoot\Bosphorus\bosphorus.exe"),
            &roots
        ));
    }

    #[test]
    fn scm_target_matches_only_exact_terminal_state() {
        assert!(ScmTarget::Running.matches(&ScmState::Running));
        assert!(!ScmTarget::Running.matches(&ScmState::Transitioning("StartPending".into())));
        assert!(ScmTarget::Stopped.matches(&ScmState::Stopped));
        assert!(ScmTarget::NotInstalled.matches(&ScmState::NotInstalled));
    }

    #[test]
    fn ipc_permission_required_is_never_a_mismatch() {
        assert!(!IpcCheck::PermissionRequired.disagrees(true));
        assert!(!IpcCheck::PermissionRequired.disagrees(false));
        assert!(!IpcCheck::NotReachable.disagrees(true));
        assert!(IpcCheck::Reachable {
            service_mode: true,
            ready: false,
            app_version: "1".into(),
            core_version: "1".into(),
        }
        .disagrees(true));
        assert!(IpcCheck::Reachable {
            service_mode: true,
            ready: true,
            app_version: "1".into(),
            core_version: "1".into(),
        }
        .disagrees(false));
        assert!(!IpcCheck::Reachable {
            service_mode: true,
            ready: true,
            app_version: "1".into(),
            core_version: "1".into(),
        }
        .disagrees(true));
    }

    #[test]
    #[ignore = "live SCM check requires a Windows service host"]
    fn live_scm_query_works_without_elevation() {
        let state = query_scm_state().expect("SCM query should work non-elevated");
        assert!(
            matches!(
                state,
                ScmState::Running
                    | ScmState::Stopped
                    | ScmState::NotInstalled
                    | ScmState::Transitioning(_)
            ),
            "unexpected state: {state:?}"
        );
        println!("live SCM state: {state:?}");
    }

    #[test]
    #[ignore = "live IPC check requires a running service"]
    fn live_ipc_check_reports_permission_required_when_non_elevated() {
        let check = check_ipc_best_effort();
        println!("live IPC check: {check:?}");
        if !crate::launcher::is_elevated()
            && matches!(query_scm_state().unwrap(), ScmState::Running)
        {
            assert_eq!(check, IpcCheck::PermissionRequired);
        }
    }
}
