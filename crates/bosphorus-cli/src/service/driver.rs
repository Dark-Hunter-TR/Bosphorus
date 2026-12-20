//! WinDivert kernel driver registration management for service installs.
//!
//! WinDivert 2.2 installs the `WinDivert` kernel driver service on first open
//! from the directory of the loaded `WinDivert.dll`. It also marks the service
//! for deletion when it creates it. An existing registration is started as-is
//! without updating its `ImagePath`, so a service previously created from a
//! user-writable folder keeps that stale path while the driver stays loaded.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use windows_service::service::{ServiceAccess, ServiceState};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::Error as WindowsServiceError;

pub const WINDIVERT_SERVICE_NAME: &str = "WinDivert";
pub const WINDIVERT_SYS_NAME: &str = "WinDivert64.sys";

const DRIVER_STOP_TIMEOUT: Duration = Duration::from_secs(10);
const DRIVER_DELETE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DriverResetOutcome {
    NotRegistered,
    Reset {
        previous_path: PathBuf,
        was_running: bool,
    },
    Blocked {
        path: Option<PathBuf>,
        detail: String,
    },
    Failed {
        detail: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DriverPathCheck {
    Protected { path: PathBuf },
    OutsideProtected { path: PathBuf, expected: PathBuf },
    Missing { detail: String },
    QueryFailed { detail: String },
}

pub fn expected_driver_path(install_dir: &Path) -> PathBuf {
    install_dir.join(WINDIVERT_SYS_NAME)
}

pub fn normalize_driver_path(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    let trimmed = trimmed.strip_prefix(r"\??\").unwrap_or(trimmed);
    let trimmed = trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed);
    PathBuf::from(trimmed)
}

pub fn classify_driver_path(actual: Option<PathBuf>, expected: &Path) -> DriverPathCheck {
    match actual {
        Some(path) if super::install_path::paths_equal(&path, expected) => {
            DriverPathCheck::Protected { path }
        }
        Some(path) => DriverPathCheck::OutsideProtected {
            path,
            expected: expected.to_path_buf(),
        },
        None => DriverPathCheck::Missing {
            detail: "driver service is not registered".to_string(),
        },
    }
}

fn is_missing_service(err: &WindowsServiceError) -> bool {
    matches!(err, WindowsServiceError::Winapi(io) if io.raw_os_error() == Some(1060))
}

fn is_marked_for_delete(err: &WindowsServiceError) -> bool {
    matches!(err, WindowsServiceError::Winapi(io) if io.raw_os_error() == Some(1072))
}

fn is_not_active(err: &WindowsServiceError) -> bool {
    matches!(err, WindowsServiceError::Winapi(io) if io.raw_os_error() == Some(1062))
}

fn query_driver_path() -> Result<Option<PathBuf>, String> {
    let mgr = ServiceManager::local_computer(None::<&OsStr>, ServiceManagerAccess::CONNECT)
        .map_err(|e| e.to_string())?;
    match mgr.open_service(WINDIVERT_SERVICE_NAME, ServiceAccess::QUERY_CONFIG) {
        Ok(svc) => {
            let config = svc.query_config().map_err(|e| e.to_string())?;
            Ok(Some(normalize_driver_path(
                &config.executable_path.to_string_lossy(),
            )))
        }
        Err(e) if is_missing_service(&e) => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

pub fn check_driver_path(expected_sys: &Path) -> DriverPathCheck {
    match query_driver_path() {
        Ok(path) => classify_driver_path(path, expected_sys),
        Err(detail) => DriverPathCheck::QueryFailed { detail },
    }
}

fn wait_for_state(
    svc: &windows_service::service::Service,
    target: ServiceState,
    timeout: Duration,
) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(status) = svc.query_status() {
            if status.current_state == target {
                return true;
            }
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Stop and remove the existing `WinDivert` driver registration so the next
/// open recreates it from the protected install directory. If another process
/// holds the driver open, the stop attempt is bounded and reported as blocked.
pub fn reset_driver_registration() -> DriverResetOutcome {
    let mgr = match ServiceManager::local_computer(None::<&OsStr>, ServiceManagerAccess::CONNECT) {
        Ok(mgr) => mgr,
        Err(e) => {
            return DriverResetOutcome::Failed {
                detail: e.to_string(),
            }
        }
    };
    let svc = match mgr.open_service(
        WINDIVERT_SERVICE_NAME,
        ServiceAccess::QUERY_CONFIG
            | ServiceAccess::QUERY_STATUS
            | ServiceAccess::STOP
            | ServiceAccess::DELETE,
    ) {
        Ok(svc) => svc,
        Err(e) if is_missing_service(&e) => return DriverResetOutcome::NotRegistered,
        Err(e) => {
            return DriverResetOutcome::Failed {
                detail: e.to_string(),
            }
        }
    };
    let config = match svc.query_config() {
        Ok(config) => config,
        Err(e) => {
            return DriverResetOutcome::Failed {
                detail: e.to_string(),
            }
        }
    };
    let path = normalize_driver_path(&config.executable_path.to_string_lossy());
    let state = match svc.query_status() {
        Ok(status) => status.current_state,
        Err(e) => {
            return DriverResetOutcome::Failed {
                detail: e.to_string(),
            }
        }
    };
    let was_running = state != ServiceState::Stopped;
    if state != ServiceState::Stopped {
        let stop_result = if state == ServiceState::StopPending {
            Ok(())
        } else {
            svc.stop().map(|_| ())
        };
        if let Err(e) = stop_result {
            if !is_not_active(&e) {
                return DriverResetOutcome::Blocked {
                    path: Some(path),
                    detail: format!("stop failed: {e}"),
                };
            }
        }
        if !wait_for_state(&svc, ServiceState::Stopped, DRIVER_STOP_TIMEOUT) {
            let current = svc
                .query_status()
                .map(|s| format!("{:?}", s.current_state))
                .unwrap_or_else(|e| e.to_string());
            return DriverResetOutcome::Blocked {
                path: Some(path),
                detail: format!("stop timed out (state {current})"),
            };
        }
    }

    match svc.delete() {
        Ok(()) => {}
        Err(e) if is_missing_service(&e) || is_marked_for_delete(&e) => {}
        Err(e) => {
            return DriverResetOutcome::Failed {
                detail: format!("delete failed: {e}"),
            }
        }
    }
    drop(svc);

    let deadline = Instant::now() + DRIVER_DELETE_TIMEOUT;
    loop {
        match mgr.open_service(WINDIVERT_SERVICE_NAME, ServiceAccess::QUERY_STATUS) {
            Ok(open) => {
                drop(open);
                if Instant::now() >= deadline {
                    return DriverResetOutcome::Failed {
                        detail: "driver service still exists after delete".to_string(),
                    };
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(e) if is_missing_service(&e) => break,
            Err(e) => {
                return DriverResetOutcome::Failed {
                    detail: format!("could not verify driver removal: {e}"),
                }
            }
        }
    }

    DriverResetOutcome::Reset {
        previous_path: path,
        was_running,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn driver_path_normalization_strips_nt_prefix_and_matches_case_insensitively() {
        let expected = Path::new(r"C:\ProtectedRoot\Bosphorus\WinDivert64.sys");
        assert_eq!(
            normalize_driver_path(r"\??\C:\ProtectedRoot\Bosphorus\WinDivert64.sys"),
            expected
        );
        assert!(super::super::install_path::paths_equal(
            &normalize_driver_path(r"\??\c:\protectedroot\bosphorus\windivert64.sys"),
            expected
        ));
        assert!(!super::super::install_path::paths_equal(
            &normalize_driver_path(r"\??\C:\Users\alice\Desktop\bosphorus\WinDivert64.sys"),
            expected
        ));
    }

    #[test]
    fn classify_driver_path_flags_only_the_expected_protected_file() {
        let expected = Path::new(r"C:\ProtectedRoot\Bosphorus\WinDivert64.sys");
        assert!(matches!(
            classify_driver_path(Some(expected.to_path_buf()), expected),
            DriverPathCheck::Protected { .. }
        ));
        let stale = PathBuf::from(r"C:\dist\WinDivert64.sys");
        assert_eq!(
            classify_driver_path(Some(stale.clone()), expected),
            DriverPathCheck::OutsideProtected {
                path: stale,
                expected: expected.to_path_buf(),
            }
        );
        assert!(matches!(
            classify_driver_path(None, expected),
            DriverPathCheck::Missing { .. }
        ));
    }

    #[test]
    #[ignore = "live WinDivert driver service query"]
    fn live_query_windivert_driver_path() {
        let path = query_driver_path().expect("driver service query should work non-elevated");
        println!("live WinDivert driver path: {path:?}");
        let expected = expected_driver_path(Path::new(r"C:\Program Files\Bosphorus"));
        println!(
            "classified against protected path: {:?}",
            classify_driver_path(path, &expected)
        );
    }
}
