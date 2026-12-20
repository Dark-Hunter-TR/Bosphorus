//! `bosphorus service uninstall [--purge]`.

use std::ffi::OsStr;
use std::path::Path;
use std::time::{Duration, Instant};

use windows_service::service::{ServiceAccess, ServiceState};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

pub fn execute(purge: bool) -> bosphorus_ui::action_report::ActionReport {
    use bosphorus_ui::action_report::{ActionOutcome, ActionReport};
    use bosphorus_ui::components::{Step, StepStatus};
    use bosphorus_ui::i18n::{self as ui_i18n, Msg as UiMsg};

    let title = ui_i18n::t(UiMsg::ActionUninstallTitle).to_string();
    let mut steps: Vec<Step> = Vec::new();
    let mut notes: Vec<String> = Vec::new();
    let details: Vec<(String, String)> = Vec::new();
    let fail = |steps: Vec<Step>,
                notes: Vec<String>,
                details: Vec<(String, String)>,
                err: anyhow::Error| ActionReport {
        action: title.clone(),
        outcome: ActionOutcome::Failed,
        summary: err.to_string(),
        steps,
        details,
        notes,
    };

    steps.push(Step::new(
        ui_i18n::t(UiMsg::ActionStepOpenScm),
        StepStatus::Running,
    ));
    let open = (|| -> anyhow::Result<windows_service::service::Service> {
        let mgr = ServiceManager::local_computer(None::<&OsStr>, ServiceManagerAccess::CONNECT)
            .map_err(super::map_scm_err)?;
        mgr.open_service(
            super::SERVICE_NAME,
            ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE,
        )
        .map_err(|e| {
            if super::authority::is_service_missing_error(&e) {
                anyhow::anyhow!(ui_i18n::t(UiMsg::ActionServiceNotInstalled))
            } else {
                super::map_scm_err(e)
            }
        })
    })();
    let svc = match open {
        Ok(svc) => {
            mark_last(&mut steps, StepStatus::Ok, None);
            svc
        }
        Err(e) => {
            mark_last(&mut steps, StepStatus::Failed, Some(e.to_string()));
            return fail(steps, notes, details, e);
        }
    };

    steps.push(Step::new(
        ui_i18n::t(UiMsg::ActionStepStopService),
        StepStatus::Running,
    ));
    let mut already_stopped = false;
    if svc
        .query_status()
        .map(|s| s.current_state)
        .unwrap_or(ServiceState::Stopped)
        != ServiceState::Stopped
    {
        let _ = svc.stop();
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            if svc
                .query_status()
                .map(|s| s.current_state)
                .unwrap_or(ServiceState::Stopped)
                == ServiceState::Stopped
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(300));
        }
    } else {
        already_stopped = true;
    }
    mark_last(
        &mut steps,
        StepStatus::Ok,
        already_stopped.then(|| ui_i18n::t(UiMsg::ActionAlreadyStopped).to_string()),
    );

    steps.push(Step::new(
        ui_i18n::t(UiMsg::ActionStepRemoveService),
        StepStatus::Running,
    ));
    if let Err(e) = svc.delete() {
        let mapped = super::map_scm_err(e);
        mark_last(&mut steps, StepStatus::Failed, Some(mapped.to_string()));
        return fail(steps, notes, details, mapped);
    }
    mark_last(&mut steps, StepStatus::Ok, None);

    if purge {
        steps.push(Step::new(
            ui_i18n::t(UiMsg::ActionStepPurgeData),
            StepStatus::Running,
        ));
        match purge_data_dir() {
            Ok(path) => {
                mark_last(&mut steps, StepStatus::Ok, Some(path.clone()));
                notes.push(ui_i18n::action_purged(&path));
            }
            Err(e) => {
                mark_last(&mut steps, StepStatus::Failed, Some(e.to_string()));
                return fail(steps, notes, details, e);
            }
        }
    }

    ActionReport {
        action: title,
        outcome: ActionOutcome::Success,
        summary: ui_i18n::t(UiMsg::ActionUninstallSuccess).to_string(),
        steps,
        details,
        notes,
    }
}

fn mark_last(
    steps: &mut [bosphorus_ui::components::Step],
    status: bosphorus_ui::components::StepStatus,
    detail: Option<String>,
) {
    if let Some(step) = steps.last_mut() {
        step.status = status;
        step.detail = detail;
    }
}

fn purge_data_dir() -> anyhow::Result<String> {
    let dir = super::data_dir();
    ensure_safe_purge_target(&dir)?;
    match std::fs::remove_dir_all(&dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(anyhow::anyhow!("failed to purge {}: {e}", dir.display())),
    }
    Ok(dir.display().to_string())
}

fn ensure_safe_purge_target(dir: &Path) -> anyhow::Result<()> {
    let name_ok = dir
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case(super::SERVICE_NAME));
    let has_parent = dir.parent().is_some_and(|p| !p.as_os_str().is_empty());
    if name_ok && has_parent {
        Ok(())
    } else {
        anyhow::bail!(
            "refusing to purge unexpected data directory: {}",
            dir.display()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::ensure_safe_purge_target;
    use std::path::Path;

    #[test]
    fn accepts_expected_bosphorus_data_dir() {
        ensure_safe_purge_target(Path::new(r"C:\ProgramData\Bosphorus")).unwrap();
        ensure_safe_purge_target(Path::new(r"C:\CustomBase\Bosphorus")).unwrap();
        ensure_safe_purge_target(Path::new("/var/lib/Bosphorus")).unwrap();
        ensure_safe_purge_target(Path::new(r"C:\ProgramData\bosPhorus")).unwrap();
    }

    #[test]
    fn rejects_unexpected_or_unsafe_targets() {
        for bad in [
            r"C:\ProgramData",
            r"C:\ProgramData\NotBosphorus",
            r"C:\",
            "Bosphorus",
            "",
        ] {
            assert!(
                ensure_safe_purge_target(Path::new(bad)).is_err(),
                "should reject: {bad}"
            );
        }
    }
}
