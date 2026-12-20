//! `bosphorus service install [--lang en|tr] [--enable-overlap] [--quic P]
//!    [--profile-dir <p>] [--install-dir <p>] [--start auto|demand] [--force]`

use std::ffi::{CString, OsStr, OsString};
use std::path::{Path, PathBuf};
use std::time::Duration;

use bosphorus_core::config::QuicPolicy;
use bosphorus_ui::action_report::{ActionOutcome, ActionReport};
use bosphorus_ui::components::{Step, StepStatus};
use bosphorus_ui::i18n::{self as ui_i18n, Msg as UiMsg};

use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceConfig, ServiceErrorControl,
    ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState,
    ServiceType,
};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

use bosphorus_divert::{DivertError, Layer, OpenFlags, WinDivertHandle};

pub struct Opts {
    pub lang: crate::i18n::Lang,
    pub enable_overlap: bool,
    pub quic: QuicPolicy,
    pub profile_dir: Option<PathBuf>,
    pub install_dir: Option<PathBuf>,
    pub start_demand: bool,
    pub force: bool,
    pub isp_lookup: Option<bool>,
}

pub fn parse_args(args: &[String]) -> anyhow::Result<Opts> {
    let isp_lookup = match value_after(args, "--isp-lookup") {
        Some(v) => Some(bosphorus_ui::paths::parse_isp_lookup_arg(v).ok_or_else(|| {
            anyhow::anyhow!("unknown --isp-lookup value {v:?} (expected auto or off)")
        })?),
        None => None,
    };
    let opts = Opts {
        lang: crate::resolve_lang(args),
        enable_overlap: args.iter().any(|a| a == "--enable-overlap"),
        quic: crate::parse_quic(args)?,
        profile_dir: value_after(args, "--profile-dir").map(PathBuf::from),
        install_dir: value_after(args, "--install-dir").map(PathBuf::from),
        start_demand: value_after(args, "--start")
            .map(|s| s.eq_ignore_ascii_case("demand"))
            .unwrap_or(false),
        force: args.iter().any(|a| a == "--force"),
        isp_lookup,
    };
    Ok(opts)
}

struct ExistingService {
    config: ServiceConfig,
    old_path: PathBuf,
    old_args: Vec<OsString>,
    was_running: bool,
}

pub fn execute(opts: &Opts) -> ActionReport {
    crate::i18n::set(opts.lang);
    let title = ui_i18n::t(UiMsg::ActionInstallTitle).to_string();
    let mut steps: Vec<Step> = Vec::new();
    let mut notes: Vec<String> = vec![ui_i18n::t(UiMsg::ActionDiscoveryWarning).to_string()];
    let mut details: Vec<(String, String)> = Vec::new();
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
        ui_i18n::t(UiMsg::ActionStepCheckOptions),
        StepStatus::Running,
    ));
    if let Some(profile_dir) = &opts.profile_dir {
        if let Err(e) = validate_service_profile_dir(profile_dir) {
            mark_last(&mut steps, StepStatus::Failed, Some(e.to_string()));
            return fail(steps, notes, details, e);
        }
    }
    let current = match std::env::current_exe() {
        Ok(path) => path,
        Err(e) => {
            let err = anyhow::Error::from(e);
            mark_last(&mut steps, StepStatus::Failed, Some(err.to_string()));
            return fail(steps, notes, details, err);
        }
    };
    if let Err(e) = super::install_path::ensure_regular_file(&current) {
        mark_last(&mut steps, StepStatus::Failed, Some(e.to_string()));
        return fail(steps, notes, details, e);
    }
    let src_dir = current
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    if let Err(e) = ensure_windivert_collateral_present(&src_dir) {
        mark_last(&mut steps, StepStatus::Failed, Some(e.to_string()));
        return fail(steps, notes, details, e);
    }
    let dest_dir = match resolve_install_dir(opts) {
        Ok(dir) => dir,
        Err(e) => {
            mark_last(&mut steps, StepStatus::Failed, Some(e.to_string()));
            return fail(steps, notes, details, e);
        }
    };
    let existing = match inspect_existing_service() {
        Ok(existing) => existing,
        Err(e) => {
            mark_last(&mut steps, StepStatus::Failed, Some(e.to_string()));
            return fail(steps, notes, details, e);
        }
    };
    mark_last(
        &mut steps,
        StepStatus::Ok,
        Some(dest_dir.display().to_string()),
    );

    if let Some(mut existing) = existing {
        steps.push(Step::new(
            ui_i18n::t(UiMsg::ActionStepStopService),
            StepStatus::Running,
        ));
        let svc = match open_existing_for_update() {
            Ok(svc) => svc,
            Err(e) => {
                mark_last(&mut steps, StepStatus::Failed, Some(e.to_string()));
                return fail(steps, notes, details, e);
            }
        };
        let current_state = match svc.query_status() {
            Ok(status) => status.current_state,
            Err(e) => {
                let mapped = super::map_scm_err(e);
                mark_last(&mut steps, StepStatus::Failed, Some(mapped.to_string()));
                return fail(steps, notes, details, mapped);
            }
        };
        let was_already_stopped = current_state == ServiceState::Stopped;
        existing.was_running = !was_already_stopped;
        if !was_already_stopped {
            if current_state != ServiceState::StopPending {
                if let Err(e) = svc.stop() {
                    let mapped = super::map_scm_err(e);
                    mark_last(&mut steps, StepStatus::Failed, Some(mapped.to_string()));
                    return fail(steps, notes, details, mapped);
                }
            }
            mark_last(&mut steps, StepStatus::Ok, None);
            if let Err(e) = wait_for_state(
                &mut steps,
                super::authority::ScmTarget::Stopped,
                Duration::from_secs(15),
            ) {
                return fail(steps, notes, details, e);
            }
        } else {
            mark_last(
                &mut steps,
                StepStatus::Skipped,
                Some(ui_i18n::t(UiMsg::ActionAlreadyStopped).to_string()),
            );
        }

        steps.push(Step::new(
            ui_i18n::t(UiMsg::ActionStepPrepareFiles),
            StepStatus::Running,
        ));
        let dest_exe = match prepare_and_copy_files(opts, &current, &src_dir, &dest_dir) {
            Ok(exe) => {
                mark_last(
                    &mut steps,
                    StepStatus::Ok,
                    Some(dest_dir.display().to_string()),
                );
                exe
            }
            Err(e) => {
                mark_last(&mut steps, StepStatus::Failed, Some(e.to_string()));
                rollback_existing(&svc, &existing);
                return fail(steps, notes, details, e);
            }
        };

        steps.push(Step::new(
            ui_i18n::t(UiMsg::ActionStepMigrateService),
            StepStatus::Running,
        ));
        let info = service_info_from_existing(
            &existing.config,
            dest_exe.clone(),
            existing.old_args.clone(),
        );
        if let Err(e) = svc.change_config(&info) {
            let mapped = super::map_scm_err(e);
            mark_last(&mut steps, StepStatus::Failed, Some(mapped.to_string()));
            rollback_existing(&svc, &existing);
            return fail(steps, notes, details, mapped);
        }
        mark_last(&mut steps, StepStatus::Ok, None);

        steps.push(Step::new(
            ui_i18n::t(UiMsg::ActionStepStartService),
            StepStatus::Running,
        ));
        if let Err(e) = svc.start::<&OsStr>(&[]) {
            let mapped = super::map_scm_err(e);
            mark_last(&mut steps, StepStatus::Failed, Some(mapped.to_string()));
            rollback_existing(&svc, &existing);
            return fail(steps, notes, details, mapped);
        }
        mark_last(&mut steps, StepStatus::Ok, None);
        if let Err(e) = wait_for_state(
            &mut steps,
            super::authority::ScmTarget::Running,
            Duration::from_secs(15),
        ) {
            rollback_existing(&svc, &existing);
            return fail(steps, notes, details, e);
        }

        details.push((
            ui_i18n::t(UiMsg::ActionDetailInstallPath).to_string(),
            dest_exe.display().to_string(),
        ));
        if !super::install_path::paths_equal(&existing.old_path, &dest_exe) {
            notes.push(ui_i18n::t(UiMsg::ActionNoteMigrated).to_string());
        }
        notes.push(ui_i18n::action_install_verification());
        return ActionReport {
            action: title,
            outcome: ActionOutcome::Success,
            summary: ui_i18n::t(UiMsg::ActionInstallSuccess).to_string(),
            steps,
            details,
            notes,
        };
    }

    steps.push(Step::new(
        ui_i18n::t(UiMsg::ActionStepPrepareFiles),
        StepStatus::Running,
    ));
    let dest_exe = match prepare_and_copy_files(opts, &current, &src_dir, &dest_dir) {
        Ok(exe) => {
            mark_last(
                &mut steps,
                StepStatus::Ok,
                Some(dest_dir.display().to_string()),
            );
            exe
        }
        Err(e) => {
            mark_last(&mut steps, StepStatus::Failed, Some(e.to_string()));
            return fail(steps, notes, details, e);
        }
    };

    steps.push(Step::new(
        ui_i18n::t(UiMsg::ActionStepRegisterService),
        StepStatus::Running,
    ));
    let info = ServiceInfo {
        name: OsString::from(super::SERVICE_NAME),
        display_name: OsString::from(super::SERVICE_DISPLAY),
        service_type: ServiceType::OWN_PROCESS,
        start_type: if opts.start_demand {
            ServiceStartType::OnDemand
        } else {
            ServiceStartType::AutoStart
        },
        error_control: ServiceErrorControl::Normal,
        executable_path: dest_exe.clone(),
        launch_arguments: build_launch_arguments(opts),
        dependencies: vec![],
        account_name: None, // LocalSystem
        account_password: None,
    };
    let svc_result = (|| -> anyhow::Result<windows_service::service::Service> {
        let mgr = ServiceManager::local_computer(
            None::<&OsStr>,
            ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
        )
        .map_err(super::map_scm_err)?;
        let svc = mgr
            .create_service(
                &info,
                ServiceAccess::CHANGE_CONFIG
                    | ServiceAccess::START
                    | ServiceAccess::QUERY_STATUS
                    | ServiceAccess::DELETE,
            )
            .map_err(super::map_scm_err)?;
        let _ = svc.set_description(super::SERVICE_DISPLAY);
        apply_default_failure_actions(&svc);
        Ok(svc)
    })();
    let svc = match svc_result {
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
        ui_i18n::t(UiMsg::ActionStepStartService),
        StepStatus::Running,
    ));
    if let Err(e) = svc.start::<&OsStr>(&[]) {
        let start_err = super::map_scm_err(e);
        // B6: a failed start leaves a registered but broken service; roll it back.
        let summary = match svc.delete() {
            Ok(()) => format!("{start_err} (service registration rolled back)"),
            Err(del_err) => format!(
                "{start_err}; also failed to roll back service registration: {}",
                super::map_scm_err(del_err)
            ),
        };
        mark_last(&mut steps, StepStatus::Failed, Some(start_err.to_string()));
        return fail(steps, notes, details, anyhow::anyhow!(summary));
    }
    mark_last(&mut steps, StepStatus::Ok, None);
    if let Err(e) = wait_for_state(
        &mut steps,
        super::authority::ScmTarget::Running,
        Duration::from_secs(15),
    ) {
        return fail(steps, notes, details, e);
    }
    details.push((
        ui_i18n::t(UiMsg::ActionDetailInstallPath).to_string(),
        dest_exe.display().to_string(),
    ));
    notes.push(ui_i18n::action_install_verification());
    ActionReport {
        action: title,
        outcome: ActionOutcome::Success,
        summary: ui_i18n::t(UiMsg::ActionInstallSuccess).to_string(),
        steps,
        details,
        notes,
    }
}

fn apply_default_failure_actions(svc: &windows_service::service::Service) {
    // Plain AutoStart, not delayed: Windows holds a delayed-auto-start service
    // back ~1-2 minutes after boot to avoid competing with more critical
    // services, but a DPI bypass should be intercepting before the user's other
    // apps start making blocked connections, not after.
    let _ = svc.update_failure_actions(ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86_400)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(5),
            },
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(30),
            },
            ServiceAction {
                action_type: ServiceActionType::None,
                delay: Duration::ZERO,
            },
        ]),
    });
    let _ = svc.set_failure_actions_on_non_crash_failures(true);
}

fn mark_last(steps: &mut [Step], status: StepStatus, detail: Option<String>) {
    if let Some(step) = steps.last_mut() {
        step.status = status;
        step.detail = detail;
    }
}

fn wait_for_state(
    steps: &mut Vec<Step>,
    target: super::authority::ScmTarget,
    timeout: Duration,
) -> anyhow::Result<()> {
    steps.push(Step::new(
        ui_i18n::t(UiMsg::ActionStepWaitState),
        StepStatus::Running,
    ));
    let poll = super::authority::poll_scm_state(target, timeout);
    let state_text = match &poll.state {
        Ok(state) => state.label(),
        Err(e) => e.clone(),
    };
    if poll.matched {
        mark_last(steps, StepStatus::Ok, Some(state_text));
        Ok(())
    } else {
        mark_last(steps, StepStatus::Failed, Some(state_text.clone()));
        Err(anyhow::anyhow!(ui_i18n::action_scm_summary(&state_text)))
    }
}

fn inspect_existing_service() -> anyhow::Result<Option<ExistingService>> {
    let mgr = ServiceManager::local_computer(None::<&OsStr>, ServiceManagerAccess::CONNECT)
        .map_err(super::map_scm_err)?;
    match mgr.open_service(
        super::SERVICE_NAME,
        ServiceAccess::QUERY_CONFIG | ServiceAccess::QUERY_STATUS,
    ) {
        Ok(svc) => {
            let config = svc.query_config().map_err(super::map_scm_err)?;
            let (old_path, old_args) = super::authority::split_service_command_line(
                &config.executable_path.to_string_lossy(),
            );
            let was_running = svc
                .query_status()
                .map(|s| s.current_state != ServiceState::Stopped)
                .unwrap_or(true);
            Ok(Some(ExistingService {
                config,
                old_path,
                old_args,
                was_running,
            }))
        }
        Err(e) if super::authority::is_service_missing_error(&e) => Ok(None),
        Err(e) => Err(super::map_scm_err(e)),
    }
}

fn open_existing_for_update() -> anyhow::Result<windows_service::service::Service> {
    let mgr = ServiceManager::local_computer(None::<&OsStr>, ServiceManagerAccess::CONNECT)
        .map_err(super::map_scm_err)?;
    mgr.open_service(
        super::SERVICE_NAME,
        ServiceAccess::CHANGE_CONFIG
            | ServiceAccess::START
            | ServiceAccess::STOP
            | ServiceAccess::QUERY_STATUS
            | ServiceAccess::QUERY_CONFIG,
    )
    .map_err(super::map_scm_err)
}

fn service_info_from_existing(
    config: &ServiceConfig,
    executable_path: PathBuf,
    launch_arguments: Vec<OsString>,
) -> ServiceInfo {
    ServiceInfo {
        name: OsString::from(super::SERVICE_NAME),
        display_name: config.display_name.clone(),
        service_type: config.service_type,
        start_type: config.start_type,
        error_control: config.error_control,
        executable_path,
        launch_arguments,
        dependencies: config.dependencies.clone(),
        account_name: config.account_name.clone(),
        account_password: None,
    }
}

fn rollback_existing(svc: &windows_service::service::Service, existing: &ExistingService) {
    let old_info = service_info_from_existing(
        &existing.config,
        existing.old_path.clone(),
        existing.old_args.clone(),
    );
    let _ = svc.stop();
    let _ = super::authority::poll_scm_state(
        super::authority::ScmTarget::Stopped,
        Duration::from_secs(5),
    );
    let _ = svc.change_config(&old_info);
    if existing.was_running {
        let _ = svc.start::<&OsStr>(&[]);
    }
}

fn resolve_install_dir(opts: &Opts) -> anyhow::Result<PathBuf> {
    if let Some(dir) = &opts.install_dir {
        if dir.as_os_str().to_string_lossy().trim().is_empty() {
            anyhow::bail!("--install-dir cannot be empty");
        }
        if !is_absolute_local_service_path(dir) {
            anyhow::bail!(
                "refusing to use a non-absolute or non-local --install-dir: {}",
                dir.display()
            );
        }
        let root = super::install_path::program_files_root()?;
        if !super::authority::is_protected_install_path_with_roots(dir, &[root]) {
            anyhow::bail!(
                "{}",
                ui_i18n::install_path_not_protected_error(&dir.display().to_string())
            );
        }
        return Ok(dir.clone());
    }
    super::install_path::default_install_dir()
}

fn prepare_service_data_dirs(opts: &Opts) -> anyhow::Result<()> {
    let data_dir = super::data_dir();
    let profile_dir = opts.profile_dir.clone().unwrap_or_else(super::profiles_dir);
    std::fs::create_dir_all(&data_dir)?;
    std::fs::create_dir_all(&profile_dir)?;
    std::fs::create_dir_all(super::logs_dir())?;
    // G14/B5: when using the default %ProgramData% tree, restrict ACLs so local
    // non-admin users cannot read/tamper with sensitive profile/log data.
    // Custom --profile-dir paths are left as-is to avoid damaging caller-chosen ACLs.
    super::security::try_harden_default_service_dir(&super::data_dir())?;
    super::security::try_harden_default_service_dir(&super::profiles_dir())?;
    super::security::try_harden_default_service_dir(&super::logs_dir())?;
    super::security::try_harden_default_service_dir(&profile_dir)?;
    Ok(())
}

fn prepare_and_copy_files(
    opts: &Opts,
    current: &Path,
    src_dir: &Path,
    dest_dir: &Path,
) -> anyhow::Result<PathBuf> {
    prepare_service_data_dirs(opts)?;
    super::install_path::prepare_protected_dir(dest_dir)?;
    let dest_exe = dest_dir.join("bosphorus.exe");
    super::install_path::copy_protected_file(current, &dest_exe)?;
    for file_name in WINDIVERT_COLLATERAL_NAMES {
        super::install_path::copy_protected_file(
            &src_dir.join(file_name),
            &dest_dir.join(file_name),
        )?;
    }
    super::install_path::verify_protected_acl(dest_dir)?;
    preflight_windivert(dest_dir, opts.force)?;
    Ok(dest_exe)
}

/// The `service run` argv the SCM launches the service with. Kept separate
/// from [`install`] so it can be unit-tested without touching the SCM.
///
/// Callers that persist these arguments for the elevated service must ensure any
/// explicit `--profile-dir` has been accepted by [`validate_service_profile_dir`]
/// (G13: do not persist arbitrary service data paths).
fn build_launch_arguments(opts: &Opts) -> Vec<OsString> {
    let mut v: Vec<OsString> = vec![
        "service".into(),
        "run".into(),
        "--lang".into(),
        lang_code(opts.lang).into(),
    ];
    if opts.enable_overlap {
        v.push("--enable-overlap".into());
    }
    // Always written out, not just when non-default: the stored argv is what
    // the service runs for years, and it should not silently change meaning if
    // a later build moves the default.
    v.push("--quic".into());
    v.push(opts.quic.as_str().into());
    if let Some(p) = &opts.profile_dir {
        v.push("--profile-dir".into());
        v.push(p.clone().into_os_string());
    }
    if let Some(enabled) = opts.isp_lookup {
        v.push("--isp-lookup".into());
        v.push(if enabled { "auto" } else { "off" }.into());
    }
    v
}

fn lang_code(l: crate::i18n::Lang) -> &'static str {
    match l {
        crate::i18n::Lang::En => "en",
        crate::i18n::Lang::Tr => "tr",
    }
}

fn value_after<'a>(args: &'a [String], key: &str) -> Option<&'a str> {
    args.iter()
        .position(|a| a == key)
        .and_then(|i| args.get(i + 1))
        .map(String::as_str)
}

const WINDIVERT_COLLATERAL_NAMES: &[&str] = &["WinDivert.dll", "WinDivert64.sys"];

fn ensure_windivert_collateral_present(dir: &std::path::Path) -> anyhow::Result<()> {
    for file_name in WINDIVERT_COLLATERAL_NAMES {
        let path = dir.join(file_name);
        super::install_path::ensure_regular_file(&path).map_err(|e| {
            anyhow::anyhow!(
                "required WinDivert file {} is missing, invalid, or a reparse point: {e}\n\
                 keep WinDivert.dll and WinDivert64.sys in the same folder as bosphorus.exe",
                path.display()
            )
        })?;
    }
    Ok(())
}

/// Validate that an explicit `--profile-dir` is a non-empty, absolute local drive path.
fn validate_service_profile_dir(path: &std::path::Path) -> anyhow::Result<()> {
    let raw = path.to_string_lossy();
    if raw.trim().is_empty() {
        anyhow::bail!(
            "refusing to use an empty --profile-dir for the service; \
             choose a directory path such as {}",
            super::profiles_dir().display()
        );
    }

    if !is_absolute_local_service_path(path) {
        anyhow::bail!(
            "refusing to use a non-absolute or non-local --profile-dir for the service: {}\n\
             --profile-dir must be an absolute local drive path (for example under C:\\ProgramData\\Bosphorus\\profiles). \
             UNC/device/relative paths are not accepted for persisted service data paths",
            path.display()
        );
    }

    Ok(())
}

/// True for an absolute local drive path suitable for a persisted service path.
/// Rejects relative paths and UNC/device/verbatim paths (`\\...\`).
fn is_absolute_local_service_path(path: &std::path::Path) -> bool {
    let s = path.to_string_lossy();
    if s.starts_with("\\\\") {
        return false;
    }
    if path.is_absolute() {
        return !s.starts_with("\\\\");
    }
    let b = s.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/')
}

/// Try to load the WinDivert driver right here. If it fails now, the SYSTEM
/// service would fail the same way at boot with no visible error.
///
/// B7: run the open in the same directory context the installed service will use
/// (where the service exe and verified WinDivert collateral live) so WinDivert's
/// colocated DLL/driver lookup matches the installed artifacts, not the installer's
/// current process directory.
fn preflight_windivert(collateral_dir: &std::path::Path, force: bool) -> anyhow::Result<()> {
    // A filter that matches ~nothing — exercises driver load without touching
    // real traffic.
    let filter = CString::new("tcp.DstPort == 65535 and tcp.SrcPort == 65534").unwrap();
    let prev_cwd = std::env::current_dir().ok();
    let _ = std::env::set_current_dir(collateral_dir);
    let res = WinDivertHandle::open(&filter, Layer::Network, 0, OpenFlags::new());
    if let Some(prev) = prev_cwd {
        let _ = std::env::set_current_dir(prev);
    }
    match res {
        Ok(h) => {
            drop(h);
            Ok(())
        }
        Err(DivertError::Open(e)) if force => {
            eprintln!("{}", crate::i18n::preflight_warn_forced(&e.to_string()));
            Ok(())
        }
        Err(DivertError::Open(e)) => {
            anyhow::bail!(
                "{} (checked in service/install directory: {})",
                crate::i18n::preflight_fail(&e.to_string()),
                collateral_dir.display()
            )
        }
        Err(e) if force => {
            eprintln!("pre-flight: {e} (--force)");
            Ok(())
        }
        Err(e) => anyhow::bail!(
            "pre-flight WinDivertOpen: {e} (checked in service/install directory: {})",
            collateral_dir.display()
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::Lang;

    fn opts(lang: Lang, enable_overlap: bool, profile_dir: Option<PathBuf>) -> Opts {
        Opts {
            lang,
            enable_overlap,
            quic: QuicPolicy::default(),
            profile_dir,
            install_dir: None,
            start_demand: false,
            force: false,
            isp_lookup: None,
        }
    }

    fn as_strings(v: &[OsString]) -> Vec<String> {
        v.iter().map(|o| o.to_string_lossy().into_owned()).collect()
    }

    #[test]
    fn launch_arguments_minimal_is_just_service_run_lang_and_quic() {
        let v = build_launch_arguments(&opts(Lang::En, false, None));
        assert_eq!(
            as_strings(&v),
            ["service", "run", "--lang", "en", "--quic", "blocked"]
        );
    }

    #[test]
    fn launch_arguments_carry_overlap_and_profile_dir_in_order() {
        let v = build_launch_arguments(&opts(Lang::Tr, true, Some(PathBuf::from(r"C:\pd"))));
        assert_eq!(
            as_strings(&v),
            [
                "service",
                "run",
                "--lang",
                "tr",
                "--enable-overlap",
                "--quic",
                "blocked",
                "--profile-dir",
                r"C:\pd"
            ]
        );
    }

    #[test]
    fn launch_arguments_omit_profile_dir_key_when_none() {
        let v = build_launch_arguments(&opts(Lang::En, true, None));
        assert!(!v.iter().any(|o| o == "--profile-dir"));
        assert_eq!(
            as_strings(&v),
            [
                "service",
                "run",
                "--lang",
                "en",
                "--enable-overlap",
                "--quic",
                "blocked"
            ]
        );
    }

    #[test]
    fn the_quic_policy_is_pinned_into_the_stored_arguments() {
        // Spelled out even at the default, so a later change of default can't
        // silently repurpose an already-installed service.
        for p in [QuicPolicy::Off, QuicPolicy::Blocked, QuicPolicy::All] {
            let mut o = opts(Lang::En, false, None);
            o.quic = p;
            let v = as_strings(&build_launch_arguments(&o));
            let i = v
                .iter()
                .position(|a| a == "--quic")
                .expect("--quic present");
            assert_eq!(v[i + 1], p.as_str());
        }
    }

    #[test]
    fn launch_arguments_persist_explicit_isp_lookup_setting() {
        let mut o = opts(Lang::En, false, None);
        o.isp_lookup = Some(false);
        let v = as_strings(&build_launch_arguments(&o));
        assert!(v.windows(2).any(|w| w == ["--isp-lookup", "off"]), "{v:?}");
        o.isp_lookup = Some(true);
        let v = as_strings(&build_launch_arguments(&o));
        assert!(v.windows(2).any(|w| w == ["--isp-lookup", "auto"]), "{v:?}");
    }

    #[test]
    fn runner_parses_isp_lookup_flag() {
        // Service argv uses OsString; keep the mapping in sync with installer.
        assert_eq!(
            bosphorus_ui::paths::parse_isp_lookup_arg("off"),
            Some(false)
        );
    }

    #[test]
    fn lang_code_maps_both_languages() {
        assert_eq!(lang_code(Lang::En), "en");
        assert_eq!(lang_code(Lang::Tr), "tr");
    }

    #[test]
    fn existing_service_info_preserves_arguments_and_updates_only_binary_path() {
        let config = ServiceConfig {
            service_type: ServiceType::OWN_PROCESS,
            start_type: ServiceStartType::AutoStart,
            error_control: ServiceErrorControl::Normal,
            executable_path: PathBuf::from(r"C:\dist\bosphorus.exe service run --lang tr"),
            load_order_group: None,
            tag_id: 0,
            dependencies: vec![],
            account_name: Some(OsString::from("LocalSystem")),
            display_name: OsString::from(crate::service::SERVICE_DISPLAY),
        };
        let args = vec![
            OsString::from("service"),
            OsString::from("run"),
            OsString::from("--lang"),
            OsString::from("tr"),
        ];
        let info = service_info_from_existing(
            &config,
            PathBuf::from(r"C:\Program Files\Bosphorus\bosphorus.exe"),
            args.clone(),
        );
        assert_eq!(
            info.executable_path,
            PathBuf::from(r"C:\Program Files\Bosphorus\bosphorus.exe")
        );
        assert_eq!(info.launch_arguments, args);
        assert_eq!(info.start_type, ServiceStartType::AutoStart);
        assert_eq!(info.account_name, Some(OsString::from("LocalSystem")));
    }

    #[test]
    fn install_dir_outside_program_files_is_rejected() {
        let mut o = opts(Lang::En, false, None);
        o.install_dir = Some(test_temp_dir("unprotected-install-dir"));
        let err = resolve_install_dir(&o).unwrap_err().to_string();
        assert!(
            err.contains("Program Files") || err.contains("protected"),
            "{err}"
        );
    }

    #[test]
    fn default_install_dir_is_program_files_bosphorus() {
        let dir = super::super::install_path::default_install_dir().unwrap_or_else(|e| {
            panic!("default install dir resolution failed: {e}");
        });
        let text = dir.to_string_lossy().to_ascii_lowercase();
        assert!(text.ends_with(r"\bosphorus"), "{text}");
        assert!(
            text.contains("program files") || text.starts_with("c:\\program"),
            "{text}"
        );
    }

    #[test]
    fn value_after_reads_the_following_token_only() {
        let s = [
            "--profile-dir".to_string(),
            "p".to_string(),
            "--force".to_string(),
        ];
        assert_eq!(value_after(&s, "--profile-dir"), Some("p"));
        assert_eq!(value_after(&s, "--force"), None); // flag, nothing after
        assert_eq!(value_after(&s, "--missing"), None);
    }

    // --- profile-dir validation & WinDivert collateral checks -----------------

    #[test]
    fn accepts_any_non_empty_local_profile_dir() {
        for p in [
            r"C:\ProgramData\Bosphorus\profiles",
            r"C:\Users\alice\AppData\Local\Bosphorus\profiles",
            r"D:\Bosphorus\profiles",
            r"C:\Tools\profiles",
        ] {
            let path = PathBuf::from(p);
            validate_service_profile_dir(&path)
                .unwrap_or_else(|e| panic!("expected accepted profile dir {p}: {e}"));
        }
    }

    #[test]
    fn rejects_non_absolute_non_local_or_empty_profile_dirs() {
        for p in [
            "",
            "profiles",
            r"relative\profiles",
            r".\profiles",
            r"..\profiles",
            r"\\server\share\profiles",
            r"\\?\C:\ProgramData\Bosphorus\profiles",
        ] {
            let err = validate_service_profile_dir(&PathBuf::from(p)).unwrap_err();
            let msg = err.to_string();
            assert!(
                msg.contains("--profile-dir") || msg.contains("empty"),
                "expected actionable rejection for profile dir '{p}': {msg}"
            );
        }
    }

    fn test_temp_dir(name: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "bosphorus-install-{}-{nanos}-{name}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn collateral_check_accepts_non_empty_files_and_rejects_missing_or_empty() {
        let dir = test_temp_dir("ok");
        std::fs::write(dir.join("WinDivert.dll"), b"dll").unwrap();
        std::fs::write(dir.join("WinDivert64.sys"), b"sys").unwrap();
        ensure_windivert_collateral_present(&dir).expect("non-empty files accepted");
        let _ = std::fs::remove_dir_all(&dir);

        let missing = test_temp_dir("missing");
        std::fs::write(missing.join("WinDivert.dll"), b"dll").unwrap();
        let err = ensure_windivert_collateral_present(&missing).unwrap_err();
        assert!(err.to_string().contains("WinDivert64.sys"));
        let _ = std::fs::remove_dir_all(&missing);

        let empty = test_temp_dir("empty");
        std::fs::write(empty.join("WinDivert.dll"), b"dll").unwrap();
        std::fs::write(empty.join("WinDivert64.sys"), b"").unwrap();
        assert!(ensure_windivert_collateral_present(&empty).is_err());
        let _ = std::fs::remove_dir_all(&empty);
    }
}
