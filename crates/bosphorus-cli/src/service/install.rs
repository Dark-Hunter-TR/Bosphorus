//! `bosphorus service install [--lang en|tr] [--enable-overlap] [--quic P]
//!    [--profile-dir <p>] [--install-dir <p>] [--start auto|demand] [--force]`

use std::ffi::{CString, OsStr, OsString};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bosphorus_core::config::QuicPolicy;
use bosphorus_ui::action_report::{ActionOutcome, ActionReport};
use bosphorus_ui::components::{Step, StepStatus};
use bosphorus_ui::i18n::{self as ui_i18n, Msg as UiMsg};
use windows::core::{PCSTR, PCWSTR};
use windows::Win32::Foundation::{GetLastError, HANDLE, HMODULE, INVALID_HANDLE_VALUE};
use windows::Win32::System::LibraryLoader::{
    FreeLibrary, GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR,
    LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceConfig, ServiceErrorControl,
    ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState,
    ServiceType,
};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

use super::driver::{DriverPathCheck, DriverResetOutcome};

pub struct Opts {
    pub lang: crate::i18n::Lang,
    pub enable_overlap: bool,
    pub quic: QuicPolicy,
    pub profile_dir: Option<PathBuf>,
    pub install_dir: Option<PathBuf>,
    pub start_demand: bool,
    pub force: bool,
    pub isp_lookup: Option<bool>,
    pub expected_hashes: super::source_verify::ExpectedSourceHashes,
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
        expected_hashes: super::source_verify::ExpectedSourceHashes::from_args(args),
    };
    Ok(opts)
}

struct ExistingService {
    config: ServiceConfig,
    old_path: PathBuf,
    old_args: Vec<OsString>,
    was_running: bool,
}

struct FileChange {
    dest: PathBuf,
    backup: Option<PathBuf>,
}

struct FileBackups {
    changes: Vec<FileChange>,
}

impl FileBackups {
    fn new() -> Self {
        Self {
            changes: Vec::new(),
        }
    }

    fn apply_bytes(&mut self, bytes: &[u8], dest: &Path) -> anyhow::Result<()> {
        super::install_path::reject_reparse_path(dest)?;
        if dest.exists() {
            super::install_path::ensure_regular_file(dest)?;
            super::install_path::verify_protected_acl(dest)?;
            if super::install_path::bytes_identical(dest, bytes) {
                return Ok(());
            }
            let backup = backup_path(dest);
            if backup.exists() {
                std::fs::remove_file(&backup).map_err(|e| {
                    anyhow::anyhow!("failed to remove stale backup {}: {e}", backup.display())
                })?;
            }
            std::fs::copy(dest, &backup).map_err(|e| {
                anyhow::anyhow!(
                    "failed to back up {} to {}: {e}",
                    dest.display(),
                    backup.display()
                )
            })?;
            self.changes.push(FileChange {
                dest: dest.to_path_buf(),
                backup: Some(backup),
            });
        } else {
            self.changes.push(FileChange {
                dest: dest.to_path_buf(),
                backup: None,
            });
        }
        super::install_path::write_protected_file(bytes, dest)
    }

    fn restore(&mut self) -> bool {
        let mut ok = true;
        for change in self.changes.drain(..).rev() {
            match change.backup {
                Some(backup) => {
                    if std::fs::copy(&backup, &change.dest).is_err() {
                        ok = false;
                    }
                    if std::fs::remove_file(&backup).is_err() {
                        ok = false;
                    }
                }
                None => {
                    if let Err(e) = std::fs::remove_file(&change.dest) {
                        if e.kind() != std::io::ErrorKind::NotFound {
                            ok = false;
                        }
                    }
                }
            }
        }
        ok
    }

    fn commit(mut self) {
        for change in self.changes.drain(..) {
            if let Some(backup) = change.backup {
                let _ = std::fs::remove_file(backup);
            }
        }
    }
}

fn backup_path(dest: &Path) -> PathBuf {
    let name = dest
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    dest.with_file_name(format!(".{name}.{}-{stamp}.bak", std::process::id()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UpdateStage {
    Configure,
    Start,
    Wait,
}

#[derive(Debug, Default)]
struct RollbackOutcome {
    config_restored: bool,
    files_restored: bool,
}

struct UpdateFailure {
    stage: UpdateStage,
    detail: String,
    summary: String,
    rollback: RollbackOutcome,
}

trait ServiceUpdateOps {
    fn change_config(&mut self, info: &ServiceInfo) -> Result<(), String>;
    fn start(&mut self) -> Result<(), String>;
    fn stop(&mut self) -> Result<(), String>;
    fn poll_state(
        &mut self,
        target: super::authority::ScmTarget,
        timeout: Duration,
    ) -> (bool, String);
}

struct RealServiceOps<'a> {
    svc: &'a windows_service::service::Service,
}

impl ServiceUpdateOps for RealServiceOps<'_> {
    fn change_config(&mut self, info: &ServiceInfo) -> Result<(), String> {
        self.svc
            .change_config(info)
            .map_err(|e| super::map_scm_err(e).to_string())
    }

    fn start(&mut self) -> Result<(), String> {
        self.svc
            .start::<&OsStr>(&[])
            .map_err(|e| super::map_scm_err(e).to_string())
    }

    fn stop(&mut self) -> Result<(), String> {
        self.svc
            .stop()
            .map(|_| ())
            .map_err(|e| super::map_scm_err(e).to_string())
    }

    fn poll_state(
        &mut self,
        target: super::authority::ScmTarget,
        timeout: Duration,
    ) -> (bool, String) {
        let poll = super::authority::poll_scm_state(target, timeout);
        let text = match &poll.state {
            Ok(state) => state.label(),
            Err(e) => e.clone(),
        };
        (poll.matched, text)
    }
}

fn restore_existing_with_ops<O: ServiceUpdateOps, F: FnMut() -> bool>(
    ops: &mut O,
    existing: &ExistingService,
    restore_files: &mut F,
) -> RollbackOutcome {
    let _ = ops.stop();
    let _ = ops.poll_state(super::authority::ScmTarget::Stopped, Duration::from_secs(5));
    let old_info = service_info_from_existing(
        &existing.config,
        existing.old_path.clone(),
        existing.old_args.clone(),
    );
    let config_restored = ops.change_config(&old_info).is_ok();
    let files_restored = restore_files();
    if existing.was_running {
        let _ = ops.start();
    }
    RollbackOutcome {
        config_restored,
        files_restored,
    }
}

fn apply_existing_update<O: ServiceUpdateOps, F: FnMut() -> bool>(
    ops: &mut O,
    existing: &ExistingService,
    new_info: &ServiceInfo,
    restore_files: &mut F,
) -> Result<String, UpdateFailure> {
    if let Err(message) = ops.change_config(new_info) {
        let rollback = restore_existing_with_ops(ops, existing, restore_files);
        return Err(UpdateFailure {
            stage: UpdateStage::Configure,
            detail: message.clone(),
            summary: message,
            rollback,
        });
    }
    if let Err(message) = ops.start() {
        let rollback = restore_existing_with_ops(ops, existing, restore_files);
        return Err(UpdateFailure {
            stage: UpdateStage::Start,
            detail: message.clone(),
            summary: message,
            rollback,
        });
    }
    let (matched, state_text) = ops.poll_state(
        super::authority::ScmTarget::Running,
        Duration::from_secs(15),
    );
    if matched {
        Ok(state_text)
    } else {
        let summary = ui_i18n::action_scm_summary(&state_text);
        let rollback = restore_existing_with_ops(ops, existing, restore_files);
        Err(UpdateFailure {
            stage: UpdateStage::Wait,
            detail: state_text,
            summary,
            rollback,
        })
    }
}

fn push_rollback_note(notes: &mut Vec<String>, rollback: &RollbackOutcome) {
    if rollback.config_restored && rollback.files_restored {
        notes.push(ui_i18n::t(UiMsg::ActionNoteRolledBack).to_string());
    }
}

fn finish_install_report(
    action: String,
    steps: Vec<Step>,
    details: Vec<(String, String)>,
    notes: Vec<String>,
    warning: bool,
) -> ActionReport {
    ActionReport {
        action,
        outcome: if warning {
            ActionOutcome::Warning
        } else {
            ActionOutcome::Success
        },
        summary: ui_i18n::t(if warning {
            UiMsg::ActionInstallSuccessWithWarnings
        } else {
            UiMsg::ActionInstallSuccess
        })
        .to_string(),
        steps,
        details,
        notes,
    }
}

fn run_driver_reset_step(steps: &mut Vec<Step>, notes: &mut Vec<String>) -> bool {
    steps.push(Step::new(
        ui_i18n::t(UiMsg::ActionStepResetDriver),
        StepStatus::Running,
    ));
    match super::driver::reset_driver_registration() {
        DriverResetOutcome::NotRegistered => {
            mark_last(
                steps,
                StepStatus::Ok,
                Some(ui_i18n::t(UiMsg::ActionDriverNotRegistered).to_string()),
            );
            false
        }
        DriverResetOutcome::Reset { previous_path, .. } => {
            mark_last(
                steps,
                StepStatus::Ok,
                Some(previous_path.display().to_string()),
            );
            false
        }
        DriverResetOutcome::Blocked { path, detail } => {
            let path_text = path.as_ref().map(|p| p.display().to_string());
            mark_last(
                steps,
                StepStatus::Failed,
                Some(path_text.clone().unwrap_or_else(|| detail.clone())),
            );
            if let Some(path_text) = path_text {
                notes.push(ui_i18n::action_driver_reset_blocked(&path_text, &detail));
            } else {
                notes.push(ui_i18n::action_driver_reset_failed(&detail));
            }
            true
        }
        DriverResetOutcome::Failed { detail } => {
            mark_last(steps, StepStatus::Failed, Some(detail.clone()));
            notes.push(ui_i18n::action_driver_reset_failed(&detail));
            true
        }
    }
}

fn run_driver_path_check_step(
    steps: &mut Vec<Step>,
    notes: &mut Vec<String>,
    details: &mut Vec<(String, String)>,
    expected_sys: &Path,
) -> bool {
    steps.push(Step::new(
        ui_i18n::t(UiMsg::ActionStepVerifyDriverPath),
        StepStatus::Running,
    ));
    match super::driver::check_driver_path(expected_sys) {
        DriverPathCheck::Protected { path } => {
            let text = path.display().to_string();
            mark_last(steps, StepStatus::Ok, Some(text.clone()));
            details.push((ui_i18n::t(UiMsg::ActionDetailDriverPath).to_string(), text));
            false
        }
        DriverPathCheck::OutsideProtected { path, expected } => {
            let path_text = path.display().to_string();
            mark_last(steps, StepStatus::Failed, Some(path_text.clone()));
            details.push((
                ui_i18n::t(UiMsg::ActionDetailDriverPath).to_string(),
                path_text.clone(),
            ));
            notes.push(ui_i18n::action_driver_path_outside_protected(
                &path_text,
                &expected.display().to_string(),
            ));
            true
        }
        DriverPathCheck::Missing { detail } | DriverPathCheck::QueryFailed { detail } => {
            mark_last(steps, StepStatus::Failed, Some(detail.clone()));
            details.push((
                ui_i18n::t(UiMsg::ActionDetailDriverPath).to_string(),
                detail.clone(),
            ));
            notes.push(ui_i18n::action_driver_path_verify_failed(&detail));
            true
        }
    }
}

pub fn execute(opts: &Opts) -> ActionReport {
    crate::i18n::set(opts.lang);
    let title = ui_i18n::t(UiMsg::ActionInstallTitle).to_string();
    let mut steps: Vec<Step> = Vec::new();
    let mut notes: Vec<String> = vec![ui_i18n::t(UiMsg::DiscoveryWarning).to_string()];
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
    let source_files =
        match super::source_verify::SourceFiles::load(&current, &src_dir, &opts.expected_hashes) {
            Ok(files) => files,
            Err(detail) => {
                mark_last(&mut steps, StepStatus::Failed, Some(detail.clone()));
                let err = anyhow::anyhow!(ui_i18n::action_source_verification_failed(&detail));
                return fail(steps, notes, details, err);
            }
        };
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
    let expected_driver = super::driver::expected_driver_path(&dest_dir);
    let mut warning = false;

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

        if run_driver_reset_step(&mut steps, &mut notes) {
            warning = true;
        }

        steps.push(Step::new(
            ui_i18n::t(UiMsg::ActionStepPrepareFiles),
            StepStatus::Running,
        ));
        let (dest_exe, mut backups) = match prepare_and_copy_files(opts, &source_files, &dest_dir) {
            Ok(pair) => {
                mark_last(
                    &mut steps,
                    StepStatus::Ok,
                    Some(dest_dir.display().to_string()),
                );
                pair
            }
            Err(e) => {
                mark_last(&mut steps, StepStatus::Failed, Some(e.to_string()));
                let mut ops = RealServiceOps { svc: &svc };
                let rollback = restore_existing_with_ops(&mut ops, &existing, &mut || true);
                push_rollback_note(&mut notes, &rollback);
                return fail(steps, notes, details, e);
            }
        };

        let in_place = super::install_path::paths_equal(&existing.old_path, &dest_exe);
        steps.push(Step::new(
            ui_i18n::t(if in_place {
                UiMsg::ActionStepUpdateService
            } else {
                UiMsg::ActionStepMigrateService
            }),
            StepStatus::Running,
        ));
        let info = service_info_from_existing(
            &existing.config,
            dest_exe.clone(),
            existing.old_args.clone(),
        );
        let mut ops = RealServiceOps { svc: &svc };
        let update_result = {
            let mut restore = || backups.restore();
            apply_existing_update(&mut ops, &existing, &info, &mut restore)
        };
        match update_result {
            Ok(state_text) => {
                mark_last(&mut steps, StepStatus::Ok, None);
                steps.push(Step::new(
                    ui_i18n::t(UiMsg::ActionStepStartService),
                    StepStatus::Ok,
                ));
                steps.push(
                    Step::new(ui_i18n::t(UiMsg::ActionStepWaitState), StepStatus::Ok)
                        .with_detail(state_text),
                );
                backups.commit();
                details.push((
                    ui_i18n::t(UiMsg::ActionDetailInstallPath).to_string(),
                    dest_exe.display().to_string(),
                ));
                if in_place {
                    notes.push(ui_i18n::t(UiMsg::ActionNoteUpgradedInPlace).to_string());
                } else {
                    notes.push(ui_i18n::t(UiMsg::ActionNoteMigrated).to_string());
                }
                if run_driver_path_check_step(
                    &mut steps,
                    &mut notes,
                    &mut details,
                    &expected_driver,
                ) {
                    warning = true;
                }
                details.push((
                    ui_i18n::t(UiMsg::ActionDetailVerification).to_string(),
                    ui_i18n::action_install_verification(),
                ));
                return finish_install_report(title, steps, details, notes, warning);
            }
            Err(failure) => {
                match failure.stage {
                    UpdateStage::Configure => {
                        mark_last(&mut steps, StepStatus::Failed, Some(failure.detail));
                    }
                    UpdateStage::Start => {
                        mark_last(&mut steps, StepStatus::Ok, None);
                        steps.push(
                            Step::new(
                                ui_i18n::t(UiMsg::ActionStepStartService),
                                StepStatus::Failed,
                            )
                            .with_detail(failure.detail),
                        );
                    }
                    UpdateStage::Wait => {
                        mark_last(&mut steps, StepStatus::Ok, None);
                        steps.push(Step::new(
                            ui_i18n::t(UiMsg::ActionStepStartService),
                            StepStatus::Ok,
                        ));
                        steps.push(
                            Step::new(ui_i18n::t(UiMsg::ActionStepWaitState), StepStatus::Failed)
                                .with_detail(failure.detail),
                        );
                    }
                }
                push_rollback_note(&mut notes, &failure.rollback);
                return fail(steps, notes, details, anyhow::anyhow!(failure.summary));
            }
        }
    }

    if run_driver_reset_step(&mut steps, &mut notes) {
        warning = true;
    }

    steps.push(Step::new(
        ui_i18n::t(UiMsg::ActionStepPrepareFiles),
        StepStatus::Running,
    ));
    let (dest_exe, mut backups) = match prepare_and_copy_files(opts, &source_files, &dest_dir) {
        Ok(pair) => {
            mark_last(
                &mut steps,
                StepStatus::Ok,
                Some(dest_dir.display().to_string()),
            );
            pair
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
            backups.restore();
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
        backups.restore();
        mark_last(&mut steps, StepStatus::Failed, Some(start_err.to_string()));
        return fail(steps, notes, details, anyhow::anyhow!(summary));
    }
    mark_last(&mut steps, StepStatus::Ok, None);
    if let Err(e) = wait_for_state(
        &mut steps,
        super::authority::ScmTarget::Running,
        Duration::from_secs(15),
    ) {
        let _ = svc.stop();
        let _ = super::authority::poll_scm_state(
            super::authority::ScmTarget::Stopped,
            Duration::from_secs(5),
        );
        let _ = svc.delete();
        backups.restore();
        return fail(steps, notes, details, e);
    }
    backups.commit();
    details.push((
        ui_i18n::t(UiMsg::ActionDetailInstallPath).to_string(),
        dest_exe.display().to_string(),
    ));
    if run_driver_path_check_step(&mut steps, &mut notes, &mut details, &expected_driver) {
        warning = true;
    }
    details.push((
        ui_i18n::t(UiMsg::ActionDetailVerification).to_string(),
        ui_i18n::action_install_verification(),
    ));
    finish_install_report(title, steps, details, notes, warning)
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

fn resolve_install_dir(opts: &Opts) -> anyhow::Result<PathBuf> {
    let root = super::install_path::program_files_root()?;
    resolve_install_dir_with_root(opts, &root)
}

fn resolve_install_dir_with_root(opts: &Opts, root: &Path) -> anyhow::Result<PathBuf> {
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
        if !super::authority::is_protected_install_path_with_roots(dir, &[root.to_path_buf()]) {
            anyhow::bail!(
                "{}",
                ui_i18n::install_path_not_protected_error(&dir.display().to_string())
            );
        }
        return Ok(dir.clone());
    }
    Ok(super::install_path::default_install_dir_under(root))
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
    source_files: &super::source_verify::SourceFiles,
    dest_dir: &Path,
) -> anyhow::Result<(PathBuf, FileBackups)> {
    prepare_service_data_dirs(opts)?;
    super::install_path::prepare_protected_dir(dest_dir)?;
    let dest_exe = dest_dir.join(super::source_verify::EXE_NAME);
    let mut backups = FileBackups::new();
    let result = (|| -> anyhow::Result<()> {
        backups.apply_bytes(&source_files.exe, &dest_exe)?;
        for file_name in WINDIVERT_COLLATERAL_NAMES {
            let bytes = source_files
                .collateral(file_name)
                .ok_or_else(|| anyhow::anyhow!("missing verified collateral {}", file_name))?;
            backups.apply_bytes(bytes, &dest_dir.join(file_name))?;
        }
        super::install_path::verify_protected_acl(dest_dir)?;
        preflight_windivert(dest_dir, opts.force)?;
        Ok(())
    })();
    if let Err(e) = result {
        backups.restore();
        return Err(e);
    }
    Ok((dest_exe, backups))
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

const WINDIVERT_COLLATERAL_NAMES: &[&str] = &[
    super::source_verify::DLL_NAME,
    super::source_verify::SYS_NAME,
];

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

/// Try to load the WinDivert driver from the protected install directory.
/// Loading the copied `WinDivert.dll` by full path makes WinDivert resolve its
/// colocated `WinDivert64.sys` from that directory when it creates the driver
/// service, instead of the installer's original extraction directory.
///
/// If it fails now, the SYSTEM service would fail the same way at boot with no
/// visible error.
fn preflight_windivert(collateral_dir: &std::path::Path, force: bool) -> anyhow::Result<()> {
    match preflight_windivert_open(collateral_dir) {
        Ok(()) => Ok(()),
        Err(msg) if force => {
            eprintln!("{}", crate::i18n::preflight_warn_forced(&msg));
            Ok(())
        }
        Err(msg) => anyhow::bail!(
            "{} (checked in service/install directory: {})",
            crate::i18n::preflight_fail(&msg),
            collateral_dir.display()
        ),
    }
}

type WinDivertOpenFn = unsafe extern "C" fn(*const i8, i32, i16, u64) -> HANDLE;
type WinDivertCloseFn = unsafe extern "C" fn(HANDLE) -> windows::Win32::Foundation::BOOL;

fn preflight_windivert_open(collateral_dir: &Path) -> Result<(), String> {
    // The binary has no static import of WinDivert.dll (the runtime loader in
    // bosphorus-divert resolves it explicitly), so this full-path load from the
    // verified protected copy is the only WinDivert load in the elevated
    // install process. It must never fall back to the default DLL search order.
    let dll = collateral_dir.join("WinDivert.dll");
    super::install_path::ensure_regular_file(&dll).map_err(|e| e.to_string())?;
    let wide_dll: Vec<u16> = dll
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let module = unsafe {
        LoadLibraryExW(
            PCWSTR(wide_dll.as_ptr()),
            HANDLE::default(),
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    }
    .map_err(|e| format!("could not load {}: {e}", dll.display()))?;
    let result = preflight_with_loaded_module(module, &dll);
    unsafe {
        let _ = FreeLibrary(module);
    }
    result
}

fn preflight_with_loaded_module(module: HMODULE, dll: &Path) -> Result<(), String> {
    let open_proc = unsafe {
        GetProcAddress(
            module,
            PCSTR::from_raw(c"WinDivertOpen".as_ptr() as *const u8),
        )
    };
    let Some(open_proc) = open_proc else {
        return Err(format!(
            "WinDivertOpen export missing from {}",
            dll.display()
        ));
    };
    let open: WinDivertOpenFn = unsafe { std::mem::transmute(open_proc) };
    let close_proc = unsafe {
        GetProcAddress(
            module,
            PCSTR::from_raw(c"WinDivertClose".as_ptr() as *const u8),
        )
    };
    let Some(close_proc) = close_proc else {
        return Err(format!(
            "WinDivertClose export missing from {}",
            dll.display()
        ));
    };
    let close: WinDivertCloseFn = unsafe { std::mem::transmute(close_proc) };

    // A filter that matches ~nothing — exercises driver load without touching
    // real traffic.
    let filter = CString::new("tcp.DstPort == 65535 and tcp.SrcPort == 65534").unwrap();
    let handle = unsafe { open(filter.as_ptr(), 0, 0, 0) };
    if handle == INVALID_HANDLE_VALUE || handle.0 == 0 {
        let err = unsafe { GetLastError() };
        return Err(format!(
            "WinDivertOpen failed: Win32 error {} (0x{:08X})",
            err.0, err.0
        ));
    }
    let _ = unsafe { close(handle) };
    Ok(())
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
            expected_hashes: Default::default(),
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
    fn existing_service_at_same_path_is_an_in_place_upgrade() {
        let dir = test_temp_dir("in-place");
        let dest = dir.join("bosphorus.exe");
        std::fs::write(&dest, b"bin").unwrap();
        assert!(super::super::install_path::paths_equal(
            &dir.join("BOSPHORUS.EXE"),
            &dest
        ));
        assert!(!super::super::install_path::paths_equal(
            &dir.join("old.exe"),
            &dest
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[derive(Default)]
    struct FakeUpdateOps {
        configs: Vec<ServiceInfo>,
        events: Vec<String>,
        start_calls: usize,
        fail_start_call: Option<usize>,
        fail_wait_running: bool,
        fail_config_call: Option<usize>,
    }

    impl ServiceUpdateOps for FakeUpdateOps {
        fn change_config(&mut self, info: &ServiceInfo) -> Result<(), String> {
            self.events
                .push(format!("change_config:{}", info.executable_path.display()));
            let call = self.configs.len() + 1;
            self.configs.push(info.clone());
            if self.fail_config_call == Some(call) {
                Err("config denied".into())
            } else {
                Ok(())
            }
        }

        fn start(&mut self) -> Result<(), String> {
            self.start_calls += 1;
            self.events.push(format!("start:{}", self.start_calls));
            if self.fail_start_call == Some(self.start_calls) {
                Err("start denied".into())
            } else {
                Ok(())
            }
        }

        fn stop(&mut self) -> Result<(), String> {
            self.events.push("stop".into());
            Ok(())
        }

        fn poll_state(
            &mut self,
            target: super::super::authority::ScmTarget,
            _timeout: Duration,
        ) -> (bool, String) {
            match target {
                super::super::authority::ScmTarget::Running => {
                    if self.fail_wait_running {
                        self.events.push("poll_running:false".into());
                        (false, "Stopped".into())
                    } else {
                        self.events.push("poll_running:true".into());
                        (true, "Running".into())
                    }
                }
                super::super::authority::ScmTarget::Stopped => {
                    self.events.push("poll_stopped".into());
                    (true, "Stopped".into())
                }
                super::super::authority::ScmTarget::NotInstalled => {
                    self.events.push("poll_not_installed".into());
                    (true, "Not installed".into())
                }
            }
        }
    }

    fn existing_service_fixture() -> ExistingService {
        let args = vec![
            OsString::from("service"),
            OsString::from("run"),
            OsString::from("--lang"),
            OsString::from("tr"),
            OsString::from("--quic"),
            OsString::from("blocked"),
        ];
        ExistingService {
            config: ServiceConfig {
                service_type: ServiceType::OWN_PROCESS,
                start_type: ServiceStartType::AutoStart,
                error_control: ServiceErrorControl::Normal,
                executable_path: PathBuf::from(
                    r"C:\dist\bosphorus.exe service run --lang tr --quic blocked",
                ),
                load_order_group: None,
                tag_id: 0,
                dependencies: vec![],
                account_name: Some(OsString::from("LocalSystem")),
                display_name: OsString::from(crate::service::SERVICE_DISPLAY),
            },
            old_path: PathBuf::from(r"C:\dist\bosphorus.exe"),
            old_args: args,
            was_running: true,
        }
    }

    #[test]
    fn failed_start_after_config_change_restores_old_binary_config_and_service() {
        let existing = existing_service_fixture();
        let new_info = service_info_from_existing(
            &existing.config,
            PathBuf::from(r"C:\Program Files\Bosphorus\bosphorus.exe"),
            existing.old_args.clone(),
        );
        let mut ops = FakeUpdateOps {
            fail_start_call: Some(1),
            ..Default::default()
        };
        let mut restore_calls = 0;
        let mut restore = || {
            restore_calls += 1;
            true
        };
        let failure = apply_existing_update(&mut ops, &existing, &new_info, &mut restore)
            .expect_err("forced start failure should abort the update");
        assert_eq!(failure.stage, UpdateStage::Start);
        assert_eq!(failure.summary, "start denied");
        assert_eq!(restore_calls, 1);
        assert!(failure.rollback.config_restored);
        assert!(failure.rollback.files_restored);
        assert_eq!(ops.configs.len(), 2);
        assert_eq!(
            ops.configs[0].executable_path,
            PathBuf::from(r"C:\Program Files\Bosphorus\bosphorus.exe")
        );
        assert_eq!(ops.configs[1].executable_path, existing.old_path);
        assert_eq!(ops.configs[1].launch_arguments, existing.old_args);
        assert_eq!(ops.configs[1].start_type, existing.config.start_type);
        assert_eq!(
            ops.events,
            vec![
                r"change_config:C:\Program Files\Bosphorus\bosphorus.exe".to_string(),
                "start:1".to_string(),
                "stop".to_string(),
                "poll_stopped".to_string(),
                r"change_config:C:\dist\bosphorus.exe".to_string(),
                "start:2".to_string(),
            ]
        );
    }

    #[test]
    fn failed_running_wait_after_config_change_restores_old_config_and_service() {
        let existing = existing_service_fixture();
        let new_info = service_info_from_existing(
            &existing.config,
            PathBuf::from(r"C:\Program Files\Bosphorus\bosphorus.exe"),
            existing.old_args.clone(),
        );
        let mut ops = FakeUpdateOps {
            fail_wait_running: true,
            ..Default::default()
        };
        let mut restore_calls = 0;
        let mut restore = || {
            restore_calls += 1;
            true
        };
        let failure = apply_existing_update(&mut ops, &existing, &new_info, &mut restore)
            .expect_err("forced running wait failure should abort the update");
        assert_eq!(failure.stage, UpdateStage::Wait);
        assert_eq!(restore_calls, 1);
        assert!(failure.rollback.config_restored);
        assert!(failure.rollback.files_restored);
        assert_eq!(ops.configs.len(), 2);
        assert_eq!(ops.configs[1].executable_path, existing.old_path);
        assert_eq!(ops.configs[1].launch_arguments, existing.old_args);
        assert_eq!(
            ops.events,
            vec![
                r"change_config:C:\Program Files\Bosphorus\bosphorus.exe".to_string(),
                "start:1".to_string(),
                "poll_running:false".to_string(),
                "stop".to_string(),
                "poll_stopped".to_string(),
                r"change_config:C:\dist\bosphorus.exe".to_string(),
                "start:2".to_string(),
            ]
        );
    }

    #[test]
    fn file_backups_restore_replaced_and_remove_new_files() {
        let dir = test_temp_dir("restore");
        let replaced = dir.join("bosphorus.exe");
        let backup = dir.join("bosphorus.exe.bak");
        let added = dir.join("WinDivert.dll");
        std::fs::write(&replaced, b"old-binary").unwrap();
        std::fs::copy(&replaced, &backup).unwrap();
        std::fs::write(&replaced, b"new-binary").unwrap();
        std::fs::write(&added, b"new-dll").unwrap();
        let mut backups = FileBackups {
            changes: vec![
                FileChange {
                    dest: added.clone(),
                    backup: None,
                },
                FileChange {
                    dest: replaced.clone(),
                    backup: Some(backup.clone()),
                },
            ],
        };
        assert!(backups.restore());
        assert_eq!(std::fs::read(&replaced).unwrap(), b"old-binary");
        assert!(!backup.exists());
        assert!(!added.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn install_dir_outside_program_files_is_rejected() {
        let mut o = opts(Lang::En, false, None);
        o.install_dir = Some(PathBuf::from(r"C:\Users\alice\AppData\Local\Bosphorus"));
        let root = Path::new(r"C:\Program Files");
        let err = resolve_install_dir_with_root(&o, root)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("Program Files") || err.contains("protected"),
            "{err}"
        );
    }

    #[test]
    fn default_install_dir_is_program_files_bosphorus() {
        let dir =
            super::super::install_path::default_install_dir_under(Path::new(r"C:\Program Files"));
        let text = dir.to_string_lossy().to_ascii_lowercase();
        assert_eq!(text, r"c:\program files\bosphorus");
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
