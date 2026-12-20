//! Service action orchestration: ActionReport rendering, Windows
//! start/stop/restart/install/uninstall, and verified elevated child flow.

use std::ffi::{OsStr, OsString};
use std::io::{self, IsTerminal};
use std::path::PathBuf;
use std::time::Duration;

use bosphorus_ui::action_report::{ActionOutcome, ActionReport};
use bosphorus_ui::components::{Step, StepStatus};
use bosphorus_ui::i18n::{self as ui_i18n, Msg as UiMsg};
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;
use windows_service::service::{ServiceAccess, ServiceState};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

use super::authority::{
    self, check_ipc_best_effort, is_service_missing_error, poll_scm_state, query_scm_state,
    query_service_executable, ScmState, ScmTarget,
};
use crate::result_channel::{
    self, launch_elevated, start_result_channel, ChannelOutcome, LaunchError, ResultPipe,
};

const SCM_ACTION_TIMEOUT: Duration = Duration::from_secs(15);
const SCM_VERIFY_TIMEOUT: Duration = Duration::from_secs(10);
const CHILD_SEND_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceAction {
    Install,
    Uninstall,
    Start,
    Stop,
    Restart,
}

impl ServiceAction {
    pub fn parse_name(name: &str) -> Option<Self> {
        match name {
            "install" => Some(ServiceAction::Install),
            "uninstall" => Some(ServiceAction::Uninstall),
            "start" => Some(ServiceAction::Start),
            "stop" => Some(ServiceAction::Stop),
            "restart" => Some(ServiceAction::Restart),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            ServiceAction::Install => "install",
            ServiceAction::Uninstall => "uninstall",
            ServiceAction::Start => "start",
            ServiceAction::Stop => "stop",
            ServiceAction::Restart => "restart",
        }
    }

    pub fn title(self) -> String {
        ui_i18n::t(match self {
            ServiceAction::Install => UiMsg::ActionInstallTitle,
            ServiceAction::Uninstall => UiMsg::ActionUninstallTitle,
            ServiceAction::Start => UiMsg::ActionStartTitle,
            ServiceAction::Stop => UiMsg::ActionStopTitle,
            ServiceAction::Restart => UiMsg::ActionRestartTitle,
        })
        .to_string()
    }

    fn success_msg(self) -> UiMsg {
        match self {
            ServiceAction::Install => UiMsg::ActionInstallSuccess,
            ServiceAction::Uninstall => UiMsg::ActionUninstallSuccess,
            ServiceAction::Start => UiMsg::ActionStartSuccess,
            ServiceAction::Stop => UiMsg::ActionStopSuccess,
            ServiceAction::Restart => UiMsg::ActionRestartSuccess,
        }
    }

    pub fn expected_target(self) -> ScmTarget {
        match self {
            ServiceAction::Install | ServiceAction::Start | ServiceAction::Restart => {
                ScmTarget::Running
            }
            ServiceAction::Stop => ScmTarget::Stopped,
            ServiceAction::Uninstall => ScmTarget::NotInstalled,
        }
    }

    pub fn expected_running(self) -> bool {
        matches!(
            self,
            ServiceAction::Install | ServiceAction::Start | ServiceAction::Restart
        )
    }
}

pub fn action_from_args(args: &[String]) -> Option<ServiceAction> {
    args.get(1).and_then(|s| ServiceAction::parse_name(s))
}

fn value_after<'a>(args: &'a [String], key: &str) -> Option<&'a str> {
    args.iter()
        .position(|a| a == key)
        .and_then(|i| args.get(i + 1))
        .map(String::as_str)
}

pub fn result_pipe_from_args(args: &[String]) -> Option<&str> {
    value_after(args, "--result-pipe")
}

fn simple_failed(action: ServiceAction, summary: String) -> ActionReport {
    ActionReport {
        action: action.title(),
        outcome: ActionOutcome::Failed,
        summary,
        steps: Vec::new(),
        details: Vec::new(),
        notes: Vec::new(),
    }
}

fn mark_last(steps: &mut [Step], status: StepStatus, detail: Option<String>) {
    if let Some(step) = steps.last_mut() {
        step.status = status;
        step.detail = detail;
    }
}

fn open_service(access: ServiceAccess) -> anyhow::Result<windows_service::service::Service> {
    let mgr = ServiceManager::local_computer(None::<&OsStr>, ServiceManagerAccess::CONNECT)
        .map_err(super::map_scm_err)?;
    mgr.open_service(super::SERVICE_NAME, access).map_err(|e| {
        if is_service_missing_error(&e) {
            anyhow::anyhow!(ui_i18n::t(UiMsg::ActionServiceNotInstalled))
        } else {
            super::map_scm_err(e)
        }
    })
}

fn wait_for_target(
    steps: &mut Vec<Step>,
    target: ScmTarget,
    timeout: Duration,
) -> Result<String, String> {
    steps.push(Step::new(
        ui_i18n::t(UiMsg::ActionStepWaitState),
        StepStatus::Running,
    ));
    let poll = poll_scm_state(target, timeout);
    let state_text = match &poll.state {
        Ok(state) => state.label(),
        Err(e) => e.clone(),
    };
    if poll.matched {
        mark_last(steps, StepStatus::Ok, Some(state_text.clone()));
        Ok(state_text)
    } else {
        mark_last(steps, StepStatus::Failed, Some(state_text.clone()));
        Err(ui_i18n::action_scm_summary(&state_text))
    }
}

fn execute_start() -> ActionReport {
    let action = ServiceAction::Start;
    let title = action.title();
    let mut steps = Vec::new();
    let notes = Vec::new();
    let details = Vec::new();
    let fail = |steps: Vec<Step>, err: anyhow::Error| ActionReport {
        action: title.clone(),
        outcome: ActionOutcome::Failed,
        summary: err.to_string(),
        steps,
        details: details.clone(),
        notes: notes.clone(),
    };

    steps.push(Step::new(
        ui_i18n::t(UiMsg::ActionStepOpenScm),
        StepStatus::Running,
    ));
    let svc = match open_service(ServiceAccess::QUERY_STATUS | ServiceAccess::START) {
        Ok(svc) => {
            mark_last(&mut steps, StepStatus::Ok, None);
            svc
        }
        Err(e) => {
            mark_last(&mut steps, StepStatus::Failed, Some(e.to_string()));
            return fail(steps, e);
        }
    };

    let current = match svc.query_status() {
        Ok(status) => status.current_state,
        Err(e) => {
            let mapped = super::map_scm_err(e);
            let mut steps = steps;
            steps.push(Step::new(
                ui_i18n::t(UiMsg::ActionStepStartService),
                StepStatus::Failed,
            ));
            mark_last(&mut steps, StepStatus::Failed, Some(mapped.to_string()));
            return fail(steps, mapped);
        }
    };

    match current {
        ServiceState::Running => {
            steps.push(
                Step::new(
                    ui_i18n::t(UiMsg::ActionStepStartService),
                    StepStatus::Skipped,
                )
                .with_detail(ui_i18n::t(UiMsg::ActionAlreadyRunning)),
            );
            ActionReport {
                action: title,
                outcome: ActionOutcome::Success,
                summary: ui_i18n::t(UiMsg::ActionAlreadyRunning).to_string(),
                steps,
                details,
                notes,
            }
        }
        ServiceState::StartPending => {
            steps.push(Step::new(
                ui_i18n::t(UiMsg::ActionStepStartService),
                StepStatus::Ok,
            ));
            match wait_for_target(&mut steps, ScmTarget::Running, SCM_ACTION_TIMEOUT) {
                Ok(_) => ActionReport {
                    action: title,
                    outcome: ActionOutcome::Success,
                    summary: ui_i18n::t(UiMsg::ActionStartSuccess).to_string(),
                    steps,
                    details,
                    notes,
                },
                Err(msg) => fail(steps, anyhow::anyhow!(msg)),
            }
        }
        ServiceState::Stopped => {
            steps.push(Step::new(
                ui_i18n::t(UiMsg::ActionStepStartService),
                StepStatus::Running,
            ));
            if let Err(e) = svc.start::<&OsStr>(&[]) {
                let mapped = super::map_scm_err(e);
                mark_last(&mut steps, StepStatus::Failed, Some(mapped.to_string()));
                return fail(steps, mapped);
            }
            mark_last(&mut steps, StepStatus::Ok, None);
            match wait_for_target(&mut steps, ScmTarget::Running, SCM_ACTION_TIMEOUT) {
                Ok(_) => ActionReport {
                    action: title,
                    outcome: ActionOutcome::Success,
                    summary: ui_i18n::t(UiMsg::ActionStartSuccess).to_string(),
                    steps,
                    details,
                    notes,
                },
                Err(msg) => fail(steps, anyhow::anyhow!(msg)),
            }
        }
        other => {
            let state = ScmState::Transitioning(format!("{other:?}"));
            let summary = ui_i18n::action_scm_summary(&state.label());
            steps.push(
                Step::new(
                    ui_i18n::t(UiMsg::ActionStepStartService),
                    StepStatus::Failed,
                )
                .with_detail(state.label()),
            );
            fail(steps, anyhow::anyhow!(summary))
        }
    }
}

fn execute_stop() -> ActionReport {
    let action = ServiceAction::Stop;
    let title = action.title();
    let mut steps = Vec::new();
    let notes = Vec::new();
    let details = Vec::new();
    let fail = |steps: Vec<Step>, err: anyhow::Error| ActionReport {
        action: title.clone(),
        outcome: ActionOutcome::Failed,
        summary: err.to_string(),
        steps,
        details: details.clone(),
        notes: notes.clone(),
    };

    steps.push(Step::new(
        ui_i18n::t(UiMsg::ActionStepOpenScm),
        StepStatus::Running,
    ));
    let svc = match open_service(ServiceAccess::QUERY_STATUS | ServiceAccess::STOP) {
        Ok(svc) => {
            mark_last(&mut steps, StepStatus::Ok, None);
            svc
        }
        Err(e) => {
            mark_last(&mut steps, StepStatus::Failed, Some(e.to_string()));
            return fail(steps, e);
        }
    };
    let current = match svc.query_status() {
        Ok(status) => status.current_state,
        Err(e) => {
            let mapped = super::map_scm_err(e);
            steps.push(Step::new(
                ui_i18n::t(UiMsg::ActionStepStopService),
                StepStatus::Failed,
            ));
            mark_last(&mut steps, StepStatus::Failed, Some(mapped.to_string()));
            return fail(steps, mapped);
        }
    };
    match current {
        ServiceState::Stopped => {
            steps.push(
                Step::new(
                    ui_i18n::t(UiMsg::ActionStepStopService),
                    StepStatus::Skipped,
                )
                .with_detail(ui_i18n::t(UiMsg::ActionAlreadyStopped)),
            );
            ActionReport {
                action: title,
                outcome: ActionOutcome::Success,
                summary: ui_i18n::t(UiMsg::ActionAlreadyStopped).to_string(),
                steps,
                details,
                notes,
            }
        }
        ServiceState::StopPending => {
            steps.push(Step::new(
                ui_i18n::t(UiMsg::ActionStepStopService),
                StepStatus::Ok,
            ));
            match wait_for_target(&mut steps, ScmTarget::Stopped, SCM_ACTION_TIMEOUT) {
                Ok(_) => ActionReport {
                    action: title,
                    outcome: ActionOutcome::Success,
                    summary: ui_i18n::t(UiMsg::ActionStopSuccess).to_string(),
                    steps,
                    details,
                    notes,
                },
                Err(msg) => fail(steps, anyhow::anyhow!(msg)),
            }
        }
        _ => {
            steps.push(Step::new(
                ui_i18n::t(UiMsg::ActionStepStopService),
                StepStatus::Running,
            ));
            if let Err(e) = svc.stop() {
                let mapped = super::map_scm_err(e);
                mark_last(&mut steps, StepStatus::Failed, Some(mapped.to_string()));
                return fail(steps, mapped);
            }
            mark_last(&mut steps, StepStatus::Ok, None);
            match wait_for_target(&mut steps, ScmTarget::Stopped, SCM_ACTION_TIMEOUT) {
                Ok(_) => ActionReport {
                    action: title,
                    outcome: ActionOutcome::Success,
                    summary: ui_i18n::t(UiMsg::ActionStopSuccess).to_string(),
                    steps,
                    details,
                    notes,
                },
                Err(msg) => fail(steps, anyhow::anyhow!(msg)),
            }
        }
    }
}

fn execute_restart() -> ActionReport {
    let action = ServiceAction::Restart;
    let title = action.title();
    let mut steps = Vec::new();
    let notes = Vec::new();
    let details = Vec::new();
    let fail = |steps: Vec<Step>, err: anyhow::Error| ActionReport {
        action: title.clone(),
        outcome: ActionOutcome::Failed,
        summary: err.to_string(),
        steps,
        details: details.clone(),
        notes: notes.clone(),
    };

    steps.push(Step::new(
        ui_i18n::t(UiMsg::ActionStepOpenScm),
        StepStatus::Running,
    ));
    let svc = match open_service(
        ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::START,
    ) {
        Ok(svc) => {
            mark_last(&mut steps, StepStatus::Ok, None);
            svc
        }
        Err(e) => {
            mark_last(&mut steps, StepStatus::Failed, Some(e.to_string()));
            return fail(steps, e);
        }
    };
    let current = match svc.query_status() {
        Ok(status) => status.current_state,
        Err(e) => {
            let mapped = super::map_scm_err(e);
            steps.push(Step::new(
                ui_i18n::t(UiMsg::ActionStepRestartService),
                StepStatus::Failed,
            ));
            mark_last(&mut steps, StepStatus::Failed, Some(mapped.to_string()));
            return fail(steps, mapped);
        }
    };

    if current == ServiceState::Stopped {
        steps.push(
            Step::new(
                ui_i18n::t(UiMsg::ActionStepStopService),
                StepStatus::Skipped,
            )
            .with_detail(ui_i18n::t(UiMsg::ActionAlreadyStopped)),
        );
    } else {
        steps.push(Step::new(
            ui_i18n::t(UiMsg::ActionStepStopService),
            StepStatus::Running,
        ));
        if current != ServiceState::StopPending {
            if let Err(e) = svc.stop() {
                let mapped = super::map_scm_err(e);
                mark_last(&mut steps, StepStatus::Failed, Some(mapped.to_string()));
                return fail(steps, mapped);
            }
        }
        mark_last(&mut steps, StepStatus::Ok, None);
        if let Err(msg) = wait_for_target(&mut steps, ScmTarget::Stopped, SCM_ACTION_TIMEOUT) {
            return fail(steps, anyhow::anyhow!(msg));
        }
    }

    steps.push(Step::new(
        ui_i18n::t(UiMsg::ActionStepStartService),
        StepStatus::Running,
    ));
    if let Err(e) = svc.start::<&OsStr>(&[]) {
        let mapped = super::map_scm_err(e);
        mark_last(&mut steps, StepStatus::Failed, Some(mapped.to_string()));
        return fail(steps, mapped);
    }
    mark_last(&mut steps, StepStatus::Ok, None);
    match wait_for_target(&mut steps, ScmTarget::Running, SCM_ACTION_TIMEOUT) {
        Ok(_) => ActionReport {
            action: title,
            outcome: ActionOutcome::Success,
            summary: ui_i18n::t(UiMsg::ActionRestartSuccess).to_string(),
            steps,
            details,
            notes,
        },
        Err(msg) => fail(steps, anyhow::anyhow!(msg)),
    }
}

fn execute_action_raw(action: ServiceAction, args: &[String]) -> ActionReport {
    match action {
        ServiceAction::Install => match super::install::parse_args(args) {
            Ok(opts) => super::install::execute(&opts),
            Err(e) => simple_failed(action, e.to_string()),
        },
        ServiceAction::Uninstall => super::uninstall::execute(args.iter().any(|a| a == "--purge")),
        ServiceAction::Start => execute_start(),
        ServiceAction::Stop => execute_stop(),
        ServiceAction::Restart => execute_restart(),
    }
}

fn action_requires_migration(action: ServiceAction) -> bool {
    matches!(action, ServiceAction::Start | ServiceAction::Restart)
}

fn service_needs_migration(action: ServiceAction) -> bool {
    if !action_requires_migration(action) {
        return false;
    }
    let Ok(state) = query_scm_state() else {
        return false;
    };
    if matches!(state, ScmState::NotInstalled) {
        return false;
    }
    match query_service_executable() {
        Ok(exe) => !authority::is_protected_install_path(&exe),
        Err(_) => false,
    }
}

fn merge_migration_report(
    action: ServiceAction,
    migration: ActionReport,
    mut report: ActionReport,
) -> ActionReport {
    report.action = action.title();
    let mut steps = migration.steps;
    steps.extend(report.steps);
    report.steps = steps;
    let mut details = migration.details;
    details.extend(report.details);
    report.details = details;
    let mut notes = migration.notes;
    notes.extend(report.notes);
    report.notes = notes;
    if report.outcome == ActionOutcome::Success && migration.outcome == ActionOutcome::Warning {
        report.outcome = ActionOutcome::Warning;
    }
    report
}

pub fn execute_action(action: ServiceAction, args: &[String]) -> ActionReport {
    crate::i18n::set(crate::resolve_lang(args));
    let migrate_first_requested = args
        .iter()
        .any(|a| a == super::source_verify::MIGRATE_FIRST_ARG);
    if action_requires_migration(action)
        && (migrate_first_requested || service_needs_migration(action))
    {
        let install_opts = match super::install::parse_args(args) {
            Ok(opts) => opts,
            Err(e) => return simple_failed(action, e.to_string()),
        };
        let migration = super::install::execute(&install_opts);
        if migration.outcome == ActionOutcome::Failed {
            let mut report = migration;
            report.action = action.title();
            return report;
        }
        let action_report = execute_action_raw(action, args);
        return merge_migration_report(action, migration, action_report);
    }
    execute_action_raw(action, args)
}

fn channel_outcome_parts(
    outcome: ChannelOutcome,
) -> (Option<ActionReport>, Option<UiMsg>, Vec<String>, u32) {
    let rejected = outcome.rejected_clients();
    let (report, status, notes) = match outcome {
        ChannelOutcome::Report { report, .. } => (
            Some(report),
            Some(UiMsg::ActionHelperReportReceived),
            Vec::new(),
        ),
        ChannelOutcome::Timeout { .. } => (
            None,
            Some(UiMsg::ActionHelperReportMissing),
            vec![ui_i18n::t(UiMsg::ActionNoteHelperTimeout).to_string()],
        ),
        ChannelOutcome::ChildExitedWithoutReport { .. } => (
            None,
            Some(UiMsg::ActionHelperReportMissing),
            vec![ui_i18n::t(UiMsg::ActionNoteHelperExited).to_string()],
        ),
        ChannelOutcome::InvalidReport { .. } => (
            None,
            Some(UiMsg::ActionHelperReportRejected),
            vec![ui_i18n::t(UiMsg::ActionNoteReportInvalid).to_string()],
        ),
        ChannelOutcome::IoError { .. } => (
            None,
            Some(UiMsg::ActionHelperReportMissing),
            vec![ui_i18n::t(UiMsg::ActionNoteReportMissing).to_string()],
        ),
    };
    (report, status, notes, rejected)
}

fn finalize_report(
    action: ServiceAction,
    report: Option<ActionReport>,
    helper_pid: Option<u32>,
    helper_status: Option<UiMsg>,
    notes: Vec<String>,
    rejected_clients: u32,
) -> ActionReport {
    let poll = poll_scm_state(action.expected_target(), SCM_VERIFY_TIMEOUT);
    let scm_ok = poll.matched;
    let scm_text = match &poll.state {
        Ok(state) => state.label(),
        Err(e) => e.clone(),
    };
    let ipc = check_ipc_best_effort();
    merge_verification(
        action,
        report,
        helper_pid,
        helper_status,
        notes,
        rejected_clients,
        scm_ok,
        scm_text,
        ipc,
    )
}

#[allow(clippy::too_many_arguments)]
fn merge_verification(
    action: ServiceAction,
    mut report: Option<ActionReport>,
    helper_pid: Option<u32>,
    helper_status: Option<UiMsg>,
    mut notes: Vec<String>,
    rejected_clients: u32,
    scm_ok: bool,
    scm_text: String,
    ipc: authority::IpcCheck,
) -> ActionReport {
    let had_report = report.is_some();
    let mut rep = report.take().unwrap_or_else(|| ActionReport {
        action: action.title(),
        outcome: ActionOutcome::Failed,
        summary: String::new(),
        steps: Vec::new(),
        details: Vec::new(),
        notes: Vec::new(),
    });
    rep.action = action.title();

    if let Some(pid) = helper_pid {
        rep.details.push((
            ui_i18n::t(UiMsg::ActionDetailHelperPid).to_string(),
            pid.to_string(),
        ));
        let status = match helper_status {
            Some(UiMsg::ActionHelperReportReceived) => StepStatus::Ok,
            _ => StepStatus::Failed,
        };
        let detail = helper_status.map(|m| ui_i18n::t(m).to_string());
        let mut helper_step = Step::new(ui_i18n::t(UiMsg::ActionStepHelper), status);
        if let Some(detail) = &detail {
            helper_step = helper_step.with_detail(detail.clone());
        }
        rep.steps.push(helper_step);
        if let Some(detail) = detail {
            rep.details.push((
                ui_i18n::t(UiMsg::ActionDetailHelperReport).to_string(),
                detail,
            ));
        }
    }
    if rejected_clients > 0 {
        notes.push(ui_i18n::action_rejected_clients(rejected_clients));
    }

    rep.steps.push(
        Step::new(
            ui_i18n::t(UiMsg::ActionStepVerifyScm),
            if scm_ok {
                StepStatus::Ok
            } else {
                StepStatus::Failed
            },
        )
        .with_detail(scm_text.clone()),
    );
    rep.details.push((
        ui_i18n::t(UiMsg::ActionDetailScmState).to_string(),
        scm_text.clone(),
    ));

    let ipc_mismatch = ipc.disagrees(action.expected_running());
    let ipc_text = ipc.detail_text();
    rep.steps.push(
        Step::new(
            ui_i18n::t(UiMsg::ActionStepVerifyIpc),
            if ipc_mismatch {
                StepStatus::Failed
            } else {
                StepStatus::Ok
            },
        )
        .with_detail(ipc_text.clone()),
    );
    rep.details.push((
        ui_i18n::t(UiMsg::ActionDetailIpcCheck).to_string(),
        ipc_text,
    ));
    if ipc_mismatch {
        notes.push(ui_i18n::t(UiMsg::ActionNoteIpcMismatch).to_string());
    }

    let report_success = had_report && rep.outcome != ActionOutcome::Failed;
    let scm_report_mismatch = had_report && (report_success != scm_ok);
    if scm_report_mismatch {
        notes.push(ui_i18n::t(UiMsg::ActionNoteScmMismatch).to_string());
    }
    let mismatch = scm_report_mismatch || ipc_mismatch;

    let final_outcome = if mismatch || !scm_ok {
        ActionOutcome::Failed
    } else if !had_report || rep.outcome == ActionOutcome::Warning {
        ActionOutcome::Warning
    } else {
        ActionOutcome::Success
    };

    if !had_report {
        rep.summary = if scm_ok {
            ui_i18n::t(action.success_msg()).to_string()
        } else {
            ui_i18n::action_scm_summary(&scm_text)
        };
    } else if mismatch {
        rep.summary = ui_i18n::action_scm_summary(&scm_text);
    } else if rep.summary.trim().is_empty() {
        rep.summary = ui_i18n::t(action.success_msg()).to_string();
    }

    rep.outcome = final_outcome;
    rep.notes.extend(notes);
    rep
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum LaunchPlan {
    InstallCurrent,
    MigrateThenAct,
    CurrentExeDirect,
    InstalledService(PathBuf),
}

fn launch_plan_for(
    action: ServiceAction,
    state: &ScmState,
    service_exe: Option<&std::path::Path>,
    service_exe_protected: bool,
) -> Result<LaunchPlan, String> {
    if action == ServiceAction::Install {
        return Ok(LaunchPlan::InstallCurrent);
    }
    if matches!(state, ScmState::NotInstalled) {
        return Err(ui_i18n::t(UiMsg::ActionServiceNotInstalled).to_string());
    }
    match action {
        // Stop and uninstall never execute the service image. Always elevate
        // the current exe and act directly on the SCM entry, with no copy or
        // migration, even when the installed image is already protected.
        ServiceAction::Stop | ServiceAction::Uninstall => Ok(LaunchPlan::CurrentExeDirect),
        ServiceAction::Start | ServiceAction::Restart if service_exe_protected => {
            let exe = service_exe
                .ok_or_else(|| ui_i18n::t(UiMsg::ActionServiceNotInstalled).to_string())?;
            Ok(LaunchPlan::InstalledService(exe.to_path_buf()))
        }
        // Starting or restarting executes the registered image as SYSTEM. Never
        // elevate the user-writable installed service binary; launch the current
        // exe (verified before UAC) to migrate first, then perform the action.
        ServiceAction::Start | ServiceAction::Restart => Ok(LaunchPlan::MigrateThenAct),
        ServiceAction::Install => Ok(LaunchPlan::InstallCurrent),
    }
}

fn resolve_launch_plan(action: ServiceAction) -> Result<LaunchPlan, String> {
    if action == ServiceAction::Install {
        return Ok(LaunchPlan::InstallCurrent);
    }
    let state = query_scm_state().map_err(|e| e.to_string())?;
    if matches!(state, ScmState::NotInstalled) {
        return Err(ui_i18n::t(UiMsg::ActionServiceNotInstalled).to_string());
    }
    let exe = query_service_executable().map_err(|e| e.to_string())?;
    let protected = authority::is_protected_install_path(&exe);
    launch_plan_for(action, &state, Some(&exe), protected)
}

pub fn run_local_action(action: ServiceAction, args: &[String]) -> ActionReport {
    let raw = execute_action(action, args);
    finalize_report(action, Some(raw), None, None, Vec::new(), 0)
}

pub fn run_elevated_action(action: ServiceAction, args: &[String]) -> ActionReport {
    let pipe = match ResultPipe::create() {
        Ok(pipe) => pipe,
        Err(e) => {
            return simple_failed(action, ui_i18n::action_helper_launch_failed(&e.to_string()))
        }
    };
    let plan = match resolve_launch_plan(action) {
        Ok(plan) => plan,
        Err(summary) => return simple_failed(action, summary),
    };
    let mut child_args: Vec<OsString> = args.iter().map(OsString::from).collect();
    let migrate_first = matches!(plan, LaunchPlan::MigrateThenAct);
    let launch_exe = match plan {
        LaunchPlan::InstalledService(exe) => exe,
        LaunchPlan::CurrentExeDirect => match std::env::current_exe() {
            Ok(exe) => exe,
            Err(e) => {
                return simple_failed(action, ui_i18n::action_helper_launch_failed(&e.to_string()))
            }
        },
        LaunchPlan::InstallCurrent | LaunchPlan::MigrateThenAct => {
            let exe = match std::env::current_exe() {
                Ok(exe) => exe,
                Err(e) => {
                    return simple_failed(
                        action,
                        ui_i18n::action_helper_launch_failed(&e.to_string()),
                    )
                }
            };
            if migrate_first {
                child_args.push(super::source_verify::MIGRATE_FIRST_ARG.into());
            }
            let hashes = match super::source_verify::ExpectedSourceHashes::for_launch(&exe) {
                Ok(hashes) => hashes,
                Err(detail) => {
                    return simple_failed(
                        action,
                        ui_i18n::action_source_verification_failed(&detail),
                    )
                }
            };
            hashes.append_to_args(&mut child_args);
            exe
        }
    };
    child_args.push("--result-pipe".into());
    child_args.push(pipe.path().into());
    let child = match launch_elevated(&launch_exe, &child_args) {
        Ok(child) => child,
        Err(LaunchError::Cancelled) => {
            return simple_failed(
                action,
                ui_i18n::t(UiMsg::ActionElevationCancelled).to_string(),
            )
        }
        Err(LaunchError::Failed(msg)) => {
            return simple_failed(action, ui_i18n::action_helper_launch_failed(&msg))
        }
    };
    let pid = child.pid();
    let pending = start_result_channel(pipe, child, action.as_str().to_string());
    let outcome = pending.wait_bounded(result_channel::default_wait_timeout());
    let (report, status, notes, rejected) = channel_outcome_parts(outcome);
    finalize_report(action, report, Some(pid), status, notes, rejected)
}

pub fn run_child(args: &[String], pipe_path: &str) -> anyhow::Result<()> {
    let action =
        action_from_args(args).ok_or_else(|| anyhow::anyhow!("unsupported service action"))?;
    let report = execute_action(action, args);
    let failed = report.outcome == ActionOutcome::Failed;
    result_channel::send_action_report(pipe_path, action.as_str(), report, CHILD_SEND_TIMEOUT)?;
    if failed {
        anyhow::bail!("service action failed");
    }
    Ok(())
}

pub fn report_result(report: &ActionReport) -> anyhow::Result<()> {
    if report.outcome == ActionOutcome::Failed {
        anyhow::bail!("service action failed");
    }
    Ok(())
}

fn wants_plain(args: &[String]) -> bool {
    args.iter().any(|a| a == "--plain")
        || std::env::var_os("BOSPHORUS_PLAIN").is_some()
        || std::env::var("TERM")
            .map(|t| t.eq_ignore_ascii_case("dumb"))
            .unwrap_or(false)
        || !io::stdout().is_terminal()
        || !io::stdin().is_terminal()
}

pub fn display_report(report: &ActionReport, args: &[String]) -> anyhow::Result<()> {
    let verbose = args.iter().any(|a| a == "--verbose");
    if wants_plain(args) {
        for line in report.plain_lines_with_details(verbose) {
            println!("{line}");
        }
        return Ok(());
    }
    let ascii =
        args.iter().any(|a| a == "--ascii") || std::env::var_os("BOSPHORUS_ASCII").is_some();
    match render_report_screen(report, ascii, verbose) {
        Ok(()) => Ok(()),
        Err(_) => {
            for line in report.plain_lines_with_details(verbose) {
                println!("{line}");
            }
            Ok(())
        }
    }
}

struct ReportTermGuard;

impl ReportTermGuard {
    fn enter() -> anyhow::Result<Self> {
        enable_raw_mode()?;
        if let Err(e) = execute!(io::stdout(), EnterAlternateScreen) {
            let _ = disable_raw_mode();
            return Err(e.into());
        }
        Ok(Self)
    }
}

impl Drop for ReportTermGuard {
    fn drop(&mut self) {
        let mut stdout = io::stdout();
        let _ = execute!(stdout, LeaveAlternateScreen);
        let _ = disable_raw_mode();
    }
}

fn render_report_screen(
    report: &ActionReport,
    ascii: bool,
    show_details: bool,
) -> anyhow::Result<()> {
    let guard = ReportTermGuard::enter()?;
    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal = Terminal::new(backend)?;
    let mut show_details = show_details;
    let mut scroll = 0usize;
    let result = (|| -> anyhow::Result<()> {
        loop {
            let mut width = 0u16;
            let mut height = 0u16;
            terminal.draw(|frame| {
                let area = frame.area();
                width = area.width;
                height = area.height;
                report.render_with_details(frame, area, ascii, show_details, scroll);
            })?;
            let max_scroll = if show_details {
                report.max_detail_scroll(width, height)
            } else {
                0
            };
            if scroll > max_scroll {
                scroll = max_scroll;
            }
            if event::poll(Duration::from_millis(100))? {
                match event::read()? {
                    Event::Key(key) if key.kind != KeyEventKind::Release => {
                        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
                        if ctrl && matches!(key.code, KeyCode::Char('c') | KeyCode::Char('C')) {
                            break;
                        }
                        if show_details {
                            match key.code {
                                KeyCode::Char('q')
                                | KeyCode::Char('Q')
                                | KeyCode::Esc
                                | KeyCode::Enter => break,
                                KeyCode::Char('d') | KeyCode::Char('D') => {
                                    show_details = false;
                                    scroll = 0;
                                }
                                KeyCode::Up | KeyCode::Char('k') => {
                                    scroll = scroll.saturating_sub(1);
                                }
                                KeyCode::Down | KeyCode::Char('j') => {
                                    scroll = scroll.saturating_add(1);
                                }
                                KeyCode::PageUp => {
                                    scroll = scroll
                                        .saturating_sub(ActionReport::detail_visible_rows(height));
                                }
                                KeyCode::PageDown => {
                                    scroll = scroll
                                        .saturating_add(ActionReport::detail_visible_rows(height));
                                }
                                KeyCode::Home | KeyCode::Char('g') => scroll = 0,
                                KeyCode::End | KeyCode::Char('G') => scroll = max_scroll,
                                _ => {}
                            }
                        } else {
                            match key.code {
                                KeyCode::Char('q')
                                | KeyCode::Char('Q')
                                | KeyCode::Esc
                                | KeyCode::Enter => break,
                                KeyCode::Char('d') | KeyCode::Char('D') => {
                                    show_details = true;
                                    scroll = 0;
                                }
                                _ => {}
                            }
                        }
                    }
                    Event::Resize(_, _) => {}
                    _ => {}
                }
            }
        }
        Ok(())
    })();
    drop(guard);
    result
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExecutionMode {
    Local,
    ElevateInteractive,
    NeedAdmin,
}

fn choose_execution_mode(elevated: bool, stdin_tty: bool, stdout_tty: bool) -> ExecutionMode {
    if elevated {
        ExecutionMode::Local
    } else if !stdin_tty || !stdout_tty {
        ExecutionMode::NeedAdmin
    } else {
        ExecutionMode::ElevateInteractive
    }
}

pub fn run_command(args: &[String]) -> anyhow::Result<()> {
    let action =
        action_from_args(args).ok_or_else(|| anyhow::anyhow!("unsupported service action"))?;
    let mode = choose_execution_mode(
        crate::launcher::is_elevated(),
        io::stdin().is_terminal(),
        io::stdout().is_terminal(),
    );
    let report = match mode {
        ExecutionMode::Local => run_local_action(action, args),
        ExecutionMode::ElevateInteractive => run_elevated_action(action, args),
        ExecutionMode::NeedAdmin => simple_failed(
            action,
            crate::i18n::t(crate::i18n::Msg::NeedAdmin).to_string(),
        ),
    };
    display_report(&report, args)?;
    if report_result(&report).is_err() {
        std::process::exit(1);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bosphorus_ui::i18n::Lang;

    fn sample_report(action: ServiceAction, outcome: ActionOutcome) -> ActionReport {
        ActionReport {
            action: action.title(),
            outcome,
            summary: "child summary".into(),
            steps: vec![Step::new("child step", StepStatus::Ok)],
            details: vec![("child detail".into(), "value".into())],
            notes: vec![],
        }
    }

    #[test]
    fn launch_plan_table_for_every_action_and_service_location() {
        let protected = PathBuf::from(r"C:\Program Files\Bosphorus\bosphorus.exe");
        let writable = PathBuf::from(r"C:\dist\bosphorus.exe");

        // (action, installed, protected?, expected plan)
        let protected_plan = LaunchPlan::InstalledService(protected.clone());
        let cases: &[(ServiceAction, bool, bool, Option<LaunchPlan>)] = &[
            (
                ServiceAction::Install,
                false,
                false,
                Some(LaunchPlan::InstallCurrent),
            ),
            (
                ServiceAction::Install,
                true,
                false,
                Some(LaunchPlan::InstallCurrent),
            ),
            (
                ServiceAction::Install,
                true,
                true,
                Some(LaunchPlan::InstallCurrent),
            ),
            (
                ServiceAction::Start,
                true,
                false,
                Some(LaunchPlan::MigrateThenAct),
            ),
            (
                ServiceAction::Restart,
                true,
                false,
                Some(LaunchPlan::MigrateThenAct),
            ),
            (
                ServiceAction::Stop,
                true,
                false,
                Some(LaunchPlan::CurrentExeDirect),
            ),
            (
                ServiceAction::Uninstall,
                true,
                false,
                Some(LaunchPlan::CurrentExeDirect),
            ),
            (
                ServiceAction::Start,
                true,
                true,
                Some(protected_plan.clone()),
            ),
            (
                ServiceAction::Restart,
                true,
                true,
                Some(protected_plan.clone()),
            ),
            (
                ServiceAction::Stop,
                true,
                true,
                Some(LaunchPlan::CurrentExeDirect),
            ),
            (
                ServiceAction::Uninstall,
                true,
                true,
                Some(LaunchPlan::CurrentExeDirect),
            ),
            (ServiceAction::Start, false, false, None),
            (ServiceAction::Restart, false, false, None),
            (ServiceAction::Stop, false, false, None),
            (ServiceAction::Uninstall, false, false, None),
        ];

        for (action, installed, protected_exe, expected) in cases {
            let state = if *installed {
                ScmState::Running
            } else {
                ScmState::NotInstalled
            };
            let exe = if *installed {
                Some(if *protected_exe {
                    protected.as_path()
                } else {
                    writable.as_path()
                })
            } else {
                None
            };
            let got = launch_plan_for(*action, &state, exe, *protected_exe);
            match expected {
                Some(plan) => assert_eq!(
                    &got.unwrap(),
                    plan,
                    "{action:?} installed={installed} protected={protected_exe}"
                ),
                None => assert!(got.is_err(), "{action:?} not installed should fail"),
            }
        }

        // Only start and restart ever trigger migration.
        for action in [
            ServiceAction::Install,
            ServiceAction::Stop,
            ServiceAction::Uninstall,
        ] {
            assert!(!action_requires_migration(action), "{action:?}");
        }
        for action in [ServiceAction::Start, ServiceAction::Restart] {
            assert!(action_requires_migration(action), "{action:?}");
        }
    }

    #[test]
    fn merged_migration_report_keeps_the_visible_migrate_step_and_status() {
        let _guard = crate::i18n::lock_lang();
        crate::i18n::set(Lang::Tr);
        let migration = ActionReport {
            action: ui_i18n::t(UiMsg::ActionInstallTitle).to_string(),
            outcome: ActionOutcome::Success,
            summary: ui_i18n::t(UiMsg::ActionInstallSuccess).to_string(),
            steps: vec![
                Step::new(
                    ui_i18n::t(UiMsg::ActionStepMigrateService).to_string(),
                    StepStatus::Ok,
                ),
                Step::new(
                    ui_i18n::t(UiMsg::ActionStepStartService).to_string(),
                    StepStatus::Ok,
                ),
            ],
            details: vec![],
            notes: vec![],
        };
        let action = sample_report(ServiceAction::Start, ActionOutcome::Success);
        let merged = merge_migration_report(ServiceAction::Start, migration, action);
        assert_eq!(merged.action, ui_i18n::t(UiMsg::ActionStartTitle));
        assert_eq!(
            merged.steps[0].label,
            ui_i18n::t(UiMsg::ActionStepMigrateService)
        );
        assert_eq!(merged.steps[0].status, StepStatus::Ok);

        let failed_migration = ActionReport {
            action: ui_i18n::t(UiMsg::ActionInstallTitle).to_string(),
            outcome: ActionOutcome::Failed,
            summary: "migration failed".into(),
            steps: vec![Step::new(
                ui_i18n::t(UiMsg::ActionStepMigrateService).to_string(),
                StepStatus::Failed,
            )],
            details: vec![],
            notes: vec![],
        };
        assert_eq!(failed_migration.steps[0].status, StepStatus::Failed);
        crate::i18n::set(Lang::En);
    }

    #[test]
    fn elevated_non_interactive_runs_in_process_but_non_elevated_non_tty_needs_admin() {
        assert_eq!(
            choose_execution_mode(true, false, false),
            ExecutionMode::Local
        );
        assert_eq!(
            choose_execution_mode(true, true, true),
            ExecutionMode::Local
        );
        assert_eq!(
            choose_execution_mode(false, false, false),
            ExecutionMode::NeedAdmin
        );
        assert_eq!(
            choose_execution_mode(false, false, true),
            ExecutionMode::NeedAdmin
        );
        assert_eq!(
            choose_execution_mode(false, true, true),
            ExecutionMode::ElevateInteractive
        );
    }

    #[test]
    fn exit_code_mapping_is_unchanged_for_action_outcomes() {
        let mut report = sample_report(ServiceAction::Start, ActionOutcome::Success);
        assert!(report_result(&report).is_ok());
        report.outcome = ActionOutcome::Warning;
        assert!(report_result(&report).is_ok());
        report.outcome = ActionOutcome::Failed;
        assert!(report_result(&report).is_err());
    }

    #[test]
    fn action_allowlist_parses_only_fixed_names() {
        for (name, action) in [
            ("install", ServiceAction::Install),
            ("uninstall", ServiceAction::Uninstall),
            ("start", ServiceAction::Start),
            ("stop", ServiceAction::Stop),
            ("restart", ServiceAction::Restart),
        ] {
            assert_eq!(ServiceAction::parse_name(name), Some(action));
            assert_eq!(action.as_str(), name);
        }
        assert_eq!(ServiceAction::parse_name("run"), None);
        assert_eq!(ServiceAction::parse_name("status"), None);
        assert_eq!(ServiceAction::parse_name("restart --evil"), None);
    }

    fn ipc_reachable(ready: bool, service_mode: bool) -> authority::IpcCheck {
        authority::IpcCheck::Reachable {
            service_mode,
            ready,
            app_version: "1.0".into(),
            core_version: "1.0".into(),
        }
    }

    #[test]
    fn merge_flags_scm_report_mismatch_but_not_ipc_permission_required() {
        let _guard = crate::i18n::lock_lang();
        crate::i18n::set(Lang::En);
        let report = merge_verification(
            ServiceAction::Start,
            Some(sample_report(ServiceAction::Start, ActionOutcome::Success)),
            Some(4321),
            Some(UiMsg::ActionHelperReportReceived),
            vec![],
            0,
            true,
            "Running".into(),
            authority::IpcCheck::PermissionRequired,
        );
        assert_eq!(report.outcome, ActionOutcome::Success);
        let ipc_detail = report
            .details
            .iter()
            .find(|(k, _)| k == "IPC check")
            .map(|(_, v)| v.as_str())
            .unwrap();
        assert_eq!(ipc_detail, "administrator permission required");
        assert!(!report.notes.iter().any(|n| n.contains("disagrees")));

        let mismatch = merge_verification(
            ServiceAction::Start,
            Some(sample_report(ServiceAction::Start, ActionOutcome::Success)),
            Some(4321),
            Some(UiMsg::ActionHelperReportReceived),
            vec![],
            2,
            false,
            "Stopped".into(),
            authority::IpcCheck::PermissionRequired,
        );
        assert_eq!(mismatch.outcome, ActionOutcome::Failed);
        assert!(mismatch
            .notes
            .iter()
            .any(|n| n.contains("Report and authoritative SCM state disagree")));
        assert!(mismatch
            .notes
            .iter()
            .any(|n| n.contains("Rejected 2 connection")));
        crate::i18n::set(Lang::En);
    }

    #[test]
    fn merge_handles_missing_report_and_readable_ipc_disagreement() {
        let _guard = crate::i18n::lock_lang();
        crate::i18n::set(Lang::En);
        let fallback = merge_verification(
            ServiceAction::Install,
            None,
            Some(100),
            Some(UiMsg::ActionHelperReportMissing),
            vec!["helper note".into()],
            0,
            true,
            "Running".into(),
            authority::IpcCheck::PermissionRequired,
        );
        assert_eq!(fallback.outcome, ActionOutcome::Warning);
        assert_eq!(fallback.summary, "Service installed and running.");
        assert!(fallback.notes.contains(&"helper note".to_string()));

        let failed = merge_verification(
            ServiceAction::Stop,
            None,
            Some(100),
            Some(UiMsg::ActionHelperReportMissing),
            vec![],
            0,
            false,
            "Running".into(),
            authority::IpcCheck::PermissionRequired,
        );
        assert_eq!(failed.outcome, ActionOutcome::Failed);
        assert_eq!(failed.summary, "Authoritative SCM state: Running");

        let ipc_bad = merge_verification(
            ServiceAction::Stop,
            Some(sample_report(ServiceAction::Stop, ActionOutcome::Success)),
            None,
            None,
            vec![],
            0,
            true,
            "Stopped".into(),
            ipc_reachable(true, true),
        );
        assert_eq!(ipc_bad.outcome, ActionOutcome::Failed);
        assert!(ipc_bad
            .notes
            .iter()
            .any(|n| n.contains("Service IPC is readable and disagrees")));

        let ipc_ok = merge_verification(
            ServiceAction::Start,
            Some(sample_report(ServiceAction::Start, ActionOutcome::Success)),
            None,
            None,
            vec![],
            0,
            true,
            "Running".into(),
            ipc_reachable(true, true),
        );
        assert_eq!(ipc_ok.outcome, ActionOutcome::Success);
        crate::i18n::set(Lang::En);
    }

    #[test]
    fn merge_failed_report_with_matching_scm_state_is_a_mismatch() {
        let _guard = crate::i18n::lock_lang();
        crate::i18n::set(Lang::Tr);
        let report = merge_verification(
            ServiceAction::Start,
            Some(sample_report(ServiceAction::Start, ActionOutcome::Failed)),
            None,
            None,
            vec![],
            0,
            true,
            "Çalışıyor".into(),
            authority::IpcCheck::PermissionRequired,
        );
        assert_eq!(report.outcome, ActionOutcome::Failed);
        assert_eq!(report.summary, "Doğrulanmış SCM durumu: Çalışıyor");
        assert!(report
            .notes
            .iter()
            .any(|n| n == "Rapor ile doğrulanmış SCM durumu uyuşmuyor."));
        assert_eq!(
            report
                .details
                .iter()
                .find(|(k, _)| k == "Hizmetle iletişim denetimi")
                .map(|(_, v)| v.as_str()),
            Some("yönetici izni gerekli")
        );
        crate::i18n::set(Lang::En);
    }

    #[test]
    fn action_report_plain_and_rich_render_hostile_strings() {
        let hostile = "\x1b[31mEVIL\x1b[0m\u{202e}";
        let report = ActionReport {
            action: format!("Action {hostile}"),
            outcome: ActionOutcome::Failed,
            summary: format!("summary {hostile}"),
            steps: vec![Step::new(format!("step {hostile}"), StepStatus::Failed)],
            details: vec![(format!("label {hostile}"), format!("value {hostile}"))],
            notes: vec![format!("note {hostile}")],
        };
        let _guard = crate::i18n::lock_lang();
        crate::i18n::set(Lang::En);
        let plain = report.plain_lines().join("\n");
        assert!(plain.contains("EVIL"));
        assert!(!plain.contains('\x1b'));
        assert!(!plain.contains('\u{202e}'));
    }
}
