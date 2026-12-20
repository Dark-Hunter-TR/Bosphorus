//! Rich terminal screen for `bosphorus service status`.
//!
//! The Windows CLI collects service, IPC and log state and passes a
//! [`ServiceStatusScreen`] to [`ServiceStatusScreen::render`]. All wording comes
//! from the shared catalog and all dynamic values pass through the shared
//! components, which sanitize them before rendering.

use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, Paragraph, Wrap};
use ratatui::Frame;

use crate::components::{
    Badge, Footer, Header, KeyValuePanel, LogExcerpt, MessageBox, MessageKind, Tone,
};
use crate::i18n::{self, Msg};
use crate::theme::DARK;
use crate::util::sanitize_line;

const MIN_WIDTH: u16 = 60;
const MIN_HEIGHT: u16 = 12;
const LOGS_MIN_WIDTH: u16 = 76;
const LOGS_MIN_HEIGHT: u16 = 20;
const FULL_ROWS_MIN_WIDTH: u16 = 72;
const FULL_ROWS_MIN_HEIGHT: u16 = 14;
const DETAILS_KEY: &str = "d";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServiceState {
    Running,
    Stopped,
    StartPending,
    StopPending,
    ContinuePending,
    PausePending,
    Paused,
    NotInstalled,
    Other(String),
}

impl ServiceState {
    pub fn from_scm_debug(state: &str) -> Self {
        match state {
            "Running" => ServiceState::Running,
            "Stopped" => ServiceState::Stopped,
            "StartPending" => ServiceState::StartPending,
            "StopPending" => ServiceState::StopPending,
            "ContinuePending" => ServiceState::ContinuePending,
            "PausePending" => ServiceState::PausePending,
            "Paused" => ServiceState::Paused,
            "NotInstalled" => ServiceState::NotInstalled,
            other => ServiceState::Other(other.to_string()),
        }
    }

    /// Raw SCM state name used by the unchanged plain status line.
    pub fn scm_label(&self) -> &str {
        match self {
            ServiceState::Running => "Running",
            ServiceState::Stopped => "Stopped",
            ServiceState::StartPending => "StartPending",
            ServiceState::StopPending => "StopPending",
            ServiceState::ContinuePending => "ContinuePending",
            ServiceState::PausePending => "PausePending",
            ServiceState::Paused => "Paused",
            ServiceState::NotInstalled => "NotInstalled",
            ServiceState::Other(other) => other,
        }
    }

    pub fn label(&self) -> String {
        match self {
            ServiceState::Running => i18n::t(Msg::ServiceStateRunning).to_string(),
            ServiceState::Stopped => i18n::t(Msg::ServiceStateStopped).to_string(),
            ServiceState::StartPending => i18n::t(Msg::ServiceStateStartPending).to_string(),
            ServiceState::StopPending => i18n::t(Msg::ServiceStateStopPending).to_string(),
            ServiceState::ContinuePending => i18n::t(Msg::ServiceStateContinuePending).to_string(),
            ServiceState::PausePending => i18n::t(Msg::ServiceStatePausePending).to_string(),
            ServiceState::Paused => i18n::t(Msg::ServiceStatePaused).to_string(),
            ServiceState::NotInstalled => i18n::t(Msg::ServiceStateNotInstalled).to_string(),
            ServiceState::Other(other) => sanitize_line(other),
        }
    }

    pub fn tone(&self) -> Tone {
        match self {
            ServiceState::Running => Tone::Success,
            ServiceState::Stopped => Tone::Warning,
            ServiceState::StartPending
            | ServiceState::StopPending
            | ServiceState::ContinuePending
            | ServiceState::PausePending
            | ServiceState::Paused => Tone::Info,
            ServiceState::NotInstalled | ServiceState::Other(_) => Tone::Neutral,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IpcState {
    Connected {
        app_version: String,
        core_version: String,
        ready: bool,
    },
    PermissionRequired,
    NotInstalled,
    NotRunning,
    NotReachable,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UptimeState {
    Running { secs: u64 },
    NotInstalled,
    NotRunning,
    ElevationRequired,
    Unavailable { detail: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IspLabelState {
    Label(String),
    PermissionRequired,
    NoneYet,
    Unavailable { detail: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LastWriteState {
    Recorded { name: String, secs: u64 },
    NoneYet,
    ElevationRequired,
    Unavailable { detail: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateStatus {
    NotChecked,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServiceLogPanel {
    Missing,
    ElevationRequired { detail: String },
    Lines { file: String, lines: Vec<String> },
    Unavailable { detail: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceStatusScreen {
    pub service: ServiceState,
    pub ipc: IpcState,
    pub uptime: UptimeState,
    pub isp_label: IspLabelState,
    pub update: UpdateStatus,
    pub last_write: LastWriteState,
    pub logs: ServiceLogPanel,
}

impl ServiceStatusScreen {
    /// Localized `(label, value)` rows for the service panel. Exposed so tests
    /// and future non-rich surfaces see the exact same wording.
    pub fn rows(&self) -> Vec<(String, String)> {
        self.rows_with(false)
    }

    fn rows_with(&self, compact: bool) -> Vec<(String, String)> {
        let label = |full: Msg, short: Msg| {
            if compact {
                i18n::t(short)
            } else {
                i18n::t(full)
            }
            .to_string()
        };
        vec![
            (
                i18n::t(Msg::ServiceRowState).to_string(),
                self.service.label(),
            ),
            (
                i18n::t(Msg::ServiceRowVersion).to_string(),
                self.version_text(compact),
            ),
            (
                label(Msg::ServiceRowUptime, Msg::ServiceRowUptimeShort),
                self.uptime_text(),
            ),
            (
                label(Msg::ServiceRowCapture, Msg::ServiceRowCaptureShort),
                self.capture_text(),
            ),
            (
                i18n::t(Msg::ServiceRowIpc).to_string(),
                self.ipc_text(compact),
            ),
            (
                label(Msg::ServiceRowIsp, Msg::ServiceRowIspShort),
                self.isp_text(),
            ),
            (
                label(Msg::ServiceRowLastWrite, Msg::ServiceRowLastWriteShort),
                self.last_write_text(),
            ),
            (
                i18n::t(Msg::ServiceRowUpdate).to_string(),
                self.update_text(),
            ),
            (
                label(Msg::ServiceRowLog, Msg::ServiceRowLogShort),
                self.log_summary(),
            ),
        ]
    }

    pub fn detail_lines(&self) -> Vec<String> {
        let mut lines = vec![i18n::action_detail_line(
            i18n::t(Msg::ServiceRowState),
            self.service.scm_label(),
        )];
        if let UptimeState::Unavailable { detail } = &self.uptime {
            if !detail.trim().is_empty() {
                lines.push(i18n::action_detail_line(
                    i18n::t(Msg::ServiceRowUptime),
                    detail,
                ));
            }
        }
        if let IspLabelState::Unavailable { detail } = &self.isp_label {
            if !detail.trim().is_empty() {
                lines.push(i18n::action_detail_line(
                    i18n::t(Msg::ServiceRowIsp),
                    detail,
                ));
            }
        }
        if let LastWriteState::Unavailable { detail } = &self.last_write {
            if !detail.trim().is_empty() {
                lines.push(i18n::action_detail_line(
                    i18n::t(Msg::ServiceRowLastWrite),
                    detail,
                ));
            }
        }
        match &self.logs {
            ServiceLogPanel::ElevationRequired { detail }
            | ServiceLogPanel::Unavailable { detail }
                if !detail.trim().is_empty() =>
            {
                lines.push(i18n::action_detail_line(
                    i18n::t(Msg::ServiceRowLog),
                    detail,
                ));
            }
            _ => {}
        }
        lines
    }

    fn footer(&self, show_details: bool) -> Footer {
        if show_details {
            Footer::new([
                (DETAILS_KEY, i18n::t(Msg::FooterBack)),
                (i18n::t(Msg::KeyQEsc), i18n::t(Msg::FooterClose)),
            ])
        } else {
            Footer::new([
                (DETAILS_KEY, i18n::t(Msg::FooterDetails)),
                (i18n::t(Msg::KeyQEsc), i18n::t(Msg::ServiceFooterQuit)),
                ("r", i18n::t(Msg::ServiceFooterRefresh)),
            ])
        }
    }

    pub fn render(&self, frame: &mut Frame, area: Rect, ascii: bool, version: &str) {
        self.render_with_details(frame, area, ascii, version, false);
    }

    pub fn render_with_details(
        &self,
        frame: &mut Frame,
        area: Rect,
        ascii: bool,
        version: &str,
        show_details: bool,
    ) {
        if area.width == 0 || area.height == 0 {
            return;
        }
        frame.render_widget(Block::default().style(DARK.root_style()), area);
        if area.width < MIN_WIDTH || area.height < MIN_HEIGHT {
            let msg = Text::from(vec![
                Line::from(Span::styled(
                    i18n::t(Msg::BrandName),
                    Style::default()
                        .fg(DARK.accent)
                        .add_modifier(Modifier::BOLD),
                )),
                Line::from(i18n::t(Msg::TerminalTooSmall)),
                Line::from(i18n::service_status_terminal_too_small_detail(
                    area.width,
                    area.height,
                )),
            ]);
            frame.render_widget(
                Paragraph::new(msg)
                    .style(Style::default().fg(DARK.text).bg(DARK.bg))
                    .wrap(Wrap { trim: true }),
                area,
            );
            return;
        }

        let state_label = self.service.label();
        let badge = Badge::new(i18n::uppercase(&state_label), self.service.tone());
        let header = Header {
            title: i18n::t(Msg::BrandName).to_string(),
            subtitle: i18n::service_status_subtitle(version),
            badge: Some(badge),
        };

        if show_details {
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Length(2),
                    Constraint::Min(0),
                    Constraint::Length(1),
                ])
                .split(area);
            header.render(frame, chunks[0], &DARK);
            LogExcerpt {
                title: i18n::t(Msg::ActionDetailsTitle).to_string(),
                lines: self.detail_lines(),
            }
            .render(frame, chunks[1], &DARK, ascii);
            self.footer(true).render(frame, chunks[2], &DARK);
            return;
        }

        let show_logs = area.width >= LOGS_MIN_WIDTH && area.height >= LOGS_MIN_HEIGHT;
        let compact = area.width < FULL_ROWS_MIN_WIDTH || area.height < FULL_ROWS_MIN_HEIGHT;
        let mut rows = self.rows_with(compact);
        let body_h = area.height.saturating_sub(3);
        let panel_h = if show_logs {
            (rows.len() as u16 + 2).min(body_h.saturating_sub(5)).max(3)
        } else {
            body_h
        };
        rows.truncate(panel_h.saturating_sub(2) as usize);
        let rows = fit_rows_to_width(rows, area.width);

        let panel = KeyValuePanel {
            title: i18n::t(Msg::ServicePanelTitle).to_string(),
            rows,
        };
        let footer = self.footer(false);

        if show_logs {
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Length(2),
                    Constraint::Length(panel_h),
                    Constraint::Min(5),
                    Constraint::Length(1),
                ])
                .split(area);
            header.render(frame, chunks[0], &DARK);
            panel.render(frame, chunks[1], &DARK, ascii);
            self.render_logs(frame, chunks[2], ascii);
            footer.render(frame, chunks[3], &DARK);
        } else {
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Length(2),
                    Constraint::Min(0),
                    Constraint::Length(1),
                ])
                .split(area);
            header.render(frame, chunks[0], &DARK);
            panel.render(frame, chunks[1], &DARK, ascii);
            footer.render(frame, chunks[2], &DARK);
        }
    }

    fn version_text(&self, compact: bool) -> String {
        match &self.ipc {
            IpcState::Connected {
                app_version,
                core_version,
                ..
            } => {
                if compact {
                    i18n::service_version_value_compact(app_version, core_version)
                } else {
                    i18n::service_version_value(app_version, core_version)
                }
            }
            IpcState::PermissionRequired => i18n::t(Msg::ServiceNeedsAdmin).to_string(),
            IpcState::NotInstalled => i18n::t(Msg::ServiceNotInstalledReason).to_string(),
            IpcState::NotRunning => i18n::t(Msg::ServiceNotRunningReason).to_string(),
            IpcState::NotReachable => i18n::t(Msg::ServiceNotReachableReason).to_string(),
        }
    }

    fn uptime_text(&self) -> String {
        match &self.uptime {
            UptimeState::Running { secs } => i18n::service_uptime(*secs),
            UptimeState::NotInstalled => i18n::t(Msg::ServiceNotInstalledReason).to_string(),
            UptimeState::NotRunning => i18n::t(Msg::ServiceNotRunningReason).to_string(),
            UptimeState::ElevationRequired => i18n::t(Msg::ServiceNeedsAdmin).to_string(),
            UptimeState::Unavailable { .. } => i18n::t(Msg::ServiceLogUnavailable).to_string(),
        }
    }

    fn capture_text(&self) -> String {
        match &self.ipc {
            IpcState::Connected { ready, .. } => {
                if *ready {
                    i18n::t(Msg::ServiceReady).to_string()
                } else {
                    i18n::t(Msg::ServiceNotReady).to_string()
                }
            }
            IpcState::PermissionRequired => i18n::t(Msg::ServiceNeedsAdmin).to_string(),
            IpcState::NotInstalled => i18n::t(Msg::ServiceNotInstalledReason).to_string(),
            IpcState::NotRunning => i18n::t(Msg::ServiceNotRunningReason).to_string(),
            IpcState::NotReachable => i18n::t(Msg::ServiceNotReachableReason).to_string(),
        }
    }

    fn ipc_text(&self, compact: bool) -> String {
        match &self.ipc {
            IpcState::Connected { .. } => {
                if compact {
                    i18n::t(Msg::ServiceIpcConnectedShort).to_string()
                } else {
                    i18n::t(Msg::ServiceIpcConnected).to_string()
                }
            }
            IpcState::PermissionRequired => i18n::t(Msg::ServiceNeedsAdmin).to_string(),
            IpcState::NotInstalled | IpcState::NotRunning | IpcState::NotReachable => {
                i18n::t(Msg::ServiceIpcNotReachable).to_string()
            }
        }
    }

    fn isp_text(&self) -> String {
        match &self.isp_label {
            IspLabelState::Label(label) => sanitize_line(label),
            IspLabelState::PermissionRequired => i18n::t(Msg::ServiceNeedsAdmin).to_string(),
            IspLabelState::NoneYet => i18n::t(Msg::ServiceIspNone).to_string(),
            IspLabelState::Unavailable { .. } => i18n::t(Msg::ServiceLogUnavailable).to_string(),
        }
    }

    fn last_write_text(&self) -> String {
        match &self.last_write {
            LastWriteState::Recorded { name, secs } => i18n::service_last_write_value(name, *secs),
            LastWriteState::NoneYet => i18n::t(Msg::ServiceLastWriteNone).to_string(),
            LastWriteState::ElevationRequired => i18n::t(Msg::ServiceNeedsAdmin).to_string(),
            LastWriteState::Unavailable { .. } => i18n::t(Msg::ServiceLogUnavailable).to_string(),
        }
    }

    fn update_text(&self) -> String {
        match self.update {
            UpdateStatus::NotChecked => i18n::t(Msg::ServiceUpdateNotChecked).to_string(),
        }
    }

    fn log_summary(&self) -> String {
        match &self.logs {
            ServiceLogPanel::Missing => i18n::t(Msg::ServiceLogMissing).to_string(),
            ServiceLogPanel::ElevationRequired { .. } => {
                i18n::t(Msg::ServiceNeedsAdmin).to_string()
            }
            ServiceLogPanel::Unavailable { .. } => i18n::t(Msg::ServiceLogUnavailable).to_string(),
            ServiceLogPanel::Lines { file, lines } => i18n::service_log_summary(file, lines.len()),
        }
    }

    fn render_logs(&self, frame: &mut Frame, area: Rect, ascii: bool) {
        match &self.logs {
            ServiceLogPanel::Lines { file, lines } => {
                let rows = area.height.saturating_sub(2) as usize;
                let skip = lines.len().saturating_sub(rows.max(1));
                let shown: Vec<String> = lines.iter().skip(skip).cloned().collect();
                LogExcerpt {
                    title: i18n::service_log_title(file),
                    lines: shown,
                }
                .render(frame, area, &DARK, ascii);
            }
            ServiceLogPanel::Missing => {
                LogExcerpt {
                    title: i18n::t(Msg::ServiceLogTitle).to_string(),
                    lines: vec![i18n::t(Msg::ServiceLogEmptyLine).to_string()],
                }
                .render(frame, area, &DARK, ascii);
            }
            ServiceLogPanel::ElevationRequired { .. } => {
                let body = format!(
                    "{}\n{}",
                    i18n::t(Msg::ServiceLogElevationBody1),
                    i18n::t(Msg::ServiceLogElevationBody2),
                );
                MessageBox {
                    kind: MessageKind::Warning,
                    title: i18n::t(Msg::ServiceLogElevationTitle).to_string(),
                    body,
                }
                .render_modal(frame, area, &DARK, ascii);
            }
            ServiceLogPanel::Unavailable { .. } => {
                let body = i18n::t(Msg::ServiceLogUnavailableBody).to_string();
                MessageBox {
                    kind: MessageKind::Error,
                    title: i18n::t(Msg::ServiceLogUnavailableTitle).to_string(),
                    body,
                }
                .render_modal(frame, area, &DARK, ascii);
            }
        }
    }
}

fn truncate_chars(s: &str, max: usize) -> String {
    if max == 0 {
        return String::new();
    }
    if s.chars().count() <= max {
        return s.to_string();
    }
    if max <= 1 {
        return s.chars().take(1).collect();
    }
    let mut out: String = s.chars().take(max - 1).collect();
    out.push('~');
    out
}

/// Keep panel values on one line so a long value cannot push key rows out of
/// a short terminal.
fn fit_rows_to_width(mut rows: Vec<(String, String)>, area_width: u16) -> Vec<(String, String)> {
    let label_w = rows
        .iter()
        .map(|(label, _)| label.chars().count())
        .max()
        .unwrap_or(0)
        .max(12)
        + 2;
    let value_w = (area_width as usize)
        .saturating_sub(2)
        .saturating_sub(label_w)
        .max(1);
    for (_, value) in &mut rows {
        *value = truncate_chars(value, value_w);
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::{with_test_lang, Lang};
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;
    use std::collections::HashMap;

    fn render_to_text_at(
        screen: &ServiceStatusScreen,
        ascii: bool,
        width: u16,
        height: u16,
    ) -> String {
        render_to_text_with_details_at(screen, ascii, width, height, false)
    }

    fn render_to_text_with_details_at(
        screen: &ServiceStatusScreen,
        ascii: bool,
        width: u16,
        height: u16,
        show_details: bool,
    ) -> String {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal
            .draw(|f| {
                let area = f.area();
                screen.render_with_details(f, area, ascii, "1.2.3", show_details);
            })
            .unwrap();
        let buf = terminal.backend().buffer();
        let mut out = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                if let Some(cell) = buf.cell((x, y)) {
                    out.push_str(cell.symbol());
                }
            }
            out.push('\n');
        }
        out
    }

    fn render_to_text(screen: &ServiceStatusScreen, ascii: bool) -> String {
        render_to_text_at(screen, ascii, 110, 30)
    }

    fn render_to_text_with_details(screen: &ServiceStatusScreen, ascii: bool) -> String {
        render_to_text_with_details_at(screen, ascii, 110, 30, true)
    }

    fn row_map(rows: &[(String, String)]) -> HashMap<String, String> {
        rows.iter().cloned().collect()
    }

    fn reachable_fixture() -> ServiceStatusScreen {
        ServiceStatusScreen {
            service: ServiceState::Running,
            ipc: IpcState::Connected {
                app_version: "1.2.3".into(),
                core_version: "1.2.1".into(),
                ready: true,
            },
            uptime: UptimeState::Running { secs: 3_661 },
            isp_label: IspLabelState::Label("Example Telecom".into()),
            update: UpdateStatus::NotChecked,
            last_write: LastWriteState::Recorded {
                name: "profile.json".into(),
                secs: 12,
            },
            logs: ServiceLogPanel::Lines {
                file: "bosphorus.log.2026-12-20".into(),
                lines: vec!["line one".into(), "line two".into()],
            },
        }
    }

    fn permission_fixture() -> ServiceStatusScreen {
        ServiceStatusScreen {
            service: ServiceState::Running,
            ipc: IpcState::PermissionRequired,
            uptime: UptimeState::ElevationRequired,
            isp_label: IspLabelState::PermissionRequired,
            update: UpdateStatus::NotChecked,
            last_write: LastWriteState::ElevationRequired,
            logs: ServiceLogPanel::ElevationRequired {
                detail: "Access is denied. (os error 5)".into(),
            },
        }
    }

    fn not_running_fixture() -> ServiceStatusScreen {
        ServiceStatusScreen {
            service: ServiceState::Stopped,
            ipc: IpcState::NotRunning,
            uptime: UptimeState::NotRunning,
            isp_label: IspLabelState::NoneYet,
            update: UpdateStatus::NotChecked,
            last_write: LastWriteState::NoneYet,
            logs: ServiceLogPanel::Missing,
        }
    }

    fn not_installed_fixture() -> ServiceStatusScreen {
        ServiceStatusScreen {
            service: ServiceState::NotInstalled,
            ipc: IpcState::NotInstalled,
            uptime: UptimeState::NotInstalled,
            isp_label: IspLabelState::NoneYet,
            update: UpdateStatus::NotChecked,
            last_write: LastWriteState::NoneYet,
            logs: ServiceLogPanel::Missing,
        }
    }

    #[test]
    fn reachable_rows_and_render_cover_english_and_turkish() {
        let screen = reachable_fixture();
        let en = with_test_lang(Lang::En, || screen.rows());
        let en_map = row_map(&en);
        assert_eq!(en_map["State"], "Running");
        assert_eq!(en_map["Version"], "v1.2.3 / core 1.2.1");
        assert_eq!(en_map["Uptime"], "1h 1m");
        assert_eq!(en_map["Capture backend"], "ready");
        assert_eq!(en_map["IPC status"], "connected to service");
        assert_eq!(en_map["Detected ISP label"], "Example Telecom");
        assert_eq!(en_map["Last learning write"], "profile.json (12s ago)");
        assert_eq!(en_map["Update"], "not checked");
        assert_eq!(
            en_map["Service log"],
            "bosphorus.log.2026-12-20 (2 line(s))"
        );
        let en_text = with_test_lang(Lang::En, || render_to_text(&screen, true));
        assert!(en_text.contains("Service status - v1.2.3"), "{en_text}");
        assert!(en_text.contains("RUNNING"), "{en_text}");
        assert!(en_text.contains("v1.2.3 / core 1.2.1"), "{en_text}");
        assert!(en_text.contains("connected to service"), "{en_text}");
        assert!(en_text.contains("d details"), "{en_text}");
        assert!(en_text.contains("q / Esc quit"), "{en_text}");
        assert!(
            en_text.contains('+'),
            "ASCII border set expected: {en_text}"
        );

        let tr = with_test_lang(Lang::Tr, || screen.rows());
        let tr_map = row_map(&tr);
        assert_eq!(tr_map["Durum"], "Çalışıyor");
        assert_eq!(tr_map["Sürüm"], "v1.2.3 / çekirdek 1.2.1");
        assert_eq!(tr_map["Çalışma süresi"], "1 sa 1 dk");
        assert_eq!(tr_map["Yakalama arka ucu"], "hazır");
        assert_eq!(tr_map["Hizmetle iletişim"], "hizmete bağlı");
        assert_eq!(tr_map["Algılanan İSS etiketi"], "Example Telecom");
        assert_eq!(tr_map["Son profil kaydı"], "profile.json (12 sn önce)");
        assert_eq!(tr_map["Güncelleme"], "denetlenmedi");
        assert_eq!(
            tr_map["Hizmet günlüğü"],
            "bosphorus.log.2026-12-20 (2 satır)"
        );
        let tr_text = with_test_lang(Lang::Tr, || render_to_text(&screen, false));
        assert!(tr_text.contains("Hizmet durumu - v1.2.3"), "{tr_text}");
        assert!(tr_text.contains("ÇALIŞIYOR"), "{tr_text}");
        assert!(tr_text.contains("Hizmet günlüğü"), "{tr_text}");
        assert!(
            !tr_text.contains("Servis"),
            "mixed servis/hizmet wording: {tr_text}"
        );
        assert!(!tr_text.contains("yükselt"), "{tr_text}");
        assert!(!tr_text.contains("Get-WinEvent"), "{tr_text}");
    }

    #[test]
    fn permission_required_rows_show_administrator_permission_required() {
        let screen = permission_fixture();
        let en = with_test_lang(Lang::En, || screen.rows());
        let en_map = row_map(&en);
        for label in [
            "Version",
            "Uptime",
            "Capture backend",
            "IPC status",
            "Detected ISP label",
            "Last learning write",
            "Service log",
        ] {
            assert_eq!(
                en_map[label], "administrator permission required",
                "row {label}"
            );
        }
        assert_eq!(en_map["Update"], "not checked");
        let en_text = with_test_lang(Lang::En, || render_to_text(&screen, true));
        assert!(
            en_text.contains("[WARN] Service logs: administrator permission required"),
            "{en_text}"
        );
        assert!(
            en_text.contains("readable only with Administrator permission"),
            "{en_text}"
        );
        assert!(!en_text.contains("Access is denied."), "{en_text}");
        let en_details = with_test_lang(Lang::En, || render_to_text_with_details(&screen, true));
        assert!(en_details.contains("Details"), "{en_details}");
        assert!(
            en_details.contains("Service log: Access is denied."),
            "{en_details}"
        );
        assert!(en_details.contains("d back"), "{en_details}");
        assert!(!en_text.contains("Get-WinEvent"), "{en_text}");

        let tr = with_test_lang(Lang::Tr, || screen.rows());
        let tr_map = row_map(&tr);
        for label in [
            "Sürüm",
            "Çalışma süresi",
            "Yakalama arka ucu",
            "Hizmetle iletişim",
            "Algılanan İSS etiketi",
            "Son profil kaydı",
            "Hizmet günlüğü",
        ] {
            assert_eq!(tr_map[label], "yönetici izni gerekli", "row {label}");
        }
        let tr_text = with_test_lang(Lang::Tr, || render_to_text(&screen, false));
        assert!(
            tr_text.contains("[WARN] Hizmet günlüğü: yönetici izni gerekli"),
            "{tr_text}"
        );
        assert!(
            tr_text.contains("Hizmet günlük dosyaları yalnızca yönetici izniyle okunabilir."),
            "{tr_text}"
        );
        assert!(!tr_text.contains("Access is denied."), "{tr_text}");
        let tr_details = with_test_lang(Lang::Tr, || render_to_text_with_details(&screen, false));
        assert!(tr_details.contains("Ayrıntılar"), "{tr_details}");
        assert!(
            tr_details.contains("Hizmet günlüğü: Access is denied."),
            "{tr_details}"
        );
        assert!(tr_details.contains("d geri"), "{tr_details}");
        assert!(!tr_text.contains("Get-WinEvent"), "{tr_text}");
        assert!(!tr_text.contains("Servis"), "{tr_text}");
        assert!(!tr_text.contains("yükselt"), "{tr_text}");
    }

    #[test]
    fn not_running_and_not_installed_rows_show_clear_reasons() {
        let stopped = not_running_fixture();
        let en = row_map(&with_test_lang(Lang::En, || stopped.rows()));
        assert_eq!(en["State"], "Stopped");
        assert_eq!(en["Version"], "service not running");
        assert_eq!(en["Uptime"], "service not running");
        assert_eq!(en["Capture backend"], "service not running");
        assert_eq!(en["IPC status"], "not reachable");
        assert_eq!(en["Detected ISP label"], "no profile metadata yet");
        assert_eq!(en["Last learning write"], "none yet");
        assert_eq!(en["Update"], "not checked");
        let en_text = with_test_lang(Lang::En, || render_to_text(&stopped, true));
        assert!(en_text.contains("STOPPED"), "{en_text}");
        assert!(en_text.contains("No service log files yet."), "{en_text}");

        let tr = row_map(&with_test_lang(Lang::Tr, || stopped.rows()));
        assert_eq!(tr["Durum"], "Durduruldu");
        assert_eq!(tr["Sürüm"], "hizmet çalışmıyor");
        assert_eq!(tr["Çalışma süresi"], "hizmet çalışmıyor");
        assert_eq!(tr["Yakalama arka ucu"], "hizmet çalışmıyor");
        assert_eq!(tr["Hizmetle iletişim"], "ulaşılamıyor");
        assert_eq!(tr["Algılanan İSS etiketi"], "henüz profil meta verisi yok");
        let tr_text = with_test_lang(Lang::Tr, || render_to_text(&stopped, true));
        assert!(tr_text.contains("DURDURULDU"), "{tr_text}");
        assert!(
            tr_text.contains("Henüz hizmet günlük dosyası yok."),
            "{tr_text}"
        );

        let missing = not_installed_fixture();
        let en = row_map(&with_test_lang(Lang::En, || missing.rows()));
        assert_eq!(en["State"], "Not installed");
        assert_eq!(en["Version"], "service not installed");
        assert_eq!(en["Uptime"], "service not installed");
        assert_eq!(en["Capture backend"], "service not installed");
        assert_eq!(en["IPC status"], "not reachable");
        let en_text = with_test_lang(Lang::En, || render_to_text(&missing, true));
        assert!(en_text.contains("NOT INSTALLED"), "{en_text}");
        let tr = row_map(&with_test_lang(Lang::Tr, || missing.rows()));
        assert_eq!(tr["Durum"], "Kurulu değil");
        assert_eq!(tr["Sürüm"], "hizmet kurulu değil");
        assert_eq!(tr["Hizmetle iletişim"], "ulaşılamıyor");
        let tr_text = with_test_lang(Lang::Tr, || render_to_text(&missing, true));
        assert!(tr_text.contains("KURULU DEĞİL"), "{tr_text}");
    }

    #[test]
    fn not_ready_capture_backend_is_reported() {
        let mut screen = reachable_fixture();
        screen.ipc = IpcState::Connected {
            app_version: "1.2.3".into(),
            core_version: "1.2.1".into(),
            ready: false,
        };
        let en = row_map(&with_test_lang(Lang::En, || screen.rows()));
        assert_eq!(en["Capture backend"], "not ready");
        let tr = row_map(&with_test_lang(Lang::Tr, || screen.rows()));
        assert_eq!(tr["Yakalama arka ucu"], "hazır değil");
    }

    #[test]
    fn unavailable_log_panel_uses_error_style() {
        let screen = ServiceStatusScreen {
            service: ServiceState::Other("UnknownState".into()),
            ipc: IpcState::NotReachable,
            uptime: UptimeState::Unavailable {
                detail: "process open failed".into(),
            },
            isp_label: IspLabelState::Unavailable {
                detail: "scan failed".into(),
            },
            update: UpdateStatus::NotChecked,
            last_write: LastWriteState::Unavailable {
                detail: "profile read failed".into(),
            },
            logs: ServiceLogPanel::Unavailable {
                detail: "disk error".into(),
            },
        };
        let rows = row_map(&with_test_lang(Lang::En, || screen.rows()));
        assert_eq!(rows["Uptime"], "unavailable");
        assert_eq!(rows["Detected ISP label"], "unavailable");
        assert_eq!(rows["Last learning write"], "unavailable");
        let en = with_test_lang(Lang::En, || render_to_text(&screen, true));
        assert!(en.contains("[ERROR] Service log unavailable"), "{en}");
        assert!(en.contains("could not be read"), "{en}");
        assert!(!en.contains("disk error"), "{en}");
        let details = with_test_lang(Lang::En, || render_to_text_with_details(&screen, true));
        assert!(details.contains("Service log: disk error"), "{details}");
        assert!(details.contains("Uptime: process open failed"), "{details}");
        assert!(
            details.contains("Detected ISP label: scan failed"),
            "{details}"
        );
        assert!(
            details.contains("Last learning write: profile read failed"),
            "{details}"
        );
        assert!(details.contains("State: UnknownState"), "{details}");
        assert!(!en.contains("Get-WinEvent"), "{en}");
    }

    #[test]
    fn small_terminal_and_hostile_strings_are_handled() {
        let hostile = "\x1b[31mEVIL\x1b[0m\x1b]0;title\x07\u{202e}\r\nNEXT";
        let mut screen = reachable_fixture();
        screen.ipc = IpcState::Connected {
            app_version: hostile.into(),
            core_version: hostile.into(),
            ready: true,
        };
        screen.isp_label = IspLabelState::Label(format!("ISP {hostile}"));
        screen.last_write = LastWriteState::Recorded {
            name: format!("{hostile}.json"),
            secs: 1,
        };
        screen.logs = ServiceLogPanel::ElevationRequired {
            detail: format!("DETAIL-{hostile}"),
        };
        let rich = with_test_lang(Lang::En, || render_to_text(&screen, false));
        assert!(!rich.contains("DETAIL-EVIL"), "{rich}");
        assert!(!rich.contains('\x1b'));
        assert!(!rich.contains('\x07'));
        assert!(!rich.contains('\u{202e}'));
        let details = with_test_lang(Lang::En, || render_to_text_with_details(&screen, false));
        assert!(details.contains("DETAIL-EVIL"), "{details}");
        assert!(!details.contains('\x1b'));
        assert!(!details.contains('\x07'));
        assert!(!details.contains('\u{202e}'));

        let small = with_test_lang(Lang::Tr, || {
            let mut terminal = Terminal::new(TestBackend::new(40, 10)).unwrap();
            terminal
                .draw(|f| {
                    let area = f.area();
                    screen.render(f, area, true, "1.0");
                })
                .unwrap();
            let buf = terminal.backend().buffer();
            let mut out = String::new();
            for y in 0..buf.area.height {
                for x in 0..buf.area.width {
                    if let Some(cell) = buf.cell((x, y)) {
                        out.push_str(cell.symbol());
                    }
                }
                out.push('\n');
            }
            out
        });
        assert!(small.contains("Terminal çok küçük."), "{small}");
        assert!(small.contains("60x12"), "{small}");
    }

    #[test]
    fn degrades_gracefully_across_terminal_sizes() {
        let screen = reachable_fixture();
        let at = |w, h| with_test_lang(Lang::En, || render_to_text_at(&screen, false, w, h));

        let at_80x25 = at(80, 25);
        assert!(at_80x25.contains("line two"), "{at_80x25}");
        assert!(at_80x25.contains("Last learning write"), "{at_80x25}");
        assert!(at_80x25.contains("Update"), "{at_80x25}");
        assert!(!at_80x25.contains("Terminal too small."), "{at_80x25}");

        let at_80x24 = at(80, 24);
        assert!(at_80x24.contains("line two"), "{at_80x24}");
        assert!(at_80x24.contains("Last learning write"), "{at_80x24}");
        assert!(at_80x24.contains("Update"), "{at_80x24}");
        assert!(!at_80x24.contains("Terminal too small."), "{at_80x24}");

        let tr_80x24 = with_test_lang(Lang::Tr, || render_to_text_at(&screen, false, 80, 24));
        assert!(tr_80x24.contains("Hizmet günlüğü"), "{tr_80x24}");
        assert!(tr_80x24.contains("line two"), "{tr_80x24}");
        assert!(tr_80x24.contains("Çalışıyor"), "{tr_80x24}");
        assert!(tr_80x24.contains("Son profil kaydı"), "{tr_80x24}");
        assert!(!tr_80x24.contains("Servis"), "{tr_80x24}");

        let at_80x19 = at(80, 19);
        assert!(!at_80x19.contains("line two"), "{at_80x19}");
        assert!(!at_80x19.contains("Service logs -"), "{at_80x19}");
        assert!(at_80x19.contains("Last learning write"), "{at_80x19}");
        assert!(at_80x19.contains("Update"), "{at_80x19}");
        assert!(!at_80x19.contains("Terminal too small."), "{at_80x19}");

        let at_80x14 = at(80, 14);
        assert!(at_80x14.contains("Last learning write"), "{at_80x14}");
        assert!(at_80x14.contains("Service log"), "{at_80x14}");
        assert!(!at_80x14.contains("line two"), "{at_80x14}");

        let at_80x13 = at(80, 13);
        assert!(at_80x13.contains("State"), "{at_80x13}");
        assert!(at_80x13.contains("Version"), "{at_80x13}");
        assert!(at_80x13.contains("Capture"), "{at_80x13}");
        assert!(at_80x13.contains("IPC"), "{at_80x13}");
        assert!(at_80x13.contains("v1.2.3/1.2.1"), "{at_80x13}");
        assert!(!at_80x13.contains("Capture backend"), "{at_80x13}");
        assert!(!at_80x13.contains("line two"), "{at_80x13}");

        let at_60x12 = at(60, 12);
        assert!(at_60x12.contains("State"), "{at_60x12}");
        assert!(at_60x12.contains("Version"), "{at_60x12}");
        assert!(at_60x12.contains("Capture"), "{at_60x12}");
        assert!(at_60x12.contains("IPC"), "{at_60x12}");
        assert!(at_60x12.contains("v1.2.3/1.2.1"), "{at_60x12}");
        assert!(at_60x12.contains("Last write"), "{at_60x12}");
        assert!(!at_60x12.contains("line two"), "{at_60x12}");
        assert!(!at_60x12.contains("Terminal too small."), "{at_60x12}");

        let permission = permission_fixture();
        let permission_60x12 =
            with_test_lang(Lang::En, || render_to_text_at(&permission, true, 60, 12));
        assert!(
            permission_60x12.contains("administrator permission required"),
            "{permission_60x12}"
        );
        assert!(
            !permission_60x12.contains("Terminal too small."),
            "{permission_60x12}"
        );
        let permission_80x24 =
            with_test_lang(Lang::En, || render_to_text_at(&permission, true, 80, 24));
        assert!(
            permission_80x24.contains("[WARN] Service logs: administrator permission required"),
            "{permission_80x24}"
        );

        let too_narrow = at(59, 12);
        assert!(too_narrow.contains("Terminal too small."), "{too_narrow}");
        assert!(too_narrow.contains("60x12"), "{too_narrow}");
        let too_short = at(60, 11);
        assert!(too_short.contains("Terminal too small."), "{too_short}");
        assert!(too_short.contains("60x12"), "{too_short}");
    }
}
