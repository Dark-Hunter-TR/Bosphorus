//! Rich terminal screen for `bosphorus service status`.
//!
//! The Windows CLI collects service and log state and passes a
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
pub enum ServiceLogPanel {
    Missing,
    ElevationRequired { detail: String },
    Lines { file: String, lines: Vec<String> },
    Unavailable { detail: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceStatusScreen {
    pub service: ServiceState,
    pub last_write: Option<(String, u64)>,
    pub logs: ServiceLogPanel,
}

impl ServiceStatusScreen {
    pub fn render(&self, frame: &mut Frame, area: Rect, ascii: bool, version: &str) {
        if area.width == 0 || area.height == 0 {
            return;
        }
        frame.render_widget(Block::default().style(DARK.root_style()), area);
        if area.width < 64 || area.height < 18 {
            let msg = Text::from(vec![
                Line::from(Span::styled(
                    "BOSPHORUS",
                    Style::default()
                        .fg(DARK.accent)
                        .add_modifier(Modifier::BOLD),
                )),
                Line::from(i18n::t(Msg::TerminalTooSmall)),
                Line::from(i18n::terminal_too_small_detail(area.width, area.height)),
            ]);
            frame.render_widget(
                Paragraph::new(msg)
                    .style(Style::default().fg(DARK.text).bg(DARK.bg))
                    .wrap(Wrap { trim: true }),
                area,
            );
            return;
        }

        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(2),
                Constraint::Length(5),
                Constraint::Min(5),
                Constraint::Length(1),
            ])
            .split(area);

        let state_label = self.service.label();
        let badge = Badge::new(i18n::uppercase(&state_label), self.service.tone());
        let header = Header {
            title: "BOSPHORUS".to_string(),
            subtitle: i18n::service_status_subtitle(version),
            badge: Some(badge),
        };
        header.render(frame, chunks[0], &DARK);

        let panel = KeyValuePanel {
            title: i18n::t(Msg::ServicePanelTitle).to_string(),
            rows: vec![
                (i18n::t(Msg::ServiceRowState).to_string(), state_label),
                (
                    i18n::t(Msg::ServiceRowLastWrite).to_string(),
                    self.last_write_text(),
                ),
                (i18n::t(Msg::ServiceRowLog).to_string(), self.log_summary()),
            ],
        };
        panel.render(frame, chunks[1], &DARK, ascii);

        self.render_logs(frame, chunks[2], ascii);

        Footer::new([
            ("q / Esc", i18n::t(Msg::ServiceFooterQuit)),
            ("r", i18n::t(Msg::ServiceFooterRefresh)),
        ])
        .render(frame, chunks[3], &DARK);
    }

    fn last_write_text(&self) -> String {
        match &self.last_write {
            Some((name, secs)) => i18n::service_last_write_value(name, *secs),
            None => i18n::t(Msg::ServiceLastWriteNone).to_string(),
        }
    }

    fn log_summary(&self) -> String {
        match &self.logs {
            ServiceLogPanel::Missing => i18n::t(Msg::ServiceLogMissing).to_string(),
            ServiceLogPanel::ElevationRequired { .. } => {
                i18n::t(Msg::ServiceLogNeedsAdmin).to_string()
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
            ServiceLogPanel::ElevationRequired { detail } => {
                let mut body = format!(
                    "{}\n{}\n{}",
                    i18n::t(Msg::ServiceLogElevationBody1),
                    i18n::t(Msg::ServiceLogElevationBody2),
                    i18n::t(Msg::ServiceLogEventLogHint),
                );
                if !detail.trim().is_empty() {
                    body.push('\n');
                    body.push_str(&i18n::service_log_detail(detail));
                }
                MessageBox {
                    kind: MessageKind::Warning,
                    title: i18n::t(Msg::ServiceLogElevationTitle).to_string(),
                    body,
                }
                .render_modal(frame, area, &DARK, ascii);
            }
            ServiceLogPanel::Unavailable { detail } => {
                let mut body = i18n::t(Msg::ServiceLogUnavailableBody).to_string();
                if !detail.trim().is_empty() {
                    body.push('\n');
                    body.push_str(&i18n::service_log_detail(detail));
                }
                body.push('\n');
                body.push_str(i18n::t(Msg::ServiceLogEventLogHint));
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::{with_test_lang, Lang};
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    fn render_to_text(screen: &ServiceStatusScreen, ascii: bool) -> String {
        let mut terminal = Terminal::new(TestBackend::new(100, 26)).unwrap();
        terminal
            .draw(|f| {
                let area = f.area();
                screen.render(f, area, ascii, "1.2.3");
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

    fn running_fixture() -> ServiceStatusScreen {
        ServiceStatusScreen {
            service: ServiceState::Running,
            last_write: Some(("profile.json".into(), 12)),
            logs: ServiceLogPanel::Lines {
                file: "bosphorus.log.2026-12-20".into(),
                lines: vec!["line one".into(), "line two".into()],
            },
        }
    }

    #[test]
    fn renders_running_stopped_and_not_installed_fixtures() {
        let running = running_fixture();
        let en = with_test_lang(Lang::En, || render_to_text(&running, true));
        assert!(en.contains("BOSPHORUS"), "{en}");
        assert!(en.contains("Service status - v1.2.3"), "{en}");
        assert!(en.contains("RUNNING"), "{en}");
        assert!(
            en.contains("Last learning write  profile.json (12s ago)"),
            "{en}"
        );
        assert!(en.contains("bosphorus.log.2026-12-20 (2 line(s))"), "{en}");
        assert!(en.contains("line two"), "{en}");
        assert!(en.contains("q / Esc quit"), "{en}");
        assert!(en.contains('+'), "ASCII border set expected: {en}");

        let tr = with_test_lang(Lang::Tr, || render_to_text(&running, false));
        assert!(tr.contains("Hizmet durumu - v1.2.3"), "{tr}");
        assert!(tr.contains("ÇALIŞIYOR"), "{tr}");
        assert!(tr.contains("Son öğrenme yazımı"), "{tr}");
        assert!(tr.contains("profile.json (12 sn önce)"), "{tr}");
        assert!(tr.contains("Servis günlüğü"), "{tr}");
        assert!(tr.contains("q / Esc çık"), "{tr}");
        assert!(
            !tr.contains("yükselt"),
            "elevation wording must not say yükselt: {tr}"
        );

        let stopped = ServiceStatusScreen {
            service: ServiceState::Stopped,
            last_write: None,
            logs: ServiceLogPanel::Missing,
        };
        let en = with_test_lang(Lang::En, || render_to_text(&stopped, true));
        assert!(en.contains("STOPPED"), "{en}");
        assert!(en.contains("Stopped"), "{en}");
        assert!(en.contains("none yet"), "{en}");
        assert!(en.contains("No service log files yet."), "{en}");
        let tr = with_test_lang(Lang::Tr, || render_to_text(&stopped, true));
        assert!(tr.contains("DURDURULDU"), "{tr}");
        assert!(tr.contains("henüz yok"), "{tr}");
        assert!(tr.contains("Henüz servis günlük dosyası yok."), "{tr}");

        let missing = ServiceStatusScreen {
            service: ServiceState::NotInstalled,
            last_write: None,
            logs: ServiceLogPanel::Missing,
        };
        let en = with_test_lang(Lang::En, || render_to_text(&missing, true));
        assert!(en.contains("NOT INSTALLED"), "{en}");
        assert!(en.contains("no log files yet"), "{en}");
        let tr = with_test_lang(Lang::Tr, || render_to_text(&missing, true));
        assert!(tr.contains("KURULU DEĞİL"), "{tr}");
        assert!(tr.contains("Kurulu değil"), "{tr}");
        assert!(tr.contains("henüz günlük dosyası yok"), "{tr}");
    }

    #[test]
    fn elevation_required_log_panel_is_explicit_in_both_languages() {
        let screen = ServiceStatusScreen {
            service: ServiceState::Running,
            last_write: None,
            logs: ServiceLogPanel::ElevationRequired {
                detail: "Access is denied. (os error 5)".into(),
            },
        };
        let en = with_test_lang(Lang::En, || render_to_text(&screen, true));
        assert!(
            en.contains("[WARN] Service logs: administrator permission required"),
            "{en}"
        );
        assert!(
            en.contains("readable only with Administrator permission"),
            "{en}"
        );
        assert!(en.contains("Get-WinEvent -ProviderName Bosphorus"), "{en}");
        assert!(en.contains("Detail: Access is denied."), "{en}");
        assert!(en.contains("administrator permission required"), "{en}");

        let tr = with_test_lang(Lang::Tr, || render_to_text(&screen, true));
        assert!(
            tr.contains("[WARN] Servis günlüğü: yönetici izni gerekli"),
            "{tr}"
        );
        assert!(tr.contains("yönetici izniyle okunabilir"), "{tr}");
        assert!(tr.contains("Olay Günlüğü: Get-WinEvent"), "{tr}");
        assert!(tr.contains("Ayrıntı: Access is denied."), "{tr}");
        assert!(!tr.contains("yükselt"), "{tr}");
    }

    #[test]
    fn unavailable_log_panel_uses_error_style() {
        let screen = ServiceStatusScreen {
            service: ServiceState::Other("UnknownState".into()),
            last_write: None,
            logs: ServiceLogPanel::Unavailable {
                detail: "disk error".into(),
            },
        };
        let en = with_test_lang(Lang::En, || render_to_text(&screen, true));
        assert!(en.contains("[ERROR] Service log unavailable"), "{en}");
        assert!(en.contains("could not be read"), "{en}");
        assert!(en.contains("Detail: disk error"), "{en}");
    }

    #[test]
    fn small_terminal_and_hostile_strings_are_handled() {
        let hostile = "\x1b[31mEVIL\x1b[0m\x1b]0;title\x07\u{202e}\r\nNEXT";
        let screen = ServiceStatusScreen {
            service: ServiceState::Running,
            last_write: Some((format!("{hostile}.json"), 1)),
            logs: ServiceLogPanel::ElevationRequired {
                detail: hostile.into(),
            },
        };
        let rich = with_test_lang(Lang::En, || render_to_text(&screen, false));
        assert!(rich.contains("EVIL"), "{rich}");
        assert!(!rich.contains('\x1b'));
        assert!(!rich.contains('\x07'));
        assert!(!rich.contains('\u{202e}'));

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
    }
}
