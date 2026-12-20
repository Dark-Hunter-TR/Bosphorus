//! Shared display layer for service action and updater reports.
//!
//! `ActionReport` is display-only: callers must verify the real system state
//! separately and must never use a report as proof that an action succeeded.
//! Rich and plain renderers sanitize every externally supplied string.

use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, Paragraph, Wrap};
use ratatui::Frame;
use serde::{Deserialize, Serialize};

use crate::components::{Badge, Footer, Header, MessageBox, MessageKind, Step, Tone};
use crate::i18n::{self, Msg};
use crate::theme::DARK;
use crate::util::sanitize_line;

const MIN_WIDTH: u16 = 60;
const MIN_HEIGHT: u16 = 12;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionOutcome {
    Success,
    Warning,
    Failed,
}

impl ActionOutcome {
    pub fn tone(self) -> Tone {
        match self {
            ActionOutcome::Success => Tone::Success,
            ActionOutcome::Warning => Tone::Warning,
            ActionOutcome::Failed => Tone::Error,
        }
    }

    pub fn message_kind(self) -> MessageKind {
        match self {
            ActionOutcome::Success => MessageKind::Success,
            ActionOutcome::Warning => MessageKind::Warning,
            ActionOutcome::Failed => MessageKind::Error,
        }
    }

    pub fn tag(self) -> &'static str {
        match self {
            ActionOutcome::Success => "OK",
            ActionOutcome::Warning => "WARN",
            ActionOutcome::Failed => "ERROR",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            ActionOutcome::Success => i18n::t(Msg::ActionOutcomeSuccess),
            ActionOutcome::Warning => i18n::t(Msg::ActionOutcomeWarning),
            ActionOutcome::Failed => i18n::t(Msg::ActionOutcomeFailed),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionReport {
    pub action: String,
    pub outcome: ActionOutcome,
    pub summary: String,
    pub steps: Vec<Step>,
    pub details: Vec<(String, String)>,
    pub notes: Vec<String>,
}

impl ActionReport {
    pub fn plain_lines(&self) -> Vec<String> {
        let mut lines = vec![format!(
            "[{}] {}",
            self.outcome.tag(),
            sanitize_line(&self.action)
        )];
        for line in self.summary.lines() {
            if !line.trim().is_empty() {
                lines.push(format!("  {}", sanitize_line(line)));
            }
        }
        for step in &self.steps {
            let mut line = format!("  {} {}", step.status.mark(), sanitize_line(&step.label));
            if let Some(detail) = &step.detail {
                line.push_str(" - ");
                line.push_str(&sanitize_line(detail));
            }
            lines.push(line);
        }
        if !self.details.is_empty() {
            lines.push(format!("{}:", i18n::t(Msg::ActionDetailsTitle)));
            for (label, value) in &self.details {
                lines.push(format!(
                    "  {}: {}",
                    sanitize_line(label),
                    sanitize_line(value)
                ));
            }
        }
        if !self.notes.is_empty() {
            lines.push(format!("{}:", i18n::t(Msg::ActionNotesTitle)));
            for note in &self.notes {
                for line in note.lines() {
                    lines.push(format!("  {}", sanitize_line(line)));
                }
            }
        }
        lines
    }

    fn body_text(&self) -> String {
        let mut lines: Vec<String> = Vec::new();
        for line in self.summary.lines() {
            lines.push(line.to_string());
        }
        if !self.steps.is_empty() {
            if !lines.is_empty() {
                lines.push(String::new());
            }
            for step in &self.steps {
                let mut line = format!("{} {}", step.status.mark(), step.label);
                if let Some(detail) = &step.detail {
                    line.push_str(" - ");
                    line.push_str(detail);
                }
                lines.push(line);
            }
        }
        if !self.details.is_empty() {
            if !lines.is_empty() {
                lines.push(String::new());
            }
            lines.push(format!("{}:", i18n::t(Msg::ActionDetailsTitle)));
            for (label, value) in &self.details {
                lines.push(format!("{label}: {value}"));
            }
        }
        if !self.notes.is_empty() {
            if !lines.is_empty() {
                lines.push(String::new());
            }
            lines.push(format!("{}:", i18n::t(Msg::ActionNotesTitle)));
            for note in &self.notes {
                for line in note.lines() {
                    lines.push(line.to_string());
                }
            }
        }
        lines.join("\n")
    }

    pub fn render(&self, frame: &mut Frame, area: Rect, ascii: bool) {
        if area.width == 0 || area.height == 0 {
            return;
        }
        frame.render_widget(Block::default().style(DARK.root_style()), area);
        if area.width < MIN_WIDTH || area.height < MIN_HEIGHT {
            let msg = Text::from(vec![
                Line::from(Span::styled(
                    "BOSPHORUS",
                    Style::default()
                        .fg(DARK.accent)
                        .add_modifier(Modifier::BOLD),
                )),
                Line::from(i18n::t(Msg::TerminalTooSmall)),
                Line::from(i18n::action_terminal_too_small_detail(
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

        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(2),
                Constraint::Min(0),
                Constraint::Length(1),
            ])
            .split(area);

        let badge = Badge::new(i18n::uppercase(self.outcome.label()), self.outcome.tone());
        let header = Header {
            title: "BOSPHORUS".to_string(),
            subtitle: i18n::t(Msg::ActionReportTitle).to_string(),
            badge: Some(badge),
        };
        header.render(frame, chunks[0], &DARK);

        let report = MessageBox {
            kind: self.outcome.message_kind(),
            title: self.action.clone(),
            body: self.body_text(),
        };
        report.render_modal(frame, chunks[1], &DARK, ascii);

        Footer::new([(i18n::t(Msg::KeyQEsc), i18n::t(Msg::ServiceFooterQuit))])
            .render(frame, chunks[2], &DARK);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::components::StepStatus;
    use crate::i18n::{with_test_lang, Lang};
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    fn sample_report() -> ActionReport {
        ActionReport {
            action: "Install service".into(),
            outcome: ActionOutcome::Success,
            summary: "Service installed and running.".into(),
            steps: vec![
                Step::new("Register service", StepStatus::Ok),
                Step::new("Start service", StepStatus::Ok).with_detail("running"),
            ],
            details: vec![("SCM state".into(), "Running".into())],
            notes: vec!["SCM state verified.".into()],
        }
    }

    fn render_to_text(report: &ActionReport, ascii: bool) -> String {
        let mut terminal = Terminal::new(TestBackend::new(90, 26)).unwrap();
        terminal
            .draw(|f| {
                let area = f.area();
                report.render(f, area, ascii);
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

    #[test]
    fn plain_and_rich_reports_render_in_both_languages() {
        let report = sample_report();
        let en_plain = with_test_lang(Lang::En, || report.plain_lines());
        assert_eq!(
            en_plain,
            vec![
                "[OK] Install service",
                "  Service installed and running.",
                "  [OK] Register service",
                "  [OK] Start service - running",
                "Details:",
                "  SCM state: Running",
                "Notes:",
                "  SCM state verified.",
            ]
        );
        let en_rich = with_test_lang(Lang::En, || render_to_text(&report, true));
        assert!(en_rich.contains("Action report"), "{en_rich}");
        assert!(en_rich.contains("SUCCESS"), "{en_rich}");
        assert!(en_rich.contains("[OK] Install service"), "{en_rich}");
        assert!(en_rich.contains("SCM state: Running"), "{en_rich}");
        assert!(en_rich.contains("q / Esc quit"), "{en_rich}");
        assert!(en_rich.contains('+'), "ASCII border expected: {en_rich}");

        let tr_plain = with_test_lang(Lang::Tr, || report.plain_lines());
        assert_eq!(tr_plain[0], "[OK] Install service");
        assert!(
            tr_plain.contains(&"Ayrıntılar:".to_string()),
            "{tr_plain:?}"
        );
        assert!(tr_plain.contains(&"Notlar:".to_string()), "{tr_plain:?}");
        let tr_rich = with_test_lang(Lang::Tr, || render_to_text(&report, false));
        assert!(tr_rich.contains("İşlem raporu"), "{tr_rich}");
        assert!(tr_rich.contains("BAŞARILI"), "{tr_rich}");
        assert!(tr_rich.contains("Ayrıntılar"), "{tr_rich}");
        assert!(tr_rich.contains("Notlar"), "{tr_rich}");
    }

    #[test]
    fn outcome_labels_and_wire_round_trip() {
        let report = sample_report();
        let json = serde_json::to_string(&report).unwrap();
        let back: ActionReport = serde_json::from_str(&json).unwrap();
        assert_eq!(back, report);
        assert_eq!(ActionOutcome::Success.tag(), "OK");
        assert_eq!(ActionOutcome::Warning.tag(), "WARN");
        assert_eq!(ActionOutcome::Failed.tag(), "ERROR");
        let bad = json.replace("\"action\"", "\"unknown\":1,\"action\"");
        assert!(serde_json::from_str::<ActionReport>(&bad).is_err());
    }

    #[test]
    fn hostile_strings_are_sanitized_in_plain_and_rich_renderers() {
        let hostile = "\x1b[31mEVIL\x1b[0m\x1b]0;title\x07\u{202e}\r\nNEXT";
        let report = ActionReport {
            action: format!("Action {hostile}"),
            outcome: ActionOutcome::Failed,
            summary: format!("summary {hostile}"),
            steps: vec![Step::new(format!("step {hostile}"), StepStatus::Failed)
                .with_detail(format!("detail {hostile}"))],
            details: vec![(format!("label {hostile}"), format!("value {hostile}"))],
            notes: vec![format!("note {hostile}")],
        };
        let plain = report.plain_lines().join("\n");
        assert!(plain.contains("EVIL"));
        assert!(!plain.contains('\x1b'));
        assert!(!plain.contains('\x07'));
        assert!(!plain.contains('\u{202e}'));
        let rich = render_to_text(&report, true);
        assert!(rich.contains("EVIL"), "{rich}");
        assert!(!rich.contains('\x1b'));
        assert!(!rich.contains('\x07'));
        assert!(!rich.contains('\u{202e}'));
    }

    #[test]
    fn small_terminal_fallback_is_localized() {
        let report = sample_report();
        let text = with_test_lang(Lang::Tr, || {
            let mut terminal = Terminal::new(TestBackend::new(40, 10)).unwrap();
            terminal
                .draw(|f| {
                    let area = f.area();
                    report.render(f, area, true);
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
        assert!(text.contains("Terminal çok küçük."), "{text}");
        assert!(text.contains("60x12"), "{text}");
    }
}
