//! Shared display layer for service action and updater reports.
//!
//! `ActionReport` is display-only: callers must verify the real system state
//! separately and must never use a report as proof that an action succeeded.
//! Rich and plain renderers sanitize every externally supplied string.
//! Details and notes are hidden by default and shown through the details key
//! or `--verbose`.

use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, Paragraph, Wrap};
use ratatui::Frame;
use serde::{Deserialize, Serialize};

use crate::components::{Badge, Footer, Header, LogExcerpt, MessageKind, Step, StepList, Tone};
use crate::i18n::{self, Msg};
use crate::theme::DARK;
use crate::util::sanitize_line;

const MIN_WIDTH: u16 = 60;
const MIN_HEIGHT: u16 = 12;
const DETAILS_KEY: &str = "d";
const PLAIN_DETAIL_WIDTH: u16 = 96;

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
    fn header(&self) -> Header {
        Header {
            title: i18n::t(Msg::BrandName).to_string(),
            subtitle: i18n::t(Msg::ActionReportTitle).to_string(),
            badge: Some(Badge::new(
                i18n::uppercase(self.outcome.label()),
                self.outcome.tone(),
            )),
        }
    }

    fn step_list(&self) -> StepList {
        StepList {
            title: self.action.clone(),
            steps: self.steps.clone(),
        }
    }

    fn footer(&self, show_details: bool) -> Footer {
        let details_label = if show_details {
            i18n::t(Msg::FooterBack)
        } else {
            i18n::t(Msg::FooterDetails)
        };
        Footer::new([
            (DETAILS_KEY, details_label),
            (i18n::t(Msg::KeyQEsc), i18n::t(Msg::ServiceFooterQuit)),
        ])
    }

    pub fn summary_text(&self) -> String {
        sanitize_line(&self.summary)
    }

    fn summary_style(&self) -> Style {
        Style::default()
            .fg(self.outcome.tone().color(&DARK))
            .add_modifier(Modifier::BOLD)
    }

    fn detail_wrap_width(terminal_width: u16) -> usize {
        let width = terminal_width.saturating_sub(2) as usize;
        if width < 16 {
            16
        } else {
            width
        }
    }

    pub fn detail_lines(&self, terminal_width: u16) -> Vec<String> {
        if self.details.is_empty() && self.notes.is_empty() {
            return vec![i18n::t(Msg::DetailsNone).to_string()];
        }
        let width = Self::detail_wrap_width(terminal_width);
        let mut lines = Vec::new();
        if !self.details.is_empty() {
            for (label, value) in &self.details {
                if value.contains('\n') {
                    lines.extend(wrap_text(label, width));
                    for value_line in value.lines() {
                        if value_line.trim().is_empty() {
                            lines.push(String::new());
                        } else {
                            let clean = sanitize_line(value_line);
                            lines.extend(wrap_text(&clean, width));
                        }
                    }
                } else {
                    lines.extend(wrap_text(&i18n::action_detail_line(label, value), width));
                }
            }
            if !self.notes.is_empty() {
                lines.push(String::new());
            }
        }
        if !self.notes.is_empty() {
            lines.push(i18n::t(Msg::ActionNotesTitle).to_string());
            for note in &self.notes {
                for line in note.lines() {
                    if line.trim().is_empty() {
                        lines.push(String::new());
                    } else {
                        lines.extend(wrap_text(line, width));
                    }
                }
            }
        }
        while lines.last().is_some_and(|line| line.is_empty()) {
            lines.pop();
        }
        lines
    }

    pub fn detail_visible_rows(terminal_height: u16) -> usize {
        terminal_height.saturating_sub(5).max(1) as usize
    }

    pub fn max_detail_scroll(&self, terminal_width: u16, terminal_height: u16) -> usize {
        let lines = self.detail_lines(terminal_width).len();
        let visible = Self::detail_visible_rows(terminal_height);
        lines.saturating_sub(visible)
    }

    fn render_small(frame: &mut Frame, area: Rect) {
        let msg = Text::from(vec![
            Line::from(Span::styled(
                i18n::t(Msg::BrandName),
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
    }

    pub fn render_with_details(
        &self,
        frame: &mut Frame,
        area: Rect,
        ascii: bool,
        show_details: bool,
        scroll: usize,
    ) {
        if area.width == 0 || area.height == 0 {
            return;
        }
        frame.render_widget(Block::default().style(DARK.root_style()), area);
        if area.width < MIN_WIDTH || area.height < MIN_HEIGHT {
            Self::render_small(frame, area);
            return;
        }

        if show_details {
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Length(2),
                    Constraint::Min(0),
                    Constraint::Length(1),
                ])
                .split(area);
            self.header().render(frame, chunks[0], &DARK);
            let all_lines = self.detail_lines(area.width);
            let visible = Self::detail_visible_rows(area.height);
            let max_start = all_lines.len().saturating_sub(visible);
            let start = scroll.min(max_start);
            let shown: Vec<String> = all_lines.into_iter().skip(start).take(visible).collect();
            LogExcerpt {
                title: i18n::t(Msg::ActionDetailsTitle).to_string(),
                lines: shown,
            }
            .render(frame, chunks[1], &DARK, ascii);
            self.footer(true).render(frame, chunks[2], &DARK);
            return;
        }

        let steps = self.step_list();
        let panel_h = (steps.steps.len() as u16 + 2)
            .min(area.height.saturating_sub(4))
            .max(3);
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(2),
                Constraint::Length(panel_h),
                Constraint::Length(1),
                Constraint::Min(0),
                Constraint::Length(1),
            ])
            .split(area);
        self.header().render(frame, chunks[0], &DARK);
        steps.render(frame, chunks[1], &DARK, ascii);
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                self.summary_text(),
                self.summary_style(),
            ))),
            chunks[2],
        );
        self.footer(false).render(frame, chunks[4], &DARK);
    }

    pub fn render(&self, frame: &mut Frame, area: Rect, ascii: bool) {
        self.render_with_details(frame, area, ascii, false, 0);
    }

    pub fn plain_lines_with_details(&self, show_details: bool) -> Vec<String> {
        let mut lines = self.header().plain_lines();
        lines.push(String::new());
        lines.extend(self.step_list().plain_lines());
        lines.push(String::new());
        lines.push(self.summary_text());
        if show_details {
            let details = self.detail_lines(PLAIN_DETAIL_WIDTH);
            if !details.is_empty() {
                lines.push(String::new());
                lines.extend(
                    LogExcerpt {
                        title: i18n::t(Msg::ActionDetailsTitle).to_string(),
                        lines: details,
                    }
                    .plain_lines(),
                );
            }
        }
        lines
    }

    pub fn plain_lines(&self) -> Vec<String> {
        self.plain_lines_with_details(false)
    }
}

fn wrap_text(raw: &str, width: usize) -> Vec<String> {
    let clean = sanitize_line(raw);
    let width = width.max(1);
    let mut out = Vec::new();
    let mut current = String::new();
    let mut count = 0usize;
    for ch in clean.chars() {
        if count == width {
            out.push(std::mem::take(&mut current));
            count = 0;
        }
        current.push(ch);
        count += 1;
    }
    if !current.is_empty() || out.is_empty() {
        out.push(current);
    }
    out
}

#[cfg(test)]
mod tests;
