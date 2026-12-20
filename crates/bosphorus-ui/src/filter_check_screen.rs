//! Shared terminal screen for `--check-filters` and the launcher's filter
//! check. All wording comes from the shared catalog; raw filter strings and
//! raw compiler/config errors are only shown in the details view or plain
//! `--verbose` output.

use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, Paragraph, Wrap};
use ratatui::Frame;

use crate::components::{Footer, Header, LogExcerpt, Step, StepList, StepStatus, Tone};
use crate::i18n::{self, Msg};
use crate::theme::DARK;
use crate::util::sanitize_line;

const MIN_WIDTH: u16 = 64;
const MIN_HEIGHT: u16 = 18;
const DETAILS_KEY: &str = "d";
const PLAIN_DETAIL_WIDTH: u16 = 96;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FilterCheckCase {
    Default,
    DnsAuto,
    QuicOff,
    QuicAll,
    QuicDrop,
    InvalidDnsUpstream,
}

impl FilterCheckCase {
    pub fn label(self) -> &'static str {
        i18n::t(match self {
            FilterCheckCase::Default => Msg::FilterCheckDefault,
            FilterCheckCase::DnsAuto => Msg::FilterCheckDnsAuto,
            FilterCheckCase::QuicOff => Msg::FilterCheckQuicOff,
            FilterCheckCase::QuicAll => Msg::FilterCheckQuicAll,
            FilterCheckCase::QuicDrop => Msg::FilterCheckQuicDrop,
            FilterCheckCase::InvalidDnsUpstream => Msg::FilterCheckInvalidConfig,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilterCheckEntry {
    pub case: FilterCheckCase,
    pub passed: bool,
    pub raw_filter: Option<String>,
    pub raw_error: Option<String>,
}

impl FilterCheckEntry {
    pub fn passed(case: FilterCheckCase) -> Self {
        Self {
            case,
            passed: true,
            raw_filter: None,
            raw_error: None,
        }
    }

    pub fn failed(case: FilterCheckCase, raw_error: impl Into<String>) -> Self {
        Self {
            case,
            passed: false,
            raw_filter: None,
            raw_error: Some(raw_error.into()),
        }
    }

    pub fn with_raw_filter(mut self, raw_filter: impl Into<String>) -> Self {
        self.raw_filter = Some(raw_filter.into());
        self
    }

    pub fn with_raw_error(mut self, raw_error: impl Into<String>) -> Self {
        self.raw_error = Some(raw_error.into());
        self
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FilterCheckReport {
    pub entries: Vec<FilterCheckEntry>,
}

impl FilterCheckReport {
    pub fn all_passed(&self) -> bool {
        self.entries.iter().all(|entry| entry.passed)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilterCheckScreen {
    pub report: FilterCheckReport,
    pub show_details: bool,
    pub scroll: usize,
}

impl FilterCheckScreen {
    pub fn new(report: FilterCheckReport) -> Self {
        Self {
            report,
            show_details: false,
            scroll: 0,
        }
    }

    pub fn with_details(mut self, show_details: bool) -> Self {
        self.show_details = show_details;
        self
    }

    fn header(&self) -> Header {
        Header {
            title: i18n::t(Msg::BrandName).to_string(),
            subtitle: i18n::t(Msg::FilterCheckTitle).to_string(),
            badge: None,
        }
    }

    fn step_list(&self) -> StepList {
        let steps = self
            .report
            .entries
            .iter()
            .map(|entry| {
                let status = if entry.passed {
                    StepStatus::Ok
                } else {
                    StepStatus::Failed
                };
                let mut step = Step::new(entry.case.label(), status);
                if !entry.passed {
                    let detail = if entry.case == FilterCheckCase::InvalidDnsUpstream {
                        i18n::t(Msg::FilterCheckUnexpectedlyAccepted)
                    } else {
                        i18n::t(Msg::FilterCheckStepRejected)
                    };
                    step = step.with_detail(detail);
                }
                step
            })
            .collect();
        StepList {
            title: i18n::t(Msg::FilterCheckPanelTitle).to_string(),
            steps,
        }
    }

    pub fn summary_text(&self) -> String {
        let msg = if self.report.all_passed() {
            Msg::FilterCheckAllAccepted
        } else {
            Msg::FilterCheckSomeRejected
        };
        i18n::t(msg).to_string()
    }

    fn summary_tone(&self) -> Style {
        let tone = if self.report.all_passed() {
            Tone::Success
        } else {
            Tone::Error
        };
        Style::default()
            .fg(tone.color(&DARK))
            .add_modifier(Modifier::BOLD)
    }

    fn footer(&self) -> Footer {
        if self.show_details {
            Footer::new([
                (DETAILS_KEY, i18n::t(Msg::FooterBack)),
                (i18n::t(Msg::KeyQEsc), i18n::t(Msg::FooterClose)),
            ])
        } else {
            Footer::new([
                (DETAILS_KEY, i18n::t(Msg::FilterCheckFooterDetails)),
                (i18n::t(Msg::KeyQEsc), i18n::t(Msg::FooterClose)),
            ])
        }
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
        let width = Self::detail_wrap_width(terminal_width);
        let mut lines = Vec::new();
        for entry in &self.report.entries {
            if entry.raw_filter.is_none() && entry.raw_error.is_none() {
                continue;
            }
            lines.push(entry.case.label().to_string());
            if let Some(filter) = &entry.raw_filter {
                lines.extend(wrap_text(filter, width));
            }
            if let Some(error) = &entry.raw_error {
                lines.extend(wrap_text(error, width));
            }
            lines.push(String::new());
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
            Line::from(i18n::terminal_too_small_detail(area.width, area.height)),
        ]);
        frame.render_widget(
            Paragraph::new(msg)
                .style(Style::default().fg(DARK.text).bg(DARK.bg))
                .wrap(Wrap { trim: true }),
            area,
        );
    }

    pub fn render(&self, frame: &mut Frame, area: Rect, ascii: bool) {
        if area.width == 0 || area.height == 0 {
            return;
        }
        frame.render_widget(Block::default().style(DARK.root_style()), area);
        if area.width < MIN_WIDTH || area.height < MIN_HEIGHT {
            Self::render_small(frame, area);
            return;
        }

        if self.show_details {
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
            let start = self.scroll.min(max_start);
            let shown: Vec<String> = all_lines.into_iter().skip(start).take(visible).collect();
            LogExcerpt {
                title: i18n::t(Msg::ActionDetailsTitle).to_string(),
                lines: shown,
            }
            .render(frame, chunks[1], &DARK, ascii);
            self.footer().render(frame, chunks[2], &DARK);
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
                self.summary_tone(),
            ))),
            chunks[2],
        );
        self.footer().render(frame, chunks[4], &DARK);
    }

    pub fn plain_lines(&self, verbose: bool) -> Vec<String> {
        let mut lines = self.header().plain_lines();
        lines.push(String::new());
        lines.extend(self.step_list().plain_lines());
        lines.push(String::new());
        lines.push(self.summary_text());
        if verbose {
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
