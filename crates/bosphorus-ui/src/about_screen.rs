//! Shared rich terminal screen for the launcher's About view.
//!
//! Every user-visible string comes from the shared catalog. Dynamic values
//! (versions, paths) pass through the shared components, which sanitize them
//! before rendering.

use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, Paragraph, Wrap};
use ratatui::Frame;

use crate::components::{Footer, Header, KeyValuePanel, LogExcerpt};
use crate::i18n::{self, Msg};
use crate::theme::DARK;

const MIN_WIDTH: u16 = 64;
const MIN_HEIGHT: u16 = 18;
const DETAILS_KEY: &str = "d";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AboutLogs {
    Path(String),
    Console,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AboutInfo {
    pub app_version: String,
    pub core_version: String,
    pub windivert_version: String,
    pub service_name: String,
    pub data_dir: String,
    pub profiles_dir: String,
    pub logs: AboutLogs,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AboutScreen {
    pub info: AboutInfo,
}

impl AboutScreen {
    pub fn new(info: AboutInfo) -> Self {
        Self { info }
    }

    pub fn main_rows(&self) -> Vec<(String, String)> {
        let logs = match &self.info.logs {
            AboutLogs::Path(path) => path.clone(),
            AboutLogs::Console => i18n::t(Msg::AboutLogsConsole).to_string(),
        };
        vec![
            (
                i18n::t(Msg::AboutRowVersion).to_string(),
                i18n::service_version_value(&self.info.app_version, &self.info.core_version),
            ),
            (
                i18n::t(Msg::AboutRowWinDivert).to_string(),
                self.info.windivert_version.clone(),
            ),
            (
                i18n::t(Msg::AboutRowService).to_string(),
                self.info.service_name.clone(),
            ),
            (
                i18n::t(Msg::AboutRowDataFolder).to_string(),
                self.info.data_dir.clone(),
            ),
            (
                i18n::t(Msg::AboutRowProfiles).to_string(),
                self.info.profiles_dir.clone(),
            ),
            (i18n::t(Msg::AboutRowLogs).to_string(), logs),
        ]
    }

    pub fn default_behavior_rows(&self) -> Vec<(String, String)> {
        vec![
            (
                i18n::t(Msg::AboutRowTlsCapture).to_string(),
                i18n::t(Msg::AboutTlsDefault).to_string(),
            ),
            (
                i18n::t(Msg::AboutRowQuicPolicy).to_string(),
                i18n::t(Msg::AboutQuicDefault).to_string(),
            ),
            (
                i18n::t(Msg::AboutRowDnsProtection).to_string(),
                i18n::t(Msg::AboutDnsDefault).to_string(),
            ),
        ]
    }

    fn header(&self) -> Header {
        Header {
            title: i18n::t(Msg::BrandName).to_string(),
            subtitle: i18n::t(Msg::AboutTagline).to_string(),
            badge: None,
        }
    }

    fn main_panel(&self) -> KeyValuePanel {
        KeyValuePanel {
            title: i18n::t(Msg::AboutPanelTitle).to_string(),
            rows: self.main_rows(),
        }
    }

    fn defaults_panel(&self) -> KeyValuePanel {
        KeyValuePanel {
            title: i18n::t(Msg::AboutDefaultsTitle).to_string(),
            rows: self.default_behavior_rows(),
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
            (i18n::t(Msg::KeyQEsc), i18n::t(Msg::FooterClose)),
        ])
    }

    pub fn detail_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for (label, value) in self.main_rows() {
            lines.push(i18n::action_detail_line(&label, &value));
        }
        for (label, value) in self.default_behavior_rows() {
            lines.push(i18n::action_detail_line(&label, &value));
        }
        lines
    }

    pub fn render(&self, frame: &mut Frame, area: Rect, ascii: bool) {
        self.render_with_details(frame, area, ascii, false);
    }

    pub fn render_with_details(
        &self,
        frame: &mut Frame,
        area: Rect,
        ascii: bool,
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
            LogExcerpt {
                title: i18n::t(Msg::ActionDetailsTitle).to_string(),
                lines: self.detail_lines(),
            }
            .render(frame, chunks[1], &DARK, ascii);
            self.footer(true).render(frame, chunks[2], &DARK);
            return;
        }

        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(2),
                Constraint::Length(8),
                Constraint::Length(5),
                Constraint::Min(0),
                Constraint::Length(1),
            ])
            .split(area);
        self.header().render(frame, chunks[0], &DARK);
        self.main_panel().render(frame, chunks[1], &DARK, ascii);
        self.defaults_panel().render(frame, chunks[2], &DARK, ascii);
        self.footer(false).render(frame, chunks[4], &DARK);
    }

    pub fn plain_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        lines.extend(self.header().plain_lines());
        lines.push(String::new());
        lines.extend(self.main_panel().plain_lines());
        lines.push(String::new());
        lines.extend(self.defaults_panel().plain_lines());
        lines.extend(self.footer(false).plain_lines());
        lines
    }
}

#[cfg(test)]
mod tests;
