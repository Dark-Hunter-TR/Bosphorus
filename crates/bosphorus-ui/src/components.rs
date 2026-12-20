//! Shared visual components used by every terminal screen.
//!
//! Each component has a ratatui renderer and a plain-text renderer so scripts
//! and interactive users see the same information and wording. All externally
//! sourced strings pass through [`sanitize_line`] before rendering.

use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Wrap};
use ratatui::Frame;
use serde::{Deserialize, Serialize};

use crate::theme::Theme;
use crate::util::sanitize_line;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tone {
    Neutral,
    Info,
    Success,
    Warning,
    Error,
}

impl Tone {
    pub fn color(self, theme: &Theme) -> ratatui::style::Color {
        match self {
            Tone::Neutral => theme.muted,
            Tone::Info => theme.accent,
            Tone::Success => theme.green,
            Tone::Warning => theme.amber,
            Tone::Error => theme.red,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Badge {
    pub label: String,
    pub tone: Tone,
}

impl Badge {
    pub fn new(label: impl Into<String>, tone: Tone) -> Self {
        Self {
            label: label.into(),
            tone,
        }
    }

    fn display_label(&self) -> String {
        sanitize_line(&self.label).trim().to_string()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub title: String,
    pub subtitle: String,
    pub badge: Option<Badge>,
}

impl Header {
    pub fn render(&self, frame: &mut Frame, area: Rect, theme: &Theme) {
        if area.height == 0 || area.width == 0 {
            return;
        }
        let first = Rect {
            x: area.x,
            y: area.y,
            width: area.width,
            height: 1,
        };
        let title = format!(" {} ", sanitize_line(&self.title));
        let mut spans = vec![Span::styled(
            title,
            Style::default()
                .fg(theme.bg)
                .bg(theme.accent)
                .add_modifier(Modifier::BOLD),
        )];
        if let Some(badge) = &self.badge {
            spans.push(Span::raw(" "));
            spans.push(Span::styled(
                format!(" {} ", badge.display_label()),
                Style::default()
                    .fg(theme.bg)
                    .bg(badge.tone.color(theme))
                    .add_modifier(Modifier::BOLD),
            ));
        }
        frame.render_widget(
            Paragraph::new(Line::from(spans)).style(theme.root_style()),
            first,
        );
        if area.height > 1 {
            let second = Rect {
                x: area.x,
                y: area.y + 1,
                width: area.width,
                height: 1,
            };
            frame.render_widget(
                Paragraph::new(Line::from(Span::styled(
                    format!(" {}", sanitize_line(&self.subtitle)),
                    Style::default().fg(theme.muted),
                )))
                .style(theme.root_style()),
                second,
            );
        }
    }

    pub fn plain_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        let mut first = sanitize_line(&self.title);
        if let Some(badge) = &self.badge {
            first.push_str(" [");
            first.push_str(&badge.display_label());
            first.push(']');
        }
        lines.push(first);
        let subtitle = sanitize_line(&self.subtitle);
        if !subtitle.is_empty() {
            lines.push(subtitle);
        }
        lines
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyValuePanel {
    pub title: String,
    pub rows: Vec<(String, String)>,
}

impl KeyValuePanel {
    pub fn render(&self, frame: &mut Frame, area: Rect, theme: &Theme, ascii: bool) {
        if area.width == 0 || area.height == 0 {
            return;
        }
        let block = Block::default()
            .borders(Borders::ALL)
            .border_set(theme.border_set(ascii))
            .border_style(Style::default().fg(theme.border))
            .style(theme.panel_style())
            .title(Span::styled(
                format!(" {} ", sanitize_line(&self.title)),
                Style::default().fg(theme.text).add_modifier(Modifier::BOLD),
            ));
        let inner = block.inner(area);
        frame.render_widget(block, area);
        let label_w = self
            .rows
            .iter()
            .map(|(label, _)| sanitize_line(label).chars().count())
            .max()
            .unwrap_or(0)
            .max(12)
            + 2;
        let lines: Vec<Line> = self
            .rows
            .iter()
            .map(|(label, value)| {
                let label = sanitize_line(label);
                let pad = label_w.saturating_sub(label.chars().count());
                Line::from(vec![
                    Span::styled(
                        format!("{label}{}", " ".repeat(pad)),
                        Style::default().fg(theme.muted),
                    ),
                    Span::styled(sanitize_line(value), Style::default().fg(theme.text)),
                ])
            })
            .collect();
        frame.render_widget(
            Paragraph::new(Text::from(lines))
                .style(theme.panel_style())
                .wrap(Wrap { trim: false }),
            inner,
        );
    }

    pub fn plain_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        let title = sanitize_line(&self.title);
        if !title.is_empty() {
            lines.push(title);
        }
        for (label, value) in &self.rows {
            lines.push(format!(
                "{}: {}",
                sanitize_line(label),
                sanitize_line(value)
            ));
        }
        lines
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepStatus {
    Pending,
    Running,
    Ok,
    Failed,
    Skipped,
}

impl StepStatus {
    pub fn mark(self) -> &'static str {
        match self {
            StepStatus::Pending => "[ ]",
            StepStatus::Running => "[..]",
            StepStatus::Ok => "[OK]",
            StepStatus::Failed => "[FAIL]",
            StepStatus::Skipped => "[SKIP]",
        }
    }

    pub fn tone(self) -> Tone {
        match self {
            StepStatus::Pending | StepStatus::Skipped => Tone::Neutral,
            StepStatus::Running => Tone::Info,
            StepStatus::Ok => Tone::Success,
            StepStatus::Failed => Tone::Error,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    pub label: String,
    pub status: StepStatus,
    pub detail: Option<String>,
}

impl Step {
    pub fn new(label: impl Into<String>, status: StepStatus) -> Self {
        Self {
            label: label.into(),
            status,
            detail: None,
        }
    }

    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StepList {
    pub title: String,
    pub steps: Vec<Step>,
}

impl StepList {
    pub fn render(&self, frame: &mut Frame, area: Rect, theme: &Theme, ascii: bool) {
        if area.width == 0 || area.height == 0 {
            return;
        }
        let block = Block::default()
            .borders(Borders::ALL)
            .border_set(theme.border_set(ascii))
            .border_style(Style::default().fg(theme.border))
            .style(theme.panel_style())
            .title(Span::styled(
                format!(" {} ", sanitize_line(&self.title)),
                Style::default().fg(theme.text).add_modifier(Modifier::BOLD),
            ));
        let inner = block.inner(area);
        frame.render_widget(block, area);
        let lines: Vec<Line> = self
            .steps
            .iter()
            .map(|step| {
                let mut spans = vec![
                    Span::styled(
                        format!("{} ", step.status.mark()),
                        Style::default()
                            .fg(step.status.tone().color(theme))
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(sanitize_line(&step.label), Style::default().fg(theme.text)),
                ];
                if let Some(detail) = &step.detail {
                    spans.push(Span::styled(
                        format!(" - {}", sanitize_line(detail)),
                        Style::default().fg(theme.muted),
                    ));
                }
                Line::from(spans)
            })
            .collect();
        frame.render_widget(
            Paragraph::new(Text::from(lines))
                .style(theme.panel_style())
                .wrap(Wrap { trim: false }),
            inner,
        );
    }

    pub fn plain_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        let title = sanitize_line(&self.title);
        if !title.is_empty() {
            lines.push(title);
        }
        for step in &self.steps {
            let mut line = format!("{} {}", step.status.mark(), sanitize_line(&step.label));
            if let Some(detail) = &step.detail {
                line.push_str(" - ");
                line.push_str(&sanitize_line(detail));
            }
            lines.push(line);
        }
        lines
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessageKind {
    Info,
    Success,
    Warning,
    Error,
}

impl MessageKind {
    pub fn tone(self) -> Tone {
        match self {
            MessageKind::Info => Tone::Info,
            MessageKind::Success => Tone::Success,
            MessageKind::Warning => Tone::Warning,
            MessageKind::Error => Tone::Error,
        }
    }

    pub fn tag(self) -> &'static str {
        match self {
            MessageKind::Info => "INFO",
            MessageKind::Success => "OK",
            MessageKind::Warning => "WARN",
            MessageKind::Error => "ERROR",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MessageBox {
    pub kind: MessageKind,
    pub title: String,
    pub body: String,
}

impl MessageBox {
    pub fn render_modal(&self, frame: &mut Frame, area: Rect, theme: &Theme, ascii: bool) {
        let body_lines: Vec<&str> = self.body.lines().collect();
        let width = area.width.min(78).max(area.width.min(30));
        let height = (body_lines.len() as u16 + 4)
            .min(area.height)
            .max(area.height.min(7));
        let popup = Rect {
            x: area.x + (area.width.saturating_sub(width)) / 2,
            y: area.y + (area.height.saturating_sub(height)) / 2,
            width,
            height,
        };
        frame.render_widget(Clear, popup);
        let block = Block::default()
            .borders(Borders::ALL)
            .border_set(theme.border_set(ascii))
            .border_style(Style::default().fg(self.kind.tone().color(theme)))
            .style(theme.panel_style())
            .title(Span::styled(
                format!(" [{}] {} ", self.kind.tag(), sanitize_line(&self.title)),
                Style::default()
                    .fg(self.kind.tone().color(theme))
                    .add_modifier(Modifier::BOLD),
            ));
        let inner = block.inner(popup);
        frame.render_widget(block, popup);
        let lines: Vec<Line> = self
            .body
            .lines()
            .map(|line| {
                Line::from(Span::styled(
                    sanitize_line(line),
                    Style::default().fg(theme.text),
                ))
            })
            .collect();
        frame.render_widget(
            Paragraph::new(Text::from(lines))
                .style(theme.panel_style())
                .wrap(Wrap { trim: false }),
            inner,
        );
    }

    pub fn plain_lines(&self) -> Vec<String> {
        let mut lines = vec![format!(
            "[{}] {}",
            self.kind.tag(),
            sanitize_line(&self.title)
        )];
        for line in self.body.lines() {
            lines.push(format!("  {}", sanitize_line(line)));
        }
        lines
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum HintPriority {
    /// Screen-specific hint; dropped first on narrow terminals.
    Optional,
    /// Back/quit hints; kept as long as possible on narrow terminals.
    Essential,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FooterHint {
    pub keys: Vec<String>,
    pub label: String,
    pub priority: HintPriority,
}

impl FooterHint {
    pub fn new(key: impl Into<String>, label: impl Into<String>) -> Self {
        Self {
            keys: vec![key.into()],
            label: label.into(),
            priority: HintPriority::Optional,
        }
    }

    pub fn with_priority(mut self, priority: HintPriority) -> Self {
        self.priority = priority;
        self
    }

    pub fn essential(self) -> Self {
        self.with_priority(HintPriority::Essential)
    }

    fn rendered_key(&self) -> String {
        self.keys.join(" / ")
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Footer {
    pub hints: Vec<FooterHint>,
}

impl Footer {
    pub fn new(hints: impl IntoIterator<Item = (impl Into<String>, impl Into<String>)>) -> Self {
        Self::from_hints(
            hints
                .into_iter()
                .map(|(k, v)| FooterHint::new(k.into(), v.into())),
        )
    }

    /// Build a footer with same-action keys merged (`q / Esc quit`) and
    /// screen-specific hints marked optional so narrow terminals drop them
    /// before back/quit hints.
    pub fn from_hints(hints: impl IntoIterator<Item = FooterHint>) -> Self {
        let mut merged: Vec<FooterHint> = Vec::new();
        for hint in hints {
            if hint.keys.is_empty() && hint.label.is_empty() {
                continue;
            }
            if let Some(existing) = merged.iter_mut().find(|h| h.label == hint.label) {
                existing.keys.extend(hint.keys);
                if hint.priority > existing.priority {
                    existing.priority = hint.priority;
                }
            } else {
                merged.push(hint);
            }
        }
        Self { hints: merged }
    }

    /// Fit the footer to `width` columns: same-action keys are already merged,
    /// optional screen-specific hints are dropped first, and essential
    /// back/quit hints are kept as long as possible before truncation.
    pub fn fitted_line(&self, width: u16) -> String {
        self.render_line(width)
    }

    fn render_line(&self, width: u16) -> String {
        let max = width as usize;
        let mut chosen = self.hints.clone();
        loop {
            let body = chosen
                .iter()
                .map(|hint| {
                    format!(
                        "{} {}",
                        sanitize_line(&hint.rendered_key()),
                        sanitize_line(&hint.label)
                    )
                })
                .collect::<Vec<_>>()
                .join("  ");
            let line = if body.is_empty() {
                String::new()
            } else {
                format!(" {body} ")
            };
            if line.chars().count() <= max {
                return line;
            }
            if let Some(index) = chosen
                .iter()
                .rposition(|hint| hint.priority == HintPriority::Optional)
            {
                chosen.remove(index);
                continue;
            }
            return truncate_chars(&line, max);
        }
    }

    pub fn render(&self, frame: &mut Frame, area: Rect, theme: &Theme) {
        if area.width == 0 || area.height == 0 {
            return;
        }
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                self.render_line(area.width),
                Style::default().fg(theme.muted).bg(theme.bg),
            ))),
            area,
        );
    }

    /// Key hints are intentionally omitted from plain/script output.
    pub fn plain_lines(&self) -> Vec<String> {
        Vec::new()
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogExcerpt {
    pub title: String,
    pub lines: Vec<String>,
}

impl LogExcerpt {
    pub fn render(&self, frame: &mut Frame, area: Rect, theme: &Theme, ascii: bool) {
        if area.width == 0 || area.height == 0 {
            return;
        }
        let block = Block::default()
            .borders(Borders::ALL)
            .border_set(theme.border_set(ascii))
            .border_style(Style::default().fg(theme.border))
            .style(theme.panel_style())
            .title(Span::styled(
                format!(" {} ", sanitize_line(&self.title)),
                Style::default().fg(theme.text).add_modifier(Modifier::BOLD),
            ));
        let inner = block.inner(area);
        frame.render_widget(block, area);
        let lines: Vec<Line> = self
            .lines
            .iter()
            .map(|line| {
                Line::from(Span::styled(
                    sanitize_line(line),
                    Style::default().fg(theme.text).bg(theme.panel),
                ))
            })
            .collect();
        frame.render_widget(
            Paragraph::new(Text::from(lines)).style(theme.panel_style()),
            inner,
        );
    }

    pub fn plain_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        let title = sanitize_line(&self.title);
        if !title.is_empty() {
            lines.push(title);
        }
        for line in &self.lines {
            lines.push(format!("  {}", sanitize_line(line)));
        }
        lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::DARK;
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    fn buffer_text(terminal: &Terminal<TestBackend>) -> String {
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
    fn header_and_panels_render_in_test_backend_and_plain() {
        let header = Header {
            title: "BOSPHORUS".into(),
            subtitle: "v1.0 core 1.0".into(),
            badge: Some(Badge::new("ONLINE", Tone::Success)),
        };
        let panel = KeyValuePanel {
            title: "Service".into(),
            rows: vec![("state".into(), "Running".into())],
        };
        let mut terminal = Terminal::new(TestBackend::new(60, 10)).unwrap();
        terminal
            .draw(|f| {
                header.render(f, Rect::new(0, 0, 60, 2), &DARK);
                panel.render(f, Rect::new(0, 2, 60, 5), &DARK, true);
            })
            .unwrap();
        let text = buffer_text(&terminal);
        assert!(text.contains("BOSPHORUS"));
        assert!(text.contains("ONLINE"));
        assert!(text.contains("state"));
        assert!(text.contains("Running"));
        assert!(text.contains('+'), "ASCII border set expected");
        assert!(header.plain_lines()[0].contains("[ONLINE]"));
        assert_eq!(panel.plain_lines()[1], "state: Running");
    }

    #[test]
    fn step_list_and_message_box_plain_snapshots() {
        let steps = StepList {
            title: "Install".into(),
            steps: vec![
                Step::new("validate", StepStatus::Ok),
                Step::new("copy files", StepStatus::Failed),
            ],
        };
        assert_eq!(
            steps.plain_lines(),
            vec!["Install", "[OK] validate", "[FAIL] copy files"]
        );
        let msg = MessageBox {
            kind: MessageKind::Error,
            title: "Install failed".into(),
            body: "driver rejected".into(),
        };
        assert_eq!(
            msg.plain_lines(),
            vec!["[ERROR] Install failed", "  driver rejected"]
        );
        let footer = Footer::new([("q", "quit"), ("r", "refresh")]);
        assert!(
            footer.plain_lines().is_empty(),
            "plain output omits key hints"
        );
    }

    #[test]
    fn hostile_strings_are_sanitized_in_rich_and_plain_renderers() {
        let hostile = "\x1b[31mred\x1b[0m\x1b]0;title\x07\r\nnext\u{202e}";
        let panel = KeyValuePanel {
            title: "svc".into(),
            rows: vec![(hostile.into(), hostile.into())],
        };
        for line in panel.plain_lines() {
            assert!(!line.contains('\x1b'), "plain leaked ESC: {line:?}");
            assert!(!line.contains('\x07'), "plain leaked BEL: {line:?}");
            assert!(!line.contains('\u{202e}'), "plain leaked bidi control");
        }
        let mut terminal = Terminal::new(TestBackend::new(70, 8)).unwrap();
        terminal
            .draw(|f| panel.render(f, Rect::new(0, 0, 70, 6), &DARK, true))
            .unwrap();
        let text = buffer_text(&terminal);
        assert!(text.contains("red"), "{text}");
        assert!(!text.contains('\x1b'));
        assert!(!text.contains('\x07'));
    }

    #[test]
    fn log_excerpt_plain_keeps_order_and_omits_escape_codes() {
        let log = LogExcerpt {
            title: "Recent logs".into(),
            lines: vec!["\x1b[32mok\x1b[0m".into(), "second".into()],
        };
        assert_eq!(log.plain_lines(), vec!["Recent logs", "  ok", "  second"]);
    }

    #[test]
    fn every_component_renders_in_test_backend() {
        let steps = StepList {
            title: "Steps".into(),
            steps: vec![Step::new("check", StepStatus::Running).with_detail("in progress")],
        };
        let msg = MessageBox {
            kind: MessageKind::Warning,
            title: "Notice".into(),
            body: "line one\nline two".into(),
        };
        let footer = Footer::new([("q", "quit")]);
        let log = LogExcerpt {
            title: "Logs".into(),
            lines: vec!["first".into()],
        };
        let mut terminal = Terminal::new(TestBackend::new(60, 18)).unwrap();
        terminal
            .draw(|f| {
                steps.render(f, Rect::new(0, 0, 30, 7), &DARK, false);
                log.render(f, Rect::new(30, 0, 30, 7), &DARK, false);
                footer.render(f, Rect::new(0, 7, 60, 1), &DARK);
                msg.render_modal(f, Rect::new(0, 8, 60, 10), &DARK, false);
            })
            .unwrap();
        let text = buffer_text(&terminal);
        assert!(text.contains("Steps"), "{text}");
        assert!(text.contains("[..]"), "{text}");
        assert!(text.contains("Logs"), "{text}");
        assert!(text.contains("q quit"), "{text}");
        assert!(text.contains("[WARN] Notice"), "{text}");
        assert!(text.contains("line two"), "{text}");
    }

    #[test]
    fn all_components_sanitize_hostile_text() {
        let hostile = "\x1b[31mEVIL\x1b[0m\x1b]0;title\x07\u{202e}\u{061c}\r\nNEXT";
        let header = Header {
            title: hostile.into(),
            subtitle: hostile.into(),
            badge: Some(Badge::new(hostile, Tone::Error)),
        };
        let panel = KeyValuePanel {
            title: hostile.into(),
            rows: vec![(hostile.into(), hostile.into())],
        };
        let steps = StepList {
            title: hostile.into(),
            steps: vec![Step::new(hostile, StepStatus::Failed).with_detail(hostile)],
        };
        let msg = MessageBox {
            kind: MessageKind::Error,
            title: hostile.into(),
            body: hostile.into(),
        };
        let footer = Footer::new([(hostile, hostile)]);
        let log = LogExcerpt {
            title: hostile.into(),
            lines: vec![hostile.into()],
        };
        let plain = [
            header.plain_lines(),
            panel.plain_lines(),
            steps.plain_lines(),
            msg.plain_lines(),
            footer.plain_lines(),
            log.plain_lines(),
        ]
        .concat()
        .join("\n");
        assert!(plain.contains("EVIL"));
        assert!(!plain.contains('\x1b'));
        assert!(!plain.contains('\x07'));
        assert!(!plain.contains('\u{202e}'));
        assert!(!plain.contains('\u{061c}'));

        let mut terminal = Terminal::new(TestBackend::new(90, 30)).unwrap();
        terminal
            .draw(|f| {
                header.render(f, Rect::new(0, 0, 90, 2), &DARK);
                panel.render(f, Rect::new(0, 2, 45, 6), &DARK, true);
                steps.render(f, Rect::new(45, 2, 45, 6), &DARK, true);
                log.render(f, Rect::new(0, 8, 45, 5), &DARK, true);
                footer.render(f, Rect::new(45, 8, 45, 1), &DARK);
                msg.render_modal(f, Rect::new(0, 13, 90, 12), &DARK, true);
            })
            .unwrap();
        let rich = buffer_text(&terminal);
        assert!(rich.contains("EVIL"), "{rich}");
        assert!(!rich.contains('\x1b'));
        assert!(!rich.contains('\x07'));
        assert!(!rich.contains('\u{202e}'));
        assert!(!rich.contains('\u{061c}'));
    }
}
