//! Shared dark-first theme and border sets for every console surface.

use ratatui::style::{Color, Style};
use ratatui::symbols::border as border_symbols;

#[derive(Clone, Copy, Debug)]
pub struct Theme {
    pub bg: Color,
    pub panel: Color,
    pub panel_alt: Color,
    pub border: Color,
    pub accent: Color,
    pub green: Color,
    pub amber: Color,
    pub red: Color,
    pub text: Color,
    pub muted: Color,
}

pub const DARK: Theme = Theme {
    bg: Color::Rgb(9, 12, 18),
    panel: Color::Rgb(17, 22, 32),
    panel_alt: Color::Rgb(24, 31, 45),
    border: Color::Rgb(51, 65, 85),
    accent: Color::Rgb(56, 189, 248),
    green: Color::Rgb(52, 211, 153),
    amber: Color::Rgb(251, 191, 36),
    red: Color::Rgb(248, 113, 113),
    text: Color::Rgb(226, 232, 240),
    muted: Color::Rgb(148, 163, 184),
};

impl Theme {
    pub fn border_set(self, ascii: bool) -> border_symbols::Set {
        if ascii {
            border_symbols::Set {
                top_left: "+",
                top_right: "+",
                bottom_left: "+",
                bottom_right: "+",
                vertical_left: "|",
                vertical_right: "|",
                horizontal_top: "-",
                horizontal_bottom: "-",
            }
        } else {
            border_symbols::ROUNDED
        }
    }

    pub fn root_style(self) -> Style {
        Style::default().bg(self.bg)
    }

    pub fn panel_style(self) -> Style {
        Style::default().bg(self.panel).fg(self.text)
    }
}
