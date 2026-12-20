//! One shared key map for every interactive screen.
//!
//! Navigation and quit keys are resolved here instead of being matched again
//! in each screen module:
//! - Ctrl+C always quits immediately from any layer.
//! - q quits the current screen from any layer, and quits the program on the
//!   launcher main menu.
//! - Esc goes back one layer (text input, help/details overlay, detail view);
//!   at the top level it closes the screen and on the launcher main menu it
//!   quits the program.
//! - While text input is active, q is a normal character and Esc cancels the
//!   input without quitting.
//!
//! Footer hints live here too so every screen uses the same catalog wording,
//! merges keys that share an action, and keeps back/quit hints on narrow
//! terminals.

use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};

use crate::components::{Footer, FooterHint, HintPriority};
use crate::i18n::{self, Msg};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layer {
    LauncherMenu,
    Screen,
    Help,
    Details,
    TextInput,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Quit the current screen immediately (or the program from the launcher
    /// main menu), restoring the terminal before exiting the loop.
    Quit,
    /// Go back one layer: cancel text input, close help/details, or leave a
    /// detail view.
    Back,
    ToggleHelp,
    ToggleDetails,
    /// Key belongs to the active text input widget.
    Input,
    /// Non-navigation key left for the screen to handle.
    Pass,
}

/// Resolve a key press against the current layer stack (base layer first,
/// topmost/active layer last).
pub fn resolve(layers: &[Layer], key: &KeyEvent) -> Action {
    if key.kind == KeyEventKind::Release {
        return Action::Pass;
    }
    let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
    if ctrl && matches!(key.code, KeyCode::Char('c') | KeyCode::Char('C')) {
        return Action::Quit;
    }
    let Some(layer) = layers.last().copied() else {
        return Action::Pass;
    };
    match layer {
        Layer::TextInput => match key.code {
            KeyCode::Esc => Action::Back,
            _ => Action::Input,
        },
        Layer::Help => match key.code {
            KeyCode::Esc | KeyCode::Char('?') if !ctrl => Action::Back,
            KeyCode::Char('q') | KeyCode::Char('Q') if !ctrl => Action::Quit,
            KeyCode::Char('d') | KeyCode::Char('D') if !ctrl => Action::ToggleDetails,
            _ => Action::Pass,
        },
        Layer::Details => match key.code {
            KeyCode::Esc => Action::Back,
            KeyCode::Char('d') | KeyCode::Char('D') if !ctrl => Action::Back,
            KeyCode::Char('?') if !ctrl => Action::ToggleHelp,
            KeyCode::Char('q') | KeyCode::Char('Q') if !ctrl => Action::Quit,
            _ => Action::Pass,
        },
        Layer::Screen => match key.code {
            KeyCode::Esc => Action::Quit,
            KeyCode::Char('q') | KeyCode::Char('Q') if !ctrl => Action::Quit,
            KeyCode::Char('?') if !ctrl => Action::ToggleHelp,
            KeyCode::Char('d') | KeyCode::Char('D') if !ctrl => Action::ToggleDetails,
            _ => Action::Pass,
        },
        Layer::LauncherMenu => match key.code {
            KeyCode::Esc => Action::Quit,
            KeyCode::Char('q') | KeyCode::Char('Q') if !ctrl => Action::Quit,
            _ => Action::Pass,
        },
    }
}

/// Plain line menus use the same q/Q quit key as the interactive menu.
pub fn is_plain_quit(line: &str) -> bool {
    line.trim().eq_ignore_ascii_case("q")
}

fn hint(key: Msg, label: Msg, priority: HintPriority) -> FooterHint {
    FooterHint::new(i18n::t(key), i18n::t(label)).with_priority(priority)
}

fn optional(key: Msg, label: Msg) -> FooterHint {
    hint(key, label, HintPriority::Optional)
}

fn essential(key: Msg, label: Msg) -> FooterHint {
    hint(key, label, HintPriority::Essential)
}

pub fn details_hint() -> FooterHint {
    optional(Msg::KeyDetails, Msg::FooterDetails)
}

pub fn refresh_hint() -> FooterHint {
    optional(Msg::KeyRefresh, Msg::ServiceFooterRefresh)
}

fn quit_hints() -> Vec<FooterHint> {
    vec![
        essential(Msg::KeyQ, Msg::ServiceFooterQuit),
        essential(Msg::KeyEsc, Msg::ServiceFooterQuit),
    ]
}

/// Root screen footer: screen-specific hints first, then merged q / Esc quit.
pub fn root_footer(hints: impl IntoIterator<Item = FooterHint>) -> Footer {
    let mut all: Vec<FooterHint> = hints.into_iter().collect();
    all.extend(quit_hints());
    Footer::from_hints(all)
}

/// Detail view footer: Esc goes back while q still quits the screen.
pub fn detail_footer() -> Footer {
    Footer::from_hints([
        essential(Msg::KeyEsc, Msg::FooterBack),
        essential(Msg::KeyQ, Msg::ServiceFooterQuit),
    ])
}

/// Profile viewer footer with its navigation/action hints.
pub fn profile_viewer_footer() -> Footer {
    root_footer([
        optional(Msg::KeyMove, Msg::FooterMove),
        optional(Msg::KeyTab, Msg::FooterPane),
        optional(Msg::KeyEnter, Msg::FooterOpen),
        optional(Msg::KeyLogs, Msg::FooterLogs),
        optional(Msg::KeyElevate, Msg::FooterElevate),
        refresh_hint(),
        details_hint(),
        optional(Msg::KeyHelp, Msg::FooterHelp),
    ])
}

/// Launcher main-menu footer: navigation/select hints and merged quit keys.
pub fn launcher_menu_footer() -> Footer {
    root_footer([
        optional(Msg::KeyMove, Msg::FooterMove),
        optional(Msg::KeyEnter, Msg::FooterSelect),
    ])
}

#[cfg(test)]
mod tests;
