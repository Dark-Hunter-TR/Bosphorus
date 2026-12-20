//! Launcher menu model and localized text.
//!
//! All user-facing menu title, role, item, hint, and footer text comes from
//! the shared catalog so the literal guard can scan this module.

use crate::i18n::{self, Msg};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MenuItem {
    RunOnce,
    SelfTest,
    InstallService,
    UninstallService,
    Quit,
    ShowStatus,
    CheckFilters,
    ProfileInfo,
    OpenDataFolder,
    About,
    ToggleLang,
}

impl MenuItem {
    pub fn is_inline(self) -> bool {
        matches!(
            self,
            MenuItem::ShowStatus
                | MenuItem::CheckFilters
                | MenuItem::ProfileInfo
                | MenuItem::OpenDataFolder
                | MenuItem::About
                | MenuItem::ToggleLang
        )
    }

    fn label_msg(self) -> Msg {
        match self {
            MenuItem::RunOnce => Msg::MenuRunOnce,
            MenuItem::SelfTest => Msg::MenuSelfTest,
            MenuItem::InstallService => Msg::MenuInstall,
            MenuItem::UninstallService => Msg::MenuUninstall,
            MenuItem::ShowStatus => Msg::MenuStatus,
            MenuItem::CheckFilters => Msg::MenuCheckFilters,
            MenuItem::ProfileInfo => Msg::MenuProfile,
            MenuItem::OpenDataFolder => Msg::MenuOpenFolder,
            MenuItem::About => Msg::MenuAbout,
            MenuItem::Quit => Msg::MenuQuit,
            MenuItem::ToggleLang => Msg::MenuLanguage,
        }
    }

    fn hint_msg(self) -> Msg {
        match self {
            MenuItem::RunOnce => Msg::MenuHintRunOnce,
            MenuItem::SelfTest => Msg::MenuHintSelfTest,
            MenuItem::InstallService => Msg::MenuHintInstallService,
            MenuItem::UninstallService => Msg::MenuHintUninstallService,
            MenuItem::ShowStatus => Msg::MenuHintShowStatus,
            MenuItem::CheckFilters => Msg::MenuHintCheckFilters,
            MenuItem::ProfileInfo => Msg::MenuHintProfileInfo,
            MenuItem::OpenDataFolder => Msg::MenuHintOpenDataFolder,
            MenuItem::About => Msg::MenuHintAbout,
            MenuItem::ToggleLang => Msg::MenuHintToggleLang,
            MenuItem::Quit => Msg::MenuHintQuit,
        }
    }
}

#[derive(Debug, Clone)]
pub struct MenuModel {
    pub items: Vec<MenuItem>,
    pub cursor: usize,
}

impl MenuModel {
    pub fn new(installed: bool) -> Self {
        Self {
            items: Self::items_for(installed),
            cursor: 0,
        }
    }

    pub fn items_for(installed: bool) -> Vec<MenuItem> {
        let mut items = vec![
            MenuItem::RunOnce,
            MenuItem::CheckFilters,
            MenuItem::SelfTest,
        ];
        if installed {
            items.push(MenuItem::ShowStatus);
            items.push(MenuItem::UninstallService);
        } else {
            items.push(MenuItem::InstallService);
        }
        items.push(MenuItem::ProfileInfo);
        items.push(MenuItem::OpenDataFolder);
        items.push(MenuItem::About);
        items.push(MenuItem::ToggleLang);
        items.push(MenuItem::Quit);
        items
    }

    pub fn up(&mut self) {
        let n = self.items.len();
        self.cursor = (self.cursor + n - 1) % n;
    }

    pub fn down(&mut self) {
        self.cursor = (self.cursor + 1) % self.items.len();
    }

    pub fn selected(&self) -> MenuItem {
        self.items[self.cursor]
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MenuRow {
    pub label: String,
    pub hint: String,
}

pub fn title(version: &str) -> String {
    i18n::launcher_title(version)
}

pub fn subtitle(installed: bool, elevated: bool) -> String {
    i18n::launcher_subtitle(installed, elevated)
}

pub fn footer() -> &'static str {
    i18n::t(Msg::MenuFooter)
}

pub fn item_label(item: MenuItem) -> String {
    match item {
        MenuItem::ToggleLang => i18n::launcher_language_label(i18n::get()),
        other => i18n::t(other.label_msg()).to_string(),
    }
}

pub fn item_hint(item: MenuItem) -> &'static str {
    i18n::t(item.hint_msg())
}

pub fn menu_rows(model: &MenuModel) -> Vec<MenuRow> {
    model
        .items
        .iter()
        .map(|item| MenuRow {
            label: item_label(*item),
            hint: item_hint(*item).to_string(),
        })
        .collect()
}

pub fn plain_lines(
    model: &MenuModel,
    installed: bool,
    elevated: bool,
    version: &str,
) -> Vec<String> {
    let mut lines = vec![
        String::new(),
        title(version),
        subtitle(installed, elevated),
        String::new(),
    ];
    for (index, item) in model.items.iter().enumerate() {
        lines.push(i18n::launcher_plain_row(index + 1, &item_label(*item)));
    }
    lines
}

pub fn plain_prompt() -> String {
    i18n::launcher_plain_prompt()
}

#[cfg(test)]
mod tests;
