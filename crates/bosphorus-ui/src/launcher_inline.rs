//! Localized text for launcher inline action results.

use crate::i18n::{self, Msg};

pub fn data_folder_result_lines(dir: &str, opened: bool) -> Vec<String> {
    vec![
        i18n::launcher_data_folder_line(dir),
        i18n::t(if opened {
            Msg::LauncherExplorerOpened
        } else {
            Msg::LauncherExplorerFailed
        })
        .to_string(),
    ]
}

pub fn profile_viewer_failure_lines() -> Vec<String> {
    vec![i18n::t(Msg::LauncherProfileViewerFailed).to_string()]
}

pub fn service_status_failure_lines() -> Vec<String> {
    vec![i18n::t(Msg::LauncherServiceStatusFailed).to_string()]
}

#[cfg(test)]
mod tests;
