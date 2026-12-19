//! Platform data roots, profile store locations and the user setting file.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoreKind {
    User,
    Service,
    Custom,
}

impl StoreKind {
    pub fn label(self) -> &'static str {
        crate::i18n::t(match self {
            StoreKind::User => crate::i18n::Msg::StoreUser,
            StoreKind::Service => crate::i18n::Msg::StoreService,
            StoreKind::Custom => crate::i18n::Msg::StoreCustom,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreSpec {
    pub kind: StoreKind,
    pub dir: PathBuf,
}

#[cfg(windows)]
pub fn user_data_dir() -> PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("Bosphorus")
}

#[cfg(windows)]
pub fn service_data_dir() -> PathBuf {
    std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
        .join("Bosphorus")
}

#[cfg(not(windows))]
pub fn user_data_dir() -> PathBuf {
    std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local").join("state")))
        .unwrap_or_else(std::env::temp_dir)
        .join("bosphorus")
}

#[cfg(not(windows))]
pub fn service_data_dir() -> PathBuf {
    PathBuf::from("/var/lib/bosphorus")
}

pub fn profiles_dir(root: &Path) -> PathBuf {
    root.join("profiles")
}

/// User and service stores scanned by the profile viewer. Both are always
/// listed; an inaccessible service store is reported as such by the scanner.
pub fn default_stores() -> Vec<StoreSpec> {
    vec![
        StoreSpec {
            kind: StoreKind::User,
            dir: profiles_dir(&user_data_dir()),
        },
        StoreSpec {
            kind: StoreKind::Service,
            dir: profiles_dir(&service_data_dir()),
        },
    ]
}

pub fn stores_with_override(override_dir: Option<&Path>) -> Vec<StoreSpec> {
    let mut stores = default_stores();
    if let Some(dir) = override_dir {
        let dir = dir.to_path_buf();
        if !stores.iter().any(|s| s.dir == dir) {
            stores.push(StoreSpec {
                kind: StoreKind::Custom,
                dir,
            });
        }
    }
    stores
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Settings {
    /// `None` = automatic (default enabled). `Some(false)` disables the
    /// external ISP display-label lookup.
    #[serde(default)]
    pub isp_lookup: Option<bool>,
    /// Mask the detected public IP in the TUI overview, logs panel and
    /// plain-text output.
    #[serde(default)]
    pub mask_public_ip: Option<bool>,
}

pub fn settings_path(data_root: &Path) -> PathBuf {
    data_root.join("settings.json")
}

pub fn load_settings(data_root: &Path) -> Settings {
    std::fs::read(settings_path(data_root))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

pub fn parse_isp_lookup_arg(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "auto" | "on" | "1" | "true" | "yes" | "enabled" => Some(true),
        "off" | "0" | "false" | "no" | "disabled" => Some(false),
        _ => None,
    }
}

/// Resolve the ISP lookup setting: CLI flag > `BOSPHORUS_ISP_LOOKUP` env >
/// `settings.json` > enabled (automatic).
pub fn resolve_isp_lookup(cli: Option<bool>, data_root: &Path) -> bool {
    if let Some(v) = cli {
        return v;
    }
    if let Some(v) = std::env::var("BOSPHORUS_ISP_LOOKUP")
        .ok()
        .as_deref()
        .and_then(parse_isp_lookup_arg)
    {
        return v;
    }
    load_settings(data_root).isp_lookup.unwrap_or(true)
}

/// Resolve public-IP masking: explicit CLI flag > `BOSPHORUS_MASK_PUBLIC_IP`
/// env > `settings.json` > off.
pub fn resolve_mask_public_ip(cli: Option<bool>, data_root: &Path) -> bool {
    if let Some(v) = cli {
        return v;
    }
    if let Some(v) = std::env::var("BOSPHORUS_MASK_PUBLIC_IP")
        .ok()
        .as_deref()
        .and_then(parse_isp_lookup_arg)
    {
        return v;
    }
    load_settings(data_root).mask_public_ip.unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_lookup_flag_values() {
        assert_eq!(parse_isp_lookup_arg("off"), Some(false));
        assert_eq!(parse_isp_lookup_arg("AUTO"), Some(true));
        assert_eq!(parse_isp_lookup_arg("maybe"), None);
    }

    #[test]
    fn settings_file_can_disable_lookup() {
        let dir = std::env::temp_dir().join(format!(
            "bosphorus-settings-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(settings_path(&dir), br#"{"isp_lookup": false}"#).unwrap();
        assert_eq!(load_settings(&dir).isp_lookup, Some(false));
        // Explicit CLI wins over the file.
        assert!(resolve_isp_lookup(Some(true), &dir));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
