//! Discovery profile scanning and per-network display metadata.
//!
//! Only `<net_key>.json` files that parse as the real [`ProfileFile`] schema
//! are profile records. `dns-sinkholes-*.json`, `isp-*.json` metadata and temp
//! files are deliberately excluded.

use std::path::{Path, PathBuf};

use bosphorus_core::profile::persist::{ProfileFile, PROFILE_VERSION};
use serde::{Deserialize, Serialize};

use crate::i18n;
use crate::paths::{StoreKind, StoreSpec};
use crate::util::now_unix;

pub const META_VERSION: u32 = 1;
pub const META_PREFIX: &str = "isp-";
pub const SINKHOLE_PREFIX: &str = "dns-sinkholes-";
const MAX_PROFILE_BYTES: u64 = 4 * 1024 * 1024;

fn sanitize(net_key: &str) -> String {
    net_key
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

pub fn meta_path(dir: &Path, net_key: &str) -> PathBuf {
    dir.join(format!("{META_PREFIX}{}.json", sanitize(net_key)))
}

/// Display-only metadata beside a network profile. Never read by discovery or
/// strategy selection.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetworkMeta {
    #[serde(default)]
    pub version: u32,
    #[serde(default)]
    pub net_key: String,
    /// Readable network fingerprint (gateway/adapter/DNS fields from netkey).
    #[serde(default)]
    pub network_human: String,
    /// `pending`, `ok`, `failed` or `disabled`.
    #[serde(default)]
    pub lookup: String,
    #[serde(default)]
    pub isp_name: Option<String>,
    #[serde(default)]
    pub asn: Option<String>,
    #[serde(default)]
    pub public_ip: Option<String>,
    #[serde(default)]
    pub lookup_error: Option<String>,
    #[serde(default)]
    pub detected_at_unix: u64,
    /// Where the label came from, e.g. `doh-txt` or `disabled`.
    #[serde(default)]
    pub source: String,
}

impl NetworkMeta {
    pub fn new(net_key: &str, network_human: &str) -> Self {
        Self {
            version: META_VERSION,
            net_key: net_key.to_owned(),
            network_human: network_human.to_owned(),
            lookup: "pending".to_string(),
            source: "runtime".to_string(),
            ..Default::default()
        }
    }
}

pub fn load_meta(dir: &Path, net_key: &str) -> Option<NetworkMeta> {
    let bytes = std::fs::read(meta_path(dir, net_key)).ok()?;
    let meta: NetworkMeta = serde_json::from_slice(&bytes).ok()?;
    (meta.version == META_VERSION && !meta.net_key.is_empty()).then_some(meta)
}

pub fn save_meta(dir: &Path, meta: &NetworkMeta) -> std::io::Result<()> {
    if meta.net_key.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "empty net_key",
        ));
    }
    std::fs::create_dir_all(dir)?;
    let path = meta_path(dir, &meta.net_key);
    let tmp = path.with_extension(format!("json.{}.tmp", std::process::id()));
    let json = serde_json::to_vec_pretty(meta).map_err(std::io::Error::other)?;
    std::fs::write(&tmp, json)?;
    if let Err(e) = std::fs::rename(&tmp, &path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

/// Insert or update the metadata record for `net_key`.
pub fn update_meta(
    dir: &Path,
    net_key: &str,
    update: impl FnOnce(&mut NetworkMeta),
) -> std::io::Result<NetworkMeta> {
    let mut meta = load_meta(dir, net_key).unwrap_or_else(|| NetworkMeta::new(net_key, ""));
    meta.version = META_VERSION;
    meta.net_key = net_key.to_owned();
    update(&mut meta);
    save_meta(dir, &meta)?;
    Ok(meta)
}

#[derive(Clone, Debug)]
pub struct StoreScan {
    pub spec: StoreSpec,
    pub dir_exists: bool,
    pub accessible: bool,
    pub error: Option<String>,
    pub records: Vec<ProfileRecord>,
    pub meta_only: Vec<NetworkMeta>,
}

#[derive(Clone, Debug)]
pub struct ProfileRecord {
    pub store: StoreKind,
    pub path: PathBuf,
    pub dir: PathBuf,
    pub modified_unix: u64,
    pub file: ProfileFile,
    pub meta: Option<NetworkMeta>,
}

/// Scan every configured store. Unreadable service stores are reported as an
/// error instead of being silently ignored.
pub fn scan_stores(stores: &[StoreSpec]) -> Vec<StoreScan> {
    stores.iter().map(scan_store).collect()
}

pub fn scan_store(spec: &StoreSpec) -> StoreScan {
    let mut scan = StoreScan {
        spec: spec.clone(),
        dir_exists: false,
        accessible: false,
        error: None,
        records: Vec::new(),
        meta_only: Vec::new(),
    };
    let entries = match std::fs::read_dir(&spec.dir) {
        Ok(e) => {
            scan.dir_exists = true;
            scan.accessible = true;
            e
        }
        Err(e) => {
            scan.dir_exists = e.kind() != std::io::ErrorKind::NotFound;
            if scan.dir_exists {
                scan.error = Some(e.to_string());
            }
            return scan;
        }
    };

    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Ok(ft) = entry.file_type() else { continue };
        if !ft.is_file() || !name.ends_with(".json") {
            continue;
        }
        if name.starts_with(SINKHOLE_PREFIX) || name.starts_with(META_PREFIX) {
            continue;
        }
        let Ok(meta) = entry.metadata() else { continue };
        if meta.len() > MAX_PROFILE_BYTES {
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        let Ok(mut file) = serde_json::from_slice::<ProfileFile>(&bytes) else {
            continue;
        };
        if file.version != PROFILE_VERSION || file.net_key.trim().is_empty() {
            continue;
        }
        if file.net_key.is_empty() {
            file.net_key = name.trim_end_matches(".json").to_string();
        }
        let modified_unix = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let meta = load_meta(&spec.dir, &file.net_key);
        scan.records.push(ProfileRecord {
            store: spec.kind,
            path: path.clone(),
            dir: spec.dir.clone(),
            modified_unix,
            file,
            meta,
        });
    }

    // Metadata records whose profile file is absent still identify a network
    // the engine ran on (useful as a clearly labelled fallback entry only when
    // there are no targets to show).
    if let Ok(entries) = std::fs::read_dir(&spec.dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !name.starts_with(META_PREFIX) || !name.ends_with(".json") {
                continue;
            }
            let Ok(bytes) = std::fs::read(&path) else {
                continue;
            };
            let Ok(meta) = serde_json::from_slice::<NetworkMeta>(&bytes) else {
                continue;
            };
            if meta.version != META_VERSION || meta.net_key.is_empty() {
                continue;
            }
            if !scan.records.iter().any(|r| r.file.net_key == meta.net_key) {
                scan.meta_only.push(meta);
            }
        }
    }
    scan.records.sort_by(|a, b| {
        b.modified_unix
            .cmp(&a.modified_unix)
            .then_with(|| a.file.net_key.cmp(&b.file.net_key))
    });
    scan
}

fn human_field<'a>(human: &'a str, key: &str) -> Option<&'a str> {
    human.split(';').find_map(|part| {
        let (k, v) = part.split_once('=')?;
        (k == key)
            .then_some(v)
            .filter(|v| !v.is_empty() && *v != "-")
    })
}

/// Friendly fallback label derived from the runtime network fingerprint. No
/// hardcoded provider names.
pub fn fallback_label(net_key: &str, human: &str) -> String {
    let name = human_field(human, "name");
    let iface = human_field(human, "if4")
        .or_else(|| human_field(human, "if6"))
        .or_else(|| human_field(human, "if"));
    let gateway = human_field(human, "gw4").or_else(|| human_field(human, "gw6"));
    match (name.or(iface), gateway) {
        (Some(iface), Some(gw)) => format!("{iface} ({gw})"),
        (Some(iface), None) => iface.to_string(),
        (None, Some(gw)) => i18n::display_label_network_at(gw),
        (None, None) => {
            let short: String = net_key.chars().take(8).collect();
            if short.is_empty() {
                i18n::display_label_unknown_network()
            } else {
                i18n::display_label_network_short(&short)
            }
        }
    }
}

/// What the TUI shows for an ISP entry: a detected name only when the lookup
/// succeeded; otherwise a network fingerprint fallback.
pub fn display_label(net_key: &str, meta: Option<&NetworkMeta>) -> (String, String, bool) {
    if let Some(meta) = meta {
        if meta.lookup == "ok" {
            if let Some(name) = meta
                .isp_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let source = if meta.source.is_empty() {
                    i18n::t(i18n::Msg::SourceEncryptedDns).to_string()
                } else {
                    meta.source.clone()
                };
                return (name.to_string(), source, true);
            }
        }
        let fallback = fallback_label(net_key, &meta.network_human);
        let source = match meta.lookup.as_str() {
            "disabled" => i18n::source_network_fallback_disabled(),
            "failed" => i18n::source_network_fallback_failed(),
            _ => i18n::source_network_fallback(),
        };
        return (fallback, source, false);
    }
    (
        fallback_label(net_key, ""),
        i18n::source_network_fallback_no_meta(),
        false,
    )
}

/// Normalized `(host, family)` from a persisted target key.
pub fn split_target_key(key: &str) -> (&str, &'static str) {
    match key.strip_suffix("|v6") {
        Some(host) => (host, "IPv6"),
        None => (key, "IPv4"),
    }
}

/// Find profile files across all scans matching a net key.
pub fn find_records<'a>(scans: &'a [StoreScan], net_key: &str) -> Vec<&'a ProfileRecord> {
    scans
        .iter()
        .flat_map(|s| s.records.iter())
        .filter(|r| r.file.net_key == net_key)
        .collect()
}

/// Quick freshness helper used by tests.
pub fn touch_meta_for_tests(dir: &Path, key: &str, lookup: &str, name: Option<&str>) {
    let _ = update_meta(dir, key, |m| {
        m.lookup = lookup.to_string();
        m.isp_name = name.map(str::to_owned);
        m.detected_at_unix = now_unix();
        m.source = "test".to_string();
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use bosphorus_core::profile::persist::ProfileFile;

    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "bosphorus-profiles-{tag}-{}-{}",
            std::process::id(),
            now_unix()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn scan_excludes_sinkholes_meta_and_temp_and_parses_real_schema() {
        let dir = scratch("scan");
        let file = ProfileFile::new(123, "abc123", vec![]);
        std::fs::write(dir.join("abc123.json"), serde_json::to_vec(&file).unwrap()).unwrap();
        std::fs::write(dir.join("dns-sinkholes-abc123.json"), b"[\"1.2.3.4\"]").unwrap();
        std::fs::write(
            dir.join("isp-abc123.json"),
            b"{\"version\":1,\"net_key\":\"abc123\"}",
        )
        .unwrap();
        std::fs::write(dir.join("abc123.json.123.tmp"), b"{}").unwrap();
        std::fs::write(dir.join("notes.json"), b"{\"hello\":1}").unwrap();

        let scan = scan_store(&StoreSpec {
            kind: StoreKind::User,
            dir: dir.clone(),
        });
        assert!(scan.accessible);
        assert_eq!(scan.records.len(), 1);
        assert_eq!(scan.records[0].file.net_key, "abc123");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fallback_label_uses_fingerprint_fields() {
        assert_eq!(
            fallback_label("abc", "v2;if=x;name=Wi-Fi;gw4=192.168.1.1"),
            "Wi-Fi (192.168.1.1)"
        );
        assert_eq!(
            fallback_label("abcdef123456", "linux-v2;if4=eth0;gw4=10.0.0.1"),
            "eth0 (10.0.0.1)"
        );
        assert_eq!(fallback_label("abcdef123456", ""), "Network abcdef12");
    }

    #[test]
    fn display_label_prefers_detected_name_only_on_success() {
        let meta = NetworkMeta {
            version: 1,
            net_key: "k".into(),
            network_human: "v2;name=Ethernet;gw4=10.0.0.1".into(),
            lookup: "ok".into(),
            isp_name: Some("Example Telecom".into()),
            source: "doh-txt".into(),
            ..Default::default()
        };
        assert_eq!(display_label("k", Some(&meta)).0, "Example Telecom");
        let mut disabled = meta.clone();
        disabled.lookup = "disabled".into();
        let (name, source, detected) = display_label("k", Some(&disabled));
        assert_eq!(name, "Ethernet (10.0.0.1)");
        assert!(source.contains("disabled"));
        assert!(!detected);
    }

    #[test]
    fn meta_round_trips_atomically() {
        let dir = scratch("meta");
        update_meta(&dir, "key1", |m| {
            m.network_human = "v2;name=Wi-Fi".into();
            m.lookup = "ok".into();
            m.isp_name = Some("Example".into());
        })
        .unwrap();
        let loaded = load_meta(&dir, "key1").unwrap();
        assert_eq!(loaded.isp_name.as_deref(), Some("Example"));
        assert!(meta_path(&dir, "key1").is_file());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
