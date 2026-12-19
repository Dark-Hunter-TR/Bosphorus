//! Serializable runtime snapshot model and the engine-backed provider served
//! over IPC.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bosphorus_core::config::QuicPolicy;
use bosphorus_core::{Engine, LearnedVia, NetPhase};
use serde::{Deserialize, Serialize};

use crate::event_ring::EventRing;
use crate::ipc::SnapshotProvider;
use crate::profiles::{load_meta, NetworkMeta};
use crate::util::{format_unix_utc, now_unix, redacted_host};

pub const PROTOCOL_VERSION: u32 = 1;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct HelloInfo {
    pub protocol: u32,
    pub app_version: String,
    pub core_version: String,
    pub platform: String,
    pub pid: u32,
    pub uptime_secs: u64,
    pub ready: bool,
    pub service_mode: bool,
    pub net_key: Option<String>,
    pub net_human: Option<String>,
    pub isp_lookup: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RuntimeStats {
    pub packets: u64,
    pub bytes: u64,
    pub dropped: u64,
    pub injected: u64,
    pub batches: u64,
    pub panics: u64,
    pub flows: usize,
    pub flow_cap: usize,
    pub dns_queries: u64,
    pub dns_detected: u64,
    pub dns_rewritten: u64,
    pub dns_lookups_failed: u64,
    pub sinkholes: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RuntimeConfig {
    pub forced: bool,
    pub capture_all_tls_ports: bool,
    pub quic: String,
    pub dns_enabled: bool,
    pub isp_lookup: bool,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            forced: false,
            capture_all_tls_ports: true,
            quic: "blocked".into(),
            dns_enabled: true,
            isp_lookup: true,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TargetSnapshot {
    pub key: String,
    pub host: String,
    pub family: String,
    pub phase: NetPhase,
    pub active_strategy: Option<String>,
    pub active_is_passthrough: bool,
    pub learned_via: Option<LearnedVia>,
    pub last_verified_unix: u64,
    pub last_failure_unix: u64,
    pub consecutive_failure: u8,
    pub probation: bool,
    pub trials: u32,
    pub successes: u32,
    pub tried: usize,
    pub total: usize,
    pub in_flight: usize,
    pub from_disk: bool,
    pub best: Option<(String, u32, u32)>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct LogLine {
    pub text: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RuntimeSnapshot {
    pub hello: HelloInfo,
    pub stats: RuntimeStats,
    pub config: RuntimeConfig,
    pub net_key: Option<String>,
    pub net_human: Option<String>,
    pub profile_path: Option<String>,
    pub profile_dir: Option<String>,
    pub meta: Option<NetworkMeta>,
    pub targets: Vec<TargetSnapshot>,
    pub generated_unix: u64,
}

pub struct RuntimeProvider {
    engine: Arc<Engine>,
    events: Arc<EventRing>,
    started: Instant,
    platform: &'static str,
    service_mode: bool,
    log_dir: Option<PathBuf>,
    app_version: String,
    isp_lookup: bool,
}

impl RuntimeProvider {
    pub fn new(
        engine: Arc<Engine>,
        events: Arc<EventRing>,
        app_version: impl Into<String>,
        platform: &'static str,
        service_mode: bool,
        log_dir: Option<PathBuf>,
        isp_lookup: bool,
    ) -> Self {
        Self {
            engine,
            events,
            started: Instant::now(),
            platform,
            service_mode,
            log_dir,
            app_version: app_version.into(),
            isp_lookup,
        }
    }

    fn current_profile_paths(&self) -> (Option<String>, Option<String>, Option<PathBuf>) {
        match self.engine.current_profile() {
            Some(p) => {
                let path = p.dir.join(format!("{}.json", p.net_key));
                (
                    Some(p.net_key),
                    Some(path.to_string_lossy().into_owned()),
                    Some(p.dir),
                )
            }
            None => (None, None, None),
        }
    }
}

impl SnapshotProvider for RuntimeProvider {
    fn hello(&self) -> HelloInfo {
        let profile = self.engine.current_profile();
        let net_key = profile.as_ref().map(|p| p.net_key.clone());
        let net_human = profile
            .as_ref()
            .and_then(|p| load_meta(&p.dir, &p.net_key))
            .map(|m| m.network_human)
            .filter(|s| !s.is_empty());
        HelloInfo {
            protocol: PROTOCOL_VERSION,
            app_version: self.app_version.clone(),
            core_version: bosphorus_core::VERSION.to_string(),
            platform: self.platform.to_string(),
            pid: std::process::id(),
            uptime_secs: self.started.elapsed().as_secs(),
            ready: true,
            service_mode: self.service_mode,
            net_key,
            net_human,
            isp_lookup: self.isp_lookup,
        }
    }

    fn snapshot(&self) -> RuntimeSnapshot {
        let stats = self.engine.live_stats();
        let (flows, flow_cap) = self.engine.flows().stats();
        let dns = self.engine.dns_stats();
        let cfg = self.engine.config();
        let hello = self.hello();
        let (net_key, profile_path, profile_dir) = self.current_profile_paths();
        let meta = match (&profile_dir, &net_key) {
            (Some(dir), Some(key)) => load_meta(dir, key),
            _ => None,
        };
        let net_human = meta
            .as_ref()
            .map(|m| m.network_human.clone())
            .filter(|s| !s.is_empty())
            .or_else(|| hello.net_human.clone());

        let targets = self
            .engine
            .discovery_summary()
            .into_iter()
            .map(|t| {
                let (host, family) = match t.key.strip_suffix("|v6") {
                    Some(h) => (h.to_string(), "IPv6".to_string()),
                    None => (t.key.clone(), "IPv4".to_string()),
                };
                TargetSnapshot {
                    key: t.key,
                    host,
                    family,
                    phase: t.phase,
                    active_strategy: t.active,
                    active_is_passthrough: t.active_is_passthrough,
                    learned_via: t.learned_via,
                    last_verified_unix: t.last_verified_unix,
                    last_failure_unix: t.last_failure_unix,
                    consecutive_failure: t.consecutive_failure,
                    probation: t.probation,
                    trials: t.trials,
                    successes: t.successes,
                    tried: t.tried,
                    total: t.total,
                    in_flight: t.in_flight,
                    from_disk: t.from_disk,
                    best: t.best,
                }
            })
            .collect();

        RuntimeSnapshot {
            hello,
            stats: RuntimeStats {
                packets: stats.packets,
                bytes: stats.bytes,
                dropped: stats.dropped,
                injected: stats.injected,
                batches: stats.batches,
                panics: stats.panics,
                flows,
                flow_cap,
                dns_queries: dns.queries,
                dns_detected: dns.detected,
                dns_rewritten: dns.rewritten,
                dns_lookups_failed: dns.lookups_failed,
                sinkholes: self.engine.learned_dns_sinkholes().len(),
            },
            config: RuntimeConfig {
                forced: !self.engine.is_discovery(),
                capture_all_tls_ports: cfg.capture_all_tls_ports,
                quic: match cfg.quic {
                    QuicPolicy::Off => "off",
                    QuicPolicy::Blocked => "blocked",
                    QuicPolicy::All => "all",
                }
                .to_string(),
                dns_enabled: matches!(cfg.dns, bosphorus_core::config::DnsPolicy::Auto),
                isp_lookup: self.isp_lookup,
            },
            net_key,
            net_human,
            profile_path,
            profile_dir: profile_dir.map(|d| d.to_string_lossy().into_owned()),
            meta,
            targets,
            generated_unix: now_unix(),
        }
    }

    fn logs(&self, site: Option<&str>, limit: usize) -> Vec<LogLine> {
        let limit = limit.clamp(1, 500);
        let mut lines: Vec<String> = self
            .events
            .query(site, limit)
            .into_iter()
            .map(|ev| {
                let site = ev
                    .site
                    .as_deref()
                    .map(|s| format!(" [{s}]"))
                    .unwrap_or_default();
                format!(
                    "[live] {} {:<5} [{}]{} {}",
                    format_unix_utc(ev.unix),
                    ev.level.to_ascii_uppercase(),
                    ev.category,
                    site,
                    ev.message
                )
            })
            .collect();

        if let Some(dir) = &self.log_dir {
            let remaining = limit.saturating_sub(lines.len());
            if remaining > 0 {
                let file_lines = tail_service_logs(dir, site, remaining);
                for line in file_lines {
                    lines.push(format!("[file] {line}"));
                }
            }
        }
        if lines.len() > limit {
            let skip = lines.len() - limit;
            lines.drain(..skip);
        }
        lines.into_iter().map(|text| LogLine { text }).collect()
    }
}

fn tail_service_logs(dir: &Path, site: Option<&str>, limit: usize) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files: Vec<(std::time::SystemTime, PathBuf)> = entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            if !name.starts_with("bosphorus.log") {
                return None;
            }
            let mtime = e.metadata().and_then(|m| m.modified()).ok()?;
            Some((mtime, e.path()))
        })
        .collect();
    files.sort_by_key(|a| a.0);
    let site_filter = site
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let redacted = site_filter.as_deref().map(redacted_host);
    let mut out: VecDeque<String> = VecDeque::new();

    for (_, path) in files.iter().rev().take(3) {
        let Ok(bytes) = std::fs::read(path) else {
            continue;
        };
        let start = bytes.len().saturating_sub(128 * 1024);
        let text = String::from_utf8_lossy(&bytes[start..]);
        let mut tail: Vec<String> = Vec::new();
        for line in text.lines() {
            let lower = line.to_ascii_lowercase();
            let keep = match (&site_filter, &redacted) {
                (None, _) => true,
                (Some(site), Some(hash)) => lower.contains(site) || lower.contains(hash),
                (Some(site), None) => lower.contains(site),
            };
            if keep && !line.trim().is_empty() {
                tail.push(line.to_string());
            }
        }
        for line in tail.into_iter().rev() {
            if out.len() >= limit {
                break;
            }
            out.push_front(line);
        }
        if out.len() >= limit {
            break;
        }
    }
    out.into_iter().collect()
}

/// Helper for the dashboard-style elapsed clock.
pub fn format_elapsed(d: Duration) -> String {
    let secs = d.as_secs();
    format!(
        "{:02}:{:02}:{:02}",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

pub fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else if bytes < 1024 * 1024 * 1024 {
        format!("{:.2} MB", bytes as f64 / (1024.0 * 1024.0))
    } else {
        format!("{:.2} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    }
}
