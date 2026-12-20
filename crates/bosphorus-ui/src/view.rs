//! Merge persisted profile files and a live IPC snapshot into the TUI view
//! model. No I/O happens here; the background worker supplies both inputs.

use std::collections::{BTreeMap, HashMap};

use bosphorus_core::{LearnedVia, NetPhase};

use crate::i18n::{self, Msg};
use crate::profiles::{
    display_label, fallback_label, split_target_key, NetworkMeta, ProfileRecord, StoreScan,
};
use crate::snapshot::{RuntimeSnapshot, TargetSnapshot};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LiveSource {
    Service,
    Engine,
}

impl LiveSource {
    pub fn label(self) -> &'static str {
        match self {
            LiveSource::Service => i18n::t(Msg::HeaderLiveService),
            LiveSource::Engine => i18n::t(Msg::HeaderLiveEngine),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConnectionState {
    Connecting,
    Live(LiveSource),
    ElevationNeeded(String),
    FilesOnly(String),
}

#[derive(Clone, Debug)]
pub struct ConnectionView {
    pub state: ConnectionState,
    pub service_installed: bool,
    pub elevated: bool,
    pub notice: Option<String>,
    /// Raw technical detail (kept out of default views; shown only in details).
    pub detail: Option<String>,
}

impl Default for ConnectionView {
    fn default() -> Self {
        Self {
            state: ConnectionState::Connecting,
            service_installed: false,
            elevated: false,
            notice: None,
            detail: None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct SiteView {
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
    pub live: bool,
}

impl SiteView {
    pub fn strategy_label(&self) -> String {
        match &self.active_strategy {
            Some(s) => s.clone(),
            None if self.active_is_passthrough => i18n::t(Msg::StrategyPassthrough).to_string(),
            None => "-".to_string(),
        }
    }

    pub fn learned_label(&self) -> String {
        match &self.learned_via {
            Some(v) => i18n::learned_via_label(v),
            None if self.active_is_passthrough => i18n::t(Msg::LearnedNotBlocked).to_string(),
            None => i18n::t(Msg::LearnedUnknown).to_string(),
        }
    }

    pub fn status_label(&self) -> String {
        let base = match self.phase {
            NetPhase::Probe => i18n::t(Msg::StatusProbing).to_string(),
            NetPhase::Discover => {
                if self.total > 0 {
                    i18n::status_discovering_progress(self.tried, self.total)
                } else {
                    i18n::t(Msg::StatusDiscovering).to_string()
                }
            }
            NetPhase::Active if self.active_is_passthrough => {
                i18n::t(Msg::StatusActivePassthrough).to_string()
            }
            NetPhase::Active => i18n::t(Msg::StatusActive).to_string(),
            NetPhase::Exhausted => i18n::t(Msg::StatusExhausted).to_string(),
        };
        let mut extras = Vec::new();
        if self.probation {
            extras.push(i18n::t(Msg::StatusProbation).to_string());
        }
        if self.consecutive_failure > 0 {
            extras.push(i18n::status_failure(self.consecutive_failure));
        }
        i18n::status_combine(&base, &extras)
    }

    pub fn verified_label(&self, now: u64) -> String {
        i18n::age_label(self.last_verified_unix, now)
    }

    pub fn is_attention(&self) -> bool {
        self.phase == NetPhase::Exhausted || self.probation || self.consecutive_failure > 0
    }

    fn from_snapshot(t: TargetSnapshot) -> Self {
        Self {
            key: t.key,
            host: t.host,
            family: t.family,
            phase: t.phase,
            active_strategy: t.active_strategy,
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
            live: true,
        }
    }
}

#[derive(Clone, Debug)]
pub struct NetworkView {
    pub net_key: String,
    pub display_name: String,
    pub network_human: String,
    pub meta: Option<NetworkMeta>,
    pub profile_paths: Vec<String>,
    pub stores: Vec<String>,
    pub modified_unix: u64,
    pub live: bool,
    pub sites: Vec<SiteView>,
}

#[derive(Clone, Debug)]
pub struct IspView {
    pub id: String,
    pub name: String,
    pub source: String,
    pub detected: bool,
    pub asn: Option<String>,
    pub public_ip: Option<String>,
    pub detected_at_unix: u64,
    pub networks: Vec<NetworkView>,
}

impl IspView {
    pub fn site_count(&self) -> usize {
        self.networks.iter().map(|n| n.sites.len()).sum()
    }

    pub fn active_count(&self) -> usize {
        self.networks
            .iter()
            .flat_map(|n| n.sites.iter())
            .filter(|s| s.phase == NetPhase::Active && !s.active_is_passthrough)
            .count()
    }

    pub fn profile_paths(&self) -> Vec<String> {
        let mut out = Vec::new();
        for n in &self.networks {
            for p in &n.profile_paths {
                if !out.contains(p) {
                    out.push(p.clone());
                }
            }
        }
        out
    }
}

#[derive(Clone, Debug, Default)]
pub struct ViewData {
    pub isps: Vec<IspView>,
    pub stores: Vec<StoreScan>,
    pub snapshot: Option<RuntimeSnapshot>,
    pub live_source: Option<LiveSource>,
    pub generated_unix: u64,
}

fn site_from_record(pt: &bosphorus_core::profile::persist::PersistedTarget) -> SiteView {
    let (host, family) = split_target_key(&pt.key);
    let active_score = pt
        .active
        .and_then(|id| pt.scores.iter().find(|s| s.strategy.id() == id));
    let best = if let Some(score) = active_score {
        Some((score.strategy.describe(), score.successes, score.trials))
    } else {
        pt.scores
            .iter()
            .filter(|s| s.successes > 0)
            .max_by_key(|s| (s.successes, std::cmp::Reverse(s.trials)))
            .map(|s| (s.strategy.describe(), s.successes, s.trials))
    };
    SiteView {
        key: pt.key.clone(),
        host: host.to_string(),
        family: family.to_string(),
        phase: pt.phase,
        active_strategy: active_score.map(|s| s.strategy.describe()),
        active_is_passthrough: pt.phase == NetPhase::Active && pt.active.is_none(),
        learned_via: pt.learned_via.clone(),
        last_verified_unix: pt.last_verified_unix,
        last_failure_unix: pt.last_failure_unix,
        consecutive_failure: pt.consecutive_failure,
        probation: false,
        trials: active_score.map(|s| s.trials).unwrap_or(0),
        successes: active_score.map(|s| s.successes).unwrap_or(0),
        tried: pt.tried.len(),
        total: 0,
        in_flight: 0,
        from_disk: true,
        best,
        live: false,
    }
}

fn network_from_record(record: &ProfileRecord) -> NetworkView {
    let (name, _, _) = display_label(&record.file.net_key, record.meta.as_ref());
    let mut sites: Vec<SiteView> = record.file.targets.iter().map(site_from_record).collect();
    sites.sort_by(|a, b| a.host.cmp(&b.host).then_with(|| a.family.cmp(&b.family)));
    NetworkView {
        net_key: record.file.net_key.clone(),
        display_name: name,
        network_human: record
            .meta
            .as_ref()
            .map(|m| m.network_human.clone())
            .unwrap_or_default(),
        meta: record.meta.clone(),
        profile_paths: vec![record.path.to_string_lossy().into_owned()],
        stores: vec![record.store.label().to_string()],
        modified_unix: record.modified_unix,
        live: false,
        sites,
    }
}

/// Build the grouped ISP list. `snapshot` is the live engine view when IPC is
/// connected; otherwise only accessible profile files are shown.
pub fn build_view(scans: &[StoreScan], snapshot: Option<&RuntimeSnapshot>) -> ViewData {
    let mut networks: Vec<NetworkView> = Vec::new();

    // One network per (net_key, store) record, then combine duplicate net_keys.
    let mut by_key: BTreeMap<String, NetworkView> = BTreeMap::new();
    for scan in scans {
        for record in &scan.records {
            let net_key = record.file.net_key.clone();
            let view = network_from_record(record);
            if let Some(existing) = by_key.get_mut(&net_key) {
                for path in view.profile_paths {
                    if !existing.profile_paths.contains(&path) {
                        existing.profile_paths.push(path);
                    }
                }
                for store in view.stores {
                    if !existing.stores.contains(&store) {
                        existing.stores.push(store);
                    }
                }
                existing.modified_unix = existing.modified_unix.max(view.modified_unix);
                if existing.meta.is_none() {
                    existing.meta = view.meta.clone();
                }
            } else {
                by_key.insert(net_key, view);
            }
        }
        // Metadata-only networks are omitted when the same key has a profile.
    }

    if let Some(snap) = snapshot {
        let key = snap.net_key.clone().unwrap_or_default();
        let meta = snap.meta.clone();
        let entry = if !key.is_empty() {
            by_key.get_mut(&key)
        } else {
            None
        };
        if let Some(net) = entry {
            net.live = true;
            net.sites = snap
                .targets
                .iter()
                .cloned()
                .map(SiteView::from_snapshot)
                .collect();
            net.sites
                .sort_by(|a, b| a.host.cmp(&b.host).then_with(|| a.family.cmp(&b.family)));
            if let Some(meta) = meta {
                let (name, _, _) = display_label(&key, Some(&meta));
                net.display_name = name;
                net.network_human = meta.network_human.clone();
                net.meta = Some(meta);
            }
            if let Some(path) = &snap.profile_path {
                if !net.profile_paths.contains(path) {
                    net.profile_paths.push(path.clone());
                }
            }
            if net.stores.is_empty() {
                net.stores.push(if snap.hello.service_mode {
                    i18n::service_store_live()
                } else {
                    i18n::user_store_live()
                });
            }
        } else if !key.is_empty() {
            let meta = snap.meta.clone();
            let (name, _, _) = display_label(&key, meta.as_ref());
            let mut sites: Vec<SiteView> = snap
                .targets
                .iter()
                .cloned()
                .map(SiteView::from_snapshot)
                .collect();
            sites.sort_by(|a, b| a.host.cmp(&b.host).then_with(|| a.family.cmp(&b.family)));
            let profile_path = snap
                .profile_path
                .clone()
                .unwrap_or_else(i18n::profile_path_not_written);
            let store = if snap.hello.service_mode {
                i18n::service_store_live()
            } else {
                i18n::user_store_live()
            };
            by_key.insert(
                key.clone(),
                NetworkView {
                    net_key: key,
                    display_name: name,
                    network_human: meta
                        .as_ref()
                        .map(|m| m.network_human.clone())
                        .or_else(|| snap.net_human.clone())
                        .unwrap_or_default(),
                    meta,
                    profile_paths: vec![profile_path],
                    stores: vec![store],
                    modified_unix: snap.generated_unix,
                    live: true,
                    sites,
                },
            );
        }
    }

    // Also surface meta-only networks (clearly marked, no profile file yet) so
    // an ISP detected before the first persist is not invisible.
    for scan in scans {
        for meta in &scan.meta_only {
            if by_key.contains_key(&meta.net_key) {
                continue;
            }
            let (name, _, _) = display_label(&meta.net_key, Some(meta));
            by_key.insert(
                meta.net_key.clone(),
                NetworkView {
                    net_key: meta.net_key.clone(),
                    display_name: name,
                    network_human: meta.network_human.clone(),
                    meta: Some(meta.clone()),
                    profile_paths: Vec::new(),
                    stores: vec![scan.spec.kind.label().to_string()],
                    modified_unix: meta.detected_at_unix,
                    live: false,
                    sites: Vec::new(),
                },
            );
        }
    }

    networks.extend(by_key.into_values());

    // Group by detected ISP name; fallback labels stay per-network.
    let mut groups: Vec<IspView> = Vec::new();
    for net in networks {
        let meta = net.meta.as_ref();
        let (label, source, detected) = display_label(&net.net_key, meta);
        let group_id = if detected {
            format!("isp:{}", label.to_ascii_lowercase())
        } else {
            format!("net:{}", net.net_key)
        };
        if let Some(group) = groups.iter_mut().find(|g| g.id == group_id) {
            // Keep the freshest metadata fields.
            if let Some(meta) = meta {
                if group.asn.is_none() {
                    group.asn = meta.asn.clone();
                }
                if group.public_ip.is_none() {
                    group.public_ip = meta.public_ip.clone();
                }
                if group.detected_at_unix == 0 {
                    group.detected_at_unix = meta.detected_at_unix;
                }
            }
            group.networks.push(net);
            continue;
        }
        groups.push(IspView {
            id: group_id,
            name: label,
            source,
            detected,
            asn: meta.and_then(|m| m.asn.clone()),
            public_ip: meta.and_then(|m| m.public_ip.clone()),
            detected_at_unix: meta.map(|m| m.detected_at_unix).unwrap_or(0),
            networks: vec![net],
        });
    }

    // Detected ISPs first, then most recently updated; stable by name.
    groups.sort_by(|a, b| {
        b.detected
            .cmp(&a.detected)
            .then_with(|| {
                let am = a
                    .networks
                    .iter()
                    .map(|n| n.modified_unix)
                    .max()
                    .unwrap_or(0);
                let bm = b
                    .networks
                    .iter()
                    .map(|n| n.modified_unix)
                    .max()
                    .unwrap_or(0);
                bm.cmp(&am)
            })
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });

    ViewData {
        isps: groups,
        stores: scans.to_vec(),
        snapshot: snapshot.cloned(),
        live_source: None,
        generated_unix: crate::util::now_unix(),
    }
}

/// Human-readable list of profile stores and why they could not be read.
/// Raw store-access errors for the viewer's details overlay only.
pub fn store_error_details(scans: &[StoreScan]) -> Vec<String> {
    scans
        .iter()
        .filter_map(|scan| {
            let error = scan.error.as_deref()?;
            Some(i18n::store_error_detail(
                scan.spec.kind.label(),
                &scan.spec.dir.display().to_string(),
                error,
            ))
        })
        .collect()
}

pub fn store_access_lines(scans: &[StoreScan]) -> Vec<String> {
    scans
        .iter()
        .map(|scan| match (&scan.error, scan.accessible) {
            (_, true) => i18n::store_access_line(
                scan.spec.kind.label(),
                &scan.spec.dir.display().to_string(),
                scan.records.len(),
            ),
            (Some(err), false) => i18n::store_unavailable_line(
                scan.spec.kind.label(),
                &scan.spec.dir.display().to_string(),
                err,
            ),
            (None, false) => i18n::store_not_created_line(
                scan.spec.kind.label(),
                &scan.spec.dir.display().to_string(),
            ),
        })
        .collect()
}

pub fn fallback_name_for_missing_meta(net_key: &str) -> String {
    fallback_label(net_key, "")
}

/// Site hosts matching a search needle (case-insensitive substring).
pub fn filter_sites(sites: &[SiteView], needle: &str) -> Vec<usize> {
    let needle = needle.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return (0..sites.len()).collect();
    }
    sites
        .iter()
        .enumerate()
        .filter(|(_, s)| s.host.to_ascii_lowercase().contains(&needle))
        .map(|(i, _)| i)
        .collect()
}

/// Grouping helper for tests and summaries.
pub fn active_strategy_counts(isps: &[IspView]) -> HashMap<String, usize> {
    let mut out = HashMap::new();
    for site in isps
        .iter()
        .flat_map(|i| i.networks.iter())
        .flat_map(|n| n.sites.iter())
    {
        if site.phase == NetPhase::Active {
            if let Some(strategy) = &site.active_strategy {
                *out.entry(strategy.clone()).or_insert(0) += 1;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::{StoreKind, StoreSpec};
    use bosphorus_core::profile::persist::{PersistedScore, PersistedTarget, ProfileFile};
    use bosphorus_core::strategy::Strategy;

    fn record(dir: &std::path::Path, key: &str, targets: Vec<PersistedTarget>) -> ProfileRecord {
        ProfileRecord {
            store: StoreKind::User,
            path: dir.join(format!("{key}.json")),
            dir: dir.to_path_buf(),
            modified_unix: 100,
            file: ProfileFile::new(1, key, targets),
            meta: None,
        }
    }

    #[test]
    fn persisted_targets_become_sites_with_provenance_and_status() {
        let dir = std::path::Path::new("/tmp/profiles");
        let strategy = Strategy::m4_fixed();
        let pt = PersistedTarget {
            key: "discord.com|v6".into(),
            phase: NetPhase::Active,
            tried: vec![strategy.id()],
            scores: vec![PersistedScore {
                strategy: strategy.clone(),
                trials: 5,
                successes: 4,
                quality: Default::default(),
            }],
            active: Some(strategy.id()),
            consecutive_failure: 1,
            server_initial_ttl: None,
            injector_hops: None,
            grid_size_at_exhaustion: None,
            ruled_out: vec![],
            exhausted_attempts: 0,
            learned_via: Some(LearnedVia::Seed {
                tier: "domain_sibling".into(),
            }),
            last_verified_unix: 90,
            last_failure_unix: 95,
        };
        let rec = record(dir, "key12345", vec![pt]);
        let scan = StoreScan {
            spec: StoreSpec {
                kind: StoreKind::User,
                dir: dir.to_path_buf(),
            },
            dir_exists: true,
            accessible: true,
            error: None,
            records: vec![rec],
            meta_only: vec![],
        };
        let view = build_view(&[scan], None);
        assert_eq!(view.isps.len(), 1);
        let site = &view.isps[0].networks[0].sites[0];
        assert_eq!(site.host, "discord.com");
        assert_eq!(site.family, "IPv6");
        assert_eq!(site.strategy_label(), strategy.describe());
        assert_eq!(site.learned_label(), "seed: sibling");
        assert!(site.status_label().contains("failure 1"));
        assert_eq!(site.trials, 5);
        assert_eq!(site.successes, 4);
    }

    #[test]
    fn store_access_error_is_hidden_until_details() {
        use crate::i18n::{with_test_lang, Lang};
        let raw = "Access is denied. (os error 5)";
        let scan = StoreScan {
            spec: StoreSpec {
                kind: StoreKind::Service,
                dir: std::path::PathBuf::from(r"C:\ProgramData\Bosphorus\profiles"),
            },
            dir_exists: true,
            accessible: false,
            error: Some(raw.into()),
            records: vec![],
            meta_only: vec![],
        };
        let (line, details) = with_test_lang(Lang::En, || {
            (
                store_access_lines(std::slice::from_ref(&scan))
                    .into_iter()
                    .next()
                    .unwrap(),
                store_error_details(std::slice::from_ref(&scan)),
            )
        });
        assert!(line.contains("unavailable"), "{line}");
        assert!(!line.contains(raw), "{line}");
        assert_eq!(details.len(), 1);
        assert!(details[0].contains(raw), "{details:?}");
    }

    #[test]
    fn empty_profiles_produce_no_isps() {
        let view = build_view(&[], None);
        assert!(view.isps.is_empty());
    }

    #[test]
    fn profile_search_filters_case_insensitively() {
        let sites = vec![
            SiteView {
                key: "discord.com".into(),
                host: "discord.com".into(),
                family: "IPv4".into(),
                phase: NetPhase::Active,
                active_strategy: Some("x".into()),
                active_is_passthrough: false,
                learned_via: None,
                last_verified_unix: 0,
                last_failure_unix: 0,
                consecutive_failure: 0,
                probation: false,
                trials: 0,
                successes: 0,
                tried: 0,
                total: 0,
                in_flight: 0,
                from_disk: true,
                best: None,
                live: false,
            },
            SiteView {
                host: "roblox.com".into(),
                key: "roblox.com".into(),
                ..SiteView {
                    key: String::new(),
                    host: String::new(),
                    family: String::new(),
                    phase: NetPhase::Probe,
                    active_strategy: None,
                    active_is_passthrough: false,
                    learned_via: None,
                    last_verified_unix: 0,
                    last_failure_unix: 0,
                    consecutive_failure: 0,
                    probation: false,
                    trials: 0,
                    successes: 0,
                    tried: 0,
                    total: 0,
                    in_flight: 0,
                    from_disk: true,
                    best: None,
                    live: false,
                }
            },
        ];
        assert_eq!(filter_sites(&sites, "DISC"), vec![0]);
        assert_eq!(filter_sites(&sites, ""), vec![0, 1]);
    }
}
