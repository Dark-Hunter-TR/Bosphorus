//! Minimal JSON persistence for discovery profiles (M8).
//!
//! One file per network fingerprint (`<dir>/<net_key>.json`). Holds the
//! per-target sweep state so multiple short sessions accumulate toward the full
//! grid instead of restarting from `Probe` every process launch.
//!
//! If the exact `<net_key>.json` is missing (NetKey drift), [`load`] adopts the
//! most recently modified other profile in `dir` and saves it under the new key
//! so learned state is not orphaned; corrupt/invalid files are never adopted.
//!
//! Compatibility: on load, every persisted `StrategyId` is checked against the
//! live grid. If they are all still present the target is fully restored (and
//! [`grid_size_at_exhaustion`](crate::profile::TargetState::grid_size_at_exhaustion)
//! lets an `Exhausted` target revive under a grown grid). If any id is gone
//! (the grid was renumbered), the per-strategy data is dropped and only the
//! learned server TTL is kept.

use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

static NEXT_TMP: AtomicU64 = AtomicU64::new(0);

use crate::profile::{NetPhase, StrategyQuality};
use crate::strategy::{Strategy, StrategyId};

/// On-disk format version. Bump on an incompatible schema change.
///
/// Still `1` after adding [`PersistedScore::quality`]: the new field is
/// `#[serde(default)]`, so a v1 file written before that change loads fine and
/// the quality counters simply start from zero. Also still `1` after dropping
/// `PersistedTarget::consecutive_success`: deserialization ignores unknown keys,
/// so an older file that still carries it loads without complaint (the value is
/// discarded — the success streak is now per-candidate and not persisted).
pub const PROFILE_VERSION: u32 = 1;

/// Sidecar metadata version (provenance + timestamps).
pub const PROVENANCE_VERSION: u32 = 1;

/// Cap JSON reads to avoid unbounded memory/CPU use on hostile or corrupted files (G21).
pub(crate) const MAX_PROFILE_JSON_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PersistedScore {
    pub strategy: Strategy,
    pub trials: u32,
    pub successes: u32,
    /// Latency / retransmit quality. Absent in profiles written before it
    /// existed — defaults to empty.
    #[serde(default)]
    pub quality: StrategyQuality,
}

/// A ruled-out candidate plus the wall-clock time it failed. Used to retry only
/// candidates whose negative evidence is old enough, instead of clearing the
/// whole sweep on every exhaustion cooldown.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PersistedRuleOut {
    pub id: StrategyId,
    /// Unix seconds. `0` means "unknown" and is treated as very old.
    #[serde(default)]
    pub failed_at_unix: u64,
}

/// How the active strategy for a target was first learned. Additive metadata
/// for the profile viewer; it never influences discovery decisions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LearnedVia {
    /// Found by walking the discovery grid in order.
    GridSweep,
    /// Offered out of grid order by a seed tier.
    Seed { tier: String },
    /// Inherited from a parent domain and verified on this host.
    Inherited { parent: String },
    /// Forced single-strategy run.
    Forced,
}

impl LearnedVia {
    pub fn describe(&self) -> String {
        match self {
            LearnedVia::GridSweep => "grid sweep".to_string(),
            LearnedVia::Seed { tier } => {
                let short = match tier.as_str() {
                    "parent_inherited" => "parent",
                    "domain_sibling" => "sibling",
                    "house_strategy" => "house",
                    "session_evidence" => "session",
                    "isp_pool" => "isp pool",
                    other => other,
                };
                format!("seed: {short}")
            }
            LearnedVia::Inherited { parent } => format!("inherited: {parent}"),
            LearnedVia::Forced => "forced".to_string(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PersistedTarget {
    pub key: String,
    pub phase: NetPhase,
    pub tried: Vec<StrategyId>,
    pub scores: Vec<PersistedScore>,
    pub active: Option<StrategyId>,
    pub consecutive_failure: u8,
    pub server_initial_ttl: Option<u8>,
    /// Absent in profiles written before this existed — defaults to `None`.
    #[serde(default)]
    pub injector_hops: Option<u8>,
    pub grid_size_at_exhaustion: Option<usize>,
    /// Per-candidate failure times for adaptive backoff. Absent in older files.
    #[serde(default)]
    pub ruled_out: Vec<PersistedRuleOut>,
    /// Completed exhaustion backoff rounds. Absent in older files.
    #[serde(default)]
    pub exhausted_attempts: u8,
    /// Provenance of the active strategy. Absent in older files.
    #[serde(default)]
    pub learned_via: Option<LearnedVia>,
    /// Unix seconds of the last observed success. `0` = not recorded.
    #[serde(default)]
    pub last_verified_unix: u64,
    /// Unix seconds of the last observed failure. `0` = not recorded.
    #[serde(default)]
    pub last_failure_unix: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProfileFile {
    pub version: u32,
    /// FNV-1a over every current grid `StrategyId` (informational — the actual
    /// keep/drop decision is a per-id subset check).
    pub grid_signature: u64,
    /// The NetKey this file is stored under (echoed for debugging).
    pub net_key: String,
    pub targets: Vec<PersistedTarget>,
}

impl ProfileFile {
    pub fn new(grid_signature: u64, net_key: &str, targets: Vec<PersistedTarget>) -> Self {
        Self {
            version: PROFILE_VERSION,
            grid_signature,
            net_key: net_key.to_owned(),
            targets,
        }
    }
}

/// One target's additive metadata. Also mirrored into a sidecar `.meta` file
/// (JSON text) so an older binary that rewrites the profile without knowing
/// these fields does not permanently lose them: the newer binary restores them
/// from the sidecar on the next load when the active strategy still matches.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PersistedProvenanceEntry {
    pub key: String,
    pub active: Option<StrategyId>,
    #[serde(default)]
    pub learned_via: Option<LearnedVia>,
    #[serde(default)]
    pub last_verified_unix: u64,
    #[serde(default)]
    pub last_failure_unix: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProvenanceFile {
    pub version: u32,
    pub net_key: String,
    pub entries: Vec<PersistedProvenanceEntry>,
}

impl ProvenanceFile {
    pub fn from_profile(net_key: &str, profile: &ProfileFile) -> Self {
        let entries = profile
            .targets
            .iter()
            .filter(|t| {
                t.learned_via.is_some() || t.last_verified_unix > 0 || t.last_failure_unix > 0
            })
            .map(|t| PersistedProvenanceEntry {
                key: t.key.clone(),
                active: t.active,
                learned_via: t.learned_via.clone(),
                last_verified_unix: t.last_verified_unix,
                last_failure_unix: t.last_failure_unix,
            })
            .collect();
        Self {
            version: PROVENANCE_VERSION,
            net_key: net_key.to_owned(),
            entries,
        }
    }
}

/// Sidecar path as a `.meta` file holding JSON, deliberately outside the
/// `*.json` set that older binaries scan for profile adoption.
pub fn provenance_path(dir: &Path, net_key: &str) -> PathBuf {
    dir.join(format!("provenance-{}.meta", sanitize(net_key)))
}

pub fn load_provenance(dir: &Path, net_key: &str) -> Option<ProvenanceFile> {
    let bytes = read_bounded(&provenance_path(dir, net_key), MAX_PROFILE_JSON_BYTES).ok()?;
    let file: ProvenanceFile = serde_json::from_slice(&bytes).ok()?;
    if file.version != PROVENANCE_VERSION {
        return None;
    }
    Some(file)
}

pub fn save_provenance(
    dir: &Path,
    net_key: &str,
    provenance: &ProvenanceFile,
) -> io::Result<usize> {
    let path = provenance_path(dir, net_key);
    if provenance.entries.is_empty() {
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        return Ok(0);
    }
    let json = serde_json::to_vec_pretty(provenance).map_err(io::Error::other)?;
    atomic_write(&path, &json)?;
    Ok(json.len())
}

pub(crate) fn sanitize(net_key: &str) -> String {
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

pub fn profile_path(dir: &Path, net_key: &str) -> PathBuf {
    dir.join(format!("{}.json", sanitize(net_key)))
}

/// Write `bytes` to `path` atomically: a per-attempt staging file
/// (`<path>.<pid>.<n>.tmp`) then a last-writer-wins rename. Concurrent writers in
/// the same process (e.g. tick vs shutdown persist) get distinct temps, so they
/// never clobber each other's staging write; the target is never left torn.
/// Shared by the discovery profile and the ISP seed pool.
pub(crate) fn atomic_write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let n = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
    atomic_write_with_tag(path, bytes, &format!("{}.{n}", std::process::id()))
}

fn atomic_write_with_tag(path: &Path, bytes: &[u8], tag: &str) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("json");
    let tmp = path.with_extension(format!("{ext}.{tag}.tmp"));
    std::fs::write(&tmp, bytes)?;
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp); // don't leak our staging file on a lost race
        return Err(e);
    }
    Ok(())
}

/// Read `<dir>/<net_key>.json`. If that file is missing, adopt the most
/// recently modified other profile in `dir` and persist it under `net_key` so a
/// drifting NetKey does not orphan learned state. `None` if unreadable/corrupt,
/// too large, or no adoptable profile exists.
pub fn load(dir: &Path, net_key: &str) -> Option<ProfileFile> {
    let path = profile_path(dir, net_key);
    match read_bounded(&path, MAX_PROFILE_JSON_BYTES) {
        Ok(bytes) => match serde_json::from_slice::<ProfileFile>(&bytes) {
            Ok(f) if f.version == PROFILE_VERSION => Some(f),
            _ => None,
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => adopt_latest(dir, net_key),
        Err(_) => None,
    }
}

/// Read only the exact `<dir>/<net_key>.json`, without NetKey-drift adoption.
/// Live rebinds use this: switching networks must never import another
/// network's learned targets into the new session.
pub fn load_exact(dir: &Path, net_key: &str) -> Option<ProfileFile> {
    let bytes = std::fs::read(profile_path(dir, net_key)).ok()?;
    match serde_json::from_slice::<ProfileFile>(&bytes) {
        Ok(f) if f.version == PROFILE_VERSION => Some(f),
        _ => None,
    }
}

fn adopt_latest(dir: &Path, net_key: &str) -> Option<ProfileFile> {
    let target = profile_path(dir, net_key);
    let mut best: Option<(std::time::SystemTime, PathBuf)> = None;
    let entries = std::fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path == target || path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Ok(ft) = entry.file_type() else { continue };
        if !ft.is_file() {
            continue;
        }
        let modified = entry
            .metadata()
            .and_then(|m| m.modified())
            .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
        if best.as_ref().is_none_or(|(t, _)| modified >= *t) {
            best = Some((modified, path));
        }
    }
    let (_, path) = best?;
    let bytes = read_bounded(&path, MAX_PROFILE_JSON_BYTES).ok()?;
    let mut file = serde_json::from_slice::<ProfileFile>(&bytes).ok()?;
    if file.version != PROFILE_VERSION {
        return None;
    }
    file.net_key = net_key.to_owned();
    let _ = save(dir, net_key, &file);
    Some(file)
}

pub(crate) fn read_bounded(path: &Path, max: u64) -> io::Result<Vec<u8>> {
    let len = std::fs::metadata(path)?.len();
    if len > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "JSON exceeds size limit",
        ));
    }
    let f = std::fs::File::open(path)?;
    let mut buf = Vec::with_capacity(len as usize);
    f.take(max + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "JSON exceeds size limit",
        ));
    }
    Ok(buf)
}

/// Atomic write (see [`atomic_write`]): a per-attempt staging file then a
/// last-writer-wins rename. Writers in the same process get distinct temps, so
/// concurrent saves never clobber each other's staging write and the target is
/// never left torn. Two processes pointed at the same store — the service and an
/// interactive `--engine` sharing `%ProgramData%` — still may overwrite each
/// other's incremental learning. The profile is a cache, not a ledger — the next
/// session re-learns — so this is acceptable; callers just should not run both
/// against one store for long stretches. Returns the JSON byte count.
pub fn save(dir: &Path, net_key: &str, file: &ProfileFile) -> io::Result<usize> {
    let json = serde_json::to_vec_pretty(file).map_err(io::Error::other)?;
    atomic_write(&profile_path(dir, net_key), &json)?;
    Ok(json.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::strategy::Strategy;

    fn sample() -> ProfileFile {
        ProfileFile::new(
            0xdead_beef,
            "gw=192.168.1.1;net=192.168.1.0/24;dns=lan",
            vec![PersistedTarget {
                key: "updates.discord.com".into(),
                phase: NetPhase::Discover,
                tried: vec![Strategy::m4_fixed().id()],
                scores: vec![PersistedScore {
                    strategy: Strategy::m4_fixed(),
                    trials: 3,
                    successes: 0,
                    quality: StrategyQuality::default(),
                }],
                active: None,
                consecutive_failure: 1,
                server_initial_ttl: Some(128),
                injector_hops: Some(4),
                grid_size_at_exhaustion: None,
                ruled_out: vec![],
                exhausted_attempts: 0,
                learned_via: None,
                last_verified_unix: 0,
                last_failure_unix: 0,
            }],
        )
    }

    #[test]
    fn json_round_trips() {
        let f = sample();
        let j = serde_json::to_string(&f).unwrap();
        let back: ProfileFile = serde_json::from_str(&j).unwrap();
        assert_eq!(back.version, PROFILE_VERSION);
        assert_eq!(back.targets.len(), 1);
        assert_eq!(back.targets[0].key, "updates.discord.com");
        assert_eq!(back.targets[0].tried, f.targets[0].tried);
    }

    #[test]
    fn save_then_load_reproduces_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let key = "abc123";
        assert!(load(dir.path(), key).is_none());

        save(dir.path(), key, &sample()).unwrap();
        let back = load(dir.path(), key).unwrap();
        assert_eq!(back.targets[0].server_initial_ttl, Some(128));
        assert_eq!(back.targets[0].injector_hops, Some(4));
        assert_eq!(back.grid_signature, 0xdead_beef);
        // No stray temp file left behind.
        assert!(
            !tmp_files(dir.path()).iter().any(|_| true),
            "left a .tmp file"
        );
    }

    #[test]
    fn missing_injector_hops_field_defaults_to_none() {
        // A target JSON written before `injector_hops` existed, e.g. from an
        // older build. #[serde(default)] must let it load, not just skip it.
        let json = r#"{
            "key": "example.com",
            "phase": "Discover",
            "tried": [],
            "scores": [],
            "active": null,
            "consecutive_failure": 0,
            "server_initial_ttl": null,
            "grid_size_at_exhaustion": null
        }"#;
        let pt: PersistedTarget =
            serde_json::from_str(json).expect("old-format target still loads");
        assert_eq!(pt.injector_hops, None);
        assert_eq!(pt.learned_via, None);
        assert_eq!(pt.last_verified_unix, 0);
        assert_eq!(pt.last_failure_unix, 0);
    }

    #[test]
    fn provenance_and_verification_fields_round_trip() {
        let mut f = sample();
        f.targets[0].learned_via = Some(LearnedVia::Seed {
            tier: "domain_sibling".into(),
        });
        f.targets[0].last_verified_unix = 1_700_000_000;
        f.targets[0].last_failure_unix = 1_699_999_000;
        let json = serde_json::to_string(&f).unwrap();
        let back: ProfileFile = serde_json::from_str(&json).unwrap();
        assert_eq!(
            back.targets[0].learned_via,
            Some(LearnedVia::Seed {
                tier: "domain_sibling".into()
            })
        );
        assert_eq!(back.targets[0].last_verified_unix, 1_700_000_000);
        assert_eq!(back.targets[0].last_failure_unix, 1_699_999_000);
    }

    #[test]
    fn legacy_rewrite_drops_fields_but_sidecar_restores_them() {
        use crate::config::EvasionConfig;
        use crate::discovery::Discovery;
        use crate::strategy::DefaultGenerator;

        let dir = tempfile::tempdir().unwrap();
        let key = "legacy";
        let disc = Discovery::new(&EvasionConfig::default());
        let live = DefaultGenerator::new(&EvasionConfig::default()).all()[0].clone();
        let id = live.id();
        let mut file = ProfileFile::new(
            disc.grid_signature(),
            key,
            vec![PersistedTarget {
                key: "discord.com".into(),
                phase: NetPhase::Active,
                tried: vec![id],
                scores: vec![PersistedScore {
                    strategy: live,
                    trials: 5,
                    successes: 5,
                    quality: StrategyQuality::default(),
                }],
                active: Some(id),
                consecutive_failure: 0,
                server_initial_ttl: None,
                injector_hops: None,
                grid_size_at_exhaustion: None,
                ruled_out: vec![],
                exhausted_attempts: 0,
                learned_via: Some(LearnedVia::Seed {
                    tier: "domain_sibling".into(),
                }),
                last_verified_unix: 1_700_000_123,
                last_failure_unix: 1_700_000_100,
            }],
        );
        save(dir.path(), key, &file).unwrap();
        let prov = ProvenanceFile::from_profile(key, &file);
        save_provenance(dir.path(), key, &prov).unwrap();

        // Simulate an older binary: it reads the profile, ignores unknown
        // fields, and rewrites the file without learned_via/timestamps.
        let mut value: serde_json::Value =
            serde_json::from_slice(&std::fs::read(profile_path(dir.path(), key)).unwrap()).unwrap();
        for target in value["targets"].as_array_mut().unwrap() {
            let obj = target.as_object_mut().unwrap();
            obj.remove("learned_via");
            obj.remove("last_verified_unix");
            obj.remove("last_failure_unix");
        }
        std::fs::write(
            profile_path(dir.path(), key),
            serde_json::to_vec_pretty(&value).unwrap(),
        )
        .unwrap();
        file.targets[0].learned_via = None;
        file.targets[0].last_verified_unix = 0;
        file.targets[0].last_failure_unix = 0;

        let loaded = load(dir.path(), key).unwrap();
        assert_eq!(loaded.targets.len(), 1);
        assert_eq!(loaded.targets[0].active, Some(id));
        assert!(loaded.targets[0].learned_via.is_none());

        let restored = Discovery::new(&EvasionConfig::default());
        assert_eq!(restored.load_persisted(&loaded), (1, 0));
        let prov = load_provenance(dir.path(), key).expect("sidecar survives");
        assert_eq!(restored.apply_provenance(&prov), 1);
        let summary = restored.summary();
        assert_eq!(
            summary[0].learned_via,
            Some(LearnedVia::Seed {
                tier: "domain_sibling".into()
            })
        );
        assert_eq!(summary[0].last_verified_unix, 1_700_000_123);
        assert_eq!(summary[0].last_failure_unix, 1_700_000_100);
        // Profile scanner filename is versioned and outside *.json.
        assert!(provenance_path(dir.path(), key)
            .extension()
            .is_some_and(|e| e == "meta"));
    }

    #[test]
    fn corrupt_file_loads_as_none() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(profile_path(dir.path(), "k"), b"{ not json").unwrap();
        assert!(load(dir.path(), "k").is_none());
    }

    fn tmp_files(dir: &Path) -> Vec<String> {
        std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.path().extension() == Some(std::ffi::OsStr::new("tmp")))
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn a_second_writers_save_does_not_disturb_the_first_writers_staged_temp() {
        // Two processes share one store. Writer P1 has staged its temp but not
        // yet renamed; writer P2 runs a full save meanwhile. Per-process temp
        // names mean P2 cannot touch P1's staging file, and P2's own write lands
        // as a valid store.
        let dir = tempfile::tempdir().unwrap();
        let key = "net";
        let path = profile_path(dir.path(), key);
        let p1_tmp = path.with_extension("json.p1.tmp");
        std::fs::write(&p1_tmp, b"P1-STAGED-BYTES").unwrap();

        let json = serde_json::to_vec_pretty(&sample()).unwrap();
        atomic_write_with_tag(&path, &json, "p2").unwrap();

        assert_eq!(
            std::fs::read(&p1_tmp).unwrap(),
            b"P1-STAGED-BYTES",
            "P1's temp was clobbered"
        );
        assert!(
            load(dir.path(), key).is_some(),
            "P2's save produced a valid store"
        );
        // P2 cleaned up after itself; only P1's staging file remains.
        assert_eq!(tmp_files(dir.path()), vec!["net.json.p1.tmp".to_string()]);
    }

    #[test]
    fn back_to_back_saves_to_one_store_leave_a_valid_file_last_writer_wins() {
        let dir = tempfile::tempdir().unwrap();
        let key = "net";
        let path = profile_path(dir.path(), key);
        let mut a = sample();
        a.targets[0].key = "a.example".into();
        let mut b = sample();
        b.targets[0].key = "b.example".into();

        atomic_write_with_tag(&path, &serde_json::to_vec_pretty(&a).unwrap(), "1111").unwrap();
        atomic_write_with_tag(&path, &serde_json::to_vec_pretty(&b).unwrap(), "2222").unwrap();

        let back = load(dir.path(), key).unwrap();
        assert_eq!(back.targets.len(), 1);
        assert_eq!(back.targets[0].key, "b.example", "last writer wins");
        assert!(tmp_files(dir.path()).is_empty(), "no temp litter");
    }

    #[test]
    fn oversized_profile_loads_as_none() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            profile_path(dir.path(), "k"),
            vec![b'x'; (MAX_PROFILE_JSON_BYTES as usize) + 1],
        )
        .unwrap();
        assert!(load(dir.path(), "k").is_none());
    }

    #[test]
    fn missing_key_adopts_latest_profile_and_migrates() {
        let dir = tempfile::tempdir().unwrap();
        let mut f = sample();
        f.targets[0].key = "learned.example".into();
        save(dir.path(), "oldkey", &f).unwrap();

        let adopted = load(dir.path(), "newkey").expect("adopts orphaned profile on key drift");
        assert_eq!(adopted.net_key, "newkey");
        assert_eq!(adopted.targets[0].key, "learned.example");
        assert!(
            profile_path(dir.path(), "newkey").is_file(),
            "migrated profile is persisted under the new key"
        );
        assert!(
            load(dir.path(), "newkey").is_some(),
            "subsequent loads use the migrated profile"
        );
    }

    #[test]
    fn concurrent_saves_from_one_process_leave_a_valid_profile() {
        // B3: tick + shutdown persist run in the same process and must not share
        // a staging file (each attempt gets its own temp), or a rename can publish
        // a torn/mixed JSON. Exercise the public save path from multiple threads.
        let dir = tempfile::tempdir().unwrap();
        let key = "net";
        std::thread::scope(|s| {
            for i in 0..8u8 {
                let d = dir.path().to_path_buf();
                s.spawn(move || {
                    let mut f = sample();
                    f.targets[0].key = format!("t{i}.example");
                    save(&d, key, &f).unwrap();
                });
            }
        });
        let back = load(dir.path(), key).expect("concurrent saves must leave valid JSON");
        assert_eq!(back.targets.len(), 1);
        assert!(tmp_files(dir.path()).is_empty(), "no temp litter");
    }
}
