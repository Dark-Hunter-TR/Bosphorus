use std::any::Any;
use std::panic::{self, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use parking_lot::Mutex;

use crate::censored::CensoredIps;
use crate::config::{DnsPolicy, EvasionConfig, ProfilePaths, QuicPolicy};
use crate::conntrack::{self, FlowKey, FlowOutcome, FlowTable};
use crate::discovery::{Discovery, DiscoveryEvent, TargetSummary, VerdictTiming};
use crate::dns::{DnsGuard, TrustedDnsResolver};
use crate::error::CoreError;
use crate::packet::{find_sni, looks_like_client_hello, PacketBuilder, PacketView};
use crate::profile::{IpFamily, NetPhase, TrialKind, TrialRecord};
use crate::source_sink::{
    CaptureMeta, ChecksumOp, ChecksumWhich, PacketSink, PacketSource, SendBatch,
};
use crate::strategy::{apply_strategy, Disposition, Strategy, TransformCtx};
use crate::MAX_CAPTURE;

/// What the engine decided to do with one captured packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    ForwardOriginal,
    DropOriginal,
    ForwardBatchThenOriginal,
    ForwardBatchOnly,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct RunStats {
    pub packets: u64,
    pub bytes: u64,
    pub dropped: u64,
    pub batches: u64,
    pub injected: u64,
    pub panics: u64,
}

/// Cooperative stop flag shared with a Ctrl+C / timer handler.
pub struct StopFlag(AtomicBool);

impl StopFlag {
    pub fn new() -> Self {
        Self(AtomicBool::new(false))
    }
    pub fn stop(&self) {
        self.0.store(true, Ordering::SeqCst);
    }
    pub fn is_stopped(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

impl Default for StopFlag {
    fn default() -> Self {
        Self::new()
    }
}

/// How often `tick` emits the per-target discovery progress digest.
const DIGEST_EVERY: Duration = Duration::from_secs(10);
/// How often `tick` writes the discovery profile to disk.
const PERSIST_EVERY: Duration = Duration::from_secs(30);
/// How often `tick` emits the `bosphorus::mem` footprint digest.
const MEM_EVERY: Duration = Duration::from_secs(60);
/// How often `tick` sweeps stale discovery targets.
const EVICT_EVERY: Duration = Duration::from_secs(60);

/// A network identity: an opaque hashed key plus a readable description of the
/// inputs. Produced by the platform layer (CLI NetKey provider); kept in core
/// so the engine never depends on Windows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkIdentity {
    /// Readable identity fields (adapter, gateway/subnet, DNS, MTU). Logged.
    pub human: String,
    /// Hashed, versioned file stem. Used for profile namespacing.
    pub key: String,
}

impl NetworkIdentity {
    pub fn new(human: impl Into<String>, key: impl Into<String>) -> Self {
        Self {
            human: human.into(),
            key: key.into(),
        }
    }
}

/// Injected NetKey source. The CLI wraps its Windows IP-Helper `netkey::compute`;
/// tests pass a scripted stub. Keeps `bosphorus-core` platform-agnostic.
pub type NetKeyFn = Arc<dyn Fn() -> NetworkIdentity + Send + Sync>;

/// Everything scoped to one network. Swapped wholesale on a live rebind so the
/// per-packet path never sees a half-updated view.
struct NetworkSession {
    discovery: Discovery,
    /// Destinations this network's censor was caught interfering with, used to
    /// decide which QUIC attempts to refuse. Scoped to the session because
    /// interference is a property of the network, not of the host: the same
    /// address can be censored on one network and clean on the next.
    censored: CensoredIps,
    /// Where *this* network's profile lives. `None` = `nonet` (in-memory only,
    /// never persisted — a failed fingerprint must not pollute a real network's
    /// file).
    profile: Option<ProfilePaths>,
}

/// Build a fresh session for `profile` (loading its persisted state if present).
/// Shared by `Engine::new` (initial session) and `Engine::rebind`.
///
/// Only the exact `<net_key>.json` is loaded. A missing file is treated as a
/// new network: another network's profile is never silently adopted, because
/// its `Active` strategy and sweep history are not evidence for this path.
fn build_session(
    cfg: &EvasionConfig,
    profile: Option<ProfilePaths>,
    net_human: Option<String>,
) -> NetworkSession {
    let discovery = Discovery::new(cfg);
    if let Some(p) = &profile {
        match crate::profile::persist::load_exact(&p.dir, &p.net_key) {
            Some(file) => {
                let grew = file.grid_signature != discovery.grid_signature();
                let (restored, degraded) = discovery.load_persisted(&file);
                let sidecar_restored = crate::profile::persist::load_provenance(&p.dir, &p.net_key)
                    .map(|prov| discovery.apply_provenance(&prov))
                    .unwrap_or(0);
                tracing::info!(
                    target: "bosphorus::discovery",
                    restored, degraded, grid_changed = grew, sidecar_restored,
                    "discovery profile loaded"
                );
            }
            None => tracing::info!(
                target: "bosphorus::discovery", "no discovery profile on disk (starting fresh)"
            ),
        }
    }
    if let Some(human) = &net_human {
        tracing::info!(target: "bosphorus::net", identity = %human, "network identity");
    }
    NetworkSession {
        discovery,
        censored: CensoredIps::default(),
        profile,
    }
}
pub struct Engine {
    cfg: EvasionConfig,
    flows: FlowTable,
    /// The current network's discovery + profile. Read once per `process` /
    /// `tick`; replaced atomically by `rebind` (tick thread only).
    session: ArcSwap<NetworkSession>,
    /// `Some` = CLI `--strategy` override: run exactly this, bypass discovery.
    forced: Option<Strategy>,
    /// Last time `tick` printed the progress digest (throttle).
    digest_at: Mutex<Instant>,
    /// Last time `tick` wrote the profile to disk (throttle).
    persist_at: Mutex<Instant>,
    /// Last time `tick` emitted the `bosphorus::mem` digest (throttle).
    mem_at: Mutex<Instant>,
    /// Last time `tick` swept stale discovery targets (throttle).
    evict_at: Mutex<Instant>,
    /// JSON byte count of the last profile write (0 until the first write, or
    /// in a forced / no-profile run). Read by the `bosphorus::mem` digest.
    last_profile_bytes: AtomicUsize,
    /// Live packet counters, mirrored from `run_main` so an interactive
    /// dashboard thread can read progress without waiting for shutdown.
    live_packets: AtomicU64,
    live_bytes: AtomicU64,
    live_dropped: AtomicU64,
    live_injected: AtomicU64,
    live_batches: AtomicU64,
    live_panics: AtomicU64,
    /// Serializes export+save so an older snapshot cannot finish its write after
    /// a newer one and overwrite it (G10). Held only for the local file write.
    persist_write: Mutex<()>,

    // --- live network re-keying (only populated by `with_live_netkey`) ---
    /// `None` = no live re-keying; `maybe_rebind` is then a no-op.
    netkey_provider: Option<NetKeyFn>,
    /// Set by `mark_netkey_dirty` (route-change callback); consumed by
    /// `maybe_rebind` on the tick thread.
    netkey_dirty: AtomicBool,
    /// Instant of the most recent `mark_netkey_dirty` — the debounce anchor.
    netkey_changed_at: Mutex<Instant>,
    /// Instant of the last *actual* rebind (`None` = never) — the
    /// `min_rebind_interval` anchor. The first rebind is never rate-limited.
    last_rebind_at: Mutex<Option<Instant>>,

    /// Cross-network ISP seed pool (feature C). `None` unless the CLI passed
    /// `--isp`. Held here so a live rebind can re-attach it to the new session's
    /// `Discovery`.
    isp_pool: OnceLock<Arc<crate::profile::IspPool>>,

    /// DNS poisoning guard. Installed by the platform runtime (Windows uses
    /// DNS-over-HTTPS); absent in library-only/headless runs, in which case
    /// DNS passes through untouched.
    dns: OnceLock<DnsGuard>,

    /// Optional structured event sink for local viewers. Write-once at runtime
    /// startup; never persisted and never used for discovery decisions.
    event_sink: OnceLock<Arc<dyn crate::events::EngineEventSink>>,
}

impl Engine {
    /// Automatic per-target discovery (the default). One fixed network session
    /// built from `cfg.profile`; no live re-keying.
    pub fn new(cfg: EvasionConfig) -> Self {
        let flows = FlowTable::new(cfg.conntrack.idle_timeout, cfg.conntrack.max_flows);
        // Initial session from the configured profile (discovery runs only; the
        // CLI passes `profile: None` for forced `--strategy` runs).
        let session = build_session(&cfg, cfg.profile.clone(), None);

        let now = Instant::now();
        Self {
            cfg,
            flows,
            session: ArcSwap::from_pointee(session),
            forced: None,
            digest_at: Mutex::new(now),
            persist_at: Mutex::new(now),
            mem_at: Mutex::new(now),
            evict_at: Mutex::new(now),
            last_profile_bytes: AtomicUsize::new(0),
            live_packets: AtomicU64::new(0),
            live_bytes: AtomicU64::new(0),
            live_dropped: AtomicU64::new(0),
            live_injected: AtomicU64::new(0),
            live_batches: AtomicU64::new(0),
            live_panics: AtomicU64::new(0),
            persist_write: Mutex::new(()),
            netkey_provider: None,
            netkey_dirty: AtomicBool::new(false),
            netkey_changed_at: Mutex::new(now),
            last_rebind_at: Mutex::new(None),
            isp_pool: OnceLock::new(),
            dns: OnceLock::new(),
            event_sink: OnceLock::new(),
        }
    }

    /// Run one fixed strategy for every ClientHello (manual grid probing).
    pub fn new_with_strategy(cfg: EvasionConfig, strategy: Strategy) -> Self {
        let mut e = Self::new(cfg);
        e.forced = Some(strategy);
        e
    }

    /// Auto-discovery with live NetKey re-keying: when the machine changes
    /// network, [`mark_netkey_dirty`](Self::mark_netkey_dirty) + the next
    /// [`tick`](Self::tick) recompute the NetKey and, if it changed, flush the
    /// old profile and swap in the new network's session — no restart.
    pub fn with_live_netkey(cfg: EvasionConfig, provider: NetKeyFn) -> Self {
        let mut e = Self::new(cfg);
        e.netkey_provider = Some(provider);
        e
    }

    /// Arm a rebind check on the next `tick`. Cheap; safe to call from an OS
    /// route-change callback thread.
    pub fn mark_netkey_dirty(&self) {
        self.netkey_dirty.store(true, Ordering::Relaxed);
        *self.netkey_changed_at.lock() = Instant::now();
    }

    pub fn config(&self) -> &EvasionConfig {
        &self.cfg
    }

    /// Attach the cross-network ISP seed pool (feature C, `--isp`). Write-once;
    /// applied to the current session and re-applied to any session a later
    /// rebind builds.
    pub fn set_isp_pool(&self, pool: Arc<crate::profile::IspPool>) {
        let _ = self.isp_pool.set(Arc::clone(&pool));
        self.session.load().discovery.set_isp_pool(pool);
    }

    /// Install the trusted DNS resolver used by [`DnsPolicy::Auto`]. Write-once;
    /// calling it again is a no-op. The platform runtime supplies a DoH-backed
    /// resolver on Windows; library users can inject any implementation.
    /// Learned sinkhole IPs from the current network profile (if any) are
    /// loaded here so detection keeps its memory across restarts.
    pub fn set_dns_resolver(&self, resolver: Arc<dyn TrustedDnsResolver>) {
        let guard = DnsGuard::new(resolver);
        if let Some(p) = &self.cfg.profile {
            let path = dns_sinkholes_path(&p.dir, &p.net_key);
            if let Ok(bytes) = std::fs::read(&path) {
                if let Ok(ips) = serde_json::from_slice::<Vec<std::net::IpAddr>>(&bytes) {
                    let n = ips.len();
                    guard.seed_sinkholes(ips);
                    tracing::debug!(
                        target: "bosphorus::dns",
                        learned_sinkholes = n,
                        "restored learned DNS sinkhole IPs"
                    );
                }
            }
        }
        let _ = self.dns.set(guard);
    }

    /// Install the in-memory structured event sink used by local viewers.
    /// Write-once; a second call is a no-op.
    pub fn set_event_sink(&self, sink: Arc<dyn crate::events::EngineEventSink>) {
        let _ = self.event_sink.set(sink);
    }

    fn emit_event(
        &self,
        level: &str,
        category: &str,
        site: Option<&str>,
        message: impl Into<String>,
    ) {
        if let Some(sink) = self.event_sink.get() {
            sink.emit(crate::events::EngineLogEvent::new(
                level,
                category,
                site.map(str::to_owned),
                message,
            ));
        }
    }

    /// Sinkhole IPs learned by the DNS guard in this session / restored from
    /// the network profile.
    pub fn learned_dns_sinkholes(&self) -> Vec<std::net::IpAddr> {
        self.dns
            .get()
            .map(|g| g.learned_sinkholes())
            .unwrap_or_default()
    }

    /// Live snapshot of packet counters for dashboards/telemetry. `run_main`
    /// mirrors its local stats here as packets are processed.
    pub fn live_stats(&self) -> RunStats {
        RunStats {
            packets: self.live_packets.load(Ordering::Relaxed),
            bytes: self.live_bytes.load(Ordering::Relaxed),
            dropped: self.live_dropped.load(Ordering::Relaxed),
            injected: self.live_injected.load(Ordering::Relaxed),
            batches: self.live_batches.load(Ordering::Relaxed),
            panics: self.live_panics.load(Ordering::Relaxed),
        }
    }

    /// Snapshot of the DNS poisoning guard's counters (zeros when no guard is
    /// installed).
    pub fn dns_stats(&self) -> crate::dns::DnsStats {
        self.dns
            .get()
            .map(|g| g.stats())
            .unwrap_or(crate::dns::DnsStats {
                queries: 0,
                detected: 0,
                rewritten: 0,
                sinkholes_learned: 0,
                lookups_failed: 0,
            })
    }

    /// Run `f` against the current network session's `Discovery` (e.g. to read
    /// `promoted_for_isp` at shutdown). Reflects the live session after a rebind.
    pub fn with_discovery<R>(&self, f: impl FnOnce(&Discovery) -> R) -> R {
        f(&self.session.load().discovery)
    }
    /// The profile the current network session persists to (`None` for `nonet`
    /// or a forced run). Reflects the live session, i.e. survives a rebind.
    pub fn current_profile(&self) -> Option<ProfilePaths> {
        self.session.load().profile.clone()
    }
    pub fn flows(&self) -> &FlowTable {
        &self.flows
    }
    pub fn discovery_summary(&self) -> Vec<TargetSummary> {
        self.session.load().discovery.summary()
    }
    /// Cheap single-target phase lookup (no summary build). Used by `--mem-bench`.
    pub fn target_phase(&self, key: &str) -> Option<crate::profile::NetPhase> {
        self.session.load().discovery.target_phase(key)
    }
    pub fn grid_len(&self) -> usize {
        self.session.load().discovery.grid_len()
    }

    /// Debug/test-only permission to force one subdomain's inherited trial to
    /// fail, exercising the live fallback path without a test-only release knob.
    #[cfg(debug_assertions)]
    pub fn force_inheritance_failure_for(&self, host: Option<String>) {
        self.session
            .load()
            .discovery
            .force_inheritance_failure(host);
    }
    /// True when running auto-discovery (no `--strategy` override).
    pub fn is_discovery(&self) -> bool {
        self.forced.is_none()
    }

    /// Per-packet decision: feed conntrack, feed/act on discovery, decide.
    pub fn process(
        &self,
        packet: &mut [u8],
        meta: &mut CaptureMeta,
        out: &mut SendBatch,
    ) -> Decision {
        if meta.impostor {
            return Decision::ForwardOriginal; // our own injected packet
        }
        let Ok(view) = PacketView::parse(packet) else {
            return Decision::ForwardOriginal;
        };
        let now = Instant::now();

        // One consistent network session for this packet (a rebind on the tick
        // thread swaps atomically; we never straddle two).
        let session = self.session.load();

        if view.is_udp() {
            if let Some(decision) = self.handle_dns(&view, meta, out) {
                return decision;
            }
            return self.decide_quic(&session.censored, &view, meta, now);
        }
        if !view.is_tcp() {
            return Decision::ForwardOriginal;
        }
        let Some(ft) = view.five_tuple() else {
            return Decision::ForwardOriginal;
        };
        let key = FlowKey::from_five_tuple(&ft, meta.outbound);

        // --- connection tracking / verdict ---
        let (verdict, verdict_snapshot) = self.flows.with_mut_snapshot(
            key,
            now,
            |st| {
                if meta.outbound {
                    conntrack::observe_outbound(st, &view, now, &self.cfg.conntrack)
                } else {
                    conntrack::observe_inbound(st, &view, now, &self.cfg.conntrack)
                }
            },
            |st| {
                (
                    st.server_name.clone(),
                    st.trial,
                    st.target_key.clone(),
                    st.client_hello_at,
                    st.client_hello_retx,
                    st.injector_hops,
                )
            },
        );
        if let Some(outcome) = verdict {
            let (name, trial, target, ch_at, retx, injector_hops) = verdict_snapshot;
            let timing = VerdictTiming {
                latency: ch_at.map(|t| now.saturating_duration_since(t)),
                retx,
                injector_hops,
            };
            self.log_outcome(&key, name.as_deref(), outcome, "packet");
            note_if_censored(&session.censored, &key, outcome, now);
            self.feed_discovery(
                &session.discovery,
                target.as_deref(),
                trial,
                outcome,
                timing,
            );
        }

        // --- strategy on outbound ClientHello ---
        if meta.outbound
            && view
                .dst_port()
                .is_some_and(|p| self.cfg.handles_tls_port(p))
            && looks_like_client_hello(view.payload())
        {
            return self.act_on_client_hello(&session.discovery, &key, &view, meta, out, now);
        }

        Decision::ForwardOriginal
    }

    /// UDP/53 poisoning guard. Outbound queries trigger a background trusted
    /// lookup; inbound responses that disagree with the trusted answer are
    /// replaced (as a batch packet sent in place of the original).
    fn handle_dns(
        &self,
        view: &PacketView<'_>,
        meta: &CaptureMeta,
        out: &mut SendBatch,
    ) -> Option<Decision> {
        if self.cfg.dns != DnsPolicy::Auto {
            return None;
        }
        let guard = self.dns.get()?;
        let ft = view.five_tuple()?;
        if meta.outbound {
            if ft.dst_port == 53 {
                guard.prefetch_question(view.payload());
            }
            return None;
        }
        if ft.src_port != 53 {
            return None;
        }
        let rewritten = guard.inspect_response(view.payload())?;
        let mut builder = PacketBuilder::from_view(view);
        builder.replace_payload(&rewritten).ok()?;
        let mut bytes = builder.into_bytes();
        let l4 = view.l4_header_range().start;
        if l4 + 8 <= bytes.len() {
            let udp_len = u16::try_from(8 + rewritten.len()).ok()?;
            bytes[l4 + 4..l4 + 6].copy_from_slice(&udp_len.to_be_bytes());
            bytes[l4 + 6..l4 + 8].fill(0);
        }
        out.push_op(bytes, *meta, ChecksumOp::Recompute);
        Some(Decision::ForwardBatchOnly)
    }

    fn act_on_client_hello(
        &self,
        discovery: &Discovery,
        key: &FlowKey,
        view: &PacketView<'_>,
        meta: &mut CaptureMeta,
        out: &mut SendBatch,
        now: Instant,
    ) -> Decision {
        // Retransmit-aware + flow context in one lock acquisition.
        let (strategy_applied, hops, cached_target, remote_initial_ttl, cached_trial) = self
            .flows
            .peek(key, |st| {
                (
                    st.strategy_applied,
                    st.hops_to_server,
                    st.target_key.clone(),
                    st.remote_initial_ttl,
                    st.trial,
                )
            })
            .unwrap_or((false, None, None, None, None));
        if strategy_applied {
            // The first ClientHello was mutated. A later one on the same flow
            // is a retransmit (the original or our batch was lost), so replay
            // the *same* candidate rather than letting a bare retransmit hit
            // the DPI. No new trial is assigned and attribution stays on the
            // original one.
            let Some(trial) = cached_trial else {
                return Decision::ForwardOriginal;
            };
            let Some(id) = trial.id else {
                return Decision::ForwardOriginal; // control / passthrough trial
            };
            let Some(strat) = discovery.strategy_by_id(id) else {
                return Decision::ForwardOriginal;
            };
            let target = cached_target.unwrap_or_else(|| key.server_ip.to_string());
            let ctx = TransformCtx {
                view,
                meta,
                hops_to_server: hops,
                discovered_ttl: hops,
                max_seg: self.cfg.max_segment as usize,
            };
            return match apply_strategy(&strat, &ctx, out) {
                Ok(Disposition::EmitBatchDropOriginal) => {
                    tracing::debug!(
                        target: "bosphorus::strategy",
                        server = %redacted_target(&target), strategy = %strat.describe(),
                        client_port = key.client_port,
                        "ClientHello retransmit re-applied; batch only"
                    );
                    self.log_applied(&target, &strat, trial.kind, out.len());
                    Decision::ForwardBatchOnly
                }
                Ok(Disposition::EmitBatchThenOriginal) => {
                    tracing::debug!(
                        target: "bosphorus::strategy",
                        server = %redacted_target(&target), strategy = %strat.describe(),
                        client_port = key.client_port,
                        "ClientHello retransmit re-applied; batch then original"
                    );
                    self.log_applied(&target, &strat, trial.kind, out.len());
                    Decision::ForwardBatchThenOriginal
                }
                // Unbuildable now (e.g. the retransmit lost the SNI) or a
                // strategy that deliberately passes through: forward unchanged.
                Ok(Disposition::PassThrough) | Err(_) => Decision::ForwardOriginal,
            };
        }

        // Which strategy? forced override, or ask discovery.
        let (target, strat, trial, discovered_ttl): (
            String,
            Option<Strategy>,
            TrialRecord,
            Option<u8>,
        ) = match &self.forced {
            Some(s) => {
                let target =
                    sni_target(view.payload()).unwrap_or_else(|| key.server_ip.to_string());
                (
                    target,
                    Some(s.clone()),
                    TrialRecord {
                        id: Some(s.id()),
                        kind: TrialKind::Exploit,
                    },
                    None,
                )
            }
            None => {
                // Discovery must key by SNI. A fragmented / ECH ClientHello with
                // no readable SNI is NOT registered as an IP-keyed target and is
                // NOT mutated — it either reuses a target already learned for
                // this exact flow, or it passes through untouched.
                let target = match sni_target(view.payload()).or(cached_target) {
                    Some(t) => t,
                    None => {
                        tracing::debug!(
                            target: "bosphorus::discovery",
                            server_ip = %key.server_ip, client_port = key.client_port,
                            "ClientHello without readable SNI (fragmented/ECH); passthrough, no discovery"
                        );
                        return Decision::ForwardOriginal;
                    }
                };
                // One state (and one evidence set) per `(host, family)`: an
                // IPv4 success must not silently promote a strategy for an
                // IPv6-only path that may be blocked differently.
                let family = IpFamily::of(key.server_ip);
                let a = discovery.assign_family(&target, family, remote_initial_ttl);
                (
                    target,
                    a.strategy,
                    TrialRecord {
                        id: a.id,
                        kind: a.kind,
                    },
                    a.discovered_ttl,
                )
            }
        };

        self.flows.with_mut(*key, now, |st| {
            st.target_key = Some(target.clone());
            st.trial = Some(trial);
        });

        let Some(strat) = strat else {
            tracing::info!(
                target: "bosphorus::discovery",
                server = %redacted_target(&target), kind = ?trial.kind,
                "passthrough (control / not blocked)"
            );
            return Decision::ForwardOriginal;
        };

        let ctx = TransformCtx {
            view,
            meta,
            hops_to_server: hops,
            discovered_ttl,
            max_seg: self.cfg.max_segment as usize,
        };
        match apply_strategy(&strat, &ctx, out) {
            Ok(Disposition::EmitBatchDropOriginal) => {
                self.flows
                    .with_mut(*key, now, |st| st.strategy_applied = true);
                self.log_applied(&target, &strat, trial.kind, out.len());
                Decision::ForwardBatchOnly
            }
            Ok(Disposition::EmitBatchThenOriginal) => {
                self.flows
                    .with_mut(*key, now, |st| st.strategy_applied = true);
                self.log_applied(&target, &strat, trial.kind, out.len());
                Decision::ForwardBatchThenOriginal
            }
            Ok(Disposition::PassThrough) => Decision::ForwardOriginal,
            Err(e) => {
                // This candidate can't be built for this target (e.g. `frag@sni`
                // on a ClientHello with no SNI). Rule it out now and forward
                // the ClientHello unchanged this time.
                tracing::debug!(
                    target: "bosphorus::strategy",
                    server = %redacted_target(&target), strategy = %strat.describe(), error = %e,
                    "candidate unbuildable for this target; skipping it"
                );
                if self.forced.is_none() {
                    if let Some(id) = trial.id {
                        if let Some((ev, phase)) =
                            discovery.record(&target, Some(id), FlowOutcome::TlsError)
                        {
                            self.log_discovery(&target, &ev, phase);
                        }
                    }
                    self.flows.with_mut(*key, now, |st| st.trial = None);
                }
                Decision::ForwardOriginal
            }
        }
    }

    fn log_applied(&self, target: &str, strat: &Strategy, kind: TrialKind, parts: usize) {
        let strategy = strat.describe();
        tracing::info!(
            target: "bosphorus::strategy",
            server = %redacted_target(target),
            strategy = %strategy,
            ?kind,
            parts,
            "applied strategy to ClientHello"
        );
        self.emit_event(
            "info",
            "strategy",
            Some(target),
            format!("applied {strategy} ({kind:?}, {parts} part(s))"),
        );
    }

    /// Decide a captured UDP datagram. Only reached under
    /// [`QuicPolicy::Blocked`] — the other policies keep UDP out of the capture
    /// filter entirely, so this costs nothing when QUIC handling is off.
    ///
    /// Refusing the datagram is the whole mechanism: a client that gets no
    /// answer to its Initials abandons HTTP/3 for the host and reconnects over
    /// TCP, which is the path Bosphorus actually has a learned strategy for.
    fn decide_quic(
        &self,
        censored: &CensoredIps,
        view: &PacketView<'_>,
        meta: &CaptureMeta,
        now: Instant,
    ) -> Decision {
        if self.cfg.quic != QuicPolicy::Blocked || !meta.outbound {
            return Decision::ForwardOriginal;
        }
        if !view.dst_port().is_some_and(|p| self.cfg.is_tls_port(p)) {
            return Decision::ForwardOriginal;
        }
        if !crate::packet::is_quic_connection_attempt(view.payload()) {
            return Decision::ForwardOriginal;
        }
        let dst = view.dst_ip();
        if !censored.contains(&dst, now) {
            return Decision::ForwardOriginal;
        }
        tracing::debug!(
            target: "bosphorus::quic",
            server_ip = %dst,
            "refused a QUIC connection attempt to a censored destination; falling back to TCP"
        );
        Decision::DropOriginal
    }

    fn feed_discovery(
        &self,
        discovery: &Discovery,
        target: Option<&str>,
        trial: Option<TrialRecord>,
        outcome: FlowOutcome,
        timing: VerdictTiming,
    ) {
        if self.forced.is_some() {
            return;
        }
        let (Some(target), Some(trial)) = (target, trial) else {
            return;
        };
        if let Some((ev, phase)) = discovery.record_timed(target, trial.id, outcome, timing) {
            self.log_discovery(target, &ev, phase);
        }
    }

    /// Blocking capture loop.
    pub fn run_main(
        &self,
        src: &mut dyn PacketSource,
        sink: &mut dyn PacketSink,
        stop: &StopFlag,
    ) -> Result<RunStats, CoreError> {
        let mut buf = vec![0u8; MAX_CAPTURE];
        let mut stats = RunStats::default();

        while !stop.is_stopped() {
            let captured = match src.recv(&mut buf) {
                Ok(c) => c,
                Err(CoreError::SourceShutdown) => break,
                Err(e) => return Err(e),
            };
            stats.packets += 1;
            stats.bytes += captured.data.len() as u64;
            self.live_packets.fetch_add(1, Ordering::Relaxed);
            self.live_bytes
                .fetch_add(captured.data.len() as u64, Ordering::Relaxed);

            let mut meta = captured.meta;
            let mut batch = SendBatch::new();

            // Catch only engine processing. A panic from a sink operation may
            // happen after the backend has committed a verdict; treating it as
            // an uncommitted packet and issuing another verdict can double-free
            // an NFQUEUE packet ID or send a duplicate WinDivert packet.
            let decision = match panic::catch_unwind(AssertUnwindSafe(|| {
                self.process(captured.data, &mut meta, &mut batch)
            })) {
                Ok(decision) => decision,
                Err(payload) => {
                    let msg = panic_message(&payload);
                    tracing::error!(
                        target: "bosphorus::engine",
                        packet = stats.packets,
                        panic = %msg,
                        "panic while processing packet; issuing one discard verdict"
                    );
                    sink.drop_packet(&meta)?;
                    stats.panics += 1;
                    stats.dropped += 1;
                    self.live_panics.fetch_add(1, Ordering::Relaxed);
                    self.live_dropped.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
            };

            match decision {
                Decision::ForwardOriginal => {
                    sink.inject(captured.data, &meta)?;
                    stats.injected += 1;
                    self.live_injected.fetch_add(1, Ordering::Relaxed);
                }
                Decision::DropOriginal => {
                    sink.drop_packet(&meta)?;
                    stats.dropped += 1;
                    self.live_dropped.fetch_add(1, Ordering::Relaxed);
                }
                Decision::ForwardBatchThenOriginal => {
                    if let Err(error) = emit_batch(sink, &mut batch, &mut stats) {
                        // The original verdict has not yet been sent. Resolve
                        // it before returning the batch reinjection failure.
                        sink.drop_packet(&meta)?;
                        return Err(error);
                    }
                    self.live_batches.fetch_add(1, Ordering::Relaxed);
                    self.live_injected
                        .fetch_add(batch.len() as u64, Ordering::Relaxed);
                    sink.inject(captured.data, &meta)?;
                    stats.injected += 1;
                    self.live_injected.fetch_add(1, Ordering::Relaxed);
                }
                Decision::ForwardBatchOnly => {
                    if let Err(error) = emit_batch(sink, &mut batch, &mut stats) {
                        sink.drop_packet(&meta)?;
                        return Err(error);
                    }
                    self.live_batches.fetch_add(1, Ordering::Relaxed);
                    self.live_injected
                        .fetch_add(batch.len() as u64, Ordering::Relaxed);
                    sink.drop_packet(&meta)?;
                    stats.dropped += 1; // original replaced by the batch
                    self.live_dropped.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        Ok(stats)
    }

    /// Periodic maintenance: (optionally) rebind to a changed network, sweep
    /// idle flows, resolve verdict timeouts (and feed those verdicts to
    /// discovery). Runs on the caller's tick thread.
    pub fn tick(&self, now: Instant) {
        self.maybe_rebind(now); // may swap the session below

        let session = self.session.load();

        let swept = self.flows.sweep(now);
        if swept > 0 {
            tracing::debug!(target: "bosphorus::conntrack", swept, "swept idle flows");
        }
        for rf in self.flows.resolve_timeouts(&self.cfg.conntrack, now) {
            self.log_outcome(&rf.key, rf.server_name.as_deref(), rf.outcome, "timeout");
            // A timeout-resolved flow never carries a blocking packet to
            // fingerprint (DpiReset/LateReset only ever fire on the live
            // packet path above).
            let timing = VerdictTiming {
                latency: rf.latency,
                retx: rf.retx,
                injector_hops: None,
            };
            self.feed_discovery(
                &session.discovery,
                rf.target_key.as_deref(),
                rf.trial,
                rf.outcome,
                timing,
            );
        }

        self.progress_digest(&session.discovery, now);
        self.maybe_evict(&session, now);
        self.maybe_persist(&session, now);
        self.mem_digest(&session.discovery, now);
    }

    /// Debounced, rate-limited live NetKey re-keying. No-op unless
    /// [`with_live_netkey`](Self::with_live_netkey) supplied a provider and
    /// [`mark_netkey_dirty`](Self::mark_netkey_dirty) armed it. Tick thread only.
    fn maybe_rebind(&self, now: Instant) {
        let Some(provider) = self.netkey_provider.as_ref() else {
            return;
        };
        if !self.netkey_dirty.load(Ordering::Relaxed) {
            return;
        }
        let snap = *self.netkey_changed_at.lock();
        if now.saturating_duration_since(snap) < self.cfg.network.netkey_debounce {
            return; // still settling
        }
        if let Some(last) = *self.last_rebind_at.lock() {
            if now.saturating_duration_since(last) < self.cfg.network.min_rebind_interval {
                return; // rate-limited; stays dirty, retried next tick
            }
        }

        let (human, key) = {
            let id = provider();
            (id.human, id.key)
        };
        let cur_key = self
            .session
            .load()
            .profile
            .as_ref()
            .map(|p| p.net_key.clone())
            .unwrap_or_else(|| "nonet".to_string());

        if key != cur_key {
            self.rebind(&key, &human, now);
            *self.last_rebind_at.lock() = Some(now);
        } else {
            // Same LAN/router fingerprint, but a route/address/DNS change still
            // signals a new network *epoch* (the typical "ISP switched behind
            // the same router" case). Keep the profile, but stop trusting every
            // active strategy until it produces a real success again.
            let probation = self.session.load().discovery.probation_active();
            tracing::info!(
                target: "bosphorus::net",
                key = %key, human = %human, probation,
                "network epoch changed without a NetKey change; active strategies on probation"
            );
        }
        // Only clear `dirty` if no callback fired while we worked — otherwise
        // leave it armed so the next tick re-evaluates.
        if *self.netkey_changed_at.lock() == snap {
            self.netkey_dirty.store(false, Ordering::Relaxed);
        }
    }

    /// Flush the current network's profile, build the new network's session
    /// (loading its profile if present), swap it in, and drop stale conntrack.
    fn rebind(&self, new_key: &str, new_human: &str, now: Instant) {
        let old = self.session.load_full();

        // 1. flush the old network's learned state to its OWN file.
        if let Some(p) = &old.profile {
            let _guard = self.persist_write.lock();
            let file = old.discovery.export(&p.net_key);
            match crate::profile::persist::save(&p.dir, &p.net_key, &file) {
                Ok(n) => {
                    self.last_profile_bytes.store(n, Ordering::Relaxed);
                    let provenance =
                        crate::profile::persist::ProvenanceFile::from_profile(&p.net_key, &file);
                    let _ =
                        crate::profile::persist::save_provenance(&p.dir, &p.net_key, &provenance);
                }
                Err(e) => tracing::warn!(
                    target: "bosphorus::net",
                    error = %e,
                    "old-profile flush failed on rebind"
                ),
            }
        }

        // 2. resolve where the new profile lives. `nonet` (or no dir anywhere)
        //    => in-memory only.
        let dir = old
            .profile
            .as_ref()
            .map(|p| p.dir.clone())
            .or_else(|| self.cfg.profile.as_ref().map(|p| p.dir.clone()));
        let profile = match (new_key, dir) {
            ("nonet", _) | (_, None) => None,
            (k, Some(dir)) => Some(ProfilePaths {
                dir,
                net_key: k.to_string(),
            }),
        };

        // A live rebind is a *network switch*: load only this key's own file.
        // NetKey-drift adoption is for startup recovery, not for rebind —
        // adopting here would bleed one network's learned targets into another.
        let session = build_session(&self.cfg, profile, Some(new_human.to_string()));
        let restored = session.discovery.target_count();
        // The ISP pool is ISP-scoped, not network-scoped — carry it across.
        if let Some(pool) = self.isp_pool.get() {
            session.discovery.set_isp_pool(Arc::clone(pool));
        }

        // 3. atomic swap, 4. drop stale conntrack, 5. persist the new state soon.
        self.session.store(Arc::new(session));
        self.flows.clear();
        *self.persist_at.lock() = now.checked_sub(PERSIST_EVERY).unwrap_or(now);

        tracing::info!(
            target: "bosphorus::net",
            new_key = %new_key, restored,
            "network changed — rebound to profile"
        );
    }

    /// Throttled eviction of stale / low-value discovery targets — the bound
    /// that keeps a 7/24 run from accumulating one `TargetState` per hostname
    /// ever contacted.
    fn maybe_evict(&self, session: &NetworkSession, now: Instant) {
        {
            let mut last = self.evict_at.lock();
            if now.saturating_duration_since(*last) < EVICT_EVERY {
                return;
            }
            *last = now;
        }
        let dropped = session.discovery.evict(now);
        if dropped > 0 {
            tracing::debug!(target: "bosphorus::discovery", dropped, "evicted stale targets");
        }
        session.censored.sweep(now);
    }

    /// Throttled process-footprint digest: flow-table size + capacity, discovery
    /// target counts by phase, and the last profile-JSON byte count. `RUST_LOG`
    /// `bosphorus::mem=debug` turns it on. This is the "is it leaking over a
    /// 7/24 run" instrument.
    fn mem_digest(&self, discovery: &Discovery, now: Instant) {
        {
            let mut last = self.mem_at.lock();
            if now.saturating_duration_since(*last) < MEM_EVERY {
                return;
            }
            *last = now;
        }
        let (flows, flow_cap) = self.flows.stats();
        let [probe, discover, active, exhausted] = discovery.phase_counts();
        tracing::debug!(
            target: "bosphorus::mem",
            flows,
            flow_cap,
            targets = probe + discover + active + exhausted,
            probe,
            discover,
            active,
            exhausted,
            profile_json_bytes = self.last_profile_bytes.load(Ordering::Relaxed),
            "mem"
        );
    }

    /// Throttled profile write (discovery runs only).
    fn maybe_persist(&self, session: &NetworkSession, now: Instant) {
        if self.forced.is_some() {
            return;
        }
        let Some(p) = &session.profile else { return };
        {
            let mut last = self.persist_at.lock();
            if now.saturating_duration_since(*last) < PERSIST_EVERY {
                return;
            }
            *last = now;
        }
        self.write_profile(&session.discovery, p);
    }

    /// Write the discovery profile now (call on shutdown). No-op without a
    /// configured profile or in a forced run.
    pub fn persist_now(&self) {
        if self.forced.is_some() {
            return;
        }
        let session = self.session.load();
        if let Some(p) = &session.profile {
            self.write_profile(&session.discovery, p);
        }
    }

    fn write_profile(&self, discovery: &Discovery, p: &ProfilePaths) {
        let _guard = self.persist_write.lock();
        let file = discovery.export(&p.net_key);
        match crate::profile::persist::save(&p.dir, &p.net_key, &file) {
            Ok(n) => {
                self.last_profile_bytes.store(n, Ordering::Relaxed);
                let provenance =
                    crate::profile::persist::ProvenanceFile::from_profile(&p.net_key, &file);
                let _ = crate::profile::persist::save_provenance(&p.dir, &p.net_key, &provenance);
                tracing::debug!(
                    target: "bosphorus::discovery",
                    targets = file.targets.len(),
                    bytes = n,
                    "discovery profile saved"
                )
            }
            Err(e) => tracing::warn!(
                target: "bosphorus::discovery",
                error = %e,
                "discovery profile save failed"
            ),
        }
        if let Some(guard) = self.dns.get() {
            let sinkholes = guard.learned_sinkholes();
            let path = dns_sinkholes_path(&p.dir, &p.net_key);
            if sinkholes.is_empty() {
                let _ = std::fs::remove_file(&path);
            } else if let Ok(json) = serde_json::to_vec(&sinkholes) {
                if let Err(e) = crate::profile::persist::atomic_write(&path, &json) {
                    tracing::debug!(
                        target: "bosphorus::dns",
                        error = %e,
                        "failed to persist learned DNS sinkhole IPs"
                    );
                }
            }
        }
    }

    /// Throttled one-line-per-target digest of the targets still being worked,
    /// so a slow sweep (e.g. `updates.discord.com` only getting a trial every
    /// Discord retry) is visible while it happens.
    fn progress_digest(&self, discovery: &Discovery, now: Instant) {
        if self.forced.is_some() {
            return;
        }
        let working = discovery.working_targets();
        if working.is_empty() {
            return;
        }
        {
            let mut last = self.digest_at.lock();
            if now.saturating_duration_since(*last) < DIGEST_EVERY {
                return;
            }
            *last = now;
        }
        for t in &working {
            tracing::info!(
                target: "bosphorus::discovery",
                key = %redacted_target(&t.key),
                phase = ?t.phase,
                tried = t.tried,
                total = t.total,
                in_flight = t.in_flight,
                last_trial_s = t.last_trial_age.map(|d| d.as_secs()).unwrap_or(0),
                "discovery progress"
            );
        }
    }
}

/// Lowercased SNI host from a ClientHello, if one can be read (including from a
/// truncated first segment). `None` when the ClientHello has no readable SNI.
fn sni_target(payload: &[u8]) -> Option<String> {
    let loc = find_sni(payload)?;
    let name = std::str::from_utf8(payload.get(loc.host)?)
        .ok()?
        .trim()
        .to_ascii_lowercase();
    (!name.is_empty()).then_some(name)
}

impl Engine {
    fn log_discovery(&self, target: &str, ev: &DiscoveryEvent, phase: NetPhase) {
        let redacted = redacted_target(target);
        let (level, message) = match ev {
            DiscoveryEvent::Noted => return,
            DiscoveryEvent::NotBlocked => ("info", "not blocked (passthrough)".to_string()),
            DiscoveryEvent::Blocked => ("info", "blocked; starting strategy discovery".to_string()),
            DiscoveryEvent::ProbeSkipped { via } => (
                "info",
                format!("probe skipped; trying seed tier {}", via.as_str()),
            ),
            DiscoveryEvent::NextCandidate { tried, total } => {
                ("info", format!("candidate failed; tried {tried}/{total}"))
            }
            DiscoveryEvent::Promoted {
                strategy,
                after,
                via_seed,
            } => (
                "info",
                format!(
                    "promoted {strategy} after {after} success(es) via {}",
                    via_seed
                        .map(|t| t.as_str().to_string())
                        .unwrap_or_else(|| "grid_sweep".to_string())
                ),
            ),
            DiscoveryEvent::Demoted { strategy } => {
                ("warn", format!("active strategy demoted: {strategy}"))
            }
            DiscoveryEvent::InheritanceFailed { parent } => (
                "warn",
                format!(
                    "inherited strategy from {parent} failed; falling back to independent discovery"
                ),
            ),
            DiscoveryEvent::InheritanceRecheckFailed { parent } => (
                "warn",
                format!(
                    "new strategy from {parent} failed verification on this subdomain; keeping current working strategy"
                ),
            ),
            DiscoveryEvent::Exhausted { tried } => (
                "warn",
                format!("grid exhausted after {tried} candidate(s); no strategy works yet"),
            ),
            DiscoveryEvent::Retrying {
                eligible,
                backoff_s,
            } => (
                "info",
                format!("retrying {eligible} candidate(s) after {backoff_s}s backoff"),
            ),
            DiscoveryEvent::Revived { new_total, untried } => (
                "info",
                format!("revived after grid grew to {new_total} ({untried} untried)"),
            ),
            DiscoveryEvent::ActiveFailure { count } => {
                ("warn", format!("active strategy failed ({count} in a row)"))
            }
        };
        match ev {
            DiscoveryEvent::Exhausted { tried } => tracing::warn!(
                target: "bosphorus::discovery",
                tried,
                ?phase,
                "grid EXHAUSTED - no strategy bypassed this target"
            ),
            _ => tracing::info!(
                target: "bosphorus::discovery",
                server = %redacted, ?phase, event = ?ev,
                "discovery update"
            ),
        }
        self.emit_event(level, "discovery", Some(target), message);
    }

    fn log_outcome(
        &self,
        key: &FlowKey,
        server_name: Option<&str>,
        outcome: FlowOutcome,
        via: &str,
    ) {
        log_outcome(key, server_name, outcome, via);
        let level = if matches!(outcome, FlowOutcome::Success) {
            "info"
        } else {
            "warn"
        };
        self.emit_event(
            level,
            "flow",
            server_name,
            format!("flow classified: {outcome:?} ({via})"),
        );
    }
}

fn redacted_target(target: &str) -> String {
    // B5: avoid leaking visited hostnames/SNI in logs/profiles-adjacent telemetry.
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in target.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("host#{h:016x}")
}

/// Per-network learned DNS sinkhole IP list, stored beside the discovery
/// profile so a restarted service does not have to re-learn the same sinkhole.
fn dns_sinkholes_path(dir: &std::path::Path, net_key: &str) -> std::path::PathBuf {
    dir.join(format!(
        "dns-sinkholes-{}.json",
        crate::profile::persist::sanitize(net_key)
    ))
}

/// Apply each item's checksum op, then inject the batch in order.
fn emit_batch(
    sink: &mut dyn PacketSink,
    batch: &mut SendBatch,
    stats: &mut RunStats,
) -> Result<(), CoreError> {
    for item in &mut batch.items {
        match item.checksum {
            ChecksumOp::Recompute => {
                sink.recalc_checksums(&mut item.bytes, &mut item.meta, ChecksumWhich::IpAndL4)?;
            }
            ChecksumOp::RecomputeThenBreakTcp => {
                sink.recalc_checksums(&mut item.bytes, &mut item.meta, ChecksumWhich::IpAndL4)?;
                break_tcp_checksum(&mut item.bytes);
                // meta.tcp_checksum_valid stays true: claim it's valid so the
                // backend does not "fix" our deliberate corruption on send.
            }
            ChecksumOp::Keep => {}
        }
    }
    sink.inject_batch(batch)?;
    stats.batches += 1;
    stats.injected += batch.items.len() as u64;
    Ok(())
}

/// GoodbyeDPI `--wrong-chksum`: `Checksum = htons(ntohs(Checksum) - 1)`.
fn break_tcp_checksum(bytes: &mut [u8]) {
    let Ok(v) = PacketView::parse(bytes) else {
        return;
    };
    if !v.is_tcp() {
        return;
    }
    let off = v.l4_header_range().start + 16;
    if off + 2 <= bytes.len() {
        let c = u16::from_be_bytes([bytes[off], bytes[off + 1]]);
        bytes[off..off + 2].copy_from_slice(&c.wrapping_sub(1).to_be_bytes());
    }
}

fn panic_message(payload: &(dyn Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "non-string panic payload".to_string()
    }
}

/// Record the destination when a verdict is proof of an in-path censor.
///
/// Only the two reset verdicts qualify. A `Blackhole` is indistinguishable from
/// ordinary packet loss, and treating one as proof would cost the destination
/// its HTTP/3 over what may have been a dropped packet.
fn note_if_censored(censored: &CensoredIps, key: &FlowKey, outcome: FlowOutcome, now: Instant) {
    if matches!(outcome, FlowOutcome::DpiReset | FlowOutcome::LateReset) {
        censored.note(key.server_ip, now);
    }
}

fn log_outcome(key: &FlowKey, server_name: Option<&str>, outcome: FlowOutcome, via: &str) {
    let server = server_name
        .map(redacted_target)
        .unwrap_or_else(|| "?".to_owned());
    tracing::info!(
        target: "bosphorus::conntrack",
        server = %server,
        server_ip = %key.server_ip,
        client_port = key.client_port,
        ?outcome,
        via,
        "flow classified"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source_sink::{Captured, RawAddr};
    use crate::strategy::FAKE_HTTPS_REQUEST;

    struct VecSource {
        packets: Vec<(Vec<u8>, bool)>, // (bytes, outbound)
        idx: usize,
    }
    impl PacketSource for VecSource {
        fn recv<'b>(&mut self, buf: &'b mut [u8]) -> Result<Captured<'b>, CoreError> {
            if self.idx >= self.packets.len() {
                return Err(CoreError::SourceShutdown);
            }
            let (p, outbound) = &self.packets[self.idx];
            self.idx += 1;
            buf[..p.len()].copy_from_slice(p);
            Ok(Captured {
                data: &mut buf[..p.len()],
                meta: CaptureMeta {
                    outbound: *outbound,
                    raw: RawAddr::default(),
                    ..Default::default()
                },
            })
        }
        fn shutdown(&mut self) -> Result<(), CoreError> {
            Ok(())
        }
    }

    #[derive(Default)]
    struct RecSink {
        injected: Vec<Vec<u8>>,
        recalc_calls: usize,
    }
    impl PacketSink for RecSink {
        fn inject(&mut self, packet: &[u8], _meta: &CaptureMeta) -> Result<(), CoreError> {
            self.injected.push(packet.to_vec());
            Ok(())
        }
        fn drop_packet(&mut self, _meta: &CaptureMeta) -> Result<(), CoreError> {
            Ok(())
        }
        fn inject_batch(&mut self, batch: &SendBatch) -> Result<(), CoreError> {
            for it in &batch.items {
                self.injected.push(it.bytes.clone());
            }
            Ok(())
        }
        fn recalc_checksums(
            &mut self,
            _packet: &mut [u8],
            _meta: &mut CaptureMeta,
            _which: ChecksumWhich,
        ) -> Result<(), CoreError> {
            self.recalc_calls += 1;
            Ok(())
        }
    }

    fn clienthello_pkt() -> Vec<u8> {
        let mut p = vec![
            0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 6, 0, 0, 10, 0, 0, 5, 93, 184, 216, 34,
        ];
        p.extend_from_slice(&[0x30, 0x39, 0x01, 0xbb]); // 12345 -> 443
        p.extend_from_slice(&1_000u32.to_be_bytes());
        p.extend_from_slice(&2_000u32.to_be_bytes());
        p.extend_from_slice(&[0x50, 0x18, 0xff, 0xff, 0, 0, 0, 0]);
        p.extend_from_slice(&[
            0x16, 0x03, 0x01, 0x00, 0x0a, 0x01, 0x00, 0x00, 0x06, 0x03, 0x03, 0xAA, 0xBB, 0xCC,
        ]);
        let total = p.len() as u16;
        p[2..4].copy_from_slice(&total.to_be_bytes());
        p
    }

    /// ClientHello (one segment) with a `server_name` extension, IPv4/TCP
    /// 10.0.0.5:<sport> -> 93.184.216.34:443.
    fn ch_with_sni(host: &str, sport: u16) -> Vec<u8> {
        let h = host.as_bytes();
        let mut ext = Vec::new();
        ext.extend_from_slice(&((3 + h.len()) as u16).to_be_bytes());
        ext.push(0);
        ext.extend_from_slice(&(h.len() as u16).to_be_bytes());
        ext.extend_from_slice(h);
        let mut exts = Vec::new();
        exts.extend_from_slice(&0u16.to_be_bytes());
        exts.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        exts.extend_from_slice(&ext);
        let mut hb = Vec::new();
        hb.extend_from_slice(&[0x03, 0x03]);
        hb.extend_from_slice(&[0x11; 32]);
        hb.push(0);
        hb.extend_from_slice(&2u16.to_be_bytes());
        hb.extend_from_slice(&[0x13, 0x01]);
        hb.push(1);
        hb.push(0);
        hb.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        hb.extend_from_slice(&exts);
        let mut hs = vec![0x01];
        let l = hb.len() as u32;
        hs.extend_from_slice(&[(l >> 16) as u8, (l >> 8) as u8, l as u8]);
        hs.extend_from_slice(&hb);
        let mut tls = vec![0x16, 0x03, 0x01];
        tls.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        tls.extend_from_slice(&hs);
        let mut p = vec![
            0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 6, 0, 0, 10, 0, 0, 5, 93, 184, 216, 34,
        ];
        p.extend_from_slice(&sport.to_be_bytes());
        p.extend_from_slice(&[0x01, 0xbb]);
        p.extend_from_slice(&1_000u32.to_be_bytes());
        p.extend_from_slice(&[0, 0, 0, 0, 0x50, 0x18, 0xff, 0xff, 0, 0, 0, 0]);
        p.extend_from_slice(&tls);
        let total = p.len() as u16;
        p[2..4].copy_from_slice(&total.to_be_bytes());
        p
    }

    /// `ch_with_sni` but to an arbitrary destination port (bytes 22..24 of the
    /// IPv4/TCP fixture). Checksums are unverified by `PacketView` / the test
    /// sink, so no recompute is needed.
    fn ch_with_sni_dport(host: &str, sport: u16, dport: u16) -> Vec<u8> {
        let mut p = ch_with_sni(host, sport);
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p
    }

    /// Inbound TCP packet 93.184.216.34:443 -> 10.0.0.5:<sport> with `flags`.
    fn inbound_tcp(sport: u16, flags: u8, payload: &[u8]) -> Vec<u8> {
        inbound_tcp_ttl(sport, 64, flags, payload)
    }
    fn inbound_tcp_ttl(sport: u16, ttl: u8, flags: u8, payload: &[u8]) -> Vec<u8> {
        let mut p = vec![
            0x45, 0, 0, 0, 0, 0, 0x40, 0, ttl, 6, 0, 0, 93, 184, 216, 34, 10, 0, 0, 5,
        ];
        p.extend_from_slice(&[0x01, 0xbb]);
        p.extend_from_slice(&sport.to_be_bytes());
        p.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
        p.extend_from_slice(payload);
        let total = p.len() as u16;
        p[2..4].copy_from_slice(&total.to_be_bytes());
        p
    }

    fn inbound_rst(sport: u16) -> Vec<u8> {
        inbound_tcp(sport, 0x04, &[])
    }
    fn inbound_serverhello(sport: u16) -> Vec<u8> {
        inbound_tcp(sport, 0x18, &[0x16, 0x03, 0x03, 0x00, 0x05, 0x02])
    }
    /// Real inbound application data — confirms a handshake `Success` without
    /// waiting out the `app_grace` window.
    fn inbound_appdata(sport: u16) -> Vec<u8> {
        inbound_tcp(
            sport,
            0x18,
            &[0x17, 0x03, 0x03, 0x00, 0x03, 0xaa, 0xbb, 0xcc],
        )
    }

    #[test]
    fn non_ip_packets_pass_through_unchanged() {
        let pkts = vec![(vec![1u8, 2, 3], true), (vec![9u8; 40], false)];
        let mut src = VecSource {
            packets: pkts.clone(),
            idx: 0,
        };
        let mut sink = RecSink::default();
        let engine = Engine::new(EvasionConfig::default());
        let stats = engine
            .run_main(&mut src, &mut sink, &StopFlag::new())
            .unwrap();

        assert_eq!(stats.packets, 2);
        assert_eq!(stats.dropped, 0);
        assert_eq!(sink.injected, vec![vec![1u8, 2, 3], vec![9u8; 40]]);
    }

    #[test]
    fn forced_strategy_gets_fake_plus_two_segments_and_conntrack_state() {
        let engine = Engine::new_with_strategy(EvasionConfig::default(), Strategy::m4_fixed());
        let mut ch = clienthello_pkt();
        let mut meta = CaptureMeta {
            outbound: true,
            ..Default::default()
        };
        let mut out = SendBatch::new();

        let decision = engine.process(&mut ch, &mut meta, &mut out);
        assert_eq!(decision, Decision::ForwardBatchOnly);
        assert_eq!(out.len(), 3);

        // conntrack recorded the (original) ClientHello.
        let key = FlowKey {
            client_ip: "10.0.0.5".parse().unwrap(),
            client_port: 12345,
            server_ip: "93.184.216.34".parse().unwrap(),
            server_port: 443,
        };
        assert!(engine
            .flows()
            .peek(&key, |st| st.client_hello_seen)
            .unwrap());

        // Batch: fake, then two real segments.
        let f = PacketView::parse(&out.items[0].bytes).unwrap();
        assert_eq!(f.payload(), FAKE_HTTPS_REQUEST);
        let s0 = PacketView::parse(&out.items[1].bytes).unwrap();
        let s1 = PacketView::parse(&out.items[2].bytes).unwrap();
        assert_eq!(s0.payload().len(), 2);
        assert_eq!([s0.payload(), s1.payload()].concat().len(), 14);
    }

    #[test]
    fn run_main_recalculates_checksums_for_the_batch() {
        let mut src = VecSource {
            packets: vec![(clienthello_pkt(), true)],
            idx: 0,
        };
        let mut sink = RecSink::default();
        let engine = Engine::new_with_strategy(EvasionConfig::default(), Strategy::m4_fixed());

        let stats = engine
            .run_main(&mut src, &mut sink, &StopFlag::new())
            .unwrap();

        assert_eq!(sink.recalc_calls, 3, "one per batch item");
        assert_eq!(sink.injected.len(), 3);
        assert_eq!(stats.batches, 1);
        assert_eq!(stats.dropped, 1); // original replaced
    }

    fn out_meta() -> CaptureMeta {
        CaptureMeta {
            outbound: true,
            ..Default::default()
        }
    }
    fn in_meta() -> CaptureMeta {
        CaptureMeta {
            outbound: false,
            ..Default::default()
        }
    }

    #[test]
    fn discovery_probes_then_enters_discover_after_a_dpi_reset() {
        let engine = Engine::new(EvasionConfig::default());

        // 1) first ClientHello for a fresh target -> Probe control, unchanged.
        let mut ch = ch_with_sni("updates.discord.com", 40001);
        let mut out = SendBatch::new();
        assert_eq!(
            engine.process(&mut ch, &mut out_meta(), &mut out),
            Decision::ForwardOriginal
        );
        assert!(out.is_empty());
        assert_eq!(engine.discovery_summary()[0].phase, NetPhase::Probe);
        assert_eq!(engine.discovery_summary()[0].key, "updates.discord.com");

        // 2) DPI RST for that flow -> discovery learns the target is blocked.
        engine.process(
            &mut inbound_rst(40001),
            &mut in_meta(),
            &mut SendBatch::new(),
        );
        assert_eq!(engine.discovery_summary()[0].phase, NetPhase::Discover);

        // 3) next ClientHello (new port = new flow) -> a grid candidate is applied.
        let mut ch2 = ch_with_sni("updates.discord.com", 40002);
        let mut out2 = SendBatch::new();
        assert_eq!(
            engine.process(&mut ch2, &mut out_meta(), &mut out2),
            Decision::ForwardBatchOnly
        );
        assert_eq!(out2.len(), 3);
    }

    #[test]
    fn discovery_promotes_a_working_strategy() {
        // promote_after_success = 2 by default.
        let engine = Engine::new(EvasionConfig::default());

        // Probe fails -> Discover.
        engine.process(
            &mut ch_with_sni("blocked.example", 41000),
            &mut out_meta(),
            &mut SendBatch::new(),
        );
        engine.process(
            &mut inbound_rst(41000),
            &mut in_meta(),
            &mut SendBatch::new(),
        );
        assert_eq!(engine.discovery_summary()[0].phase, NetPhase::Discover);

        // Two fresh connections, each: candidate applied, then ServerHello +
        // real app data -> Success (the grace window is short-circuited by the
        // inbound `0x17`).
        for (i, port) in [41001u16, 41002].into_iter().enumerate() {
            let mut c = ch_with_sni("blocked.example", port);
            let mut o = SendBatch::new();
            assert_eq!(
                engine.process(&mut c, &mut out_meta(), &mut o),
                Decision::ForwardBatchOnly,
                "iteration {i}"
            );
            engine.process(
                &mut inbound_serverhello(port),
                &mut in_meta(),
                &mut SendBatch::new(),
            );
            engine.process(
                &mut inbound_appdata(port),
                &mut in_meta(),
                &mut SendBatch::new(),
            );
        }

        let s = engine.discovery_summary();
        let ts = s.iter().find(|t| t.key == "blocked.example").unwrap();
        assert_eq!(ts.phase, NetPhase::Active);
        assert!(ts.active.is_some(), "a strategy was promoted");
        assert!(ts.best.is_some());
    }

    #[test]
    fn discovery_progress_persists_across_engine_restarts() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = || EvasionConfig {
            profile: Some(crate::config::ProfilePaths {
                dir: dir.path().to_path_buf(),
                net_key: "test".into(),
            }),
            ..Default::default()
        };

        // Session 1: block a target, fail two candidates, persist on shutdown.
        {
            let e = Engine::new(cfg());
            e.process(
                &mut ch_with_sni("blocked.example", 47001),
                &mut out_meta(),
                &mut SendBatch::new(),
            );
            e.process(
                &mut inbound_rst(47001),
                &mut in_meta(),
                &mut SendBatch::new(),
            ); // -> Discover
            for port in [47002u16, 47003] {
                e.process(
                    &mut ch_with_sni("blocked.example", port),
                    &mut out_meta(),
                    &mut SendBatch::new(),
                );
                e.process(
                    &mut inbound_rst(port),
                    &mut in_meta(),
                    &mut SendBatch::new(),
                );
            }
            assert!(e.discovery_summary()[0].tried >= 2);
            e.persist_now();
        }

        // Session 2: a fresh Engine on the same profile dir resumes mid-sweep.
        {
            let e = Engine::new(cfg());
            let s = e.discovery_summary();
            let ts = s
                .iter()
                .find(|t| t.key == "blocked.example")
                .expect("target restored from disk");
            assert!(
                ts.tried >= 2,
                "sweep progress restored (tried={})",
                ts.tried
            );
            assert!(ts.from_disk);
        }
    }

    #[test]
    fn forced_multi_part_fragment_emits_n_plus_one_segments() {
        use crate::strategy::model::{FragmentSpec, SendOrder, SplitAnchor, Strategy};
        let strat = Strategy {
            fake: None,
            fragment: Some(FragmentSpec {
                anchors: vec![
                    SplitAnchor::AbsoluteOffset(1),
                    SplitAnchor::TlsRecordStart,
                    SplitAnchor::SniStart,
                ],
                reverse: false,
            }),
            order: SendOrder::FakeThenReal,
            tls_pad: None,
        };
        let engine = Engine::new_with_strategy(EvasionConfig::default(), strat);
        let mut ch = ch_with_sni("updates.discord.com", 46001);
        let mut meta = CaptureMeta {
            outbound: true,
            ..Default::default()
        };
        let mut out = SendBatch::new();
        assert_eq!(
            engine.process(&mut ch, &mut meta, &mut out),
            Decision::ForwardBatchOnly
        );
        assert_eq!(out.len(), 4, "3 cut points -> 4 segments, no fake");

        let orig = ch_with_sni("updates.discord.com", 46001);
        let orig_payload = PacketView::parse(&orig).unwrap().payload().to_vec();
        let cat: Vec<u8> = out
            .items
            .iter()
            .flat_map(|i| PacketView::parse(&i.bytes).unwrap().payload().to_vec())
            .collect();
        assert_eq!(
            cat, orig_payload,
            "segments reassemble to the original ClientHello"
        );
    }

    #[test]
    fn concurrent_clienthellos_to_one_target_explore_distinct_candidates() {
        let engine = Engine::new(EvasionConfig::default());

        // Probe fails -> Discover.
        engine.process(
            &mut ch_with_sni("updates.discord.com", 45001),
            &mut out_meta(),
            &mut SendBatch::new(),
        );
        engine.process(
            &mut inbound_rst(45001),
            &mut in_meta(),
            &mut SendBatch::new(),
        );
        assert_eq!(engine.discovery_summary()[0].phase, NetPhase::Discover);

        // Two fresh connections, no verdict in between.
        let mut a = ch_with_sni("updates.discord.com", 45002);
        let mut oa = SendBatch::new();
        assert_eq!(
            engine.process(&mut a, &mut out_meta(), &mut oa),
            Decision::ForwardBatchOnly
        );

        let mut b = ch_with_sni("updates.discord.com", 45003);
        let mut ob = SendBatch::new();
        assert_eq!(
            engine.process(&mut b, &mut out_meta(), &mut ob),
            Decision::ForwardBatchOnly
        );

        // Both are counted in flight and they used different candidates.
        let ts = &engine.discovery_summary()[0];
        assert_eq!(ts.in_flight, 2, "two unresolved explores tracked");
        assert_ne!(
            oa.items.iter().map(|i| i.bytes.clone()).collect::<Vec<_>>(),
            ob.items.iter().map(|i| i.bytes.clone()).collect::<Vec<_>>(),
            "concurrent connections swept different candidates, not the same one twice"
        );
    }

    #[test]
    fn fragmented_clienthello_stays_under_one_target_key() {
        let engine = Engine::new(EvasionConfig::default());

        // Connection A: SNI readable -> target "updates.discord.com", then blocked.
        engine.process(
            &mut ch_with_sni("updates.discord.com", 42001),
            &mut out_meta(),
            &mut SendBatch::new(),
        );
        engine.process(
            &mut inbound_rst(42001),
            &mut in_meta(),
            &mut SendBatch::new(),
        );
        assert_eq!(engine.discovery_summary()[0].phase, NetPhase::Discover);

        // Connection B: SAME server, but the captured ClientHello segment has no
        // SNI (extensions past the truncation). Must not be mutated and must not
        // create an IP-keyed target.
        let mut b = ch_with_sni("updates.discord.com", 42002);
        b.truncate(92); // 40 (ip+tcp) + 52 (through the extensions-length field)
        let tl = b.len() as u16;
        b[2..4].copy_from_slice(&tl.to_be_bytes());
        let mut out = SendBatch::new();
        assert_eq!(
            engine.process(&mut b, &mut out_meta(), &mut out),
            Decision::ForwardOriginal
        );
        assert!(out.is_empty(), "no-SNI ClientHello must not be mutated");

        let s = engine.discovery_summary();
        assert_eq!(
            s.len(),
            1,
            "exactly one discovery target — no IP-keyed junk"
        );
        assert_eq!(s[0].key, "updates.discord.com");

        // Connection C: full SNI again -> the same target keeps sweeping.
        let mut c = ch_with_sni("updates.discord.com", 42003);
        let mut oc = SendBatch::new();
        assert_eq!(
            engine.process(&mut c, &mut out_meta(), &mut oc),
            Decision::ForwardBatchOnly
        );
        assert_eq!(engine.discovery_summary().len(), 1);
    }

    #[test]
    fn strategy_applies_on_any_tcp_port_by_default_and_restricted_mode_keeps_allowlist() {
        let engine = Engine::new_with_strategy(EvasionConfig::default(), Strategy::m4_fixed());

        // *.discord.media voice signalling rides Cloudflare's 2096 - must be mutated.
        let mut ch = ch_with_sni_dport("c-fra07.discord.media", 48001, 2096);
        let mut out = SendBatch::new();
        assert_eq!(
            engine.process(&mut ch, &mut out_meta(), &mut out),
            Decision::ForwardBatchOnly
        );
        assert!(!out.is_empty(), "strategy not applied on port 2096");

        // Default is port-agnostic: even an unusual TLS port gets the strategy.
        let mut other = ch_with_sni_dport("example.com", 48002, 8080);
        let mut o2 = SendBatch::new();
        assert_eq!(
            engine.process(&mut other, &mut out_meta(), &mut o2),
            Decision::ForwardBatchOnly
        );
        assert!(
            !o2.is_empty(),
            "strategy must also apply on custom port 8080"
        );

        // Explicit port-restricted mode still leaves non-listed ports alone.
        let restricted = EvasionConfig {
            capture_all_tls_ports: false,
            ..Default::default()
        };
        let engine = Engine::new_with_strategy(restricted, Strategy::m4_fixed());
        let mut limited = ch_with_sni_dport("example.com", 48003, 8080);
        let mut o3 = SendBatch::new();
        assert_eq!(
            engine.process(&mut limited, &mut out_meta(), &mut o3),
            Decision::ForwardOriginal
        );
        assert!(o3.is_empty());
    }

    #[test]
    fn clienthello_retransmit_after_strategy_reapplies_same_strategy() {
        let engine = Engine::new_with_strategy(EvasionConfig::default(), Strategy::m4_fixed());

        // First ClientHello -> strategy applied.
        let mut ch = ch_with_sni("blocked.example", 43001);
        let mut o1 = SendBatch::new();
        assert_eq!(
            engine.process(&mut ch, &mut out_meta(), &mut o1),
            Decision::ForwardBatchOnly
        );
        assert!(!o1.is_empty());

        // Same flow, another ClientHello (a retransmit) -> the same candidate is
        // re-applied, so a lost first mutation does not leave a bare ClientHello
        // for the DPI to reset.
        let mut ch2 = ch_with_sni("blocked.example", 43001);
        let mut o2 = SendBatch::new();
        assert_eq!(
            engine.process(&mut ch2, &mut out_meta(), &mut o2),
            Decision::ForwardBatchOnly
        );
        assert!(!o2.is_empty());

        // Attribution stays on the original trial: the flow still has exactly
        // one trial record and no second assignment was made.
        let key = FlowKey {
            client_ip: "10.0.0.5".parse().unwrap(),
            client_port: 43001,
            server_ip: "93.184.216.34".parse().unwrap(),
            server_port: 443,
        };
        assert_eq!(
            engine
                .flows()
                .peek(&key, |st| st.trial)
                .flatten()
                .map(|t| t.id),
            Some(Some(Strategy::m4_fixed().id()))
        );
    }

    #[test]
    fn windows_synack_ttl_reaches_conntrack_for_gating() {
        // Overlap-family gating itself is unit-tested in discovery/scheduler;
        // here we only confirm the engine plumbs the SYN-ACK initial TTL through
        // to `remote_initial_ttl` (which `assign` reads).
        let engine = Engine::new(EvasionConfig::default());
        engine.process(
            &mut inbound_tcp_ttl(44001, 120, 0x12, &[]),
            &mut in_meta(),
            &mut SendBatch::new(),
        );
        let key = FlowKey {
            client_ip: "10.0.0.5".parse().unwrap(),
            client_port: 44001,
            server_ip: "93.184.216.34".parse().unwrap(),
            server_port: 443,
        };
        assert_eq!(
            engine
                .flows()
                .peek(&key, |st| st.remote_initial_ttl)
                .flatten(),
            Some(128)
        );
    }

    #[test]
    fn break_tcp_checksum_decrements_the_field() {
        let mut pkt = clienthello_pkt();
        let off = {
            let v = PacketView::parse(&pkt).unwrap();
            v.l4_header_range().start + 16
        };
        pkt[off] = 0x12;
        pkt[off + 1] = 0x34;
        break_tcp_checksum(&mut pkt);
        assert_eq!(&pkt[off..off + 2], &[0x12, 0x33]);
    }

    #[test]
    fn wrong_checksum_strategy_runs_through_emit_batch() {
        use crate::strategy::model::{
            DesyncMethod, FakePayload, FakeSpec, FragmentSpec, SendOrder, SplitAnchor, Strategy,
        };
        let strat = Strategy {
            fake: Some(FakeSpec {
                desync: DesyncMethod::WrongChecksum,
                ttl: None,
                payload: FakePayload::StaticClientHello,
                repeats: 1,
            }),
            fragment: Some(FragmentSpec::one(SplitAnchor::AbsoluteOffset(2), false)),
            order: SendOrder::FakeThenReal,
            tls_pad: None,
        };
        let mut src = VecSource {
            packets: vec![(clienthello_pkt(), true)],
            idx: 0,
        };
        let mut sink = RecSink::default();
        let engine = Engine::new_with_strategy(EvasionConfig::default(), strat);

        let stats = engine
            .run_main(&mut src, &mut sink, &StopFlag::new())
            .unwrap();
        assert_eq!(sink.injected.len(), 3);
        assert_eq!(sink.recalc_calls, 3); // break op still recalcs first
        assert_eq!(stats.batches, 1);
    }

    // --- live NetKey rebind (sub-step 2) -----------------------------------

    /// A `NetKeyFn` whose returned key the test flips at will.
    fn cell_provider(initial: &str) -> (crate::engine::NetKeyFn, Arc<Mutex<String>>) {
        let cell = Arc::new(Mutex::new(initial.to_string()));
        let c = cell.clone();
        let f: crate::engine::NetKeyFn = Arc::new(move || {
            let k = c.lock().clone();
            crate::engine::NetworkIdentity::new(format!("human-{k}"), k)
        });
        (f, cell)
    }

    fn live_engine(dir: &std::path::Path, initial_key: &str) -> (Arc<Engine>, Arc<Mutex<String>>) {
        let (provider, cell) = cell_provider(initial_key);
        let cfg = EvasionConfig {
            profile: Some(crate::config::ProfilePaths {
                dir: dir.to_path_buf(),
                net_key: initial_key.into(),
            }),
            ..Default::default()
        };
        (Arc::new(Engine::with_live_netkey(cfg, provider)), cell)
    }

    #[test]
    fn rebind_swaps_session_and_clears_flows() {
        let dir = tempfile::tempdir().unwrap();
        let (engine, cell) = live_engine(dir.path(), "keyA");

        // keyA session: block a target -> it has discovery + flow state.
        engine.process(
            &mut ch_with_sni("blocked.example", 51001),
            &mut out_meta(),
            &mut SendBatch::new(),
        );
        engine.process(
            &mut inbound_rst(51001),
            &mut in_meta(),
            &mut SendBatch::new(),
        );
        engine.process(
            &mut ch_with_sni("blocked.example", 51002),
            &mut out_meta(),
            &mut SendBatch::new(),
        );
        assert!(engine.flows().stats().0 > 0, "flows populated");
        assert!(!engine.discovery_summary().is_empty(), "keyA has a target");
        assert_eq!(engine.current_profile().unwrap().net_key, "keyA");

        // Network changes to keyB.
        *cell.lock() = "keyB".into();
        let t0 = Instant::now();
        engine.mark_netkey_dirty();
        engine.tick(t0 + Duration::from_secs(10));

        assert_eq!(
            engine.current_profile().unwrap().net_key,
            "keyB",
            "session swapped"
        );
        assert_eq!(
            engine.flows().stats().0,
            0,
            "stale conntrack cleared on rebind"
        );
        assert!(
            engine.discovery_summary().is_empty(),
            "fresh session for keyB (nothing on disk)"
        );
        assert!(
            crate::profile::persist::profile_path(dir.path(), "keyA").exists(),
            "old network's learned state flushed to its own file on the way out"
        );
    }

    /// NetKey drift must not import another network's learned state. The old
    /// file stays readable for its own key, but a fresh key starts empty.
    #[test]
    fn startup_does_not_adopt_an_orphaned_profile_on_netkey_drift() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_old = EvasionConfig {
            profile: Some(crate::config::ProfilePaths {
                dir: dir.path().to_path_buf(),
                net_key: "oldkey".into(),
            }),
            ..Default::default()
        };
        let old = Engine::new(cfg_old);
        old.process(
            &mut ch_with_sni("learned.example", 54001),
            &mut out_meta(),
            &mut SendBatch::new(),
        );
        old.process(
            &mut inbound_rst(54001),
            &mut in_meta(),
            &mut SendBatch::new(),
        );
        old.persist_now();
        assert!(crate::profile::persist::profile_path(dir.path(), "oldkey").exists());

        let cfg_new = EvasionConfig {
            profile: Some(crate::config::ProfilePaths {
                dir: dir.path().to_path_buf(),
                net_key: "newkey".into(),
            }),
            ..Default::default()
        };
        let fresh = Engine::new(cfg_new);
        assert!(
            !fresh
                .discovery_summary()
                .iter()
                .any(|t| t.key == "learned.example"),
            "another network's Active/sweep state must not be adopted"
        );
        assert!(
            crate::profile::persist::profile_path(dir.path(), "oldkey").exists(),
            "the old profile is never deleted by a drift"
        );
    }

    #[test]
    fn maybe_rebind_debounces() {
        let dir = tempfile::tempdir().unwrap();
        let (engine, cell) = live_engine(dir.path(), "keyA");
        *cell.lock() = "keyB".into();
        let t0 = Instant::now();
        engine.mark_netkey_dirty();

        engine.tick(t0 + Duration::from_secs(2)); // inside the 5s debounce
        assert_eq!(
            engine.current_profile().unwrap().net_key,
            "keyA",
            "still settling"
        );

        engine.tick(t0 + Duration::from_secs(8)); // quiet period elapsed
        assert_eq!(
            engine.current_profile().unwrap().net_key,
            "keyB",
            "rebound after debounce"
        );
    }

    #[test]
    fn maybe_rebind_noop_when_key_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let (engine, _cell) = live_engine(dir.path(), "keyA"); // provider keeps returning keyA

        engine.process(
            &mut ch_with_sni("blocked.example", 52001),
            &mut out_meta(),
            &mut SendBatch::new(),
        );
        let flows_before = engine.flows().stats().0;
        assert!(flows_before > 0);

        let t0 = Instant::now();
        engine.mark_netkey_dirty();
        engine.tick(t0 + Duration::from_secs(8)); // debounce passed; recompute == "keyA"

        assert_eq!(engine.current_profile().unwrap().net_key, "keyA");
        assert_eq!(
            engine.flows().stats().0,
            flows_before,
            "no rebind -> flows untouched"
        );
        assert!(
            !engine.netkey_dirty.load(Ordering::Relaxed),
            "dirty cleared on a same-key recompute"
        );
    }

    #[test]
    fn same_key_epoch_change_puts_active_strategies_on_probation() {
        let dir = tempfile::tempdir().unwrap();
        let (engine, _cell) = live_engine(dir.path(), "keyA");

        engine.process(
            &mut ch_with_sni("open.example", 52501),
            &mut out_meta(),
            &mut SendBatch::new(),
        );
        engine.process(
            &mut inbound_appdata(52501),
            &mut in_meta(),
            &mut SendBatch::new(),
        );
        assert_eq!(
            engine.target_phase("open.example"),
            Some(NetPhase::Active),
            "naked probe succeeded"
        );
        assert!(!engine.discovery_summary()[0].probation);

        // Route/DNS notification while the NetKey stays the same.
        engine.mark_netkey_dirty();
        engine.tick(Instant::now() + Duration::from_secs(8));

        assert_eq!(
            engine.current_profile().unwrap().net_key,
            "keyA",
            "no rebind for the same key"
        );
        assert!(
            engine.discovery_summary()[0].probation,
            "active strategy must prove itself again after the epoch change"
        );
    }

    #[test]
    fn maybe_rebind_respects_min_interval() {
        let dir = tempfile::tempdir().unwrap();
        let (engine, cell) = live_engine(dir.path(), "keyA");

        // First change A -> B rebinds at t0+8s.
        *cell.lock() = "keyB".into();
        let t0 = Instant::now();
        engine.mark_netkey_dirty();
        engine.tick(t0 + Duration::from_secs(8));
        assert_eq!(engine.current_profile().unwrap().net_key, "keyB");

        // Second change B -> C only 12s after the last rebind: rate-limited.
        *cell.lock() = "keyC".into();
        engine.mark_netkey_dirty();
        engine.tick(t0 + Duration::from_secs(20)); // 20 - 8 = 12s < 30s
        assert_eq!(
            engine.current_profile().unwrap().net_key,
            "keyB",
            "rate-limited, not yet rebound"
        );
        assert!(
            engine.netkey_dirty.load(Ordering::Relaxed),
            "stays armed while rate-limited"
        );

        engine.tick(t0 + Duration::from_secs(45)); // 45 - 8 = 37s >= 30s
        assert_eq!(
            engine.current_profile().unwrap().net_key,
            "keyC",
            "rebinds once the interval elapses"
        );
    }

    #[test]
    fn nonet_session_does_not_persist() {
        let dir = tempfile::tempdir().unwrap();
        let (engine, cell) = live_engine(dir.path(), "keyA");

        engine.process(
            &mut ch_with_sni("blocked.example", 53001),
            &mut out_meta(),
            &mut SendBatch::new(),
        );
        engine.process(
            &mut inbound_rst(53001),
            &mut in_meta(),
            &mut SendBatch::new(),
        );

        // Network lost -> provider returns "nonet".
        *cell.lock() = "nonet".into();
        let t0 = Instant::now();
        engine.mark_netkey_dirty();
        engine.tick(t0 + Duration::from_secs(8));
        assert!(
            engine.current_profile().is_none(),
            "nonet -> no profile path"
        );

        // Learn something on the nonet session, then force writes.
        engine.process(
            &mut ch_with_sni("other.example", 53002),
            &mut out_meta(),
            &mut SendBatch::new(),
        );
        engine.process(
            &mut inbound_rst(53002),
            &mut in_meta(),
            &mut SendBatch::new(),
        );
        engine.persist_now();
        engine.tick(t0 + Duration::from_secs(60)); // maybe_persist path too

        assert!(
            !crate::profile::persist::profile_path(dir.path(), "nonet").exists(),
            "a nonet session must never write a profile file"
        );
        assert!(
            crate::profile::persist::profile_path(dir.path(), "keyA").exists(),
            "keyA's file was flushed on the way into nonet"
        );
    }

    /// A-guarantee: switching networks NEVER destroys another network's saved
    /// profile. Drive keyA -> keyB -> keyA -> keyB, blocking a distinct target
    /// on each of keyA and keyB, and assert that after the round trips both
    /// files still exist, each parses, and each holds ONLY its own network's
    /// target. `rebind` only ever writes a network's file (atomic temp+rename)
    /// on the way out and reads it on the way in — there is no delete path.
    #[test]
    fn round_trip_between_two_networks_never_loses_either_profile() {
        let dir = tempfile::tempdir().unwrap();
        let (engine, cell) = live_engine(dir.path(), "keyA");
        let t0 = Instant::now();

        // keyA: block a.example -> Discover.
        engine.process(
            &mut ch_with_sni("a.example", 60001),
            &mut out_meta(),
            &mut SendBatch::new(),
        );
        engine.process(
            &mut inbound_rst(60001),
            &mut in_meta(),
            &mut SendBatch::new(),
        );
        assert_eq!(engine.discovery_summary()[0].phase, NetPhase::Discover);

        // A -> B (flushes keyA/a.example to its own file).
        *cell.lock() = "keyB".into();
        engine.mark_netkey_dirty();
        engine.tick(t0 + Duration::from_secs(8));
        assert_eq!(engine.current_profile().unwrap().net_key, "keyB");

        // keyB: block b.example -> Discover.
        engine.process(
            &mut ch_with_sni("b.example", 60002),
            &mut out_meta(),
            &mut SendBatch::new(),
        );
        engine.process(
            &mut inbound_rst(60002),
            &mut in_meta(),
            &mut SendBatch::new(),
        );
        assert_eq!(engine.discovery_summary()[0].phase, NetPhase::Discover);

        // B -> A (flushes keyB/b.example; reloads keyA -> a.example from disk).
        *cell.lock() = "keyA".into();
        engine.mark_netkey_dirty();
        engine.tick(t0 + Duration::from_secs(40)); // 40 - 8 = 32s >= min_rebind_interval
        assert_eq!(engine.current_profile().unwrap().net_key, "keyA");
        let a = engine
            .discovery_summary()
            .into_iter()
            .find(|t| t.key == "a.example")
            .expect("keyA's target survived the round trip and reloaded");
        assert!(a.from_disk);
        assert_eq!(a.phase, NetPhase::Discover);

        // A -> B again (flushes keyA/a.example again; reloads keyB -> b.example).
        *cell.lock() = "keyB".into();
        engine.mark_netkey_dirty();
        engine.tick(t0 + Duration::from_secs(72));
        let b = engine
            .discovery_summary()
            .into_iter()
            .find(|t| t.key == "b.example")
            .expect("keyB's target survived the round trip and reloaded");
        assert!(b.from_disk);

        // Both files intact on disk, each with only its own target.
        let fa = crate::profile::persist::load(dir.path(), "keyA").expect("keyA file parses");
        assert!(fa.targets.iter().any(|t| t.key == "a.example"));
        assert!(
            !fa.targets.iter().any(|t| t.key == "b.example"),
            "keyA's file must never contain keyB's target"
        );
        let fb = crate::profile::persist::load(dir.path(), "keyB").expect("keyB file parses");
        assert!(fb.targets.iter().any(|t| t.key == "b.example"));
        assert!(
            !fb.targets.iter().any(|t| t.key == "a.example"),
            "keyB's file must never contain keyA's target"
        );
    }

    /// The race guard: a `mark_netkey_dirty` that lands *during* a rebind (here
    /// simulated from inside the provider call, which runs after `snap` is
    /// captured) must leave the flag armed so the next tick re-evaluates.
    #[test]
    fn maybe_rebind_keeps_flag_armed_if_signalled_during_rebind() {
        let dir = tempfile::tempdir().unwrap();
        let key_cell = Arc::new(Mutex::new("keyA".to_string()));
        let hook: Arc<std::sync::OnceLock<std::sync::Weak<Engine>>> =
            Arc::new(std::sync::OnceLock::new());
        let fire_during = Arc::new(AtomicBool::new(false));

        let provider: crate::engine::NetKeyFn = {
            let key_cell = key_cell.clone();
            let hook = hook.clone();
            let fire_during = fire_during.clone();
            Arc::new(move || {
                if fire_during.swap(false, Ordering::SeqCst) {
                    if let Some(e) = hook.get().and_then(|w| w.upgrade()) {
                        e.mark_netkey_dirty(); // callback lands mid-rebind
                    }
                }
                let k = key_cell.lock().clone();
                crate::engine::NetworkIdentity::new(format!("human-{k}"), k)
            })
        };
        let cfg = EvasionConfig {
            profile: Some(crate::config::ProfilePaths {
                dir: dir.path().to_path_buf(),
                net_key: "keyA".into(),
            }),
            ..Default::default()
        };
        let engine = Arc::new(Engine::with_live_netkey(cfg, provider));
        hook.set(Arc::downgrade(&engine)).ok();

        *key_cell.lock() = "keyB".into();
        fire_during.store(true, Ordering::SeqCst);
        let t0 = Instant::now();
        engine.mark_netkey_dirty();
        engine.tick(t0 + Duration::from_secs(10));

        assert_eq!(
            engine.current_profile().unwrap().net_key,
            "keyB",
            "the rebind still happened"
        );
        assert!(
            engine.netkey_dirty.load(Ordering::Relaxed),
            "a signal during the rebind must keep the flag armed (snap captured at entry)"
        );

        // No signal this time -> the flag clears on the next (no-op) evaluation.
        engine.tick(t0 + Duration::from_secs(45));
        assert_eq!(engine.current_profile().unwrap().net_key, "keyB");
        assert!(
            !engine.netkey_dirty.load(Ordering::Relaxed),
            "with no signal during, the flag clears"
        );
    }

    // --- QUIC -------------------------------------------------------------

    /// Outbound UDP 10.0.0.5:50000 -> `dst`:443 carrying `payload`, padded to
    /// the 1200 bytes a real QUIC Initial datagram has to reach.
    fn quic_out(dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut p = vec![0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 17, 0, 0, 10, 0, 0, 5];
        p.extend_from_slice(&dst);
        p.extend_from_slice(&50_000u16.to_be_bytes());
        p.extend_from_slice(&[0x01, 0xbb]); // 443
        let udp_len = (8 + 1200) as u16;
        p.extend_from_slice(&udp_len.to_be_bytes());
        p.extend_from_slice(&[0, 0]); // checksum (unverified by PacketView)
        let mut body = payload.to_vec();
        body.resize(1200, 0);
        p.extend_from_slice(&body);
        let total = p.len() as u16;
        p[2..4].copy_from_slice(&total.to_be_bytes());
        p
    }

    /// A v1 Initial: long header, 8-byte DCID, empty SCID.
    fn quic_initial() -> Vec<u8> {
        let mut h = vec![0xC0];
        h.extend_from_slice(&crate::packet::quic::VERSION_1.to_be_bytes());
        h.push(8);
        h.extend_from_slice(&[0xab; 8]);
        h.push(0);
        h
    }

    /// The address `ch_with_sni` / `inbound_rst` use.
    const BLOCKED_DST: [u8; 4] = [93, 184, 216, 34];

    /// Drive a target to a `DpiReset` verdict, which is what marks its address.
    fn provoke_dpi_reset(engine: &Engine, host: &str, sport: u16) {
        engine.process(
            &mut ch_with_sni(host, sport),
            &mut out_meta(),
            &mut SendBatch::new(),
        );
        engine.process(
            &mut inbound_rst(sport),
            &mut in_meta(),
            &mut SendBatch::new(),
        );
    }

    #[test]
    fn quic_to_a_destination_no_censor_touched_is_left_alone() {
        let engine = Engine::new(EvasionConfig::default());
        let mut p = quic_out(BLOCKED_DST, &quic_initial());
        assert_eq!(
            engine.process(&mut p, &mut out_meta(), &mut SendBatch::new()),
            Decision::ForwardOriginal
        );
    }

    #[test]
    fn a_dpi_reset_over_tcp_makes_the_engine_refuse_quic_to_that_destination() {
        let engine = Engine::new(EvasionConfig::default());
        provoke_dpi_reset(&engine, "blocked.example", 40100);

        let mut p = quic_out(BLOCKED_DST, &quic_initial());
        assert_eq!(
            engine.process(&mut p, &mut out_meta(), &mut SendBatch::new()),
            Decision::DropOriginal,
            "the browser has to fall back to TCP for the learned strategy to apply"
        );
    }

    #[test]
    fn only_the_censored_destination_loses_quic() {
        let engine = Engine::new(EvasionConfig::default());
        provoke_dpi_reset(&engine, "blocked.example", 40101);

        let mut elsewhere = quic_out([1, 1, 1, 1], &quic_initial());
        assert_eq!(
            engine.process(&mut elsewhere, &mut out_meta(), &mut SendBatch::new()),
            Decision::ForwardOriginal
        );
    }

    #[test]
    fn established_quic_traffic_to_a_censored_destination_still_flows() {
        let engine = Engine::new(EvasionConfig::default());
        provoke_dpi_reset(&engine, "blocked.example", 40102);

        // A short header — a connection that is already up, which dropping
        // would break outright rather than pushing towards TCP.
        let mut short_header = quic_out(BLOCKED_DST, &[0x40, 0xab, 0xcd]);
        assert_eq!(
            engine.process(&mut short_header, &mut out_meta(), &mut SendBatch::new()),
            Decision::ForwardOriginal
        );

        // Likewise a Handshake packet, which only exists mid-negotiation.
        let mut handshake = quic_out(BLOCKED_DST, &{
            let mut h = quic_initial();
            h[0] = 0xE0;
            h
        });
        assert_eq!(
            engine.process(&mut handshake, &mut out_meta(), &mut SendBatch::new()),
            Decision::ForwardOriginal
        );
    }

    #[test]
    fn the_off_policy_never_refuses_quic() {
        let cfg = EvasionConfig {
            quic: QuicPolicy::Off,
            ..Default::default()
        };
        let engine = Engine::new(cfg);
        provoke_dpi_reset(&engine, "blocked.example", 40103);

        let mut p = quic_out(BLOCKED_DST, &quic_initial());
        assert_eq!(
            engine.process(&mut p, &mut out_meta(), &mut SendBatch::new()),
            Decision::ForwardOriginal
        );
    }

    #[test]
    fn the_all_policy_drops_in_the_driver_so_the_engine_stays_out_of_it() {
        // `QuicPolicy::All` keeps UDP out of the capture filter entirely, so a
        // datagram reaching `process` at all would be a bug in the wiring; the
        // engine must not second-guess it either way.
        let cfg = EvasionConfig {
            quic: QuicPolicy::All,
            ..Default::default()
        };
        let engine = Engine::new(cfg);
        provoke_dpi_reset(&engine, "blocked.example", 40104);

        let mut p = quic_out(BLOCKED_DST, &quic_initial());
        assert_eq!(
            engine.process(&mut p, &mut out_meta(), &mut SendBatch::new()),
            Decision::ForwardOriginal
        );
    }

    #[test]
    fn inbound_quic_is_never_refused() {
        let engine = Engine::new(EvasionConfig::default());
        provoke_dpi_reset(&engine, "blocked.example", 40105);

        let mut p = quic_out(BLOCKED_DST, &quic_initial());
        assert_eq!(
            engine.process(&mut p, &mut in_meta(), &mut SendBatch::new()),
            Decision::ForwardOriginal
        );
    }

    #[test]
    fn a_blackhole_alone_does_not_cost_a_destination_its_quic() {
        // Silence is indistinguishable from packet loss, so it must not be
        // treated as proof of a censor.
        let engine = Engine::new(EvasionConfig::default());
        let t0 = Instant::now();
        engine.process(
            &mut ch_with_sni("quiet.example", 40106),
            &mut out_meta(),
            &mut SendBatch::new(),
        );
        engine.tick(t0 + Duration::from_secs(30)); // verdict timeout -> Blackhole

        let mut p = quic_out(BLOCKED_DST, &quic_initial());
        assert_eq!(
            engine.process(&mut p, &mut out_meta(), &mut SendBatch::new()),
            Decision::ForwardOriginal
        );
    }

    #[test]
    fn rebinding_to_another_network_forgets_what_the_old_one_censored() {
        let key = Arc::new(Mutex::new("keyA".to_string()));
        let k2 = Arc::clone(&key);
        let dir = std::env::temp_dir().join(format!("bosph-quic-rebind-{}", std::process::id()));
        let cfg = EvasionConfig {
            profile: Some(ProfilePaths {
                dir: dir.clone(),
                net_key: "keyA".into(),
            }),
            ..Default::default()
        };
        let engine = Engine::with_live_netkey(
            cfg,
            Arc::new(move || {
                let k = k2.lock().clone();
                crate::engine::NetworkIdentity::new(k.clone(), k)
            }),
        );

        provoke_dpi_reset(&engine, "blocked.example", 40107);
        let mut p = quic_out(BLOCKED_DST, &quic_initial());
        assert_eq!(
            engine.process(&mut p, &mut out_meta(), &mut SendBatch::new()),
            Decision::DropOriginal
        );

        *key.lock() = "keyB".to_string();
        engine.mark_netkey_dirty();
        engine.tick(Instant::now() + Duration::from_secs(10));

        let mut p = quic_out(BLOCKED_DST, &quic_initial());
        assert_eq!(
            engine.process(&mut p, &mut out_meta(), &mut SendBatch::new()),
            Decision::ForwardOriginal,
            "interference is a property of the network that was left behind"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_main_does_not_issue_a_second_verdict_after_sink_failure() {
        use std::cell::Cell;

        struct FailingSink {
            failed: Cell<bool>,
            drops: usize,
            injected: Vec<Vec<u8>>,
        }
        impl PacketSink for FailingSink {
            fn inject(&mut self, packet: &[u8], _meta: &CaptureMeta) -> Result<(), CoreError> {
                if !self.failed.replace(true) {
                    return Err(CoreError::Sink("injected failure".into()));
                }
                self.injected.push(packet.to_vec());
                Ok(())
            }
            fn drop_packet(&mut self, _meta: &CaptureMeta) -> Result<(), CoreError> {
                self.drops += 1;
                Ok(())
            }
            fn inject_batch(&mut self, batch: &SendBatch) -> Result<(), CoreError> {
                for it in &batch.items {
                    self.injected.push(it.bytes.clone());
                }
                Ok(())
            }
            fn recalc_checksums(
                &mut self,
                _packet: &mut [u8],
                _meta: &mut CaptureMeta,
                _which: ChecksumWhich,
            ) -> Result<(), CoreError> {
                Ok(())
            }
        }

        let mut src = VecSource {
            packets: vec![(vec![1, 2, 3], true), (vec![4, 5, 6], true)],
            idx: 0,
        };
        let mut sink = FailingSink {
            failed: Cell::new(false),
            drops: 0,
            injected: Vec::new(),
        };
        let engine = Engine::new(EvasionConfig::default());

        let error = engine
            .run_main(&mut src, &mut sink, &StopFlag::new())
            .unwrap_err();

        assert!(matches!(error, CoreError::Sink(_)));
        assert_eq!(
            sink.drops, 0,
            "inject failure must not trigger a second verdict"
        );
        assert!(sink.injected.is_empty());
    }

    #[test]
    fn redacted_target_hides_hostname() {
        let a = super::redacted_target("updates.discord.com");
        let b = super::redacted_target("updates.discord.com");
        let c = super::redacted_target("example.com");
        assert_eq!(a, b, "stable for same input");
        assert_ne!(a, c, "differs across targets");
        assert!(!a.contains("discord"), "must not leak hostname");
        assert!(a.starts_with("host#"), "expected redacted marker");
    }

    struct FixedDnsResolver {
        answer: crate::dns::TrustedDnsAnswer,
    }
    impl TrustedDnsResolver for FixedDnsResolver {
        fn resolve(
            &self,
            _name: &str,
            _qtype: crate::dns::DnsRecordType,
        ) -> Result<crate::dns::TrustedDnsAnswer, String> {
            Ok(self.answer.clone())
        }
    }

    fn dns_name_wire(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in name.split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }

    fn dns_query_wire(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&0x2222u16.to_be_bytes());
        out.extend_from_slice(&0x0100u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&dns_name_wire(name));
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out
    }

    fn dns_response_wire(name: &str, ip: [u8; 4]) -> Vec<u8> {
        let query = dns_query_wire(name);
        let mut out = Vec::new();
        out.extend_from_slice(&query[..2]);
        out.extend_from_slice(&0x8180u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&query[12..]);
        out.extend_from_slice(&[0xC0, 0x0C]);
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&60u32.to_be_bytes());
        out.extend_from_slice(&4u16.to_be_bytes());
        out.extend_from_slice(&ip);
        out
    }

    fn udp_packet(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let mut p = vec![0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 17, 0, 0];
        p.extend_from_slice(&src);
        p.extend_from_slice(&dst);
        p.extend_from_slice(&sport.to_be_bytes());
        p.extend_from_slice(&dport.to_be_bytes());
        p.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        p.extend_from_slice(&[0, 0]);
        p.extend_from_slice(payload);
        let total = p.len() as u16;
        p[2..4].copy_from_slice(&total.to_be_bytes());
        p
    }

    #[test]
    fn engine_rewrites_poisoned_dns_response_into_batch_and_keeps_quic_working() {
        let engine = Engine::new(EvasionConfig {
            dns: DnsPolicy::Auto,
            profile: None,
            ..Default::default()
        });
        let trusted: std::net::IpAddr = "162.159.135.232".parse().unwrap();
        engine.set_dns_resolver(Arc::new(FixedDnsResolver {
            answer: crate::dns::TrustedDnsAnswer::new(vec![trusted], 60),
        }));

        let query = dns_query_wire("discord.com");
        let mut q = udp_packet([10, 0, 0, 5], [192, 168, 1, 1], 50000, 53, &query);
        let mut qmeta = out_meta();
        let mut qout = SendBatch::new();
        assert_eq!(
            engine.process(&mut q, &mut qmeta, &mut qout),
            Decision::ForwardOriginal
        );
        assert!(qout.is_empty());

        // Poisoned response from the local resolver, arriving at the client.
        let resp = dns_response_wire("discord.com", [195, 175, 254, 2]);
        let mut r = udp_packet([192, 168, 1, 1], [10, 0, 0, 5], 53, 50000, &resp);
        let mut rmeta = in_meta();
        let mut out = SendBatch::new();
        assert_eq!(
            engine.process(&mut r, &mut rmeta, &mut out),
            Decision::ForwardBatchOnly,
            "poisoned DNS response must be replaced, original dropped"
        );
        assert_eq!(out.len(), 1);
        let item = &out.items[0];
        assert_eq!(item.checksum, ChecksumOp::Recompute);
        assert!(!item.meta.outbound);
        let view = PacketView::parse(&item.bytes).unwrap();
        let parsed = crate::dns::parse_response(view.payload()).unwrap();
        assert_eq!(parsed.answers, vec![trusted]);
        let stats = engine.dns_stats();
        assert_eq!(stats.rewritten, 1);
        assert_eq!(stats.sinkholes_learned, 1);
    }

    fn ipv6_tcp_packet(
        src: [u8; 16],
        dst: [u8; 16],
        sport: u16,
        dport: u16,
        seq: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut tcp = Vec::with_capacity(20 + payload.len());
        tcp.extend_from_slice(&sport.to_be_bytes());
        tcp.extend_from_slice(&dport.to_be_bytes());
        tcp.extend_from_slice(&seq.to_be_bytes());
        tcp.extend_from_slice(&0u32.to_be_bytes());
        tcp.push(0x50);
        tcp.push(flags);
        tcp.extend_from_slice(&[0xff, 0xff, 0, 0, 0, 0]);
        tcp.extend_from_slice(payload);
        let mut p = Vec::with_capacity(40 + tcp.len());
        p.extend_from_slice(&[0x60, 0, 0, 0]);
        p.extend_from_slice(&(tcp.len() as u16).to_be_bytes());
        p.push(6);
        p.push(64);
        p.extend_from_slice(&src);
        p.extend_from_slice(&dst);
        p.extend_from_slice(&tcp);
        p
    }

    fn ipv6_udp_packet(
        src: [u8; 16],
        dst: [u8; 16],
        sport: u16,
        dport: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut udp = Vec::with_capacity(8 + payload.len());
        udp.extend_from_slice(&sport.to_be_bytes());
        udp.extend_from_slice(&dport.to_be_bytes());
        udp.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        udp.extend_from_slice(&[0, 0]);
        udp.extend_from_slice(payload);
        let mut p = Vec::with_capacity(40 + udp.len());
        p.extend_from_slice(&[0x60, 0, 0, 0]);
        p.extend_from_slice(&(udp.len() as u16).to_be_bytes());
        p.push(17);
        p.push(64);
        p.extend_from_slice(&src);
        p.extend_from_slice(&dst);
        p.extend_from_slice(&udp);
        p
    }

    #[test]
    fn ipv6_clienthello_applies_strategy_and_emits_valid_ipv6_segments() {
        let ipv4_wrap = ch_with_sni("ipv6.example", 50001);
        let orig_view = PacketView::parse(&ipv4_wrap).unwrap();
        let payload = orig_view.payload().to_vec();
        let seq = orig_view.tcp_seq().unwrap();

        let mut pkt = ipv6_tcp_packet(
            "2001:db8::5"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
            "2606:4700::1111"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
            50001,
            443,
            seq,
            0x18,
            &payload,
        );
        let engine = Engine::new_with_strategy(EvasionConfig::default(), Strategy::m4_fixed());
        let mut meta = out_meta();
        meta.ipv6 = true;
        let mut out = SendBatch::new();
        assert_eq!(
            engine.process(&mut pkt, &mut meta, &mut out),
            Decision::ForwardBatchOnly
        );
        assert_eq!(out.len(), 3, "fake + two real IPv6 segments");
        for item in &out.items {
            assert!(item.meta.ipv6);
            let view = PacketView::parse(&item.bytes).unwrap();
            assert!(view.is_ipv6() && view.is_tcp());
            let plen = u16::from_be_bytes([item.bytes[4], item.bytes[5]]) as usize;
            assert_eq!(plen + 40, item.bytes.len(), "IPv6 payload length updated");
        }
        let rebuilt: Vec<u8> = out.items[1..]
            .iter()
            .flat_map(|i| PacketView::parse(&i.bytes).unwrap().payload().to_vec())
            .collect();
        assert_eq!(rebuilt, payload);
    }

    #[test]
    fn ipv6_dns_aaaa_poisoning_is_rewritten_and_lengths_stay_consistent() {
        let engine = Engine::new(EvasionConfig {
            dns: DnsPolicy::Auto,
            profile: None,
            ..Default::default()
        });
        let trusted6: std::net::IpAddr = "2606:4700:4700::1111".parse().unwrap();
        engine.set_dns_resolver(Arc::new(FixedDnsResolver {
            answer: crate::dns::TrustedDnsAnswer::new(vec![trusted6], 60),
        }));

        let client = "2001:db8::5"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets();
        let resolver = "2606:4700:4700::1111"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets();

        // AAAA query + poisoned AAAA response wire helpers.
        let mut query = Vec::new();
        query.extend_from_slice(&0x3333u16.to_be_bytes());
        query.extend_from_slice(&0x0100u16.to_be_bytes());
        query.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
        query.extend_from_slice(&dns_name_wire("ipv6.example"));
        query.extend_from_slice(&28u16.to_be_bytes());
        query.extend_from_slice(&1u16.to_be_bytes());
        let mut resp = Vec::new();
        resp.extend_from_slice(&query[..2]);
        resp.extend_from_slice(&0x8180u16.to_be_bytes());
        resp.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 0]);
        resp.extend_from_slice(&query[12..]);
        resp.extend_from_slice(&[0xC0, 0x0C]);
        resp.extend_from_slice(&28u16.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&60u32.to_be_bytes());
        resp.extend_from_slice(&16u16.to_be_bytes());
        resp.extend_from_slice(&[
            0x2a, 0x01, 0x03, 0x58, 0x40, 0x14, 0x0a, 0x00, 0, 0, 0, 0, 0, 0, 0, 3,
        ]);

        let mut q = ipv6_udp_packet(client, resolver, 51000, 53, &query);
        let mut qmeta = out_meta();
        qmeta.ipv6 = true;
        assert_eq!(
            engine.process(&mut q, &mut qmeta, &mut SendBatch::new()),
            Decision::ForwardOriginal
        );

        let mut r = ipv6_udp_packet(resolver, client, 53, 51000, &resp);
        let mut rmeta = in_meta();
        rmeta.ipv6 = true;
        let mut out = SendBatch::new();
        assert_eq!(
            engine.process(&mut r, &mut rmeta, &mut out),
            Decision::ForwardBatchOnly
        );
        let item = &out.items[0];
        let view = PacketView::parse(&item.bytes).unwrap();
        assert!(view.is_ipv6() && view.is_udp());
        let ipv6_plen = u16::from_be_bytes([item.bytes[4], item.bytes[5]]) as usize;
        assert_eq!(ipv6_plen + 40, item.bytes.len());
        let l4 = view.l4_header_range().start;
        let udp_len = u16::from_be_bytes([item.bytes[l4 + 4], item.bytes[l4 + 5]]) as usize;
        assert_eq!(udp_len + 40, item.bytes.len(), "UDP length updated in IPv6");
        let parsed = crate::dns::parse_response(view.payload()).unwrap();
        assert_eq!(parsed.answers, vec![trusted6]);
    }

    #[test]
    fn clienthello_on_any_tcp_port_is_handled_by_default() {
        let mut ch = ch_with_sni("custom-port.example", 50002);
        ch[22..24].copy_from_slice(&9443u16.to_be_bytes()); // non-allowlist dst port
        let engine = Engine::new_with_strategy(EvasionConfig::default(), Strategy::m4_fixed());
        let mut meta = out_meta();
        let mut out = SendBatch::new();
        assert_eq!(
            engine.process(&mut ch, &mut meta, &mut out),
            Decision::ForwardBatchOnly,
            "default port-agnostic mode must handle TLS on custom ports"
        );
        assert!(!out.is_empty());

        let restricted = EvasionConfig {
            capture_all_tls_ports: false,
            ..Default::default()
        };
        let engine = Engine::new_with_strategy(restricted, Strategy::m4_fixed());
        let mut ch = ch_with_sni("custom-port.example", 50003);
        ch[22..24].copy_from_slice(&9443u16.to_be_bytes());
        let mut out = SendBatch::new();
        assert_eq!(
            engine.process(&mut ch, &mut out_meta(), &mut out),
            Decision::ForwardOriginal,
            "restricted mode keeps the explicit port allowlist"
        );
    }

    #[test]
    fn learned_dns_sinkholes_persist_across_engine_restart() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = || EvasionConfig {
            dns: DnsPolicy::Auto,
            profile: Some(ProfilePaths {
                dir: dir.path().to_path_buf(),
                net_key: "net".into(),
            }),
            ..Default::default()
        };
        let trusted: std::net::IpAddr = "162.159.135.232".parse().unwrap();
        let poison: std::net::IpAddr = "195.175.254.2".parse().unwrap();
        let make_resolver = || {
            Arc::new(FixedDnsResolver {
                answer: crate::dns::TrustedDnsAnswer::new(vec![trusted], 60),
            }) as Arc<dyn TrustedDnsResolver>
        };

        let engine = Engine::new(cfg());
        engine.set_dns_resolver(make_resolver());
        let query = dns_query_wire("discord.com");
        let mut q = udp_packet([10, 0, 0, 5], [192, 168, 1, 1], 50000, 53, &query);
        let mut qmeta = out_meta();
        assert_eq!(
            engine.process(&mut q, &mut qmeta, &mut SendBatch::new()),
            Decision::ForwardOriginal
        );
        let resp = dns_response_wire("discord.com", [195, 175, 254, 2]);
        let mut r = udp_packet([192, 168, 1, 1], [10, 0, 0, 5], 53, 50000, &resp);
        let mut rmeta = in_meta();
        let mut out = SendBatch::new();
        assert_eq!(
            engine.process(&mut r, &mut rmeta, &mut out),
            Decision::ForwardBatchOnly
        );
        assert_eq!(engine.learned_dns_sinkholes(), vec![poison]);
        engine.persist_now();

        let restarted = Engine::new(cfg());
        restarted.set_dns_resolver(make_resolver());
        assert_eq!(
            restarted.learned_dns_sinkholes(),
            vec![poison],
            "learned sinkhole list is restored from the network profile store"
        );
    }
}
