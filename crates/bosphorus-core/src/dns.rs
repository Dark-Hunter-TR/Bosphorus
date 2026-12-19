//! DNS wire format + poisoned-answer detection/repair.
//!
//! Many censors do not only reset TLS handshakes: they also inject forged DNS
//! answers (or return a sinkhole IP) for blocked domains. A browser configured
//! with DoH can hide that, but ordinary applications and the OS stub resolver
//! still receive the poisoned A/AAAA records.
//!
//! This module keeps that repair platform-agnostic:
//!   * [`DnsGuard`] compares observed responses with a trusted resolver
//!     (typically DNS-over-HTTPS, injected by the platform layer through
//!     [`TrustedDnsResolver`]) and learns sinkhole IPs when they disagree.
//!   * [`inspect_response`](DnsGuard::inspect_response) returns a replacement
//!     DNS payload when the captured answer is inconsistent with the trusted
//!     one, or `None` when the original response is safe to forward.
//!
//! Nothing here is ISP- or country-specific: detection is based on the actual
//! answer contents compared with an independent trusted source, plus generic
//! non-public/sinkhole IP classification and reputation.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// Upper bound on how long a DNS response may wait for a trusted lookup before
/// the engine fails open and forwards the original response unchanged.
pub const DNS_WAIT_TIMEOUT: Duration = Duration::from_millis(1500);
const LOOKUP_FAILURE_BACKOFF: Duration = Duration::from_secs(5);
const MIN_TTL_SECS: u32 = 30;
const MAX_TTL_SECS: u32 = 3600;
const MAX_CACHE_ENTRIES: usize = 1024;
const MAX_SINKHOLE_ENTRIES: usize = 512;
const MAX_RESPONSE_ANSWERS: usize = 8;
const DNS_UDP_SAFE_SIZE: usize = 512;

/// IPv4 endpoints used by the Windows DNS-over-HTTPS resolver. The packet
/// filter excludes TCP/443 to/from these addresses so the engine's own DoH
/// lookup cannot be captured while the packet loop is waiting for it.
pub const TRUSTED_DOH_IPV4: &[&str] = &["1.1.1.1", "1.0.0.1", "8.8.8.8"];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DnsRecordType {
    A,
    Aaaa,
}

impl DnsRecordType {
    pub fn from_u16(value: u16) -> Option<Self> {
        match value {
            1 => Some(Self::A),
            28 => Some(Self::Aaaa),
            _ => None,
        }
    }

    pub fn as_u16(self) -> u16 {
        match self {
            Self::A => 1,
            Self::Aaaa => 28,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::Aaaa => "AAAA",
        }
    }

    pub fn matches(self, ip: IpAddr) -> bool {
        matches!(
            (self, ip),
            (Self::A, IpAddr::V4(_)) | (Self::Aaaa, IpAddr::V6(_))
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsQuestion {
    pub name: String,
    pub qtype: DnsRecordType,
    pub qclass: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustedDnsAnswer {
    pub records: Vec<IpAddr>,
    pub ttl: u32,
}

impl TrustedDnsAnswer {
    pub fn new(records: Vec<IpAddr>, ttl: u32) -> Self {
        Self { records, ttl }
    }
}

/// A trusted answer source (DNS-over-HTTPS on Windows, test stub in unit tests).
pub trait TrustedDnsResolver: Send + Sync {
    fn resolve(&self, name: &str, qtype: DnsRecordType) -> Result<TrustedDnsAnswer, String>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsResponse {
    pub id: u16,
    pub flags: u16,
    pub question: DnsQuestion,
    /// Raw question section (name + QTYPE + QCLASS) from the wire, kept so a
    /// rebuilt response preserves the client's spelling and 0x20 case bit.
    pub question_wire: Vec<u8>,
    /// A/AAAA answers matching the question type.
    pub answers: Vec<IpAddr>,
    pub answer_ttl: Option<u32>,
}

/// Parse a DNS query (UDP payload). Only standard IN-class A/AAAA queries are
/// accepted; everything else is left to the normal pass-through path.
pub fn parse_query(payload: &[u8]) -> Option<DnsQuestion> {
    if payload.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([payload[2], payload[3]]);
    if flags & 0x8000 != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([payload[4], payload[5]]);
    if qdcount == 0 {
        return None;
    }
    let (name, pos) = read_name(payload, 12)?;
    let qtype_raw = u16::from_be_bytes([*payload.get(pos)?, *payload.get(pos + 1)?]);
    let qclass = u16::from_be_bytes([*payload.get(pos + 2)?, *payload.get(pos + 3)?]);
    if qclass != 1 {
        return None;
    }
    let qtype = DnsRecordType::from_u16(qtype_raw)?;
    Some(DnsQuestion {
        name,
        qtype,
        qclass,
    })
}

/// Parse a DNS response (UDP payload), returning its question and A/AAAA
/// answers. Malformed/unsupported packets return `None` and pass through.
pub fn parse_response(payload: &[u8]) -> Option<DnsResponse> {
    if payload.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([payload[0], payload[1]]);
    let flags = u16::from_be_bytes([payload[2], payload[3]]);
    if flags & 0x8000 == 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([payload[4], payload[5]]);
    let ancount = u16::from_be_bytes([payload[6], payload[7]]);
    if qdcount != 1 {
        return None;
    }
    let (name, qend) = read_name(payload, 12)?;
    let qtype_raw = u16::from_be_bytes([*payload.get(qend)?, *payload.get(qend + 1)?]);
    let qclass = u16::from_be_bytes([*payload.get(qend + 2)?, *payload.get(qend + 3)?]);
    if qclass != 1 {
        return None;
    }
    let qtype = DnsRecordType::from_u16(qtype_raw)?;
    let question_wire = payload.get(12..qend + 4)?.to_vec();

    let mut pos = qend + 4;
    let mut answers = Vec::new();
    let mut answer_ttl: Option<u32> = None;
    for _ in 0..ancount {
        let (_rr_name, next) = read_name(payload, pos)?;
        pos = next;
        if pos + 10 > payload.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
        let rclass = u16::from_be_bytes([payload[pos + 2], payload[pos + 3]]);
        let ttl = u32::from_be_bytes([
            payload[pos + 4],
            payload[pos + 5],
            payload[pos + 6],
            payload[pos + 7],
        ]);
        let rdlen = u16::from_be_bytes([payload[pos + 8], payload[pos + 9]]) as usize;
        pos += 10;
        let rdata = payload.get(pos..pos + rdlen)?;
        pos += rdlen;

        if rclass != 1 || rtype != qtype_raw {
            continue;
        }
        let ip = match (qtype, rdlen) {
            (DnsRecordType::A, 4) => IpAddr::V4(std::net::Ipv4Addr::new(
                rdata[0], rdata[1], rdata[2], rdata[3],
            )),
            (DnsRecordType::Aaaa, 16) => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(rdata);
                IpAddr::V6(std::net::Ipv6Addr::from(octets))
            }
            _ => continue,
        };
        answers.push(ip);
        answer_ttl = Some(answer_ttl.map_or(ttl, |cur| cur.min(ttl)));
    }

    Some(DnsResponse {
        id,
        flags,
        question: DnsQuestion {
            name,
            qtype,
            qclass,
        },
        question_wire,
        answers,
        answer_ttl,
    })
}

/// True when a name should be guarded: public dotted names only. Local names
/// (`router`, `printer.local`, PTR zones, ...) may legitimately resolve to
/// private addresses in split-horizon DNS and are left untouched.
pub fn is_guardable_name(name: &str) -> bool {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    if name.is_empty() || !name.contains('.') || name.contains("..") {
        return false;
    }
    const LOCAL_SUFFIXES: &[&str] = &[
        ".local",
        ".lan",
        ".localhost",
        ".home.arpa",
        ".internal",
        ".in-addr.arpa",
        ".ip6.arpa",
    ];
    !LOCAL_SUFFIXES
        .iter()
        .any(|suffix| name.ends_with(suffix) || name == suffix.trim_start_matches('.'))
}

/// Generic non-public / special-purpose address check. A public hostname
/// answering with one of these is a strong sinkhole/captive-portal signal.
pub fn is_non_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            let first = o[0];
            first == 0
                || first == 10
                || first == 127
                || (first == 100 && (64..=127).contains(&o[1]))
                || (first == 169 && o[1] == 254)
                || (first == 172 && (16..=31).contains(&o[1]))
                || (first == 192 && o[1] == 168)
                || (first == 192 && o[1] == 0 && (o[2] == 0 || o[2] == 2))
                || (first == 198 && (o[1] == 18 || o[1] == 19))
                || (first == 198 && o[1] == 51 && o[2] == 100)
                || (first == 203 && o[1] == 0 && o[2] == 113)
                || first >= 224
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_non_public_ip(IpAddr::V4(v4));
            }
            let seg = v6.segments();
            v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || (seg[0] & 0xfe00) == 0xfc00 // fc00::/7 unique-local
                || (seg[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
                || (seg[0] == 0x2001 && seg[1] == 0x0db8) // 2001:db8::/32 docs
        }
    }
}

/// Build a compact, standards-compliant DNS response for `resp` carrying only
/// the trusted A/AAAA records. Returns `None` if it cannot fit in a safe UDP
/// response or the question section is malformed.
pub fn build_response(resp: &DnsResponse, trusted: &[IpAddr], ttl: u32) -> Option<Vec<u8>> {
    let mut records: Vec<IpAddr> = Vec::new();
    for ip in trusted {
        if resp.question.qtype.matches(*ip) && !records.contains(ip) {
            records.push(*ip);
            if records.len() >= MAX_RESPONSE_ANSWERS {
                break;
            }
        }
    }
    let ttl = ttl.clamp(MIN_TTL_SECS, MAX_TTL_SECS);
    // Preserve RD; set QR + RA, NOERROR. TC cleared.
    let flags: u16 = 0x8000 | (resp.flags & 0x0100) | 0x0080;

    loop {
        let mut out = Vec::with_capacity(128);
        out.extend_from_slice(&resp.id.to_be_bytes());
        out.extend_from_slice(&flags.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&(records.len() as u16).to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&resp.question_wire);
        for ip in &records {
            // Compression pointer to the question name at offset 12.
            out.extend_from_slice(&[0xC0, 0x0C]);
            out.extend_from_slice(&resp.question.qtype.as_u16().to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&ttl.to_be_bytes());
            match ip {
                IpAddr::V4(v4) => {
                    out.extend_from_slice(&4u16.to_be_bytes());
                    out.extend_from_slice(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    out.extend_from_slice(&16u16.to_be_bytes());
                    out.extend_from_slice(&v6.octets());
                }
            }
        }
        if out.len() <= DNS_UDP_SAFE_SIZE {
            return Some(out);
        }
        records.pop()?;
    }
}

/// True if `actual` contains only records the trusted resolver also returned.
/// An empty answer is only consistent with an empty trusted answer.
pub fn answers_are_consistent(actual: &[IpAddr], trusted: &[IpAddr]) -> bool {
    let actual_set: HashSet<IpAddr> = actual.iter().copied().collect();
    let trusted_set: HashSet<IpAddr> = trusted.iter().copied().collect();
    if actual_set.is_empty() {
        return trusted_set.is_empty();
    }
    if trusted_set.is_empty() {
        return false;
    }
    actual_set.iter().all(|ip| trusted_set.contains(ip))
}

#[derive(Default)]
struct DnsCounters {
    queries: AtomicU64,
    detected: AtomicU64,
    rewritten: AtomicU64,
    sinkholes_learned: AtomicU64,
    lookups_failed: AtomicU64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DnsStats {
    pub queries: u64,
    pub detected: u64,
    pub rewritten: u64,
    pub sinkholes_learned: u64,
    pub lookups_failed: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct CacheKey {
    name: String,
    qtype: DnsRecordType,
}

struct CacheEntry {
    records: Option<Vec<IpAddr>>,
    ttl: u32,
    expires_at: Option<Instant>,
    last_used: Instant,
    in_flight: bool,
    last_failure: Option<Instant>,
}

impl CacheEntry {
    fn new(now: Instant) -> Self {
        Self {
            records: None,
            ttl: MIN_TTL_SECS,
            expires_at: None,
            last_used: now,
            in_flight: false,
            last_failure: None,
        }
    }
}

struct SinkholeStat {
    hits: u32,
    first_seen: Instant,
}

struct CacheState {
    entries: HashMap<CacheKey, CacheEntry>,
    learned_sinkholes: HashMap<IpAddr, SinkholeStat>,
}

struct DnsInner {
    resolver: Arc<dyn TrustedDnsResolver>,
    wait_timeout: Duration,
    state: Mutex<CacheState>,
    cond: Condvar,
    counters: DnsCounters,
}

#[derive(Clone)]
pub struct DnsGuard {
    inner: Arc<DnsInner>,
}

impl DnsGuard {
    pub fn new(resolver: Arc<dyn TrustedDnsResolver>) -> Self {
        Self::with_timeout(resolver, DNS_WAIT_TIMEOUT)
    }

    pub fn with_timeout(resolver: Arc<dyn TrustedDnsResolver>, wait_timeout: Duration) -> Self {
        Self {
            inner: Arc::new(DnsInner {
                resolver,
                wait_timeout,
                state: Mutex::new(CacheState {
                    entries: HashMap::new(),
                    learned_sinkholes: HashMap::new(),
                }),
                cond: Condvar::new(),
                counters: DnsCounters::default(),
            }),
        }
    }

    /// Start a trusted lookup in the background for an outbound query. Called
    /// from the packet path so the answer is often ready before the poisoned
    /// response arrives.
    pub fn prefetch_question(&self, payload: &[u8]) {
        let Some(q) = parse_query(payload) else {
            return;
        };
        if !is_guardable_name(&q.name) {
            return;
        }
        self.inner.counters.queries.fetch_add(1, Ordering::Relaxed);
        self.ensure_lookup(&q.name, q.qtype);
    }

    /// Inspect an inbound DNS response. Returns a replacement DNS payload when
    /// the captured answer disagrees with the trusted resolver (poisoning or
    /// sinkhole), otherwise `None` to forward it unchanged.
    pub fn inspect_response(&self, payload: &[u8]) -> Option<Vec<u8>> {
        let resp = parse_response(payload)?;
        if !is_guardable_name(&resp.question.name) {
            return None;
        }
        let trusted = self.lookup_wait(&resp.question)?;
        let trusted_records: Vec<IpAddr> = trusted
            .records
            .iter()
            .copied()
            .filter(|ip| resp.question.qtype.matches(*ip))
            .collect();
        if answers_are_consistent(&resp.answers, &trusted_records) {
            return None;
        }

        let known_sinkhole = self.contains_learned_sinkhole(&resp.answers);
        let non_public = resp.answers.iter().any(|ip| is_non_public_ip(*ip));
        self.inner.counters.detected.fetch_add(1, Ordering::Relaxed);
        self.note_poisoned(&resp.answers, &trusted_records);
        let rewritten = build_response(&resp, &trusted_records, trusted.ttl)?;
        self.inner
            .counters
            .rewritten
            .fetch_add(1, Ordering::Relaxed);
        tracing::info!(
            target: "bosphorus::dns",
            returned = %format_ips(&resp.answers),
            trusted = %format_ips(&trusted_records),
            known_sinkhole,
            non_public,
            "poisoned DNS response detected; replacing answer with trusted DoH records"
        );
        Some(rewritten)
    }

    pub fn stats(&self) -> DnsStats {
        DnsStats {
            queries: self.inner.counters.queries.load(Ordering::Relaxed),
            detected: self.inner.counters.detected.load(Ordering::Relaxed),
            rewritten: self.inner.counters.rewritten.load(Ordering::Relaxed),
            sinkholes_learned: self
                .inner
                .counters
                .sinkholes_learned
                .load(Ordering::Relaxed),
            lookups_failed: self.inner.counters.lookups_failed.load(Ordering::Relaxed),
        }
    }

    pub fn is_learned_sinkhole(&self, ip: IpAddr) -> bool {
        self.inner
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .learned_sinkholes
            .contains_key(&ip)
    }

    pub fn learned_sinkholes(&self) -> Vec<IpAddr> {
        let st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut ips: Vec<IpAddr> = st.learned_sinkholes.keys().copied().collect();
        ips.sort();
        ips
    }

    /// Re-seed learned sinkhole IPs from a previous session's persisted list.
    /// Existing entries are kept; the list is bounded like live learning.
    pub fn seed_sinkholes(&self, ips: impl IntoIterator<Item = IpAddr>) {
        let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        for ip in ips {
            if st.learned_sinkholes.len() >= MAX_SINKHOLE_ENTRIES {
                break;
            }
            st.learned_sinkholes
                .entry(ip)
                .or_insert_with(|| SinkholeStat {
                    hits: 1,
                    first_seen: now,
                });
        }
    }

    /// True when any answer IP is already a proven sinkhole from an earlier
    /// poisoning verdict. Useful for diagnostics and prioritizing suspicion.
    pub fn contains_learned_sinkhole(&self, answers: &[IpAddr]) -> bool {
        let st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        answers
            .iter()
            .any(|ip| st.learned_sinkholes.contains_key(ip))
    }

    fn ensure_lookup(&self, name: &str, qtype: DnsRecordType) {
        let key = CacheKey {
            name: name.to_owned(),
            qtype,
        };
        let now = Instant::now();
        let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = st.entries.get(&key) {
            let fresh = entry.records.is_some() && entry.expires_at.is_some_and(|exp| now < exp);
            let cooling = entry
                .last_failure
                .is_some_and(|at| now.saturating_duration_since(at) < LOOKUP_FAILURE_BACKOFF);
            if entry.in_flight || fresh || cooling {
                return;
            }
        } else {
            if st.entries.len() >= MAX_CACHE_ENTRIES {
                let victim = st
                    .entries
                    .iter()
                    .filter(|(_, e)| !e.in_flight)
                    .min_by_key(|(_, e)| e.last_used)
                    .map(|(k, _)| k.clone());
                if let Some(victim) = victim {
                    st.entries.remove(&victim);
                }
            }
            st.entries.insert(key.clone(), CacheEntry::new(now));
        }
        if let Some(entry) = st.entries.get_mut(&key) {
            entry.last_used = now;
            entry.in_flight = true;
        }
        drop(st);

        let inner = Arc::clone(&self.inner);
        let thread_key = key.clone();
        let spawn = std::thread::Builder::new()
            .name("bosphorus-doh".into())
            .spawn(move || {
                let result = inner.resolver.resolve(&thread_key.name, thread_key.qtype);
                let now = Instant::now();
                let mut st = inner.state.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(entry) = st.entries.get_mut(&thread_key) {
                    entry.in_flight = false;
                    match result {
                        Ok(answer) => {
                            let ttl = answer.ttl.clamp(MIN_TTL_SECS, MAX_TTL_SECS);
                            let records: Vec<IpAddr> = answer
                                .records
                                .into_iter()
                                .filter(|ip| thread_key.qtype.matches(*ip))
                                .collect();
                            entry.records = Some(records);
                            entry.ttl = ttl;
                            entry.expires_at = Some(now + Duration::from_secs(u64::from(ttl)));
                            entry.last_failure = None;
                        }
                        Err(error) => {
                            entry.last_failure = Some(now);
                            inner
                                .counters
                                .lookups_failed
                                .fetch_add(1, Ordering::Relaxed);
                            tracing::debug!(
                                target: "bosphorus::dns",
                                error = %error,
                                "trusted DoH lookup failed"
                            );
                        }
                    }
                }
                inner.cond.notify_all();
            });
        if spawn.is_err() {
            let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = st.entries.get_mut(&key) {
                entry.in_flight = false;
                entry.last_failure = Some(Instant::now());
            }
            self.inner
                .counters
                .lookups_failed
                .fetch_add(1, Ordering::Relaxed);
            self.inner.cond.notify_all();
        }
    }

    fn lookup_wait(&self, question: &DnsQuestion) -> Option<TrustedDnsAnswer> {
        self.ensure_lookup(&question.name, question.qtype);
        let key = CacheKey {
            name: question.name.clone(),
            qtype: question.qtype,
        };
        let deadline = Instant::now() + self.inner.wait_timeout;
        let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            let entry = st.entries.get(&key)?;
            if !entry.in_flight {
                break;
            }
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let wait = deadline.saturating_duration_since(now);
            let (guard, _) = match self.inner.cond.wait_timeout(st, wait) {
                Ok(v) => v,
                Err(e) => e.into_inner(),
            };
            st = guard;
        }
        let entry = st.entries.get_mut(&key)?;
        entry.last_used = Instant::now();
        entry
            .records
            .as_ref()
            .map(|records| TrustedDnsAnswer::new(records.clone(), entry.ttl))
    }

    fn note_poisoned(&self, actual: &[IpAddr], trusted: &[IpAddr]) {
        let trusted_set: HashSet<IpAddr> = trusted.iter().copied().collect();
        let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        for ip in actual {
            if trusted_set.contains(ip) {
                continue;
            }
            let is_new = !st.learned_sinkholes.contains_key(ip);
            if is_new && st.learned_sinkholes.len() >= MAX_SINKHOLE_ENTRIES {
                let victim = st
                    .learned_sinkholes
                    .iter()
                    .min_by_key(|(_, s)| (s.hits, s.first_seen))
                    .map(|(ip, _)| *ip);
                if let Some(victim) = victim {
                    st.learned_sinkholes.remove(&victim);
                }
            }
            let stat = st
                .learned_sinkholes
                .entry(*ip)
                .or_insert_with(|| SinkholeStat {
                    hits: 0,
                    first_seen: now,
                });
            stat.hits = stat.hits.saturating_add(1);
            if is_new {
                self.inner
                    .counters
                    .sinkholes_learned
                    .fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    target: "bosphorus::dns",
                    sinkhole_ip = %ip,
                    non_public = is_non_public_ip(*ip),
                    "learned a poisoned/sinkhole DNS answer IP"
                );
            }
        }
    }
}

fn format_ips(ips: &[IpAddr]) -> String {
    if ips.is_empty() {
        return "none".to_string();
    }
    let mut s = String::new();
    for (i, ip) in ips.iter().take(4).enumerate() {
        if i > 0 {
            s.push(',');
        }
        s.push_str(&ip.to_string());
    }
    if ips.len() > 4 {
        s.push_str(",...");
    }
    s
}

fn read_name(msg: &[u8], start: usize) -> Option<(String, usize)> {
    let mut pos = start;
    let mut end: Option<usize> = None;
    let mut jumps = 0usize;
    let mut labels: Vec<String> = Vec::new();
    let mut total = 0usize;
    loop {
        let b = *msg.get(pos)?;
        if b == 0 {
            if end.is_none() {
                end = Some(pos + 1);
            }
            break;
        }
        if b & 0xC0 == 0xC0 {
            let lo = *msg.get(pos + 1)?;
            if end.is_none() {
                end = Some(pos + 2);
            }
            let ptr = (((b & 0x3F) as usize) << 8) | lo as usize;
            if ptr >= msg.len() {
                return None;
            }
            jumps += 1;
            if jumps > 32 {
                return None;
            }
            pos = ptr;
            continue;
        }
        if b & 0xC0 != 0 {
            return None;
        }
        let len = b as usize;
        if len == 0 || len > 63 {
            return None;
        }
        let bytes = msg.get(pos + 1..pos + 1 + len)?;
        let label = std::str::from_utf8(bytes).ok()?;
        if !label.is_ascii() {
            return None;
        }
        total += len + 1;
        if total > 255 {
            return None;
        }
        labels.push(label.to_ascii_lowercase());
        pos += 1 + len;
    }
    Some((labels.join("."), end?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    fn encode_name(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in name.trim_end_matches('.').split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }

    fn query_packet(domain: &str, qtype: DnsRecordType) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&0x1234u16.to_be_bytes());
        out.extend_from_slice(&0x0100u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&encode_name(domain));
        out.extend_from_slice(&qtype.as_u16().to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out
    }

    fn response_packet(domain: &str, qtype: DnsRecordType, answers: &[IpAddr]) -> Vec<u8> {
        let query = query_packet(domain, qtype);
        let mut out = Vec::new();
        out.extend_from_slice(&query[..2]);
        out.extend_from_slice(&0x8180u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&(answers.len() as u16).to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&query[12..]);
        for ip in answers {
            out.extend_from_slice(&[0xC0, 0x0C]);
            out.extend_from_slice(&qtype.as_u16().to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&60u32.to_be_bytes());
            match ip {
                IpAddr::V4(v4) => {
                    out.extend_from_slice(&4u16.to_be_bytes());
                    out.extend_from_slice(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    out.extend_from_slice(&16u16.to_be_bytes());
                    out.extend_from_slice(&v6.octets());
                }
            }
        }
        out
    }

    struct MockResolver {
        answer: Result<TrustedDnsAnswer, String>,
        calls: AtomicUsize,
    }

    impl MockResolver {
        fn ok(records: Vec<IpAddr>, ttl: u32) -> Arc<Self> {
            Arc::new(Self {
                answer: Ok(TrustedDnsAnswer::new(records, ttl)),
                calls: AtomicUsize::new(0),
            })
        }
    }

    impl TrustedDnsResolver for MockResolver {
        fn resolve(&self, _name: &str, _qtype: DnsRecordType) -> Result<TrustedDnsAnswer, String> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            self.answer.clone()
        }
    }

    #[test]
    fn parses_query_and_response() {
        let q = query_packet("Discord.com.", DnsRecordType::A);
        let parsed = parse_query(&q).unwrap();
        assert_eq!(parsed.name, "discord.com");
        assert_eq!(parsed.qtype, DnsRecordType::A);
        assert_eq!(parse_response(&q), None);

        let ip: IpAddr = "195.175.254.2".parse().unwrap();
        let r = response_packet("discord.com", DnsRecordType::A, &[ip]);
        let resp = parse_response(&r).unwrap();
        assert_eq!(resp.id, 0x1234);
        assert_eq!(resp.question.name, "discord.com");
        assert_eq!(resp.answers, vec![ip]);
        assert_eq!(resp.answer_ttl, Some(60));
    }

    #[test]
    fn detects_and_rewrites_poisoned_a_answer() {
        let trusted_ip: IpAddr = "162.159.135.232".parse().unwrap();
        let poison_ip: IpAddr = "195.175.254.2".parse().unwrap();
        let resolver = MockResolver::ok(vec![trusted_ip], 120);
        let guard = DnsGuard::new(resolver.clone());

        let poisoned = response_packet("discord.com", DnsRecordType::A, &[poison_ip]);
        let rewritten = guard
            .inspect_response(&poisoned)
            .expect("poisoned answer must be rewritten");
        let parsed = parse_response(&rewritten).unwrap();
        assert_eq!(parsed.answers, vec![trusted_ip]);
        assert_eq!(parsed.question.name, "discord.com");
        assert!(guard.is_learned_sinkhole(poison_ip));
        assert_eq!(guard.stats().detected, 1);
        assert_eq!(guard.stats().rewritten, 1);
        assert_eq!(guard.stats().sinkholes_learned, 1);
        assert_eq!(resolver.calls.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn consistent_answer_is_forwarded_and_cache_is_reused() {
        let trusted_ip: IpAddr = "162.159.135.232".parse().unwrap();
        let poison_ip: IpAddr = "195.175.254.2".parse().unwrap();
        let resolver = MockResolver::ok(vec![trusted_ip], 120);
        let guard = DnsGuard::new(resolver.clone());

        let clean = response_packet("discord.com", DnsRecordType::A, &[trusted_ip]);
        assert!(guard.inspect_response(&clean).is_none());
        // A second response for the same name must hit the cache, not DoH.
        let poisoned = response_packet("discord.com", DnsRecordType::A, &[poison_ip]);
        let rewritten = guard.inspect_response(&poisoned).unwrap();
        assert_eq!(
            parse_response(&rewritten).unwrap().answers,
            vec![trusted_ip]
        );
        assert_eq!(resolver.calls.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn empty_trusted_aaaa_removes_poisoned_aaaa() {
        let poison6: IpAddr = "2a01:358:4014:a00::3".parse().unwrap();
        let resolver = MockResolver::ok(vec![], 60);
        let guard = DnsGuard::new(resolver);
        let poisoned = response_packet("roblox.com", DnsRecordType::Aaaa, &[poison6]);
        let rewritten = guard.inspect_response(&poisoned).unwrap();
        let parsed = parse_response(&rewritten).unwrap();
        assert!(parsed.answers.is_empty());
        // Header ANCOUNT is zero.
        assert_eq!(u16::from_be_bytes([rewritten[6], rewritten[7]]), 0);
    }

    #[test]
    fn trusted_aaaa_replaces_poisoned_aaaa() {
        let trusted6: IpAddr = "2606:4700:4700::1111".parse().unwrap();
        let poison6: IpAddr = "2a01:358:4014:a00::3".parse().unwrap();
        let resolver = MockResolver::ok(vec![trusted6], 60);
        let guard = DnsGuard::new(resolver);
        let poisoned = response_packet("discord.com", DnsRecordType::Aaaa, &[poison6]);
        let rewritten = guard.inspect_response(&poisoned).unwrap();
        let parsed = parse_response(&rewritten).unwrap();
        assert_eq!(parsed.answers, vec![trusted6]);
        assert!(guard.is_learned_sinkhole(poison6));
    }

    #[test]
    fn local_names_and_non_public_answers_are_classified() {
        assert!(is_guardable_name("discord.com"));
        assert!(!is_guardable_name("router"));
        assert!(!is_guardable_name("printer.local"));
        assert!(!is_guardable_name("1.0.0.127.in-addr.arpa"));

        assert!(!is_non_public_ip("195.175.254.2".parse().unwrap()));
        assert!(is_non_public_ip("192.168.1.1".parse().unwrap()));
        assert!(is_non_public_ip("10.0.0.1".parse().unwrap()));
        assert!(is_non_public_ip("127.0.0.1".parse().unwrap()));
        assert!(is_non_public_ip("::1".parse().unwrap()));
        assert!(is_non_public_ip("fd00::1".parse().unwrap()));
        assert!(!is_non_public_ip("162.159.135.232".parse().unwrap()));
    }

    #[test]
    fn failed_trusted_lookup_fails_open() {
        struct Failing;
        impl TrustedDnsResolver for Failing {
            fn resolve(&self, _: &str, _: DnsRecordType) -> Result<TrustedDnsAnswer, String> {
                Err("offline".into())
            }
        }
        let guard = DnsGuard::new(Arc::new(Failing));
        let poisoned = response_packet(
            "discord.com",
            DnsRecordType::A,
            &["195.175.254.2".parse().unwrap()],
        );
        assert!(guard.inspect_response(&poisoned).is_none());
        assert_eq!(guard.stats().lookups_failed, 1);
    }

    #[test]
    fn response_builder_drops_cname_but_keeps_trusted_addresses() {
        let ip: IpAddr = "128.116.44.3".parse().unwrap();
        let r = response_packet("roblox.com", DnsRecordType::A, &[ip]);
        let resp = parse_response(&r).unwrap();
        let re = build_response(&resp, &[ip, ip], 30).unwrap();
        let parsed = parse_response(&re).unwrap();
        assert_eq!(parsed.answers, vec![ip]);
        assert!(re.len() < 512);
    }
}
