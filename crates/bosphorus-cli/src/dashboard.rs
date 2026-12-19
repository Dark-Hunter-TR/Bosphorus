//! Interactive terminal dashboard for `bosphorus --engine`.
//!
//! Only enabled when stdout is a terminal. Tracing output is captured into a
//! small ring buffer and rendered in the "recent events" panel instead of
//! fighting with the redraw; non-interactive runs keep the plain console logs.

use std::collections::VecDeque;
use std::io::{self, IsTerminal, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use bosphorus_core::config::QuicPolicy;
use bosphorus_core::discovery::TargetSummary;
use bosphorus_core::{Engine, NetPhase, RunStats};
use tracing_subscriber::fmt::MakeWriter;

const MAX_LOG_LINES: usize = 300;
const DASHBOARD_WIDTH: usize = 96;

#[derive(Clone)]
pub struct LogBuffer {
    inner: Arc<Mutex<LogState>>,
}

struct LogState {
    lines: VecDeque<String>,
    pending: String,
}

pub struct LogWriter {
    inner: Arc<Mutex<LogState>>,
}

impl LogBuffer {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(LogState {
                lines: VecDeque::with_capacity(MAX_LOG_LINES),
                pending: String::new(),
            })),
        }
    }

    pub fn snapshot(&self, max: usize) -> Vec<String> {
        let st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let skip = st.lines.len().saturating_sub(max);
        st.lines.iter().skip(skip).cloned().collect()
    }
}

impl Default for LogBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> MakeWriter<'a> for LogBuffer {
    type Writer = LogWriter;

    fn make_writer(&'a self) -> Self::Writer {
        LogWriter {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl Write for LogWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let text = String::from_utf8_lossy(buf);
        let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        for ch in text.chars() {
            match ch {
                '\n' => {
                    let line = st.pending.trim_end_matches('\r').to_string();
                    st.pending.clear();
                    if !line.trim().is_empty() {
                        push_line(&mut st.lines, line);
                    }
                }
                '\r' => {}
                _ => {
                    if st.pending.len() < 512 {
                        st.pending.push(ch);
                    }
                }
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn push_line(lines: &mut VecDeque<String>, line: String) {
    if lines.len() >= MAX_LOG_LINES {
        lines.pop_front();
    }
    lines.push_back(line);
}

/// True when the interactive dashboard should be used.
pub fn enabled() -> bool {
    if std::env::var_os("BOSPHORUS_NO_DASHBOARD").is_some() {
        return false;
    }
    io::stdout().is_terminal()
}

/// Install the tracing subscriber with output routed into `logs`.
pub fn init_tracing_to_buffer(logs: LogBuffer) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(true)
        .with_ansi(false)
        .without_time()
        .with_writer(logs)
        .try_init();
}

#[derive(Clone, Debug)]
pub struct TargetRow {
    pub key: String,
    pub phase: NetPhase,
    pub tried: usize,
    pub total: usize,
    pub in_flight: usize,
    pub active: Option<String>,
    pub active_is_passthrough: bool,
    pub best: Option<(String, u32, u32)>,
}

#[derive(Clone, Debug)]
pub struct DashboardData {
    pub elapsed: Duration,
    pub stats: RunStats,
    pub flows: (usize, usize),
    pub phase: [usize; 4],
    pub active_strategies: Vec<(String, usize)>,
    pub working: Vec<TargetRow>,
    pub active_rows: Vec<TargetRow>,
    pub dns: bosphorus_core::DnsStats,
    pub sinkholes: usize,
    pub forced: bool,
    pub capture_all_tls_ports: bool,
    pub quic: QuicPolicy,
    pub dns_enabled: bool,
    pub logs: Vec<String>,
}

impl DashboardData {
    pub fn collect(engine: &Engine, logs: &LogBuffer, started: Instant, forced: bool) -> Self {
        let summary = engine.discovery_summary();
        let mut phase = [0usize; 4];
        let mut active_map: std::collections::HashMap<String, usize> =
            std::collections::HashMap::new();
        let mut working = Vec::new();
        let mut active_rows = Vec::new();

        for t in &summary {
            let idx = match t.phase {
                NetPhase::Probe => 0,
                NetPhase::Discover => 1,
                NetPhase::Active => 2,
                NetPhase::Exhausted => 3,
            };
            phase[idx] += 1;
            if t.phase == NetPhase::Active && !t.active_is_passthrough {
                if let Some(desc) = &t.active {
                    *active_map.entry(desc.clone()).or_insert(0) += 1;
                }
            }
            let row = TargetRow::from_summary(t);
            match t.phase {
                NetPhase::Probe | NetPhase::Discover => working.push(row),
                NetPhase::Active if !t.active_is_passthrough => active_rows.push(row),
                _ => {}
            }
        }
        // Most useful working rows first: Discover with more attempts / newer activity.
        working.sort_by(|a, b| {
            b.tried
                .cmp(&a.tried)
                .then_with(|| b.in_flight.cmp(&a.in_flight))
                .then_with(|| a.key.cmp(&b.key))
        });
        working.truncate(6);
        active_rows.sort_by(|a, b| a.key.cmp(&b.key));
        active_rows.truncate(5);

        let mut active_strategies: Vec<(String, usize)> = active_map.into_iter().collect();
        active_strategies.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        active_strategies.truncate(3);

        let cfg = engine.config();
        Self {
            elapsed: started.elapsed(),
            stats: engine.live_stats(),
            flows: engine.flows().stats(),
            phase,
            active_strategies,
            working,
            active_rows,
            dns: engine.dns_stats(),
            sinkholes: engine.learned_dns_sinkholes().len(),
            forced,
            capture_all_tls_ports: cfg.capture_all_tls_ports,
            quic: cfg.quic,
            dns_enabled: matches!(cfg.dns, bosphorus_core::config::DnsPolicy::Auto),
            logs: logs.snapshot(10),
        }
    }
}

impl TargetRow {
    fn from_summary(t: &TargetSummary) -> Self {
        Self {
            key: t.key.clone(),
            phase: t.phase,
            tried: t.tried,
            total: t.total,
            in_flight: t.in_flight,
            active: t.active.clone(),
            active_is_passthrough: t.active_is_passthrough,
            best: t.best.clone(),
        }
    }
}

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

fn truncate_chars(s: &str, max: usize) -> String {
    if max == 0 {
        return String::new();
    }
    let count = s.chars().count();
    if count <= max {
        return s.to_string();
    }
    if max <= 1 {
        return "…".to_string();
    }
    let mut out: String = s.chars().take(max - 1).collect();
    out.push('…');
    out
}

fn put_line(out: &mut String, color: &str, text: &str, inner_width: usize) {
    let body = truncate_chars(text, inner_width);
    let pad = inner_width.saturating_sub(body.chars().count());
    out.push_str("  \x1b[90m│\x1b[0m ");
    if !color.is_empty() {
        out.push_str(color);
    }
    out.push_str(&body);
    if !color.is_empty() {
        out.push_str("\x1b[0m");
    }
    for _ in 0..pad {
        out.push(' ');
    }
    out.push_str(" \x1b[90m│\x1b[0m\r\n");
}

fn top_border(out: &mut String, title: &str, inner_width: usize) {
    let label = format!(" {title} ");
    let label = truncate_chars(&label, inner_width);
    // Interior between ╭ and ╮ is inner_width + 2 columns: one leading dash,
    // label, then enough dashes to fill.
    let remaining = (inner_width + 2).saturating_sub(1 + label.chars().count());
    out.push_str("  \x1b[1;36m╭─\x1b[1;97m");
    out.push_str(&label);
    out.push_str("\x1b[1;36m");
    for _ in 0..remaining {
        out.push('─');
    }
    out.push_str("╮\x1b[0m\r\n");
}

fn bottom_border(out: &mut String, inner_width: usize) {
    out.push_str("  \x1b[1;36m╰");
    for _ in 0..inner_width + 2 {
        out.push('─');
    }
    out.push_str("╯\x1b[0m\r\n");
}

/// Render one full dashboard frame (ANSI). Kept pure so it can be unit-tested.
pub fn render(data: &DashboardData, width: usize) -> String {
    let width = width.clamp(70, 130);
    let inner = width.saturating_sub(8);
    let mut out = String::with_capacity(4096);
    out.push_str("\x1b[H");

    top_border(
        &mut out,
        &format!(
            "BOSPHORUS  v{}  ·  core {}",
            crate::VERSION,
            crate::CORE_VERSION
        ),
        inner,
    );
    put_line(
        &mut out,
        "\x1b[1;33m",
        &format!(
            "{}  ·  TLS kapsamı: {}  ·  DNS: {}  ·  QUIC: {}",
            if data.forced {
                "Sabit strateji modu"
            } else {
                "Otomatik keşif"
            },
            if data.capture_all_tls_ports {
                "tüm TCP portları"
            } else {
                "seçili portlar"
            },
            if data.dns_enabled {
                "otomatik DoH koruması"
            } else {
                "kapalı"
            },
            match data.quic {
                QuicPolicy::Off => "kapalı",
                QuicPolicy::Blocked => "seçici engelleme",
                QuicPolicy::All => "tümü engelli",
            }
        ),
        inner,
    );
    bottom_border(&mut out, inner);
    out.push_str("\r\n");

    top_border(&mut out, "CANLI DURUM", inner);
    put_line(
        &mut out,
        "\x1b[1;32m",
        &format!(
            "Süre {}   ·   Paket {}   ·   Trafik {}   ·   Enjekte {}   ·   Atılan {}   ·   Batch {}",
            format_elapsed(data.elapsed),
            data.stats.packets,
            format_bytes(data.stats.bytes),
            data.stats.injected,
            data.stats.dropped,
            data.stats.batches,
        ),
        inner,
    );
    put_line(
        &mut out,
        "",
        &format!(
            "Akış: {}/{}   ·   DNS: {} sorgu, {} zehirli tespit, {} düzeltme, {} sinkhole IP   ·   Hata/panik: {}",
            data.flows.0,
            data.flows.1,
            data.dns.queries,
            data.dns.detected,
            data.dns.rewritten,
            data.sinkholes,
            data.stats.panics,
        ),
        inner,
    );
    bottom_border(&mut out, inner);
    out.push_str("\r\n");

    top_border(&mut out, "KEŞİF", inner);
    put_line(
        &mut out,
        "\x1b[1;34m",
        &format!(
            "Hedefler: {} aktif   ·   {} taranıyor   ·   {} probe   ·   {} tükendi",
            data.phase[2], data.phase[1], data.phase[0], data.phase[3]
        ),
        inner,
    );
    if data.active_strategies.is_empty() {
        put_line(
            &mut out,
            "\x1b[90m",
            "Aktif strateji yok (henüz öğrenilmedi)",
            inner,
        );
    } else {
        let summary = data
            .active_strategies
            .iter()
            .map(|(s, n)| format!("{n}× {s}"))
            .collect::<Vec<_>>()
            .join("   ·   ");
        put_line(
            &mut out,
            "\x1b[32m",
            &format!("Aktif strateji: {summary}"),
            inner,
        );
    }
    if !data.working.is_empty() {
        put_line(&mut out, "\x1b[90m", "Taranan hedefler:", inner);
        for row in &data.working {
            let phase = match row.phase {
                NetPhase::Probe => "probe",
                NetPhase::Discover => "discover",
                NetPhase::Active => "active",
                NetPhase::Exhausted => "exhausted",
            };
            let best = row
                .best
                .as_ref()
                .map(|(d, s, t)| format!("{d} ({s}/{t})"))
                .unwrap_or_else(|| "-".to_string());
            let line = format!(
                "{:<34} {:<8} deneme {}/{}  uçuşta {}  en iyi: {}",
                truncate_chars(&row.key, 34),
                phase,
                row.tried,
                row.total,
                row.in_flight,
                truncate_chars(&best, 40)
            );
            put_line(&mut out, "", &line, inner);
        }
    }
    if !data.active_rows.is_empty() {
        put_line(&mut out, "\x1b[90m", "Aktif hedefler:", inner);
        for row in &data.active_rows {
            let strategy = row
                .active
                .as_deref()
                .unwrap_or(if row.active_is_passthrough {
                    "passthrough"
                } else {
                    "-"
                });
            let line = format!(
                "{:<34} {}",
                truncate_chars(&row.key, 34),
                truncate_chars(strategy, 48)
            );
            put_line(&mut out, "\x1b[32m", &line, inner);
        }
    }
    bottom_border(&mut out, inner);
    out.push_str("\r\n");

    top_border(&mut out, "SON OLAYLAR", inner);
    if data.logs.is_empty() {
        put_line(&mut out, "\x1b[90m", "(henüz olay yok)", inner);
    } else {
        let skip = data.logs.len().saturating_sub(8);
        for line in data.logs.iter().skip(skip) {
            put_line(&mut out, "\x1b[2m", &truncate_chars(line, inner), inner);
        }
    }
    bottom_border(&mut out, inner);
    put_line(
        &mut out,
        "\x1b[90m",
        "Ctrl+C durdur   ·   BOSPHORUS_NO_DASHBOARD=1 düz günlük modu",
        inner,
    );
    out
}

pub struct DashboardGuard {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl DashboardGuard {
    pub fn spawn(engine: Arc<Engine>, logs: LogBuffer, started: Instant, forced: bool) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let handle = thread::Builder::new()
            .name("bosphorus-dashboard".into())
            .spawn(move || {
                let mut stdout = io::stdout();
                let _ = write!(stdout, "\x1b[?1049h\x1b[?25l");
                let _ = stdout.flush();
                while !thread_stop.load(Ordering::Acquire) {
                    let data = DashboardData::collect(&engine, &logs, started, forced);
                    let frame = render(&data, DASHBOARD_WIDTH);
                    let _ = write!(stdout, "\x1b[2J{frame}");
                    let _ = stdout.flush();
                    // Sleep in slices so shutdown is quick.
                    for _ in 0..5 {
                        if thread_stop.load(Ordering::Acquire) {
                            break;
                        }
                        thread::sleep(Duration::from_millis(100));
                    }
                }
                let _ = write!(stdout, "\x1b[0m\x1b[?25h\x1b[?1049l");
                let _ = stdout.flush();
            })
            .ok();
        Self { stop, handle }
    }
}

impl Drop for DashboardGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_data() -> DashboardData {
        DashboardData {
            elapsed: Duration::from_secs(125),
            stats: RunStats {
                packets: 1234,
                bytes: 3 * 1024 * 1024,
                dropped: 7,
                injected: 1200,
                batches: 42,
                panics: 0,
            },
            flows: (5, 4096),
            phase: [1, 2, 20, 1],
            active_strategies: vec![("fake(ttl=5)+frag@2(rev)".into(), 19)],
            working: vec![TargetRow {
                key: "updates.discord.com".into(),
                phase: NetPhase::Discover,
                tried: 4,
                total: 240,
                in_flight: 1,
                active: None,
                active_is_passthrough: false,
                best: Some(("fake(ttl=4)+frag@sni".into(), 1, 2)),
            }],
            active_rows: vec![TargetRow {
                key: "discord.com".into(),
                phase: NetPhase::Active,
                tried: 1,
                total: 240,
                in_flight: 0,
                active: Some("fake(ttl=5)+frag@2(rev)".into()),
                active_is_passthrough: false,
                best: None,
            }],
            dns: bosphorus_core::DnsStats {
                queries: 12,
                detected: 2,
                rewritten: 2,
                sinkholes_learned: 1,
                lookups_failed: 0,
            },
            sinkholes: 1,
            forced: false,
            capture_all_tls_ports: true,
            quic: QuicPolicy::Blocked,
            dns_enabled: true,
            logs: vec!["poisoned DNS response detected".into()],
        }
    }

    #[test]
    fn formats_elapsed_and_bytes() {
        assert_eq!(format_elapsed(Duration::from_secs(125)), "00:02:05");
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1536), "1.5 KB");
        assert_eq!(format_bytes(3 * 1024 * 1024), "3.00 MB");
    }

    #[test]
    fn render_contains_live_sections_and_truncates() {
        let frame = render(&sample_data(), 96);
        assert!(frame.contains("BOSPHORUS"));
        assert!(frame.contains("CANLI DURUM"));
        assert!(frame.contains("KEŞİF"));
        assert!(frame.contains("SON OLAYLAR"));
        assert!(frame.contains("Paket 1234"));
        assert!(frame.contains("tüm TCP portları"));
        assert!(frame.contains("updates.discord.com"));
        assert!(frame.contains("discord.com"));
        assert!(frame.contains("poisoned DNS response detected"));
        assert_eq!(truncate_chars("abcdef", 4), "abc…");
    }
}
