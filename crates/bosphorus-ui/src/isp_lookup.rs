//! Runtime ISP display-label detection.
//!
//! The label is cosmetic metadata only: it is never read by discovery, profile
//! keying or strategy selection. Lookups run on a background worker with short
//! timeouts and are cached per network in `isp-<net_key>.json`. The queries use
//! fixed provider IP literals (no system DNS bootstrap) over encrypted links:
//!
//!   1. HTTPS GET `https://1.1.1.1/cdn-cgi/trace` (fallback `1.0.0.1`) -> the
//!      `ip=` line is the caller's public egress IP;
//!   2. DoH TXT `<reversed-ip>.origin.asn.cymru.com` (or `.origin6...`) -> ASN;
//!   3. DoH TXT `AS<asn>.asn.cymru.com` -> registered AS name (display label).
//!
//! Only those requests leave the machine, inside TLS. No profile data, visited
//! sites or account identifiers are sent.

use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::paths::resolve_isp_lookup;
use crate::profiles::{load_meta, update_meta};
use crate::util::now_unix;

const REQUEST_TIMEOUT: Duration = Duration::from_millis(1500);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IspLookupResult {
    pub public_ip: String,
    pub asn: String,
    pub isp_name: String,
}

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout_connect(REQUEST_TIMEOUT)
        .timeout_read(REQUEST_TIMEOUT)
        .timeout_write(REQUEST_TIMEOUT)
        .timeout(REQUEST_TIMEOUT + Duration::from_millis(500))
        .try_proxy_from_env(false)
        .build()
}

fn url_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push_str(&format!("{b:02X}"));
        }
    }
    out
}

fn decode_txt_data(data: &str) -> String {
    let trimmed = data.trim();
    if !trimmed.contains('"') {
        return trimmed.to_string();
    }
    let mut out = String::new();
    let mut chars = trimmed.chars();
    let mut in_quotes = false;
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                if let Some(n) = chars.next() {
                    out.push(n);
                }
            }
            '"' => in_quotes = !in_quotes,
            _ if in_quotes => out.push(c),
            _ => {}
        }
    }
    out.trim().to_string()
}

pub fn parse_doh_txt_records(body: &str) -> Result<Vec<String>, String> {
    let value: serde_json::Value =
        serde_json::from_str(body).map_err(|e| format!("invalid DoH JSON: {e}"))?;
    let status = value.get("Status").and_then(|v| v.as_u64()).unwrap_or(255);
    if status != 0 {
        return Err(format!("DoH status {status}"));
    }
    let mut out = Vec::new();
    if let Some(answers) = value.get("Answer").and_then(|v| v.as_array()) {
        for entry in answers {
            let rtype = entry.get("type").and_then(|v| v.as_u64()).unwrap_or(0);
            if rtype != 16 {
                continue;
            }
            if let Some(data) = entry.get("data").and_then(|v| v.as_str()) {
                let text = decode_txt_data(data);
                if !text.is_empty() {
                    out.push(text);
                }
            }
        }
    }
    Ok(out)
}

fn doh_query(
    agent: &ureq::Agent,
    name: &str,
    endpoints: &[(&str, &str)],
) -> Result<Vec<String>, String> {
    let encoded = url_encode(name);
    let mut last_error = String::from("no DoH endpoint available");
    for (host, path) in endpoints {
        let url = format!("https://{host}{path}?name={encoded}&type=TXT");
        let response = match agent.get(&url).set("accept", "application/dns-json").call() {
            Ok(r) => r,
            Err(e) => {
                last_error = format!("{host}: {e}");
                continue;
            }
        };
        let body = match response.into_string() {
            Ok(b) => b,
            Err(e) => {
                last_error = format!("{host}: body read failed: {e}");
                continue;
            }
        };
        match parse_doh_txt_records(&body) {
            Ok(records) if !records.is_empty() => return Ok(records),
            Ok(_) => last_error = format!("{host}: empty TXT answer"),
            Err(e) => last_error = format!("{host}: {e}"),
        }
    }
    Err(last_error)
}

const DOH_ENDPOINTS: &[(&str, &str)] = &[
    ("1.1.1.1", "/dns-query"),
    ("1.0.0.1", "/dns-query"),
    ("8.8.8.8", "/resolve"),
];

fn origin_query_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.{}.origin.asn.cymru.com", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(v6) => {
            let mut nibbles = String::with_capacity(32 + 24);
            for byte in v6.octets() {
                nibbles.push(char::from_digit((byte >> 4) as u32, 16).unwrap());
                nibbles.push('.');
                nibbles.push(char::from_digit((byte & 0x0f) as u32, 16).unwrap());
                nibbles.push('.');
            }
            format!("{nibbles}origin6.asn.cymru.com")
        }
    }
}

fn first_asn(origin_txt: &str) -> Option<String> {
    let first = origin_txt.split('|').next()?.trim();
    let token = first
        .split_whitespace()
        .next()?
        .trim_start_matches("AS")
        .trim_start_matches("as");
    if !token.is_empty() && token.chars().all(|c| c.is_ascii_digit()) {
        Some(format!("AS{token}"))
    } else {
        None
    }
}

fn parse_as_name(asn_txt: &str) -> Option<String> {
    let name = asn_txt.split('|').nth(4)?.trim();
    (!name.is_empty()).then(|| name.to_string())
}

fn parse_trace_ip(body: &str) -> Option<IpAddr> {
    body.lines().find_map(|line| {
        line.strip_prefix("ip=")
            .and_then(|v| v.trim().parse::<IpAddr>().ok())
    })
}

fn public_ip_via_trace(agent: &ureq::Agent) -> Result<IpAddr, String> {
    let mut last_error = String::from("no trace endpoint available");
    for host in ["1.1.1.1", "1.0.0.1"] {
        let url = format!("https://{host}/cdn-cgi/trace");
        match agent.get(&url).call() {
            Ok(resp) => match resp.into_string() {
                Ok(body) => match parse_trace_ip(&body) {
                    Some(ip) => return Ok(ip),
                    None => last_error = format!("{host}: no ip= line in trace response"),
                },
                Err(e) => last_error = format!("{host}: body read failed: {e}"),
            },
            Err(e) => last_error = format!("{host}: {e}"),
        }
    }
    Err(last_error)
}

/// Perform the encrypted lookup with bounded per-request timeouts.
pub fn lookup_public_isp() -> Result<IspLookupResult, String> {
    let agent = agent();
    let public_ip =
        public_ip_via_trace(&agent).map_err(|e| format!("public IP lookup failed: {e}"))?;

    let origin_name = origin_query_name(public_ip);
    let origin_txt = doh_query(&agent, &origin_name, DOH_ENDPOINTS)
        .map_err(|e| format!("ASN lookup failed: {e}"))?;
    let asn = origin_txt
        .iter()
        .find_map(|s| first_asn(s))
        .ok_or_else(|| format!("ASN lookup returned no ASN: {:?}", origin_txt.first()))?;

    let asn_name = format!("{asn}.asn.cymru.com");
    let asn_txt = doh_query(&agent, &asn_name, DOH_ENDPOINTS)
        .map_err(|e| format!("AS name lookup failed: {e}"))?;
    let isp_name = asn_txt
        .iter()
        .find_map(|s| parse_as_name(s))
        .ok_or_else(|| format!("AS name lookup returned no name: {:?}", asn_txt.first()))?;

    Ok(IspLookupResult {
        public_ip: public_ip.to_string(),
        asn,
        isp_name,
    })
}

/// Background worker refreshing the display label only when the network
/// identity (`net_key`) changes. It never blocks the engine or the TUI.
pub struct IspWorker {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl IspWorker {
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for IspWorker {
    fn drop(&mut self) {
        self.stop();
    }
}

pub fn spawn_worker(
    profile_dir: std::path::PathBuf,
    enabled: bool,
    initial_key: String,
    initial_human: String,
    identity: Arc<dyn Fn() -> (String, String) + Send + Sync>,
) -> IspWorker {
    let stop = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop);
    let thread = thread::Builder::new()
        .name("bosphorus-isp-lookup".into())
        .spawn(move || {
            let mut last_key = String::new();
            let mut attempted_key: Option<String> = None;
            let mut first = true;
            while !thread_stop.load(Ordering::SeqCst) {
                let (key, human) = if first {
                    first = false;
                    (initial_key.clone(), initial_human.clone())
                } else {
                    identity()
                };
                if key != last_key {
                    last_key = key.clone();
                    process_network(
                        &profile_dir,
                        &key,
                        &human,
                        enabled,
                        attempted_key.as_deref() != Some(key.as_str()),
                        &mut attempted_key,
                    );
                }
                for _ in 0..20 {
                    if thread_stop.load(Ordering::SeqCst) {
                        break;
                    }
                    thread::sleep(Duration::from_millis(250));
                }
            }
        });
    IspWorker {
        stop,
        thread: thread.ok(),
    }
}

fn process_network(
    profile_dir: &std::path::Path,
    key: &str,
    human: &str,
    enabled: bool,
    allow_lookup: bool,
    attempted_key: &mut Option<String>,
) {
    if !enabled {
        let _ = update_meta(profile_dir, key, |m| {
            if !human.is_empty() {
                m.network_human = human.to_string();
            }
            m.lookup = "disabled".to_string();
            m.source = "disabled".to_string();
            m.lookup_error = None;
            m.isp_name = None;
            m.asn = None;
            m.public_ip = None;
            m.detected_at_unix = now_unix();
        });
        return;
    }
    let existing = load_meta(profile_dir, key);
    let already_ok = existing
        .as_ref()
        .is_some_and(|m| m.lookup == "ok" && m.isp_name.as_deref().is_some_and(|s| !s.is_empty()));
    let _ = update_meta(profile_dir, key, |m| {
        if !human.is_empty() {
            m.network_human = human.to_string();
        }
        if !already_ok && m.lookup != "failed" && m.lookup != "ok" {
            m.lookup = "pending".to_string();
        }
    });
    if already_ok || !allow_lookup {
        return;
    }
    *attempted_key = Some(key.to_string());
    let _ = update_meta(profile_dir, key, |m| {
        m.lookup = "pending".to_string();
        m.lookup_error = None;
    });
    match lookup_public_isp() {
        Ok(result) => {
            let _ = update_meta(profile_dir, key, |m| {
                m.lookup = "ok".to_string();
                m.isp_name = Some(result.isp_name);
                m.asn = Some(result.asn);
                m.public_ip = Some(result.public_ip);
                m.lookup_error = None;
                m.detected_at_unix = now_unix();
                m.source = "encrypted DNS (DoH TXT ASN)".to_string();
            });
        }
        Err(error) => {
            let short: String = error.chars().take(180).collect();
            let _ = update_meta(profile_dir, key, |m| {
                m.lookup = "failed".to_string();
                m.lookup_error = Some(short);
                m.isp_name = None;
                m.asn = None;
                m.public_ip = None;
                m.detected_at_unix = now_unix();
                m.source = "encrypted DNS (DoH TXT ASN)".to_string();
            });
        }
    }
}

/// Convenience used by runtimes to resolve the setting and start the worker.
pub fn start_for_runtime(
    profile_dir: std::path::PathBuf,
    data_root: &std::path::Path,
    cli_setting: Option<bool>,
    initial_key: String,
    initial_human: String,
    identity: Arc<dyn Fn() -> (String, String) + Send + Sync>,
) -> IspWorker {
    let enabled = resolve_isp_lookup(cli_setting, data_root);
    spawn_worker(profile_dir, enabled, initial_key, initial_human, identity)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_quoted_and_chunked_txt() {
        assert_eq!(decode_txt_data("\"203.0.113.5\""), "203.0.113.5");
        assert_eq!(decode_txt_data("\"part1\" \"part2\""), "part1part2");
        assert_eq!(decode_txt_data("plain"), "plain");
    }

    #[test]
    fn parses_doh_txt_json() {
        let body = r#"{"Status":0,"Answer":[
            {"name":"x","type":5,"data":"alias."},
            {"name":"x","type":16,"TTL":60,"data":"\"15169 | 8.8.8.0/24 | US | arin | 1992-12-01\""}
        ]}"#;
        let records = parse_doh_txt_records(body).unwrap();
        assert_eq!(records, vec!["15169 | 8.8.8.0/24 | US | arin | 1992-12-01"]);
        assert!(parse_doh_txt_records(r#"{"Status":2}"#).is_err());
    }

    #[test]
    fn cymru_parsing_and_origin_names() {
        assert_eq!(
            first_asn("13335 209242 | 1.1.1.0/24 | AU | apnic | 2011-08-11").as_deref(),
            Some("AS13335")
        );
        assert_eq!(
            parse_as_name("13335 | US | arin | 2010-07-14 | CLOUDFLARENET, US").as_deref(),
            Some("CLOUDFLARENET, US")
        );
        assert_eq!(
            origin_query_name("203.0.113.5".parse().unwrap()),
            "5.113.0.203.origin.asn.cymru.com"
        );
        assert!(
            origin_query_name("2001:db8::1".parse().unwrap()).ends_with("origin6.asn.cymru.com")
        );
        assert_eq!(
            parse_trace_ip("fl=1\nh=1.1.1.1\nip=203.0.113.9\nts=1\n"),
            Some("203.0.113.9".parse().unwrap())
        );
    }

    #[test]
    fn worker_disabled_writes_fallback_status() {
        let dir = std::env::temp_dir().join(format!(
            "bosphorus-isp-off-{}-{}",
            std::process::id(),
            now_unix()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut attempted = None;
        process_network(
            &dir,
            "key1",
            "v2;name=Ethernet;gw4=10.0.0.1",
            false,
            true,
            &mut attempted,
        );
        let meta = load_meta(&dir, "key1").unwrap();
        assert_eq!(meta.lookup, "disabled");
        assert!(meta.isp_name.is_none());
        assert_eq!(meta.network_human, "v2;name=Ethernet;gw4=10.0.0.1");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[ignore = "requires network access to Cloudflare DoH and Team Cymru DNS"]
    fn live_lookup_returns_an_isp_label() {
        let result = lookup_public_isp().expect("live ISP lookup");
        assert!(!result.isp_name.is_empty());
        assert!(result.asn.starts_with("AS"));
        assert!(result.public_ip.parse::<IpAddr>().is_ok());
    }
}
