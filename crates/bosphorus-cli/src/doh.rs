//! Trusted DNS-over-HTTPS resolver for the Windows DNS poisoning guard.
//!
//! Endpoints are dialed by literal IP with SNI/certificate validation against
//! the IP SANs in the providers' certificates, so bootstrapping DoH never
//! depends on the (possibly poisoned) system resolver. Multiple independent
//! providers are tried in order; a failed lookup fails open in the engine.

use std::ffi::c_void;
use std::net::IpAddr;

use bosphorus_core::dns::{DnsRecordType, TrustedDnsAnswer, TrustedDnsResolver};
use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{GetLastError, BOOL};
use windows::Win32::Networking::WinHttp::{
    WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryHeaders,
    WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetTimeouts,
    INTERNET_DEFAULT_HTTPS_PORT, WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_FLAG_SECURE,
    WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE,
};

const TIMEOUT_MS: i32 = 1500;
const MAX_BODY_BYTES: usize = 64 * 1024;

/// `(host IP literal, path prefix)`. Both providers serve the same JSON
/// schema and present certificates covering their IP addresses.
const ENDPOINTS: &[(&str, &str)] = &[
    ("1.1.1.1", "/dns-query"),
    ("1.0.0.1", "/dns-query"),
    ("8.8.8.8", "/resolve"),
];

#[link(name = "dnsapi")]
extern "system" {
    fn DnsFlushResolverCache() -> i32;
}

/// Drop stale (possibly poisoned) entries from the Windows DNS Client cache
/// when the guard starts, so applications immediately query and receive the
/// repaired answers instead of reusing a cached sinkhole IP until TTL expiry.
pub fn flush_system_dns_cache() -> bool {
    // SAFETY: no arguments/out-params; documented user-mode DNS Client API.
    unsafe { DnsFlushResolverCache() != 0 }
}

#[derive(Default)]
pub struct WindowsDohResolver;

impl WindowsDohResolver {
    pub fn new() -> Self {
        Self
    }
}

impl TrustedDnsResolver for WindowsDohResolver {
    fn resolve(&self, name: &str, qtype: DnsRecordType) -> Result<TrustedDnsAnswer, String> {
        let encoded_name = url_encode(name);
        let mut last_error = String::from("no DoH endpoint available");
        for (host, path_prefix) in ENDPOINTS {
            let path = format!("{path_prefix}?name={encoded_name}&type={}", qtype.as_str());
            match query_https_json(host, &path) {
                Ok(body) => match parse_doh_json(&body, qtype) {
                    Ok(answer) => {
                        tracing::debug!(
                            target: "bosphorus::dns",
                            endpoint = *host,
                            records = answer.records.len(),
                            "trusted DoH lookup succeeded"
                        );
                        return Ok(answer);
                    }
                    Err(error) => {
                        last_error = format!("{host}: {error}");
                    }
                },
                Err(error) => {
                    last_error = format!("{host}: {error}");
                }
            }
        }
        Err(last_error)
    }
}

fn parse_doh_json(body: &str, qtype: DnsRecordType) -> Result<TrustedDnsAnswer, String> {
    let value: serde_json::Value =
        serde_json::from_str(body).map_err(|e| format!("invalid JSON: {e}"))?;
    let status = value.get("Status").and_then(|v| v.as_u64()).unwrap_or(255);
    if status != 0 && status != 3 {
        return Err(format!("DoH status {status}"));
    }
    let mut records = Vec::new();
    let mut ttl: Option<u32> = None;
    if let Some(answers) = value.get("Answer").and_then(|v| v.as_array()) {
        for entry in answers {
            let rtype = entry.get("type").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
            if rtype != qtype.as_u16() {
                continue;
            }
            let Some(data) = entry.get("data").and_then(|v| v.as_str()) else {
                continue;
            };
            let Ok(ip) = data.parse::<IpAddr>() else {
                continue;
            };
            if !qtype.matches(ip) || records.contains(&ip) {
                continue;
            }
            records.push(ip);
            if let Some(entry_ttl) = entry.get("TTL").and_then(|v| v.as_u64()) {
                let entry_ttl = entry_ttl.min(u32::MAX as u64) as u32;
                ttl = Some(ttl.map_or(entry_ttl, |cur| cur.min(entry_ttl)));
            }
        }
    }
    Ok(TrustedDnsAnswer::new(records, ttl.unwrap_or(60)))
}

struct Handle(*mut c_void);

impl Handle {
    fn new(raw: *mut c_void) -> Option<Self> {
        (!raw.is_null()).then_some(Self(raw))
    }
    fn raw(&self) -> *mut c_void {
        self.0
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            let _ = WinHttpCloseHandle(self.0);
        }
    }
}

fn win_error(context: &str) -> String {
    format!("{context}: Win32 error {}", unsafe { GetLastError().0 })
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn query_https_json(host: &str, path: &str) -> Result<String, String> {
    unsafe {
        let session = Handle::new(WinHttpOpen(
            w!("Bosphorus DNS Guard"),
            WINHTTP_ACCESS_TYPE_NO_PROXY,
            PCWSTR::null(),
            PCWSTR::null(),
            0,
        ))
        .ok_or_else(|| win_error("WinHttpOpen"))?;
        let _ = WinHttpSetTimeouts(
            session.raw(),
            TIMEOUT_MS,
            TIMEOUT_MS,
            TIMEOUT_MS,
            TIMEOUT_MS,
        );

        let host_w = wide(host);
        let connect = Handle::new(WinHttpConnect(
            session.raw(),
            PCWSTR(host_w.as_ptr()),
            INTERNET_DEFAULT_HTTPS_PORT,
            0,
        ))
        .ok_or_else(|| win_error("WinHttpConnect"))?;

        let path_w = wide(path);
        let request = Handle::new(WinHttpOpenRequest(
            connect.raw(),
            w!("GET"),
            PCWSTR(path_w.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            std::ptr::null(),
            WINHTTP_FLAG_SECURE,
        ))
        .ok_or_else(|| win_error("WinHttpOpenRequest"))?;

        let headers: Vec<u16> = "accept: application/dns-json\r\n".encode_utf16().collect();
        let sent: BOOL = WinHttpSendRequest(request.raw(), Some(&headers), None, 0, 0, 0);
        if !sent.as_bool() {
            return Err(win_error("WinHttpSendRequest"));
        }
        let received: BOOL = WinHttpReceiveResponse(request.raw(), std::ptr::null_mut());
        if !received.as_bool() {
            return Err(win_error("WinHttpReceiveResponse"));
        }

        let mut status: u32 = 0;
        let mut status_len = std::mem::size_of::<u32>() as u32;
        let queried: BOOL = WinHttpQueryHeaders(
            request.raw(),
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            PCWSTR::null(),
            Some(&mut status as *mut u32 as *mut c_void),
            &mut status_len,
            std::ptr::null_mut(),
        );
        if !queried.as_bool() {
            return Err(win_error("WinHttpQueryHeaders"));
        }
        if status != 200 {
            return Err(format!("HTTP status {status}"));
        }

        let mut body = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let mut read: u32 = 0;
            let ok: BOOL = WinHttpReadData(
                request.raw(),
                buf.as_mut_ptr().cast(),
                buf.len() as u32,
                &mut read,
            );
            if !ok.as_bool() {
                return Err(win_error("WinHttpReadData"));
            }
            if read == 0 {
                break;
            }
            let read = read as usize;
            if body.len() + read > MAX_BODY_BYTES {
                return Err("DoH response too large".into());
            }
            body.extend_from_slice(&buf[..read]);
        }
        String::from_utf8(body).map_err(|e| format!("non-UTF-8 DoH body: {e}"))
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cloudflare_and_google_json_shapes() {
        let cf = r#"{"Status":0,"Answer":[
            {"name":"discord.com","type":1,"TTL":21,"data":"162.159.138.232"},
            {"name":"discord.com","type":1,"TTL":21,"data":"162.159.135.232"}
        ]}"#;
        let answer = parse_doh_json(cf, DnsRecordType::A).unwrap();
        assert_eq!(answer.records.len(), 2);
        assert_eq!(answer.ttl, 21);

        let google = r#"{"Status":0,"Answer":[
            {"name":"www.roblox.com.","type":5,"TTL":60,"data":"titanium.roblox.com."},
            {"name":"titanium.roblox.com.","type":1,"TTL":300,"data":"128.116.5.3"}
        ]}"#;
        let answer = parse_doh_json(google, DnsRecordType::A).unwrap();
        assert_eq!(
            answer.records,
            vec!["128.116.5.3".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(answer.ttl, 300);

        let empty = r#"{"Status":0,"Authority":[]}"#;
        let answer = parse_doh_json(empty, DnsRecordType::Aaaa).unwrap();
        assert!(answer.records.is_empty());

        assert!(parse_doh_json(r#"{"Status":2}"#, DnsRecordType::A).is_err());
    }

    #[test]
    fn url_encodes_query_values() {
        assert_eq!(url_encode("discord.com"), "discord.com");
        assert_eq!(url_encode("a b&c"), "a%20b%26c");
    }

    #[test]
    fn endpoints_match_the_filter_exclusion_list() {
        let mut hosts: Vec<&str> = ENDPOINTS.iter().map(|(host, _)| *host).collect();
        let mut expected: Vec<&str> = bosphorus_core::dns::TRUSTED_DOH_IPV4.to_vec();
        hosts.sort_unstable();
        expected.sort_unstable();
        assert_eq!(
            hosts, expected,
            "filter exclusion and Windows DoH endpoints must stay in sync"
        );
    }

    #[test]
    #[ignore = "requires network access to a public DoH endpoint"]
    fn live_doh_resolves_discord_v4_and_has_aaaa_route() {
        let resolver = WindowsDohResolver::new();
        let v4 = resolver
            .resolve("discord.com", DnsRecordType::A)
            .expect("DoH A lookup");
        assert!(!v4.records.is_empty());
        assert!(v4.records.iter().all(|ip| ip.is_ipv4()));
        let v6 = resolver
            .resolve("cloudflare.com", DnsRecordType::Aaaa)
            .expect("DoH AAAA lookup");
        assert!(!v6.records.is_empty());
        assert!(v6.records.iter().all(|ip| ip.is_ipv6()));
    }
}
