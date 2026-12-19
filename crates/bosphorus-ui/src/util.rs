//! Small shared formatting and time helpers (no external time crate).

use std::time::{SystemTime, UNIX_EPOCH};

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Civil UTC date/time from Unix seconds (Howard Hinnant's algorithm).
pub fn format_unix_utc(unix: u64) -> String {
    if unix == 0 {
        return "not recorded".to_string();
    }
    let days = (unix / 86_400) as i64;
    let secs = unix % 86_400;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!(
        "{year:04}-{m:02}-{d:02} {:02}:{:02}:{:02}Z",
        secs / 3_600,
        (secs % 3_600) / 60,
        secs % 60
    )
}

pub fn format_age(unix: u64, now: u64) -> String {
    if unix == 0 {
        return "not recorded".to_string();
    }
    let age = now.saturating_sub(unix);
    if age < 60 {
        format!("{age}s ago")
    } else if age < 3_600 {
        format!("{}m ago", age / 60)
    } else if age < 86_400 {
        format!("{}h {}m ago", age / 3_600, (age % 3_600) / 60)
    } else {
        format!("{}d ago", age / 86_400)
    }
}

/// Mask a public IP for display/log export: keep a short, non-identifying
/// prefix (first two IPv4 octets or first two IPv6 groups), hide the rest.
pub fn mask_ip_str(ip: &str) -> String {
    match ip.trim().parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => {
            let o = v4.octets();
            format!("{}.{}.x.x", o[0], o[1])
        }
        Ok(std::net::IpAddr::V6(v6)) => {
            let s = v6.segments();
            format!("{:x}:{:x}::x", s[0], s[1])
        }
        Err(_) => "hidden".to_string(),
    }
}

/// Replace every known public IP occurrence in `text` with its masked form.
pub fn mask_public_ips_in_text(text: &str, ips: &[String]) -> String {
    let mut out = text.to_string();
    let mut sorted: Vec<&String> = ips.iter().filter(|ip| !ip.trim().is_empty()).collect();
    sorted.sort_by_key(|ip| std::cmp::Reverse(ip.len()));
    for ip in sorted {
        if out.contains(ip.as_str()) {
            out = out.replace(ip.as_str(), &mask_ip_str(ip));
        }
    }
    out
}

/// FNV-1a host redaction matching `bosphorus-core`'s tracing field.
pub fn redacted_host(target: &str) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in target.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("host#{h:016x}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_known_utc_dates() {
        assert_eq!(format_unix_utc(0), "not recorded");
        assert_eq!(format_unix_utc(1_700_000_000), "2023-11-14 22:13:20Z");
        assert_eq!(format_age(100, 130), "30s ago");
        assert_eq!(format_age(100, 100 + 125), "2m ago");
    }

    #[test]
    fn masks_public_ipv4_and_ipv6() {
        assert_eq!(mask_ip_str("78.188.169.211"), "78.188.x.x");
        assert_eq!(mask_ip_str("203.0.113.7"), "203.0.x.x");
        assert_eq!(mask_ip_str("2001:db8:1234::1"), "2001:db8::x");
        assert_eq!(mask_ip_str("not-an-ip"), "hidden");
        let masked = mask_public_ips_in_text(
            "lookup ip=203.0.113.7 from 203.0.113.7",
            &["203.0.113.7".to_string()],
        );
        assert_eq!(masked, "lookup ip=203.0.x.x from 203.0.x.x");
    }
}
