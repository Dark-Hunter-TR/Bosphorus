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
}
