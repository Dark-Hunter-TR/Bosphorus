//! CLI snapshots for `--check-filters --plain` in both languages.

use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bosphorus"))
        .args(args)
        .env_remove("BOSPHORUS_LANG")
        .env_remove("BOSPHORUS_PLAIN")
        .env_remove("BOSPHORUS_ASCII")
        .env_remove("TERM")
        .output()
        .expect("run bosphorus.exe")
}

fn stdout_text(out: &Output) -> String {
    String::from_utf8(out.stdout.clone())
        .expect("utf-8 stdout")
        .replace("\r\n", "\n")
}

#[test]
fn check_filters_plain_snapshot_english() {
    let out = run(&["--check-filters", "--plain", "--lang", "en"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        stdout_text(&out),
        "BOSPHORUS\nFilter check\n\nWinDivert filters\n[OK] Default configuration\n[OK] DNS auto\n[OK] QUIC off\n[OK] QUIC block all\n[OK] QUIC block filter (all)\n[OK] Invalid configuration correctly rejected\n\nAll filters accepted.\n"
    );
}

#[test]
fn check_filters_plain_snapshot_turkish() {
    let out = run(&["--check-filters", "--plain", "--lang", "tr"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        stdout_text(&out),
        "BOSPHORUS\nFiltre denetimi\n\nWinDivert filtreleri\n[OK] Varsayılan yapılandırma\n[OK] DNS otomatik\n[OK] QUIC kapalı\n[OK] QUIC tümü engelli\n[OK] QUIC engelleme filtresi (tümü)\n[OK] Geçersiz yapılandırma doğru şekilde reddedildi\n\nTüm filtreler kabul edildi.\n"
    );
}

#[test]
fn check_filters_plain_hides_raw_text_until_verbose() {
    let plain = run(&["--check-filters", "--plain", "--lang", "en"]);
    let plain_text = stdout_text(&plain);
    assert!(!plain_text.contains("tcp and !impostor"), "{plain_text}");
    assert!(!plain_text.contains("dns_upstream"), "{plain_text}");

    let verbose = run(&["--check-filters", "--plain", "--verbose", "--lang", "tr"]);
    assert_eq!(
        verbose.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&verbose.stderr)
    );
    let verbose_text = stdout_text(&verbose);
    assert!(verbose_text.contains("Ayrıntılar"), "{verbose_text}");
    assert!(verbose_text.contains("tcp and !impostor"), "{verbose_text}");
    assert!(
        verbose_text.contains("config: dns_upstream is not supported"),
        "{verbose_text}"
    );
}
