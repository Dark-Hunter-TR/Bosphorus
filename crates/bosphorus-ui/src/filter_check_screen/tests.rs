use super::*;
use crate::i18n::{with_test_lang, Lang};
use ratatui::backend::TestBackend;
use ratatui::Terminal;

fn sample_report() -> FilterCheckReport {
    FilterCheckReport {
        entries: vec![
            FilterCheckEntry::passed(FilterCheckCase::Default).with_raw_filter("main-default-filter"),
            FilterCheckEntry::passed(FilterCheckCase::DnsAuto).with_raw_filter("main-dns-auto-filter"),
            FilterCheckEntry::passed(FilterCheckCase::QuicOff).with_raw_filter("main-quic-off-filter"),
            FilterCheckEntry::passed(FilterCheckCase::QuicAll).with_raw_filter("main-quic-all-filter"),
            FilterCheckEntry::passed(FilterCheckCase::QuicDrop)
                .with_raw_filter("quic-drop-all-filter"),
            FilterCheckEntry::passed(FilterCheckCase::InvalidDnsUpstream).with_raw_error(
                "config: dns_upstream is not supported: UDP/53 redirect is not implemented; remove dns_upstream",
            ),
        ],
    }
}

fn render_text(screen: &FilterCheckScreen, ascii: bool, width: u16, height: u16) -> String {
    let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
    terminal
        .draw(|frame| {
            let area = frame.area();
            screen.render(frame, area, ascii);
        })
        .unwrap();
    let buf = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            if let Some(cell) = buf.cell((x, y)) {
                out.push_str(cell.symbol());
            }
        }
        out.push('\n');
    }
    out
}

#[test]
fn overview_renders_localized_steps_without_raw_text_by_default() {
    let screen = FilterCheckScreen::new(sample_report());
    let en = with_test_lang(Lang::En, || render_text(&screen, true, 90, 24));
    assert!(en.contains("Filter check"), "{en}");
    assert!(en.contains("WinDivert filters"), "{en}");
    assert!(en.contains("[OK] Default configuration"), "{en}");
    assert!(en.contains("[OK] DNS auto"), "{en}");
    assert!(en.contains("[OK] QUIC off"), "{en}");
    assert!(en.contains("[OK] QUIC block all"), "{en}");
    assert!(en.contains("[OK] QUIC block filter (all)"), "{en}");
    assert!(
        en.contains("[OK] Invalid configuration correctly rejected"),
        "{en}"
    );
    assert!(en.contains("All filters accepted."), "{en}");
    assert!(en.contains("d details"), "{en}");
    assert!(en.contains("q / Esc close"), "{en}");
    assert!(!en.contains("main-default-filter"), "{en}");
    assert!(!en.contains("dns_upstream"), "{en}");
    assert!(en.contains('+'), "ASCII border expected: {en}");

    let tr = with_test_lang(Lang::Tr, || render_text(&screen, false, 90, 24));
    assert!(tr.contains("Filtre denetimi"), "{tr}");
    assert!(tr.contains("WinDivert filtreleri"), "{tr}");
    assert!(tr.contains("[OK] Varsayılan yapılandırma"), "{tr}");
    assert!(tr.contains("[OK] DNS otomatik"), "{tr}");
    assert!(tr.contains("[OK] QUIC kapalı"), "{tr}");
    assert!(tr.contains("[OK] QUIC tümü engelli"), "{tr}");
    assert!(tr.contains("[OK] QUIC engelleme filtresi (tümü)"), "{tr}");
    assert!(
        tr.contains("[OK] Geçersiz yapılandırma doğru şekilde reddedildi"),
        "{tr}"
    );
    assert!(tr.contains("Tüm filtreler kabul edildi."), "{tr}");
    assert!(tr.contains("d ayrıntılar"), "{tr}");
    assert!(tr.contains("q / Esc kapat"), "{tr}");
    assert!(!tr.contains("main-default-filter"), "{tr}");
    assert!(!tr.contains("dns_upstream"), "{tr}");
}

#[test]
fn details_view_shows_raw_filters_errors_and_localized_navigation() {
    let screen = FilterCheckScreen::new(sample_report()).with_details(true);
    let en = with_test_lang(Lang::En, || render_text(&screen, true, 100, 30));
    assert!(en.contains("Details"), "{en}");
    assert!(en.contains("main-default-filter"), "{en}");
    assert!(en.contains("quic-drop-all-filter"), "{en}");
    assert!(en.contains("config: dns_upstream is not supported"), "{en}");
    assert!(en.contains("d back"), "{en}");
    assert!(en.contains("q / Esc close"), "{en}");

    let tr = with_test_lang(Lang::Tr, || render_text(&screen, false, 100, 30));
    assert!(tr.contains("Ayrıntılar"), "{tr}");
    assert!(tr.contains("config: dns_upstream is not supported"), "{tr}");
    assert!(tr.contains("d geri"), "{tr}");
    assert!(tr.contains("q / Esc kapat"), "{tr}");
}

#[test]
fn failure_steps_and_summary_are_localized_without_raw_error_in_overview() {
    let report = FilterCheckReport {
        entries: vec![
            FilterCheckEntry::failed(FilterCheckCase::Default, "raw compile failure"),
            FilterCheckEntry::failed(
                FilterCheckCase::InvalidDnsUpstream,
                "config: dns_upstream is not supported",
            ),
        ],
    };
    let screen = FilterCheckScreen::new(report);
    let en = with_test_lang(Lang::En, || screen.plain_lines(false));
    assert!(en.contains(&"[FAIL] Default configuration - Rejected".to_string()));
    assert!(en.contains(
        &"[FAIL] Invalid configuration correctly rejected - Unexpectedly accepted".to_string()
    ));
    assert!(en.contains(&"WinDivert rejected one or more filters.".to_string()));
    assert!(!en.join("\n").contains("raw compile failure"));

    let tr = with_test_lang(Lang::Tr, || screen.plain_lines(false));
    assert!(tr.contains(&"[FAIL] Varsayılan yapılandırma - Reddedildi".to_string()));
    assert!(tr.contains(
        &"[FAIL] Geçersiz yapılandırma doğru şekilde reddedildi - Beklenmedik şekilde kabul edildi"
            .to_string()
    ));
    assert!(tr.contains(&"WinDivert bir veya daha fazla filtreyi reddetti.".to_string()));
}

#[test]
fn plain_snapshots_cover_english_and_turkish() {
    let report = sample_report();
    let screen = FilterCheckScreen::new(report);
    let en = with_test_lang(Lang::En, || screen.plain_lines(false));
    assert_eq!(
        en,
        vec![
            "BOSPHORUS",
            "Filter check",
            "",
            "WinDivert filters",
            "[OK] Default configuration",
            "[OK] DNS auto",
            "[OK] QUIC off",
            "[OK] QUIC block all",
            "[OK] QUIC block filter (all)",
            "[OK] Invalid configuration correctly rejected",
            "",
            "All filters accepted.",
        ]
    );
    let tr = with_test_lang(Lang::Tr, || screen.plain_lines(false));
    assert_eq!(
        tr,
        vec![
            "BOSPHORUS",
            "Filtre denetimi",
            "",
            "WinDivert filtreleri",
            "[OK] Varsayılan yapılandırma",
            "[OK] DNS otomatik",
            "[OK] QUIC kapalı",
            "[OK] QUIC tümü engelli",
            "[OK] QUIC engelleme filtresi (tümü)",
            "[OK] Geçersiz yapılandırma doğru şekilde reddedildi",
            "",
            "Tüm filtreler kabul edildi.",
        ]
    );
}

#[test]
fn verbose_plain_output_includes_raw_details_for_both_languages() {
    let report = sample_report();
    let screen = FilterCheckScreen::new(report);
    for lang in [Lang::En, Lang::Tr] {
        let lines = with_test_lang(lang, || screen.plain_lines(true));
        let text = lines.join("\n");
        assert!(text.contains("main-default-filter"), "{text}");
        assert!(text.contains("quic-drop-all-filter"), "{text}");
        assert!(
            text.contains("config: dns_upstream is not supported: UDP/53 redirect is not implemented; remove dns_upstream"),
            "{text}"
        );
    }
    let en = with_test_lang(Lang::En, || screen.plain_lines(true));
    assert!(en.contains(&"Details".to_string()));
    let tr = with_test_lang(Lang::Tr, || screen.plain_lines(true));
    assert!(tr.contains(&"Ayrıntılar".to_string()));
}

#[test]
fn small_terminal_fallback_and_scroll_bounds_work() {
    let screen = FilterCheckScreen::new(sample_report()).with_details(true);
    let tr = with_test_lang(Lang::Tr, || render_text(&screen, true, 40, 10));
    assert!(tr.contains("Terminal çok küçük."), "{tr}");
    assert!(tr.contains("64x18"), "{tr}");
    assert!(screen.max_detail_scroll(100, 20) > 0);
    assert_eq!(screen.max_detail_scroll(100, 1000), 0);
}

#[test]
fn hostile_raw_details_are_sanitized() {
    let hostile = "\x1b[31mEVIL\x1b[0m\x1b]0;title\x07\u{202e}\r\nNEXT";
    let report = FilterCheckReport {
        entries: vec![
            FilterCheckEntry::failed(FilterCheckCase::Default, hostile).with_raw_filter(hostile)
        ],
    };
    let screen = FilterCheckScreen::new(report).with_details(true);
    let plain = with_test_lang(Lang::En, || screen.plain_lines(true)).join("\n");
    assert!(plain.contains("EVIL"), "{plain:?}");
    assert!(!plain.contains('\x1b'));
    assert!(!plain.contains('\x07'));
    assert!(!plain.contains('\u{202e}'));
    let rich = with_test_lang(Lang::En, || render_text(&screen, true, 100, 24));
    assert!(rich.contains("EVIL"), "{rich}");
    assert!(!rich.contains('\x1b'));
    assert!(!rich.contains('\x07'));
    assert!(!rich.contains('\u{202e}'));
}
