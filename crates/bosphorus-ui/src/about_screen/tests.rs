use super::*;
use crate::i18n::{with_test_lang, Lang};
use ratatui::backend::TestBackend;
use ratatui::Terminal;

fn sample_info() -> AboutInfo {
    AboutInfo {
        app_version: "1.1.2".into(),
        core_version: "1.2.1".into(),
        windivert_version: "2.2.2".into(),
        service_name: "Bosphorus".into(),
        data_dir: r"C:\ProgramData\Bosphorus".into(),
        profiles_dir: r"C:\ProgramData\Bosphorus\profiles".into(),
        logs: AboutLogs::Path(r"C:\ProgramData\Bosphorus\logs".into()),
    }
}

fn render_text(screen: &AboutScreen, ascii: bool, width: u16, height: u16) -> String {
    render_text_with_details(screen, ascii, width, height, false)
}

fn render_text_with_details(
    screen: &AboutScreen,
    ascii: bool,
    width: u16,
    height: u16,
    show_details: bool,
) -> String {
    let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
    terminal
        .draw(|frame| {
            let area = frame.area();
            screen.render_with_details(frame, area, ascii, show_details);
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
fn about_screen_renders_localized_header_panels_paths_and_footer() {
    let screen = AboutScreen::new(sample_info());

    let en = with_test_lang(Lang::En, || render_text(&screen, true, 90, 24));
    assert!(en.contains("BOSPHORUS"), "{en}");
    assert!(en.contains("Self-learning DPI bypass"), "{en}");
    assert!(en.contains("About"), "{en}");
    assert!(en.contains("Default behavior"), "{en}");
    assert!(en.contains("v1.1.2 / core 1.2.1"), "{en}");
    assert!(en.contains("2.2.2"), "{en}");
    assert!(en.contains(r"C:\ProgramData\Bosphorus\logs"), "{en}");
    assert!(en.contains("All TCP ports"), "{en}");
    assert!(en.contains("Selective blocking"), "{en}");
    assert!(en.contains("DoH poison guard"), "{en}");
    assert!(en.contains("d details"), "{en}");
    assert!(en.contains("q / Esc close"), "{en}");
    assert!(en.contains('+'), "ASCII border expected: {en}");

    let tr = with_test_lang(Lang::Tr, || render_text(&screen, false, 90, 24));
    assert!(tr.contains("Kendini öğrenen DPI atlatma"), "{tr}");
    assert!(tr.contains("Hakkında"), "{tr}");
    assert!(tr.contains("Varsayılan davranış"), "{tr}");
    assert!(tr.contains("Sürüm"), "{tr}");
    assert!(tr.contains("v1.1.2 / çekirdek 1.2.1"), "{tr}");
    assert!(tr.contains("WinDivert sürümü"), "{tr}");
    assert!(tr.contains("Hizmet adı"), "{tr}");
    assert!(tr.contains("Veri klasörü"), "{tr}");
    assert!(tr.contains("Profiller"), "{tr}");
    assert!(tr.contains("Günlükler"), "{tr}");
    assert!(tr.contains("TLS yakalama"), "{tr}");
    assert!(tr.contains("Tüm TCP portları"), "{tr}");
    assert!(tr.contains("QUIC davranışı"), "{tr}");
    assert!(tr.contains("Seçici engelleme"), "{tr}");
    assert!(tr.contains("DNS koruması"), "{tr}");
    assert!(tr.contains("DoH zehirlenme koruması"), "{tr}");
    assert!(tr.contains("d ayrıntılar"), "{tr}");
    assert!(tr.contains("q / Esc kapat"), "{tr}");
    assert!(!tr.contains("Self-learning"), "{tr}");
}

#[test]
fn details_view_is_localized_and_uses_back_hint() {
    let screen = AboutScreen::new(sample_info());
    let en = with_test_lang(Lang::En, || {
        render_text_with_details(&screen, true, 100, 24, true)
    });
    assert!(en.contains("Details"), "{en}");
    assert!(en.contains(r"C:\ProgramData\Bosphorus\logs"), "{en}");
    assert!(en.contains("All TCP ports"), "{en}");
    assert!(en.contains("d back"), "{en}");
    assert!(en.contains("q / Esc close"), "{en}");
    let tr = with_test_lang(Lang::Tr, || {
        render_text_with_details(&screen, false, 100, 24, true)
    });
    assert!(tr.contains("Ayrıntılar"), "{tr}");
    assert!(tr.contains("d geri"), "{tr}");
    assert!(tr.contains("q / Esc kapat"), "{tr}");
}

#[test]
fn console_log_mode_uses_localized_console_label() {
    let mut info = sample_info();
    info.logs = AboutLogs::Console;
    let screen = AboutScreen::new(info.clone());
    let tr = with_test_lang(Lang::Tr, || screen.plain_lines());
    assert!(tr
        .iter()
        .any(|line| line == "Günlükler: Konsol (dosya günlüğü yok)"));
    let en = with_test_lang(Lang::En, || screen.plain_lines());
    assert!(en.iter().any(|line| line == "Logs: Console (no log file)"));
}

#[test]
fn plain_lines_are_localized_and_omit_key_hints() {
    let screen = AboutScreen::new(sample_info());
    let tr = with_test_lang(Lang::Tr, || screen.plain_lines());
    assert_eq!(tr[0], "BOSPHORUS");
    assert_eq!(tr[1], "Kendini öğrenen DPI atlatma");
    assert!(tr.contains(&"Hakkında".to_string()));
    assert!(tr.contains(&"Varsayılan davranış".to_string()));
    assert!(tr
        .iter()
        .any(|line| line == "Sürüm: v1.1.2 / çekirdek 1.2.1"));
    assert!(!tr.iter().any(|line| line.contains("q / Esc")));
}

#[test]
fn small_terminal_fallback_is_localized() {
    let screen = AboutScreen::new(sample_info());
    let tr = with_test_lang(Lang::Tr, || render_text(&screen, true, 40, 10));
    assert!(tr.contains("Terminal çok küçük."), "{tr}");
    assert!(tr.contains("64x18"), "{tr}");
    let en = with_test_lang(Lang::En, || render_text(&screen, true, 40, 10));
    assert!(en.contains("Terminal too small."), "{en}");
}

#[test]
fn hostile_paths_are_sanitized() {
    let hostile = "\x1b[31mEVIL\x1b[0m\x1b]0;title\x07\u{202e}\r\nNEXT";
    let mut info = sample_info();
    info.data_dir = format!(r"C:\Profiles\{hostile}");
    info.profiles_dir = format!(r"C:\Profiles\{hostile}\profiles");
    let screen = AboutScreen::new(info);
    let plain = with_test_lang(Lang::En, || screen.plain_lines()).join("\n");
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
