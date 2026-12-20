use super::*;
use crate::components::Footer;
use crate::i18n::{with_test_lang, Lang};
use crate::theme::DARK;
use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::backend::TestBackend;
use ratatui::Terminal;

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::empty())
}

fn ctrl(c: char) -> KeyEvent {
    KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL)
}

#[test]
fn resolve_covers_every_layer_and_nested_overlay() {
    let mut release = key(KeyCode::Esc);
    release.kind = KeyEventKind::Release;

    let cases: Vec<(&str, Vec<Layer>, KeyEvent, Action)> = vec![
        // Launcher main menu: q/Esc quit the program, Ctrl+C always quits.
        (
            "menu esc",
            vec![Layer::LauncherMenu],
            key(KeyCode::Esc),
            Action::Quit,
        ),
        (
            "menu q",
            vec![Layer::LauncherMenu],
            key(KeyCode::Char('q')),
            Action::Quit,
        ),
        (
            "menu Q",
            vec![Layer::LauncherMenu],
            key(KeyCode::Char('Q')),
            Action::Quit,
        ),
        (
            "menu ctrl+c",
            vec![Layer::LauncherMenu],
            ctrl('c'),
            Action::Quit,
        ),
        (
            "menu enter stays local",
            vec![Layer::LauncherMenu],
            key(KeyCode::Enter),
            Action::Pass,
        ),
        (
            "menu up stays local",
            vec![Layer::LauncherMenu],
            key(KeyCode::Up),
            Action::Pass,
        ),
        (
            "menu d stays local",
            vec![Layer::LauncherMenu],
            key(KeyCode::Char('d')),
            Action::Pass,
        ),
        (
            "menu help key stays local",
            vec![Layer::LauncherMenu],
            key(KeyCode::Char('?')),
            Action::Pass,
        ),
        // Top-level screen: Esc and q/Q close the screen, Ctrl+C quits.
        (
            "screen esc",
            vec![Layer::Screen],
            key(KeyCode::Esc),
            Action::Quit,
        ),
        (
            "screen q",
            vec![Layer::Screen],
            key(KeyCode::Char('q')),
            Action::Quit,
        ),
        (
            "screen Q",
            vec![Layer::Screen],
            key(KeyCode::Char('Q')),
            Action::Quit,
        ),
        (
            "screen ctrl+c",
            vec![Layer::Screen],
            ctrl('c'),
            Action::Quit,
        ),
        (
            "screen d",
            vec![Layer::Screen],
            key(KeyCode::Char('d')),
            Action::ToggleDetails,
        ),
        (
            "screen D",
            vec![Layer::Screen],
            key(KeyCode::Char('D')),
            Action::ToggleDetails,
        ),
        (
            "screen help",
            vec![Layer::Screen],
            key(KeyCode::Char('?')),
            Action::ToggleHelp,
        ),
        (
            "screen enter stays local",
            vec![Layer::Screen],
            key(KeyCode::Enter),
            Action::Pass,
        ),
        (
            "screen a stays local",
            vec![Layer::Screen],
            key(KeyCode::Char('a')),
            Action::Pass,
        ),
        (
            "screen r stays local",
            vec![Layer::Screen],
            key(KeyCode::Char('r')),
            Action::Pass,
        ),
        // Help overlay: Esc/? go back one layer, q/Q quit the screen.
        (
            "help esc",
            vec![Layer::Screen, Layer::Help],
            key(KeyCode::Esc),
            Action::Back,
        ),
        (
            "help ?",
            vec![Layer::Screen, Layer::Help],
            key(KeyCode::Char('?')),
            Action::Back,
        ),
        (
            "help d opens details",
            vec![Layer::Screen, Layer::Help],
            key(KeyCode::Char('d')),
            Action::ToggleDetails,
        ),
        (
            "help D opens details",
            vec![Layer::Screen, Layer::Help],
            key(KeyCode::Char('D')),
            Action::ToggleDetails,
        ),
        (
            "help q quits screen",
            vec![Layer::Screen, Layer::Help],
            key(KeyCode::Char('q')),
            Action::Quit,
        ),
        (
            "help Q quits screen",
            vec![Layer::Screen, Layer::Help],
            key(KeyCode::Char('Q')),
            Action::Quit,
        ),
        (
            "help ctrl+c",
            vec![Layer::Screen, Layer::Help],
            ctrl('c'),
            Action::Quit,
        ),
        (
            "help enter stays local",
            vec![Layer::Screen, Layer::Help],
            key(KeyCode::Enter),
            Action::Pass,
        ),
        // Details overlay: Esc/d go back one layer, q/Q quit the screen.
        (
            "details esc",
            vec![Layer::Screen, Layer::Details],
            key(KeyCode::Esc),
            Action::Back,
        ),
        (
            "details d",
            vec![Layer::Screen, Layer::Details],
            key(KeyCode::Char('d')),
            Action::Back,
        ),
        (
            "details D",
            vec![Layer::Screen, Layer::Details],
            key(KeyCode::Char('D')),
            Action::Back,
        ),
        (
            "details ? opens help",
            vec![Layer::Screen, Layer::Details],
            key(KeyCode::Char('?')),
            Action::ToggleHelp,
        ),
        (
            "details q quits screen",
            vec![Layer::Screen, Layer::Details],
            key(KeyCode::Char('q')),
            Action::Quit,
        ),
        (
            "details Q quits screen",
            vec![Layer::Screen, Layer::Details],
            key(KeyCode::Char('Q')),
            Action::Quit,
        ),
        (
            "details ctrl+c",
            vec![Layer::Screen, Layer::Details],
            ctrl('c'),
            Action::Quit,
        ),
        (
            "details enter stays local",
            vec![Layer::Screen, Layer::Details],
            key(KeyCode::Enter),
            Action::Pass,
        ),
        (
            "details up scrolls locally",
            vec![Layer::Screen, Layer::Details],
            key(KeyCode::Up),
            Action::Pass,
        ),
        // Text input: q is data, Esc cancels input, Ctrl+C still quits.
        (
            "input q",
            vec![Layer::Screen, Layer::TextInput],
            key(KeyCode::Char('q')),
            Action::Input,
        ),
        (
            "input Q",
            vec![Layer::Screen, Layer::TextInput],
            key(KeyCode::Char('Q')),
            Action::Input,
        ),
        (
            "input d",
            vec![Layer::Screen, Layer::TextInput],
            key(KeyCode::Char('d')),
            Action::Input,
        ),
        (
            "input ?",
            vec![Layer::Screen, Layer::TextInput],
            key(KeyCode::Char('?')),
            Action::Input,
        ),
        (
            "input enter",
            vec![Layer::Screen, Layer::TextInput],
            key(KeyCode::Enter),
            Action::Input,
        ),
        (
            "input backspace",
            vec![Layer::Screen, Layer::TextInput],
            key(KeyCode::Backspace),
            Action::Input,
        ),
        (
            "input esc cancels",
            vec![Layer::Screen, Layer::TextInput],
            key(KeyCode::Esc),
            Action::Back,
        ),
        (
            "input ctrl+c quits",
            vec![Layer::Screen, Layer::TextInput],
            ctrl('c'),
            Action::Quit,
        ),
        (
            "nested input q",
            vec![Layer::LauncherMenu, Layer::TextInput],
            key(KeyCode::Char('q')),
            Action::Input,
        ),
        (
            "nested input esc",
            vec![Layer::LauncherMenu, Layer::TextInput],
            key(KeyCode::Esc),
            Action::Back,
        ),
        (
            "release ignored",
            vec![Layer::Screen],
            release,
            Action::Pass,
        ),
    ];

    for (name, layers, key, expected) in cases {
        assert_eq!(resolve(&layers, &key), expected, "{name}");
    }
}

#[test]
fn plain_quit_uses_the_same_q_key() {
    for input in ["q", "Q", " q ", "q\r\n"] {
        assert!(is_plain_quit(input), "{input:?}");
    }
    for input in ["", "\n", "quit", "1", "qq"] {
        assert!(!is_plain_quit(input), "{input:?}");
    }
}

fn render_footer(footer: &Footer, width: u16) -> String {
    let mut terminal = Terminal::new(TestBackend::new(width, 1)).unwrap();
    terminal
        .draw(|frame| {
            let area = frame.area();
            footer.render(frame, area, &DARK);
        })
        .unwrap();
    let buf = terminal.backend().buffer();
    let mut out = String::new();
    for x in 0..width {
        if let Some(cell) = buf.cell((x, 0)) {
            out.push_str(cell.symbol());
        }
    }
    out.trim().to_string()
}

#[test]
fn footer_snapshots_cover_english_and_turkish() {
    let en = with_test_lang(Lang::En, || render_footer(&profile_viewer_footer(), 120));
    assert_eq!(
        en,
        "Up/Down move  Tab pane  Enter open  a logs  E elevate  r refresh  d details  ? help  q / Esc quit"
    );
    let tr = with_test_lang(Lang::Tr, || render_footer(&profile_viewer_footer(), 120));
    assert_eq!(
        tr,
        "Yukarı/Aşağı gez  Tab bölme  Enter aç  a günlük  E yönetici izni  r yenile  d ayrıntılar  ? yardım  q / Esc çık"
    );

    let en_root = with_test_lang(Lang::En, || {
        render_footer(&root_footer([details_hint()]), 80)
    });
    assert_eq!(en_root, "d details  q / Esc quit");
    let tr_root = with_test_lang(Lang::Tr, || {
        render_footer(&root_footer([details_hint()]), 80)
    });
    assert_eq!(tr_root, "d ayrıntılar  q / Esc çık");

    let en_detail = with_test_lang(Lang::En, || render_footer(&detail_footer(), 80));
    assert_eq!(en_detail, "Esc back  q quit");
    let tr_detail = with_test_lang(Lang::Tr, || render_footer(&detail_footer(), 80));
    assert_eq!(tr_detail, "Esc geri  q çık");

    let en_menu = with_test_lang(Lang::En, || render_footer(&launcher_menu_footer(), 80));
    assert_eq!(en_menu, "Up/Down move  Enter select  q / Esc quit");
    let tr_menu = with_test_lang(Lang::Tr, || render_footer(&launcher_menu_footer(), 80));
    assert_eq!(tr_menu, "Yukarı/Aşağı gez  Enter seç  q / Esc çık");
}

#[test]
fn narrow_footer_drops_screen_hints_first_and_keeps_quit() {
    let en = with_test_lang(Lang::En, || render_footer(&profile_viewer_footer(), 30));
    assert_eq!(en, "Up/Down move  q / Esc quit");
    assert!(!en.contains("? help"), "{en}");
    assert!(!en.contains("d details"), "{en}");

    let tr = with_test_lang(Lang::Tr, || render_footer(&profile_viewer_footer(), 30));
    assert_eq!(
        tr, "q / Esc çık",
        "Turkish move hint may also drop before the essential quit hint"
    );
    assert!(!tr.contains("? yardım"), "{tr}");
    assert!(!tr.contains("d ayrıntılar"), "{tr}");

    let tr_with_move = with_test_lang(Lang::Tr, || render_footer(&profile_viewer_footer(), 32));
    assert_eq!(tr_with_move, "Yukarı/Aşağı gez  q / Esc çık");
}

#[test]
fn nested_three_layer_stacks_resolve_the_active_layer_only() {
    let cases: Vec<(&str, Vec<Layer>, KeyEvent, Action)> = vec![
        (
            "help over details: esc backs out of help",
            vec![Layer::Screen, Layer::Details, Layer::Help],
            key(KeyCode::Esc),
            Action::Back,
        ),
        (
            "help over details: q quits screen",
            vec![Layer::Screen, Layer::Details, Layer::Help],
            key(KeyCode::Char('q')),
            Action::Quit,
        ),
        (
            "help over details: d switches to details action",
            vec![Layer::Screen, Layer::Details, Layer::Help],
            key(KeyCode::Char('d')),
            Action::ToggleDetails,
        ),
        (
            "input over details: q is text",
            vec![Layer::Screen, Layer::Details, Layer::TextInput],
            key(KeyCode::Char('q')),
            Action::Input,
        ),
        (
            "input over details: esc cancels input",
            vec![Layer::Screen, Layer::Details, Layer::TextInput],
            key(KeyCode::Esc),
            Action::Back,
        ),
        (
            "input over details: ctrl+c still quits",
            vec![Layer::Screen, Layer::Details, Layer::TextInput],
            ctrl('C'),
            Action::Quit,
        ),
    ];
    for (name, layers, key, expected) in cases {
        assert_eq!(resolve(&layers, &key), expected, "{name}");
    }
}
