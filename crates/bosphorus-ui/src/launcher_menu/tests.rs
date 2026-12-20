use super::*;
use crate::i18n::{with_test_lang, Lang};

#[test]
fn plain_menu_snapshot_both_languages() {
    let model = MenuModel::new(false);
    let en = with_test_lang(Lang::En, || plain_lines(&model, false, false, "1.1.2"));
    assert_eq!(
        en,
        vec![
            String::new(),
            "BOSPHORUS v1.1.2".to_string(),
            "Service: not installed  |  Standard user".to_string(),
            String::new(),
            "   1) Run once (this session only)".to_string(),
            "   2) Check filter syntax (no administrator permission needed)".to_string(),
            "   3) Test WinDivert on this PC".to_string(),
            "   4) Install as a service (starts with Windows)".to_string(),
            "   5) Discovery profile (view only)".to_string(),
            "   6) Open data folder".to_string(),
            "   7) About".to_string(),
            "   8) Language: EN".to_string(),
            "   9) Quit".to_string(),
        ]
    );

    let tr = with_test_lang(Lang::Tr, || plain_lines(&model, false, true, "1.1.2"));
    assert_eq!(
        tr,
        vec![
            String::new(),
            "BOSPHORUS v1.1.2".to_string(),
            "Hizmet: kurulu değil  |  Yönetici".to_string(),
            String::new(),
            "   1) Bir kez çalıştır (yalnızca bu oturum)".to_string(),
            "   2) Filtre sözdizimini denetle (yönetici izni gerekmez)".to_string(),
            "   3) Bu bilgisayarda WinDivert'i test et".to_string(),
            "   4) Hizmet olarak kur (Windows ile başlar)".to_string(),
            "   5) Keşif profili (yalnızca görüntüle)".to_string(),
            "   6) Veri klasörünü aç".to_string(),
            "   7) Hakkında".to_string(),
            "   8) Dil: TR".to_string(),
            "   9) Çık".to_string(),
        ]
    );
}

#[test]
fn plain_menu_installed_uses_standard_user_role_in_turkish() {
    let model = MenuModel::new(true);
    let tr = with_test_lang(Lang::Tr, || plain_lines(&model, true, false, "1.1.2"));
    assert_eq!(tr[2], "Hizmet: kurulu  |  Standart kullanıcı");
    assert!(tr
        .iter()
        .any(|line| line.contains("Hizmet durumunu göster")));
    assert!(tr.iter().any(|line| line.contains("Hizmeti kaldır")));
    assert!(!tr.iter().any(|line| line.contains("Hizmet olarak kur")));
}

#[test]
fn tui_rows_and_roles_are_localized() {
    let model = MenuModel::new(true);
    let tr_rows = with_test_lang(Lang::Tr, || menu_rows(&model));
    assert_eq!(tr_rows.len(), model.items.len());
    assert_eq!(tr_rows[0].label, "Bir kez çalıştır (yalnızca bu oturum)");
    assert_eq!(
        tr_rows[0].hint,
        "Keşif motorunu bu pencerede çalıştırın; Ctrl+C ile durdurun."
    );
    let not_installed_rows = MenuModel::new(false);
    let install_row = with_test_lang(Lang::Tr, || menu_rows(&not_installed_rows))
        .into_iter()
        .find(|row| row.label == "Hizmet olarak kur (Windows ile başlar)")
        .expect("install row");
    assert_eq!(
        install_row.hint,
        "Arka planda, Windows ile birlikte başlayan bir hizmet olarak kurun."
    );
    let en_install = with_test_lang(Lang::En, || item_hint(MenuItem::InstallService).to_string());
    assert_eq!(
        en_install,
        "Install as a background service that starts with Windows."
    );
    let tr_subtitle = with_test_lang(Lang::Tr, || subtitle(true, true));
    assert_eq!(tr_subtitle, "Hizmet: kurulu  |  Yönetici");

    let en_subtitle = with_test_lang(Lang::En, || subtitle(false, false));
    assert_eq!(en_subtitle, "Service: not installed  |  Standard user");
}

#[test]
fn footer_and_prompt_are_stable() {
    let tr_footer = with_test_lang(Lang::Tr, || {
        crate::keymap::launcher_menu_footer().fitted_line(80)
    });
    assert_eq!(tr_footer.trim(), "Yukarı/Aşağı gez  Enter seç  q / Esc çık");
    let en_footer = with_test_lang(Lang::En, || {
        crate::keymap::launcher_menu_footer().fitted_line(80)
    });
    assert_eq!(en_footer.trim(), "Up/Down move  Enter select  q / Esc quit");
    assert_eq!(plain_prompt(), "\n  > ");
}
