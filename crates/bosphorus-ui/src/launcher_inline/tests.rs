use super::*;
use crate::i18n::{with_test_lang, Lang};

#[test]
fn data_folder_result_is_localized_in_both_languages() {
    let dir = r"C:\ProgramData\Bosphorus";
    let en = with_test_lang(Lang::En, || data_folder_result_lines(dir, true));
    assert_eq!(
        en,
        vec![
            r"Data folder: C:\ProgramData\Bosphorus".to_string(),
            "Opened in Explorer.".to_string()
        ]
    );
    let tr = with_test_lang(Lang::Tr, || data_folder_result_lines(dir, false));
    assert_eq!(
        tr,
        vec![
            r"Veri klasörü: C:\ProgramData\Bosphorus".to_string(),
            "Explorer açılamadı.".to_string()
        ]
    );
}

#[test]
fn inline_failures_are_localized_without_raw_error_text() {
    let en = with_test_lang(Lang::En, || {
        (
            profile_viewer_failure_lines(),
            service_status_failure_lines(),
        )
    });
    assert_eq!(en.0, vec!["Could not open the profile viewer.".to_string()]);
    assert_eq!(en.1, vec!["Could not load service status.".to_string()]);

    let tr = with_test_lang(Lang::Tr, || {
        (
            profile_viewer_failure_lines(),
            service_status_failure_lines(),
        )
    });
    assert_eq!(tr.0, vec!["Profil görüntüleyicisi açılamadı.".to_string()]);
    assert_eq!(tr.1, vec!["Hizmet durumu yüklenemedi.".to_string()]);
}
