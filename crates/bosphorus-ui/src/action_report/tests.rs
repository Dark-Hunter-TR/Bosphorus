use super::*;
use crate::components::StepStatus;
use crate::i18n::{with_test_lang, Lang};
use ratatui::backend::TestBackend;
use ratatui::Terminal;

fn sample_report() -> ActionReport {
    ActionReport {
        action: "Install service".into(),
        outcome: ActionOutcome::Success,
        summary: "Service installed and running.".into(),
        steps: vec![
            Step::new("Register service", StepStatus::Ok),
            Step::new("Start service", StepStatus::Ok).with_detail("running"),
        ],
        details: vec![("SCM state".into(), "Running".into())],
        notes: vec!["SCM state verified.".into()],
    }
}

fn localized_report(lang: Lang) -> ActionReport {
    with_test_lang(lang, || ActionReport {
        action: i18n::t(Msg::ActionInstallTitle).into(),
        outcome: ActionOutcome::Success,
        summary: i18n::t(Msg::ActionInstallSuccess).into(),
        steps: vec![
            Step::new(i18n::t(Msg::ActionStepRegisterService), StepStatus::Ok),
            Step::new(i18n::t(Msg::ActionStepStartService), StepStatus::Ok)
                .with_detail(i18n::t(Msg::ActionStartSuccess)),
        ],
        details: vec![(
            i18n::t(Msg::ActionDetailInstallPath).into(),
            r"C:\Program Files\Bosphorus\bosphorus.exe".into(),
        )],
        notes: vec![i18n::t(Msg::DiscoveryWarning).into()],
    })
}

fn render_to_text(report: &ActionReport, ascii: bool) -> String {
    render_to_text_with_details(report, ascii, false, 0)
}

fn render_to_text_with_details(
    report: &ActionReport,
    ascii: bool,
    show_details: bool,
    scroll: usize,
) -> String {
    let mut terminal = Terminal::new(TestBackend::new(90, 26)).unwrap();
    terminal
        .draw(|f| {
            let area = f.area();
            report.render_with_details(f, area, ascii, show_details, scroll);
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
fn plain_snapshots_are_short_and_localized_in_both_languages() {
    let en_report = localized_report(Lang::En);
    let en = with_test_lang(Lang::En, || en_report.plain_lines());
    assert_eq!(
        en,
        vec![
            "BOSPHORUS [SUCCESS]",
            "Action report",
            "",
            "Install service",
            "[OK] Register service",
            "[OK] Start service - Service started.",
            "",
            "Service installed and running.",
        ]
    );

    let tr_report = localized_report(Lang::Tr);
    let tr = with_test_lang(Lang::Tr, || tr_report.plain_lines());
    assert_eq!(
        tr,
        vec![
            "BOSPHORUS [BAŞARILI]",
            "İşlem raporu",
            "",
            "Hizmeti kur",
            "[OK] Hizmeti kaydet",
            "[OK] Hizmeti başlat - Hizmet başlatıldı.",
            "",
            "Hizmet kuruldu ve çalışıyor.",
        ]
    );
    assert!(!en.join("\n").contains("SCM state"));
    assert!(!en.join("\n").contains("Discovery"));
}

#[test]
fn details_and_notes_are_hidden_by_default_and_shown_on_demand() {
    let report = sample_report();
    let en_plain = with_test_lang(Lang::En, || report.plain_lines());
    assert!(!en_plain.join("\n").contains("SCM state: Running"));
    assert!(!en_plain.join("\n").contains("SCM state verified."));

    let en_verbose = with_test_lang(Lang::En, || report.plain_lines_with_details(true));
    let verbose_text = en_verbose.join("\n");
    assert!(verbose_text.contains("Details"), "{verbose_text}");
    assert!(
        verbose_text.contains("SCM state: Running"),
        "{verbose_text}"
    );
    assert!(verbose_text.contains("Notes"), "{verbose_text}");
    assert!(
        verbose_text.contains("SCM state verified."),
        "{verbose_text}"
    );

    let detail_screen = with_test_lang(Lang::En, || {
        render_to_text_with_details(&report, true, true, 0)
    });
    assert_eq!(
        detail_screen.matches("Details").count(),
        1,
        "{detail_screen}"
    );
    assert!(
        detail_screen.contains("SCM state: Running"),
        "{detail_screen}"
    );
    assert!(detail_screen.contains("Esc back"), "{detail_screen}");
    assert!(detail_screen.contains("q quit"), "{detail_screen}");

    let empty = ActionReport {
        action: "Stop service".into(),
        outcome: ActionOutcome::Failed,
        summary: "Service is still running.".into(),
        steps: vec![],
        details: vec![],
        notes: vec![],
    };
    let empty_verbose = with_test_lang(Lang::En, || empty.plain_lines_with_details(true));
    assert!(empty_verbose.join("\n").contains("No technical details."));
}

#[test]
fn rich_overview_has_header_steps_summary_and_footer_only() {
    let report = localized_report(Lang::En);
    let en_rich = with_test_lang(Lang::En, || render_to_text(&report, true));
    assert!(en_rich.contains("BOSPHORUS"), "{en_rich}");
    assert!(en_rich.contains("Action report"), "{en_rich}");
    assert!(en_rich.contains("SUCCESS"), "{en_rich}");
    assert!(en_rich.contains("[OK] Register service"), "{en_rich}");
    assert!(
        en_rich.contains("Service installed and running."),
        "{en_rich}"
    );
    assert!(en_rich.contains("d details"), "{en_rich}");
    assert!(en_rich.contains("q / Esc quit"), "{en_rich}");
    assert!(!en_rich.contains("SCM state"), "{en_rich}");
    assert!(!en_rich.contains("Discovery"), "{en_rich}");
    assert!(en_rich.contains('+'), "ASCII border expected: {en_rich}");

    let tr_report = localized_report(Lang::Tr);
    let tr_rich = with_test_lang(Lang::Tr, || render_to_text(&tr_report, false));
    assert!(tr_rich.contains("İşlem raporu"), "{tr_rich}");
    assert!(tr_rich.contains("BAŞARILI"), "{tr_rich}");
    assert!(tr_rich.contains("[OK] Hizmeti kaydet"), "{tr_rich}");
    assert!(
        tr_rich.contains("Hizmet kuruldu ve çalışıyor."),
        "{tr_rich}"
    );
    assert!(tr_rich.contains("d ayrıntılar"), "{tr_rich}");
    assert!(tr_rich.contains("q / Esc çık"), "{tr_rich}");
}

#[test]
fn outcome_labels_and_wire_round_trip() {
    let report = sample_report();
    let json = serde_json::to_string(&report).unwrap();
    let back: ActionReport = serde_json::from_str(&json).unwrap();
    assert_eq!(back, report);
    assert_eq!(ActionOutcome::Success.tag(), "OK");
    assert_eq!(ActionOutcome::Warning.tag(), "WARN");
    assert_eq!(ActionOutcome::Failed.tag(), "ERROR");
    let bad = json.replace("\"action\"", "\"unknown\":1,\"action\"");
    assert!(serde_json::from_str::<ActionReport>(&bad).is_err());
}

#[test]
fn hostile_strings_are_sanitized_in_plain_and_rich_renderers() {
    let hostile = "\x1b[31mEVIL\x1b[0m\x1b]0;title\x07\u{202e}\r\nNEXT";
    let report = ActionReport {
        action: format!("Action {hostile}"),
        outcome: ActionOutcome::Failed,
        summary: format!("summary {hostile}"),
        steps: vec![Step::new(format!("step {hostile}"), StepStatus::Failed)
            .with_detail(format!("detail {hostile}"))],
        details: vec![(format!("label {hostile}"), format!("value {hostile}"))],
        notes: vec![format!("note {hostile}")],
    };
    let plain = report.plain_lines_with_details(true).join("\n");
    assert!(plain.contains("EVIL"));
    assert!(!plain.contains('\x1b'));
    assert!(!plain.contains('\x07'));
    assert!(!plain.contains('\u{202e}'));
    let rich = render_to_text_with_details(&report, true, true, 0);
    assert!(rich.contains("EVIL"), "{rich}");
    assert!(!rich.contains('\x1b'));
    assert!(!rich.contains('\x07'));
    assert!(!rich.contains('\u{202e}'));
}

#[test]
fn verification_commands_fit_details_scrolling() {
    let report = ActionReport {
        action: "Install service".into(),
        outcome: ActionOutcome::Success,
        summary: "Service installed and running.".into(),
        steps: vec![Step::new("Register service", StepStatus::Ok)],
        details: vec![(
            with_test_lang(Lang::En, || {
                i18n::t(Msg::ActionDetailVerification).to_string()
            }),
            with_test_lang(Lang::En, i18n::action_install_verification),
        )],
        notes: vec![],
    };
    let overview = with_test_lang(Lang::En, || report.plain_lines());
    assert!(!overview.join("\n").contains("Get-Service Bosphorus"));
    let details = with_test_lang(Lang::En, || report.plain_lines_with_details(true));
    assert!(details.join("\n").contains("Get-Service Bosphorus"));
    assert!(report.max_detail_scroll(90, 20) > 0);
}

#[test]
fn small_terminal_fallback_is_localized() {
    let report = localized_report(Lang::Tr);
    let text = with_test_lang(Lang::Tr, || {
        let mut terminal = Terminal::new(TestBackend::new(40, 10)).unwrap();
        terminal
            .draw(|f| {
                let area = f.area();
                report.render(f, area, true);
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
    });
    assert!(text.contains("Terminal çok küçük."), "{text}");
    assert!(text.contains("60x12"), "{text}");
}
