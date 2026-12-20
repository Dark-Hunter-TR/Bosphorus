//! Compatibility re-export of the single shared terminal catalog.
//!
//! All static messages and parameterised formatters live in
//! `bosphorus_ui::i18n`; this module only keeps the existing
//! `crate::i18n::...` call sites working and owns the test-only language lock
//! used by CLI unit tests.

pub use bosphorus_ui::i18n::*;

// `CURRENT` is one process-global atomic. cargo test runs tests on
// multiple threads by default, so any two tests that both `set()` it and
// then assert on `t()`/`get()` race — one thread's `set(Tr)` can land
// between another thread's `set(En)` and its assertion, failing a test
// whose own code never changed. Every test that touches the language state
// takes this lock first so they run one at a time; a poisoned lock (an
// earlier such test panicked mid-switch) still yields the guard, since the
// only shared state at risk is the language state itself, always reset before
// the guard drops.
#[cfg(test)]
static LANG_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
pub(crate) fn lock_lang() -> std::sync::MutexGuard<'static, ()> {
    LANG_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_accepts_both_and_rejects_junk() {
        assert_eq!(parse("en"), Some(Lang::En));
        assert_eq!(parse("TR"), Some(Lang::Tr));
        assert_eq!(parse(" tr-TR "), Some(Lang::Tr));
        assert_eq!(parse("de"), None);
    }

    #[test]
    fn catalogue_switches_with_the_global_lang() {
        let _guard = lock_lang();
        set(Lang::En);
        assert!(t(Msg::DiscoveryWarning).starts_with("Bosphorus runs fully automatically"));
        assert_eq!(
            engine_finished(1, 2, 3, 4),
            "engine finished: 1 packets, 2 KB, 3 dropped, 4 batched"
        );

        set(Lang::Tr);
        assert!(t(Msg::DiscoveryWarning).starts_with("Bosphorus tamamen otomatiktir"));
        assert_eq!(
            engine_finished(1, 2, 3, 4),
            "motor bitti: 1 paket, 2 KB, 3 düşürüldü, 4 yığın"
        );

        set(Lang::En); // don't leak state to other tests
    }

    #[test]
    fn origin_tags_are_language_independent() {
        let _guard = lock_lang();
        set(Lang::En);
        let en = (t(Msg::OriginDisk), t(Msg::OriginNew));
        set(Lang::Tr);
        assert_eq!(en, (t(Msg::OriginDisk), t(Msg::OriginNew)));
        set(Lang::En);
    }

    #[test]
    fn launcher_strings_switch_with_the_global_lang() {
        let _guard = lock_lang();
        set(Lang::En);
        assert!(
            bosphorus_ui::i18n::t(bosphorus_ui::i18n::Msg::ActionInstallSuccess)
                .contains("installed and running")
        );
        assert_eq!(t(Msg::MenuRunOnce), "Run once (this session only)");

        set(Lang::Tr);
        assert!(
            bosphorus_ui::i18n::t(bosphorus_ui::i18n::Msg::ActionInstallSuccess)
                .contains("kuruldu ve çalışıyor")
        );
        assert_eq!(t(Msg::MenuRunOnce), "Bir kez çalıştır (yalnızca bu oturum)");

        set(Lang::En);
    }
}
