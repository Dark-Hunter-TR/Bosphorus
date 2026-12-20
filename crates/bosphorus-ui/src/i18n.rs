//! Shared language state and user-facing catalog (English + Turkish).
//!
//! Every console surface (profile TUI, service screens, action reports,
//! launcher and update views) resolves user-visible strings through this
//! module so `--lang` switches all of them together.

use std::sync::atomic::{AtomicU8, Ordering};

use crate::util::sanitize_line;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Lang {
    En,
    Tr,
}

static CURRENT: AtomicU8 = AtomicU8::new(Lang::En as u8);

pub fn set(lang: Lang) {
    CURRENT.store(lang as u8, Ordering::Relaxed);
}

#[cfg(test)]
thread_local! {
    static TEST_LANG: std::cell::Cell<Option<Lang>> = const { std::cell::Cell::new(None) };
}

pub fn get() -> Lang {
    #[cfg(test)]
    if let Some(lang) = TEST_LANG.with(|c| c.get()) {
        return lang;
    }
    match CURRENT.load(Ordering::Relaxed) {
        1 => Lang::Tr,
        _ => Lang::En,
    }
}

/// Run a test body with a per-thread language override so both-language
/// snapshot tests stay safe under parallel test execution.
#[cfg(test)]
pub fn with_test_lang<R>(lang: Lang, f: impl FnOnce() -> R) -> R {
    struct Restore(Option<Lang>);
    impl Drop for Restore {
        fn drop(&mut self) {
            TEST_LANG.with(|c| c.set(self.0));
        }
    }
    let prev = TEST_LANG.with(|c| c.replace(Some(lang)));
    let _restore = Restore(prev);
    f()
}

pub fn parse(value: &str) -> Option<Lang> {
    match value.trim().to_ascii_lowercase().as_str() {
        "en" | "en-us" | "english" => Some(Lang::En),
        "tr" | "tr-tr" | "turkish" | "turkce" | "türkçe" => Some(Lang::Tr),
        _ => None,
    }
}

pub fn lang_code(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "en",
        Lang::Tr => "tr",
    }
}

/// Locale-aware uppercase conversion for badges and state labels. Turkish
/// maps `i` to `İ` and `ı` to `I` instead of the default Unicode mapping.
pub fn uppercase_for(lang: Lang, input: &str) -> String {
    match lang {
        Lang::En => input.to_uppercase(),
        Lang::Tr => {
            let mut out = String::with_capacity(input.len());
            for c in input.chars() {
                match c {
                    'i' => out.push('İ'),
                    'ı' => out.push('I'),
                    _ => {
                        for u in c.to_uppercase() {
                            out.push(u);
                        }
                    }
                }
            }
            out
        }
    }
}

pub fn uppercase(input: &str) -> String {
    uppercase_for(get(), input)
}

macro_rules! define_catalog_msgs {
    ($( $variant:ident ),* $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum Msg {
            $($variant,)*
        }

        /// Every catalog message, generated from the enum declaration so the
        /// parity test cannot drift from the catalog.
        pub const ALL: &[Msg] = &[$(Msg::$variant,)*];
    };
}

define_catalog_msgs! {
    HeaderConnecting,
    HeaderLiveService,
    HeaderLiveEngine,
    HeaderElevationNeeded,
    HeaderSavedProfiles,
    ModeForced,
    ModeAuto,
    NoticeConnecting,
    NoticeNoLiveEngine,
    NoticeLiveLogs,
    TerminalTooSmall,
    SidebarTitle,
    NoIspTitle,
    NoIspHelp,
    BadgeDetected,
    BadgeFallback,
    ProfilesTitle,
    NoDataTitle,
    NoDataHelp,
    ProfileStoresTitle,
    OverviewTitle,
    DetectedLabel,
    NetworkFallbackLabel,
    LookupDisabledDetail,
    LookupFailedDetail,
    NetworkFingerprintDetail,
    ProfileNotWritten,
    LiveSuffix,
    SitesTitle,
    NoSitesTitle,
    NoSitesHelp,
    NoSitesHint,
    ColHost,
    ColStatus,
    ColStrategy,
    ColLearned,
    ColVerified,
    ColOkTrial,
    LogsScopeAll,
    NoRuntimeLogs,
    NoSiteLogs,
    LogsNeedElevation,
    NoLiveLogs,
    HelpTitle,
    HelpSectionNavigation,
    HelpMove,
    HelpTab,
    HelpEnter,
    HelpEsc,
    HelpPage,
    HelpMouse,
    HelpSectionActions,
    HelpLogs,
    HelpElevate,
    HelpRefresh,
    HelpDetails,
    HelpQuit,
    HelpSectionNotes,
    HelpNoteLabels,
    HelpNoteFallback,
    HelpNoteOldProfiles,
    HelpClose,
    PlainNoIsps,
    PlainIspsTitle,
    PlainProfileFiles,
    PlainSitesTitle,
    PlainNoSites,
    PlainLogsTitle,
    PlainSelectPrompt,
    PlainContinuePrompt,
    PlainLiveService,
    PlainLiveEngine,
    PlainConnecting,
    PlainElevationNeeded,
    PlainSavedProfiles,
    StoreUser,
    StoreService,
    StoreCustom,
    StrategyPassthrough,
    LearnedNotBlocked,
    LearnedUnknown,
    StatusProbing,
    StatusDiscovering,
    StatusExhausted,
    StatusActivePassthrough,
    StatusActive,
    StatusProbation,
    SourceEncryptedDns,
    ServiceStateRunning,
    ServiceStateStopped,
    ServiceStateStartPending,
    ServiceStateStopPending,
    ServiceStateContinuePending,
    ServiceStatePausePending,
    ServiceStatePaused,
    ServiceStateNotInstalled,
    ServicePanelTitle,
    ServiceRowState,
    ServiceRowVersion,
    ServiceRowUptime,
    ServiceRowCapture,
    ServiceRowIpc,
    ServiceRowIsp,
    ServiceRowLastWrite,
    ServiceRowUpdate,
    ServiceRowLog,
    ServiceRowUptimeShort,
    ServiceRowCaptureShort,
    ServiceRowIspShort,
    ServiceRowLastWriteShort,
    ServiceRowLogShort,
    ServiceIpcConnectedShort,
    ServiceLastWriteNone,
    ServiceNeedsAdmin,
    ServiceNotInstalledReason,
    ServiceNotRunningReason,
    ServiceNotReachableReason,
    ServiceIpcConnected,
    ServiceIpcNotReachable,
    ServiceReady,
    ServiceNotReady,
    ServiceIspNone,
    ServiceUpdateNotChecked,
    ServiceLogMissing,
    ServiceLogUnavailable,
    ServiceLogTitle,
    ServiceLogEmptyLine,
    ServiceLogElevationTitle,
    ServiceLogElevationBody1,
    ServiceLogElevationBody2,
    ServiceLogUnavailableTitle,
    ServiceLogUnavailableBody,
    ServiceFooterQuit,
    ServiceFooterRefresh,
    ActionReportTitle,
    ActionDetailsTitle,
    ActionNotesTitle,
    ActionOutcomeSuccess,
    ActionOutcomeWarning,
    ActionOutcomeFailed,
    ActionInstallTitle,
    ActionUninstallTitle,
    ActionStartTitle,
    ActionStopTitle,
    ActionRestartTitle,
    ActionAlreadyRunning,
    ActionAlreadyStopped,
    ActionServiceNotInstalled,
    ActionInstallSuccess,
    ActionUninstallSuccess,
    ActionStartSuccess,
    ActionStopSuccess,
    ActionRestartSuccess,
    ActionElevationCancelled,
    ActionStepCheckOptions,
    ActionStepPrepareFiles,
    ActionStepOpenScm,
    ActionStepRegisterService,
    ActionStepStartService,
    ActionStepStopService,
    ActionStepRestartService,
    ActionStepRemoveService,
    ActionStepPurgeData,
    ActionStepWaitState,
    ActionStepVerifyScm,
    ActionStepVerifyIpc,
    ActionStepHelper,
    ActionStepMigrateService,
    ActionStepUpdateService,
    ActionStepResetDriver,
    ActionStepVerifyDriverPath,
    ActionDetailInstallPath,
    ActionDetailDriverPath,
    ActionNoteMigrated,
    ActionNoteUpgradedInPlace,
    ActionNoteRolledBack,
    ActionDriverNotRegistered,
    ActionDetailScmState,
    ActionDetailIpcCheck,
    ActionDetailHelperPid,
    ActionDetailHelperReport,
    ActionHelperReportReceived,
    ActionHelperReportMissing,
    ActionHelperReportRejected,
    ActionNoteScmMismatch,
    ActionNoteIpcMismatch,
    ActionNoteReportMissing,
    ActionNoteReportInvalid,
    ActionNoteHelperTimeout,
    ActionNoteHelperExited,
    ActionInstallSuccessWithWarnings,
    DiscoveryWarning,
    FilterCompiledOk,
    EngineModeForced,
    RunStopCtrlC,
    OverlapEnabledWarning,
    NoSuccessYet,
    NotBlockedPassthrough,
    NoneExhausted,
    OriginDisk,
    OriginNew,
    HintElevated,
    HintDriverColocated,
    QuicBlockAll,
    QuicBlockSelective,
    QuicOff,
    NeedAdmin,
    SvcRunNotFromConsole,
    SvcNotInstalled,
    SvcUsage,
    PreflightHvci,
    MenuRunOnce,
    MenuSelfTest,
    MenuInstall,
    MenuStatus,
    MenuUninstall,
    MenuCheckFilters,
    MenuProfile,
    MenuOpenFolder,
    MenuAbout,
    MenuLanguage,
    MenuQuit,
    TuiSvcInstalled,
    TuiSvcNotInstalled,
    TuiElevatedStarted,
    TuiPressKey,
    BrandName,
    AboutTagline,
    AboutPanelTitle,
    AboutDefaultsTitle,
    AboutRowVersion,
    AboutRowWinDivert,
    AboutRowService,
    AboutRowDataFolder,
    AboutRowProfiles,
    AboutRowLogs,
    AboutRowTlsCapture,
    AboutTlsDefault,
    AboutRowQuicPolicy,
    AboutQuicDefault,
    AboutRowDnsProtection,
    AboutDnsDefault,
    AboutLogsConsole,
    FilterCheckTitle,
    FilterCheckPanelTitle,
    FilterCheckDefault,
    FilterCheckDnsAuto,
    FilterCheckQuicOff,
    FilterCheckQuicAll,
    FilterCheckQuicDrop,
    FilterCheckInvalidConfig,
    FilterCheckStepRejected,
    FilterCheckUnexpectedlyAccepted,
    FilterCheckAllAccepted,
    FilterCheckSomeRejected,
    FooterDetails,
    ActionDetailVerification,
    FooterBack,
    KeyMove,
    KeyTab,
    KeyEnter,
    KeyLogs,
    KeyElevate,
    KeyDetails,
    KeyRefresh,
    KeyHelp,
    KeyQ,
    KeyEsc,
    FooterMove,
    FooterPane,
    FooterOpen,
    FooterLogs,
    FooterElevate,
    FooterSelect,
    FooterHelp,
    RoleAdministrator,
    RoleStandardUser,
    MenuHintRunOnce,
    MenuHintSelfTest,
    MenuHintInstallService,
    MenuHintUninstallService,
    MenuHintShowStatus,
    MenuHintCheckFilters,
    MenuHintProfileInfo,
    MenuHintOpenDataFolder,
    MenuHintAbout,
    MenuHintToggleLang,
    MenuHintQuit,
    LauncherExplorerOpened,
    LauncherExplorerFailed,
    LauncherProfileViewerFailed,
    LauncherServiceStatusFailed,
    SvcLogHint,
    HelpSectionDetails,
    DetailPrefix,
    DetailsNone,
}

pub fn text(lang: Lang, msg: Msg) -> &'static str {
    use Lang::{En, Tr};
    use Msg::*;
    match (lang, msg) {
        (En, HeaderConnecting) => "CONNECTING",
        (Tr, HeaderConnecting) => "BAĞLANIYOR",
        (En, HeaderLiveService) => "LIVE SERVICE",
        (Tr, HeaderLiveService) => "CANLI HİZMET",
        (En, HeaderLiveEngine) => "LIVE ENGINE",
        (Tr, HeaderLiveEngine) => "CANLI MOTOR",
        (En, HeaderElevationNeeded) => "ELEVATION NEEDED",
        (Tr, HeaderElevationNeeded) => "YÖNETİCİ İZNİ GEREKLİ",
        (En, HeaderSavedProfiles) => "SAVED PROFILES",
        (Tr, HeaderSavedProfiles) => "KAYITLI PROFİLLER",
        (En, ModeForced) => "forced",
        (Tr, ModeForced) => "sabit",
        (En, ModeAuto) => "auto",
        (Tr, ModeAuto) => "otomatik",
        (En, NoticeConnecting) => "Connecting to engine...",
        (Tr, NoticeConnecting) => "Motora bağlanılıyor...",
        (En, NoticeNoLiveEngine) => "No running engine. Showing saved profiles only.",
        (Tr, NoticeNoLiveEngine) => "Çalışan motor yok. Yalnızca kayıtlı profiller gösteriliyor.",
        (En, NoticeLiveLogs) => "live logs available",
        (Tr, NoticeLiveLogs) => "canlı günlükler var",
        (En, TerminalTooSmall) => "Terminal too small.",
        (Tr, TerminalTooSmall) => "Terminal çok küçük.",
        (En, SidebarTitle) => "ISPs & Networks",
        (Tr, SidebarTitle) => "İSS'ler ve Ağlar",
        (En, NoIspTitle) => "No ISP profiles yet",
        (Tr, NoIspTitle) => "Henüz İSS profili yok",
        (En, NoIspHelp) => {
            "Run the engine or service and browse a blocked site; learned networks appear here."
        }
        (Tr, NoIspHelp) => {
            "Motoru veya hizmeti başlatıp engelli bir alan adına gidin; öğrenilen ağlar burada görünür."
        }
        (En, BadgeDetected) => "detected",
        (Tr, BadgeDetected) => "algılandı",
        (En, BadgeFallback) => "fallback",
        (Tr, BadgeFallback) => "varsayılan",
        (En, ProfilesTitle) => "Profiles",
        (Tr, ProfilesTitle) => "Profiller",
        (En, NoDataTitle) => "No ISP profile data available",
        (Tr, NoDataTitle) => "Kullanılabilir İSS profil verisi yok",
        (En, NoDataHelp) => {
            "Bosphorus stores one discovery profile per network. Once the engine learns a working strategy, the network and its per-site results appear here."
        }
        (Tr, NoDataHelp) => {
            "Bosphorus her ağ için bir keşif profili saklar. Motor çalışan bir strateji öğrendiğinde ağ ve alan adı sonuçları burada görünür."
        }
        (En, ProfileStoresTitle) => "Profile stores:",
        (Tr, ProfileStoresTitle) => "Profil depoları:",
        (En, OverviewTitle) => "ISP overview",
        (Tr, OverviewTitle) => "İSS genel bakış",
        (En, DetectedLabel) => "detected label",
        (Tr, DetectedLabel) => "algılanan etiket",
        (En, NetworkFallbackLabel) => "network fallback",
        (Tr, NetworkFallbackLabel) => "varsayılan ağ etiketi",
        (En, LookupDisabledDetail) => "display-label lookup disabled by setting/flag",
        (Tr, LookupDisabledDetail) => "görünen ad araması ayar veya komut satırı seçeneğiyle kapatıldı",
        (En, LookupFailedDetail) => "ISP label lookup failed; showing network fallback",
        (Tr, LookupFailedDetail) => "İSS adı araması başarısız; varsayılan ağ etiketi gösteriliyor",
        (En, NetworkFingerprintDetail) => "display label comes from the network fingerprint",
        (Tr, NetworkFingerprintDetail) => "görünen ad ağ parmak izinden gelir",
        (En, ProfileNotWritten) => "(profile file not written yet)",
        (Tr, ProfileNotWritten) => "(profil dosyası henüz yazılmadı)",
        (En, LiveSuffix) => "(live)",
        (Tr, LiveSuffix) => "(canlı)",
        (En, SitesTitle) => "Sites",
        (Tr, SitesTitle) => "Alan adları",
        (En, NoSitesTitle) => "No sites learned yet for this ISP.",
        (Tr, NoSitesTitle) => "Bu İSS için henüz alan adı öğrenilmedi.",
        (En, NoSitesHelp) => {
            "Browse a blocked site through this network. Bosphorus probes it, finds a working strategy and records the result here."
        }
        (Tr, NoSitesHelp) => {
            "Bu ağ üzerinden engelli bir alan adına gidin. Bosphorus alan adını yoklar, çalışan bir strateji bulur ve sonucu buraya kaydeder."
        }
        (En, NoSitesHint) => "Profile files for this ISP are listed above.",
        (Tr, NoSitesHint) => "Bu İSS'ye ait profil dosyaları yukarıda listelenir.",
        (En, ColHost) => "HOST",
        (Tr, ColHost) => "ALAN ADI",
        (En, ColStatus) => "STATUS",
        (Tr, ColStatus) => "DURUM",
        (En, ColStrategy) => "STRATEGY",
        (Tr, ColStrategy) => "STRATEJİ",
        (En, ColLearned) => "LEARNED",
        (Tr, ColLearned) => "ÖĞRENME",
        (En, ColVerified) => "VERIFIED",
        (Tr, ColVerified) => "DOĞRULAMA",
        (En, ColOkTrial) => "OK/TRIAL",
        (Tr, ColOkTrial) => "BAŞARI/DENEME",
        (En, LogsScopeAll) => "all logs",
        (Tr, LogsScopeAll) => "tüm günlükler",
        (En, NoRuntimeLogs) => "No runtime log lines yet.",
        (Tr, NoRuntimeLogs) => "Henüz çalışma zamanı günlük satırı yok.",
        (En, NoSiteLogs) => "No log lines for this site yet.",
        (Tr, NoSiteLogs) => "Bu alan adı için henüz günlük satırı yok.",
        (En, LogsNeedElevation) => {
            "Live logs require a service connection (press E to request elevation)."
        }
        (Tr, LogsNeedElevation) => {
            "Canlı günlükler için hizmete bağlanmak gerekir (yönetici izni için E'ye basın)."
        }
        (En, NoLiveLogs) => {
            "No live engine logs available. Start the engine or service to stream logs."
        }
        (Tr, NoLiveLogs) => {
            "Canlı motor günlüğü yok. Günlük akışı için motoru veya hizmeti başlatın."
        }
        (En, HelpTitle) => "Keyboard & mouse",
        (Tr, HelpTitle) => "Klavye ve fare",
        (En, HelpSectionNavigation) => "Navigation",
        (Tr, HelpSectionNavigation) => "Gezinme",
        (En, HelpMove) => "  Up/Down or j/k     move selection / scroll logs",
        (Tr, HelpMove) => "  Yukarı/Aşağı veya j/k  seçimi taşı / günlükleri kaydır",
        (En, HelpTab) => "  Tab / Shift-Tab    switch pane: ISPs -> Sites -> Logs",
        (Tr, HelpTab) => "  Tab / Shift-Tab    bölme değiştir: İSS'ler -> Alan adları -> Günlükler",
        (En, HelpEnter) => "  Enter              open ISP detail / focus next pane",
        (Tr, HelpEnter) => "  Enter              İSS ayrıntısını aç / sonraki bölmeye geç",
        (En, HelpEsc) => "  Esc                back one layer / close screen",
        (Tr, HelpEsc) => "  Esc                bir katman geri / ekranı kapat",
        (En, HelpPage) => "  PgUp/PgDn Home/End move by page / jump",
        (Tr, HelpPage) => "  PgUp/PgDn Home/End sayfa sayfa taşı / başa-sona git",
        (En, HelpMouse) => "  Mouse              click ISP or site row, wheel scrolls",
        (Tr, HelpMouse) => "  Fare               İSS veya alan adı satırına tıkla, tekerlekle kaydır",
        (En, HelpSectionActions) => "Actions",
        (Tr, HelpSectionActions) => "Eylemler",
        (En, HelpLogs) => "  a                  logs: selected site / all logs",
        (Tr, HelpLogs) => "  a                  günlükler: seçili alan adı / tüm günlükler",
        (En, HelpElevate) => "  E                  request elevation for service IPC",
        (Tr, HelpElevate) => "  E                  hizmetle iletişim için yönetici izni iste",
        (En, HelpRefresh) => "  r                  rescan profile stores now",
        (Tr, HelpRefresh) => "  r                  profil depolarını şimdi yeniden tara",
        (En, HelpDetails) => "  d                  show technical details",
        (Tr, HelpDetails) => "  d                  teknik ayrıntıları göster",
        (En, HelpQuit) => "  q / Ctrl-C         close screen / quit program",
        (Tr, HelpQuit) => "  q / Ctrl-C         ekranı kapat / programdan çık",
        (En, HelpSectionNotes) => "Viewer notes",
        (Tr, HelpSectionNotes) => "Görüntüleyici notları",
        (En, HelpNoteLabels) => "  Detected ISP labels are cached display metadata only.",
        (Tr, HelpNoteLabels) => "  Algılanan İSS adları yalnızca önbelleğe alınmış görünen addır.",
        (En, HelpNoteFallback) => "  Fallback labels come from the network fingerprint.",
        (Tr, HelpNoteFallback) => "  Varsayılan etiketler ağ parmak izinden gelir.",
        (En, HelpNoteOldProfiles) => "  Old profiles without provenance show 'unknown'.",
        (Tr, HelpNoteOldProfiles) => "  Kökeni olmayan eski profiller 'bilinmiyor' gösterir.",
        (En, HelpClose) => "Press Esc to close",
        (Tr, HelpClose) => "Kapatmak için Esc'ye basın",
        (En, PlainNoIsps) => "No ISP profiles found. No sites learned yet.",
        (Tr, PlainNoIsps) => "İSS profili bulunamadı. Henüz alan adı öğrenilmedi.",
        (En, PlainIspsTitle) => "ISPs / networks:",
        (Tr, PlainIspsTitle) => "İSS'ler / ağlar:",
        (En, PlainProfileFiles) => "Profile files:",
        (Tr, PlainProfileFiles) => "Profil dosyaları:",
        (En, PlainSitesTitle) => "Sites:",
        (Tr, PlainSitesTitle) => "Alan adları:",
        (En, PlainNoSites) => "No sites learned yet for this ISP.",
        (Tr, PlainNoSites) => "Bu İSS için henüz alan adı öğrenilmedi.",
        (En, PlainLogsTitle) => "Logs:",
        (Tr, PlainLogsTitle) => "Günlükler:",
        (En, PlainSelectPrompt) => "Select ISP number for detail (q to quit): ",
        (Tr, PlainSelectPrompt) => "Ayrıntı için İSS numarasını seçin (çıkmak için q): ",
        (En, PlainContinuePrompt) => "Press Enter to continue (q to quit): ",
        (Tr, PlainContinuePrompt) => "Devam etmek için Enter'a basın (çıkmak için q): ",
        (En, PlainLiveService) => "live service",
        (Tr, PlainLiveService) => "canlı hizmet",
        (En, PlainLiveEngine) => "live engine",
        (Tr, PlainLiveEngine) => "canlı motor",
        (En, PlainConnecting) => "connecting",
        (Tr, PlainConnecting) => "bağlanıyor",
        (En, PlainElevationNeeded) => "elevation needed",
        (Tr, PlainElevationNeeded) => "yönetici izni gerekli",
        (En, PlainSavedProfiles) => "saved profiles",
        (Tr, PlainSavedProfiles) => "kayıtlı profiller",
        (En, StoreUser) => "user store",
        (Tr, StoreUser) => "kullanıcı deposu",
        (En, StoreService) => "service store",
        (Tr, StoreService) => "hizmet deposu",
        (En, StoreCustom) => "custom store",
        (Tr, StoreCustom) => "özel depo",
        (En, StrategyPassthrough) => "passthrough (no strategy)",
        (Tr, StrategyPassthrough) => "doğrudan geçiş (strateji yok)",
        (En, LearnedNotBlocked) => "not blocked",
        (Tr, LearnedNotBlocked) => "engelli değil",
        (En, LearnedUnknown) => "unknown (older profile)",
        (Tr, LearnedUnknown) => "bilinmiyor (eski profil)",
        (En, StatusProbing) => "probing",
        (Tr, StatusProbing) => "yoklanıyor",
        (En, StatusDiscovering) => "discovering",
        (Tr, StatusDiscovering) => "keşfediliyor",
        (En, StatusExhausted) => "exhausted",
        (Tr, StatusExhausted) => "tükendi",
        (En, StatusActivePassthrough) => "active (passthrough)",
        (Tr, StatusActivePassthrough) => "etkin (doğrudan geçiş)",
        (En, StatusActive) => "active",
        (Tr, StatusActive) => "etkin",
        (En, StatusProbation) => "probation",
        (Tr, StatusProbation) => "deneme aşamasında",
        (En, SourceEncryptedDns) => "encrypted DNS lookup",
        (Tr, SourceEncryptedDns) => "şifreli DNS araması",
        (En, ServiceStateRunning) => "Running",
        (Tr, ServiceStateRunning) => "Çalışıyor",
        (En, ServiceStateStopped) => "Stopped",
        (Tr, ServiceStateStopped) => "Durduruldu",
        (En, ServiceStateStartPending) => "Start pending",
        (Tr, ServiceStateStartPending) => "Başlatılıyor",
        (En, ServiceStateStopPending) => "Stop pending",
        (Tr, ServiceStateStopPending) => "Durduruluyor",
        (En, ServiceStateContinuePending) => "Continue pending",
        (Tr, ServiceStateContinuePending) => "Devam ettiriliyor",
        (En, ServiceStatePausePending) => "Pause pending",
        (Tr, ServiceStatePausePending) => "Duraklatılıyor",
        (En, ServiceStatePaused) => "Paused",
        (Tr, ServiceStatePaused) => "Duraklatıldı",
        (En, ServiceStateNotInstalled) => "Not installed",
        (Tr, ServiceStateNotInstalled) => "Kurulu değil",
        (En, ServicePanelTitle) => "Service",
        (Tr, ServicePanelTitle) => "Hizmet",
        (En, ServiceRowState) => "State",
        (Tr, ServiceRowState) => "Durum",
        (En, ServiceRowVersion) => "Version",
        (Tr, ServiceRowVersion) => "Sürüm",
        (En, ServiceRowUptime) => "Uptime",
        (Tr, ServiceRowUptime) => "Çalışma süresi",
        (En, ServiceRowCapture) => "Capture backend",
        (Tr, ServiceRowCapture) => "Yakalama arka ucu",
        (En, ServiceRowIpc) => "IPC status",
        (Tr, ServiceRowIpc) => "Hizmetle iletişim",
        (En, ServiceRowIsp) => "Detected ISP label",
        (Tr, ServiceRowIsp) => "Algılanan İSS etiketi",
        (En, ServiceRowLastWrite) => "Last learning write",
        (Tr, ServiceRowLastWrite) => "Son profil kaydı",
        (En, ServiceRowUpdate) => "Update",
        (Tr, ServiceRowUpdate) => "Güncelleme",
        (En, ServiceRowLog) => "Service log",
        (Tr, ServiceRowLog) => "Hizmet günlüğü",
        (En, ServiceRowUptimeShort) => "Uptime",
        (Tr, ServiceRowUptimeShort) => "Çalışma",
        (En, ServiceRowCaptureShort) => "Capture",
        (Tr, ServiceRowCaptureShort) => "Yakalama",
        (En, ServiceRowIspShort) => "ISP",
        (Tr, ServiceRowIspShort) => "İSS",
        (En, ServiceRowLastWriteShort) => "Last write",
        (Tr, ServiceRowLastWriteShort) => "Son kayıt",
        (En, ServiceRowLogShort) => "Log",
        (Tr, ServiceRowLogShort) => "Günlük",
        (En, ServiceIpcConnectedShort) => "connected",
        (Tr, ServiceIpcConnectedShort) => "bağlı",
        (En, ServiceLastWriteNone) => "none yet",
        (Tr, ServiceLastWriteNone) => "henüz yok",
        (En, ServiceNeedsAdmin) => "administrator permission required",
        (Tr, ServiceNeedsAdmin) => "yönetici izni gerekli",
        (En, ServiceNotInstalledReason) => "service not installed",
        (Tr, ServiceNotInstalledReason) => "hizmet kurulu değil",
        (En, ServiceNotRunningReason) => "service not running",
        (Tr, ServiceNotRunningReason) => "hizmet çalışmıyor",
        (En, ServiceNotReachableReason) => "service not reachable",
        (Tr, ServiceNotReachableReason) => "hizmete ulaşılamıyor",
        (En, ServiceIpcConnected) => "connected to service",
        (Tr, ServiceIpcConnected) => "hizmete bağlı",
        (En, ServiceIpcNotReachable) => "not reachable",
        (Tr, ServiceIpcNotReachable) => "ulaşılamıyor",
        (En, ServiceReady) => "ready",
        (Tr, ServiceReady) => "hazır",
        (En, ServiceNotReady) => "not ready",
        (Tr, ServiceNotReady) => "hazır değil",
        (En, ServiceIspNone) => "no profile metadata yet",
        (Tr, ServiceIspNone) => "henüz profil meta verisi yok",
        (En, ServiceUpdateNotChecked) => "not checked",
        (Tr, ServiceUpdateNotChecked) => "denetlenmedi",
        (En, ServiceLogMissing) => "no log files yet",
        (Tr, ServiceLogMissing) => "henüz günlük dosyası yok",
        (En, ServiceLogUnavailable) => "unavailable",
        (Tr, ServiceLogUnavailable) => "kullanılamıyor",
        (En, ServiceLogTitle) => "Service logs",
        (Tr, ServiceLogTitle) => "Hizmet günlüğü",
        (En, ServiceLogEmptyLine) => "No service log files yet.",
        (Tr, ServiceLogEmptyLine) => "Henüz hizmet günlük dosyası yok.",
        (En, ServiceLogElevationTitle) => "Service logs: administrator permission required",
        (Tr, ServiceLogElevationTitle) => "Hizmet günlüğü: yönetici izni gerekli",
        (En, ServiceLogElevationBody1) => {
            "Service log files are readable only with Administrator permission."
        }
        (Tr, ServiceLogElevationBody1) => {
            "Hizmet günlük dosyaları yalnızca yönetici izniyle okunabilir."
        }
        (En, ServiceLogElevationBody2) => {
            "Administrator permission is required to view recent logs."
        }
        (Tr, ServiceLogElevationBody2) => {
            "Son günlükleri görmek için yönetici izni gerekir."
        }
        (En, ServiceLogUnavailableTitle) => "Service log unavailable",
        (Tr, ServiceLogUnavailableTitle) => "Hizmet günlüğü kullanılamıyor",
        (En, ServiceLogUnavailableBody) => "Service log files could not be read.",
        (Tr, ServiceLogUnavailableBody) => "Hizmet günlük dosyaları okunamadı.",
        (En, ServiceFooterQuit) => "quit",
        (Tr, ServiceFooterQuit) => "çık",
        (En, ServiceFooterRefresh) => "refresh",
        (Tr, ServiceFooterRefresh) => "yenile",
        (En, ActionReportTitle) => "Action report",
        (Tr, ActionReportTitle) => "İşlem raporu",
        (En, ActionDetailsTitle) => "Details",
        (Tr, ActionDetailsTitle) => "Ayrıntılar",
        (En, ActionNotesTitle) => "Notes",
        (Tr, ActionNotesTitle) => "Notlar",
        (En, ActionOutcomeSuccess) => "Success",
        (Tr, ActionOutcomeSuccess) => "Başarılı",
        (En, ActionOutcomeWarning) => "Warning",
        (Tr, ActionOutcomeWarning) => "Uyarı",
        (En, ActionOutcomeFailed) => "Failed",
        (Tr, ActionOutcomeFailed) => "Başarısız",
        (En, ActionInstallTitle) => "Install service",
        (Tr, ActionInstallTitle) => "Hizmeti kur",
        (En, ActionUninstallTitle) => "Uninstall service",
        (Tr, ActionUninstallTitle) => "Hizmeti kaldır",
        (En, ActionStartTitle) => "Start service",
        (Tr, ActionStartTitle) => "Hizmeti başlat",
        (En, ActionStopTitle) => "Stop service",
        (Tr, ActionStopTitle) => "Hizmeti durdur",
        (En, ActionRestartTitle) => "Restart service",
        (Tr, ActionRestartTitle) => "Hizmeti yeniden başlat",
        (En, ActionAlreadyRunning) => "Service is already running.",
        (Tr, ActionAlreadyRunning) => "Hizmet zaten çalışıyor.",
        (En, ActionAlreadyStopped) => "Service is already stopped.",
        (Tr, ActionAlreadyStopped) => "Hizmet zaten durdurulmuş.",
        (En, ActionServiceNotInstalled) => "Service is not installed.",
        (Tr, ActionServiceNotInstalled) => "Hizmet kurulu değil.",
        (En, ActionInstallSuccess) => "Service installed and running.",
        (Tr, ActionInstallSuccess) => "Hizmet kuruldu ve çalışıyor.",
        (En, ActionUninstallSuccess) => "Service stopped and removed.",
        (Tr, ActionUninstallSuccess) => "Hizmet durduruldu ve kaldırıldı.",
        (En, ActionStartSuccess) => "Service started.",
        (Tr, ActionStartSuccess) => "Hizmet başlatıldı.",
        (En, ActionStopSuccess) => "Service stopped.",
        (Tr, ActionStopSuccess) => "Hizmet durduruldu.",
        (En, ActionRestartSuccess) => "Service restarted.",
        (Tr, ActionRestartSuccess) => "Hizmet yeniden başlatıldı.",
        (En, ActionElevationCancelled) => {
            "Administrator permission was not granted; action cancelled."
        }
        (Tr, ActionElevationCancelled) => "Yönetici izni verilmedi; işlem iptal edildi.",
        (En, ActionStepCheckOptions) => "Validate options and WinDivert driver",
        (Tr, ActionStepCheckOptions) => "Seçenekleri ve WinDivert sürücüsünü doğrula",
        (En, ActionStepPrepareFiles) => "Prepare install files",
        (Tr, ActionStepPrepareFiles) => "Kurulum dosyalarını hazırla",
        (En, ActionStepOpenScm) => "Open service control manager",
        (Tr, ActionStepOpenScm) => "Hizmet denetim yöneticisini aç",
        (En, ActionStepRegisterService) => "Register service",
        (Tr, ActionStepRegisterService) => "Hizmeti kaydet",
        (En, ActionStepStartService) => "Start service",
        (Tr, ActionStepStartService) => "Hizmeti başlat",
        (En, ActionStepStopService) => "Stop service",
        (Tr, ActionStepStopService) => "Hizmeti durdur",
        (En, ActionStepRestartService) => "Restart service",
        (Tr, ActionStepRestartService) => "Hizmeti yeniden başlat",
        (En, ActionStepRemoveService) => "Remove service registration",
        (Tr, ActionStepRemoveService) => "Hizmet kaydını kaldır",
        (En, ActionStepPurgeData) => "Purge service data",
        (Tr, ActionStepPurgeData) => "Hizmet verilerini sil",
        (En, ActionStepWaitState) => "Wait for service state",
        (Tr, ActionStepWaitState) => "Hizmet durumunu bekle",
        (En, ActionStepVerifyScm) => "Verify authoritative SCM state",
        (Tr, ActionStepVerifyScm) => "SCM durumunu doğrula",
        (En, ActionStepVerifyIpc) => "Check service IPC",
        (Tr, ActionStepVerifyIpc) => "Hizmetle iletişimi denetle",
        (En, ActionStepHelper) => "Run elevated helper",
        (Tr, ActionStepHelper) => "Yönetici yardımcısını çalıştır",
        (En, ActionStepMigrateService) => "Moving the service to the protected folder",
        (Tr, ActionStepMigrateService) => "Hizmet korumalı klasöre taşınıyor",
        (En, ActionStepUpdateService) => "Update service files in place",
        (Tr, ActionStepUpdateService) => "Hizmet dosyalarını güncelle",
        (En, ActionStepResetDriver) => "Reset WinDivert driver registration",
        (Tr, ActionStepResetDriver) => "WinDivert sürücü kaydını yeniden oluştur",
        (En, ActionStepVerifyDriverPath) => "Verify WinDivert driver path",
        (Tr, ActionStepVerifyDriverPath) => "WinDivert sürücü yolunu doğrula",
        (En, ActionDetailInstallPath) => "Install path",
        (Tr, ActionDetailInstallPath) => "Kurulum yolu",
        (En, ActionDetailDriverPath) => "WinDivert driver path",
        (Tr, ActionDetailDriverPath) => "WinDivert sürücü yolu",
        (En, ActionDetailVerification) => "Verification commands",
        (Tr, ActionDetailVerification) => "Doğrulama komutları",
        (En, ActionNoteMigrated) => "Existing service migrated to the protected install path.",
        (Tr, ActionNoteMigrated) => "Mevcut hizmet korumalı kurulum yoluna taşındı.",
        (En, ActionNoteUpgradedInPlace) => "Existing service updated in place.",
        (Tr, ActionNoteUpgradedInPlace) => "Mevcut hizmet yerinde güncellendi.",
        (En, ActionNoteRolledBack) => "Previous service configuration and files were restored.",
        (Tr, ActionNoteRolledBack) => "Önceki hizmet yapılandırması ve dosyaları geri yüklendi.",
        (En, ActionDriverNotRegistered) => "no existing driver registration",
        (Tr, ActionDriverNotRegistered) => "mevcut sürücü kaydı yok",
        (En, ActionDetailScmState) => "SCM state",
        (Tr, ActionDetailScmState) => "SCM durumu",
        (En, ActionDetailIpcCheck) => "IPC check",
        (Tr, ActionDetailIpcCheck) => "Hizmetle iletişim denetimi",
        (En, ActionDetailHelperPid) => "Elevated helper PID",
        (Tr, ActionDetailHelperPid) => "Yönetici yardımcısı PID",
        (En, ActionDetailHelperReport) => "Helper report",
        (Tr, ActionDetailHelperReport) => "Yardımcı raporu",
        (En, ActionHelperReportReceived) => "received",
        (Tr, ActionHelperReportReceived) => "alındı",
        (En, ActionHelperReportMissing) => "not received",
        (Tr, ActionHelperReportMissing) => "alınmadı",
        (En, ActionHelperReportRejected) => "rejected",
        (Tr, ActionHelperReportRejected) => "reddedildi",
        (En, ActionNoteScmMismatch) => "Report and authoritative SCM state disagree.",
        (Tr, ActionNoteScmMismatch) => "Rapor ile doğrulanmış SCM durumu uyuşmuyor.",
        (En, ActionNoteIpcMismatch) => {
            "Service IPC is readable and disagrees with the expected state."
        }
        (Tr, ActionNoteIpcMismatch) => {
            "Hizmetle iletişim okunabiliyor ve beklenen durumla uyuşmuyor."
        }
        (En, ActionNoteReportMissing) => {
            "Elevated helper did not return a report; SCM state was used instead."
        }
        (Tr, ActionNoteReportMissing) => {
            "Yönetici yardımcısı rapor döndürmedi; bunun yerine SCM durumu kullanıldı."
        }
        (En, ActionNoteReportInvalid) => {
            "Elevated helper report was rejected; SCM state was used instead."
        }
        (Tr, ActionNoteReportInvalid) => {
            "Yönetici yardımcısı raporu reddedildi; bunun yerine SCM durumu kullanıldı."
        }
        (En, ActionNoteHelperTimeout) => {
            "Timed out waiting for the elevated helper; SCM state was used instead."
        }
        (Tr, ActionNoteHelperTimeout) => {
            "Yönetici yardımcısı beklenirken zaman aşımına uğradı; bunun yerine SCM durumu kullanıldı."
        }
        (En, ActionNoteHelperExited) => {
            "Elevated helper exited without a report; SCM state was used instead."
        }
        (Tr, ActionNoteHelperExited) => {
            "Yönetici yardımcısı rapor olmadan çıktı; bunun yerine SCM durumu kullanıldı."
        }
        (En, ActionInstallSuccessWithWarnings) => "Service installed and running with warnings.",
        (Tr, ActionInstallSuccessWithWarnings) => "Hizmet uyarılarla kuruldu ve çalışıyor.",
        (En, DiscoveryWarning) => {
            "Bosphorus runs automatically; some domains may not open on the first try — please wait a moment."
        }
        (Tr, DiscoveryWarning) => {
            "Bosphorus otomatik çalışır; bazı alan adları ilk denemede açılmayabilir, biraz bekleyin."
        }

        (En, FilterCompiledOk) => "filter compiled OK",
        (Tr, FilterCompiledOk) => "filtre derlendi: OK",
        (En, EngineModeForced) => "engine mode = forced strategy",
        (Tr, EngineModeForced) => "motor modu = sabit strateji",
        (En, RunStopCtrlC) => "run: stop with Ctrl+C",
        (Tr, RunStopCtrlC) => "çalışma: durdurmak için Ctrl+C",
        (En, OverlapEnabledWarning) => "  ! --enable-overlap: OverlapDisorder candidates are in the sweep; they can break a handshake on a first-received-wins server",
        (Tr, OverlapEnabledWarning) => "  ! --enable-overlap: OverlapDisorder adayları taramada; ilk-geleni-kabul eden bir sunucuda el sıkışmayı bozabilirler",
        (En, NoSuccessYet) => "no success yet",
        (Tr, NoSuccessYet) => "henüz başarı yok",
        (En, NotBlockedPassthrough) => "not blocked (passthrough)",
        (Tr, NotBlockedPassthrough) => "engelli değil (passthrough)",
        (En, NoneExhausted) => "NONE succeeded",
        (Tr, NoneExhausted) => "HİÇBİRİ başarılı olmadı",
        (En, OriginDisk) => "disk",
        (Tr, OriginDisk) => "disk",
        (En, OriginNew) => "new ",
        (Tr, OriginNew) => "new ",
        (En, HintElevated) => " — administrator permission is required",
        (Tr, HintElevated) => " — yönetici izni gerekir",
        (En, HintDriverColocated) => " — WinDivert64.sys is not in the same folder as WinDivert.dll",
        (Tr, HintDriverColocated) => " — WinDivert64.sys, WinDivert.dll ile aynı klasörde değil",
        (En, QuicBlockAll) => "QUIC: every HTTP/3 connection is refused, so everything falls back to TCP",
        (Tr, QuicBlockAll) => "QUIC: tüm HTTP/3 bağlantıları reddediliyor, her şey TCP'ye düşecek",
        (En, QuicBlockSelective) => "QUIC: HTTP/3 is refused only for sites a censor was caught interfering with",
        (Tr, QuicBlockSelective) => "QUIC: HTTP/3 yalnızca sansürlendiği algılanan alan adları için reddediliyor",
        (En, QuicOff) => "QUIC: left untouched (a blocked site may keep failing over HTTP/3)",
        (Tr, QuicOff) => "QUIC: hiç dokunulmuyor (engelli bir alan adı HTTP/3 üzerinden açılmamaya devam edebilir)",
        (En, NeedAdmin) => {
            "Administrator permission is required, but this non-interactive session cannot show a UAC prompt."
        }
        (Tr, NeedAdmin) => {
            "Yönetici izni gerekli; ancak bu etkileşimsiz oturumda UAC istemi gösterilemiyor."
        }
        (En, SvcRunNotFromConsole) => "`service run` is the SCM entry point. For an interactive run use `bosphorus --engine`.",
        (Tr, SvcRunNotFromConsole) => "`service run` SCM giriş noktasıdır. Etkileşimli çalışma için `bosphorus --engine` kullanın.",
        (En, SvcNotInstalled) => "Bosphorus service: not installed.",
        (Tr, SvcNotInstalled) => "Bosphorus hizmeti: kurulu değil.",
        (En, SvcUsage) => "usage: bosphorus service <install|uninstall|run|status|start|stop|restart>",
        (Tr, SvcUsage) => "kullanım: bosphorus service <install|uninstall|run|status|start|stop|restart>",
        (En, PreflightHvci) => "The WinDivert driver would not load. Likely HVCI / Memory Integrity, Smart App Control, or a WDAC policy is blocking it — the service would not start either.",
        (Tr, PreflightHvci) => "WinDivert sürücüsü yüklenemedi. Muhtemelen HVCI / Bellek Bütünlüğü, Smart App Control veya bir WDAC politikası engelliyor — hizmet de başlamaz.",
        (En, MenuRunOnce) => "Run once (this session only)",
        (Tr, MenuRunOnce) => "Bir kez çalıştır (yalnızca bu oturum)",
        (En, MenuSelfTest) => "Test WinDivert on this PC",
        (Tr, MenuSelfTest) => "Bu bilgisayarda WinDivert'i test et",
        (En, MenuInstall) => "Install as a service (starts with Windows)",
        (Tr, MenuInstall) => "Hizmet olarak kur (Windows ile başlar)",
        (En, MenuStatus) => "Show service status",
        (Tr, MenuStatus) => "Hizmet durumunu göster",
        (En, MenuUninstall) => "Uninstall the service",
        (Tr, MenuUninstall) => "Hizmeti kaldır",
        (En, MenuCheckFilters) => "Check filter syntax (no administrator permission needed)",
        (Tr, MenuCheckFilters) => "Filtre sözdizimini denetle (yönetici izni gerekmez)",
        (En, MenuProfile) => "Discovery profile (view only)",
        (Tr, MenuProfile) => "Keşif profili (yalnızca görüntüle)",
        (En, MenuOpenFolder) => "Open data folder",
        (Tr, MenuOpenFolder) => "Veri klasörünü aç",
        (En, MenuAbout) => "About",
        (Tr, MenuAbout) => "Hakkında",
        (En, MenuLanguage) => "Language",
        (Tr, MenuLanguage) => "Dil",
        (En, MenuQuit) => "Quit",
        (Tr, MenuQuit) => "Çık",
        (En, TuiSvcInstalled) => "Service: installed",
        (Tr, TuiSvcInstalled) => "Hizmet: kurulu",
        (En, TuiSvcNotInstalled) => "Service: not installed",
        (Tr, TuiSvcNotInstalled) => "Hizmet: kurulu değil",
        (En, TuiElevatedStarted) => "Bosphorus started in a new window. You can close this one.",
        (Tr, TuiElevatedStarted) => "Bosphorus yeni bir pencerede başladı. Bu pencereyi kapatabilirsiniz.",
        (En, TuiPressKey) => "Press Enter to close this window.",
        (Tr, TuiPressKey) => "Bu pencereyi kapatmak için Enter'a basın.",
        (En, BrandName) => "BOSPHORUS",
        (Tr, BrandName) => "BOSPHORUS",
        (En, AboutTagline) => "Self-learning DPI bypass",
        (Tr, AboutTagline) => "Kendini öğrenen DPI atlatma",
        (En, AboutPanelTitle) => "About",
        (Tr, AboutPanelTitle) => "Hakkında",
        (En, AboutDefaultsTitle) => "Default behavior",
        (Tr, AboutDefaultsTitle) => "Varsayılan davranış",
        (En, AboutRowVersion) => "Version",
        (Tr, AboutRowVersion) => "Sürüm",
        (En, AboutRowWinDivert) => "WinDivert version",
        (Tr, AboutRowWinDivert) => "WinDivert sürümü",
        (En, AboutRowService) => "Service name",
        (Tr, AboutRowService) => "Hizmet adı",
        (En, AboutRowDataFolder) => "Data folder",
        (Tr, AboutRowDataFolder) => "Veri klasörü",
        (En, AboutRowProfiles) => "Profiles",
        (Tr, AboutRowProfiles) => "Profiller",
        (En, AboutRowLogs) => "Logs",
        (Tr, AboutRowLogs) => "Günlükler",
        (En, AboutRowTlsCapture) => "TLS capture",
        (Tr, AboutRowTlsCapture) => "TLS yakalama",
        (En, AboutTlsDefault) => "All TCP ports",
        (Tr, AboutTlsDefault) => "Tüm TCP portları",
        (En, AboutRowQuicPolicy) => "QUIC policy",
        (Tr, AboutRowQuicPolicy) => "QUIC davranışı",
        (En, AboutQuicDefault) => "Selective blocking",
        (Tr, AboutQuicDefault) => "Seçici engelleme",
        (En, AboutRowDnsProtection) => "DNS protection",
        (Tr, AboutRowDnsProtection) => "DNS koruması",
        (En, AboutDnsDefault) => "DoH poison guard",
        (Tr, AboutDnsDefault) => "DoH zehirlenme koruması",
        (En, AboutLogsConsole) => "Console (no log file)",
        (Tr, AboutLogsConsole) => "Konsol (dosya günlüğü yok)",
        (En, FilterCheckTitle) => "Filter check",
        (Tr, FilterCheckTitle) => "Filtre denetimi",
        (En, FilterCheckPanelTitle) => "WinDivert filters",
        (Tr, FilterCheckPanelTitle) => "WinDivert filtreleri",
        (En, FilterCheckDefault) => "Default configuration",
        (Tr, FilterCheckDefault) => "Varsayılan yapılandırma",
        (En, FilterCheckDnsAuto) => "DNS auto",
        (Tr, FilterCheckDnsAuto) => "DNS otomatik",
        (En, FilterCheckQuicOff) => "QUIC off",
        (Tr, FilterCheckQuicOff) => "QUIC kapalı",
        (En, FilterCheckQuicAll) => "QUIC block all",
        (Tr, FilterCheckQuicAll) => "QUIC tümü engelli",
        (En, FilterCheckQuicDrop) => "QUIC block filter (all)",
        (Tr, FilterCheckQuicDrop) => "QUIC engelleme filtresi (tümü)",
        (En, FilterCheckInvalidConfig) => "Invalid configuration correctly rejected",
        (Tr, FilterCheckInvalidConfig) => "Geçersiz yapılandırma doğru şekilde reddedildi",
        (En, FilterCheckStepRejected) => "Rejected",
        (Tr, FilterCheckStepRejected) => "Reddedildi",
        (En, FilterCheckUnexpectedlyAccepted) => "Unexpectedly accepted",
        (Tr, FilterCheckUnexpectedlyAccepted) => "Beklenmedik şekilde kabul edildi",
        (En, FilterCheckAllAccepted) => "All filters accepted.",
        (Tr, FilterCheckAllAccepted) => "Tüm filtreler kabul edildi.",
        (En, FilterCheckSomeRejected) => "WinDivert rejected one or more filters.",
        (Tr, FilterCheckSomeRejected) => "WinDivert bir veya daha fazla filtreyi reddetti.",
        (En, FooterDetails) => "details",
        (Tr, FooterDetails) => "ayrıntılar",
        (En, FooterBack) => "back",
        (Tr, FooterBack) => "geri",
        (En, KeyMove) => "Up/Down",
        (Tr, KeyMove) => "Yukarı/Aşağı",
        (En, KeyTab) => "Tab",
        (Tr, KeyTab) => "Tab",
        (En, KeyEnter) => "Enter",
        (Tr, KeyEnter) => "Enter",
        (En, KeyLogs) => "a",
        (Tr, KeyLogs) => "a",
        (En, KeyElevate) => "E",
        (Tr, KeyElevate) => "E",
        (En, KeyDetails) => "d",
        (Tr, KeyDetails) => "d",
        (En, KeyRefresh) => "r",
        (Tr, KeyRefresh) => "r",
        (En, KeyHelp) => "?",
        (Tr, KeyHelp) => "?",
        (En, KeyQ) => "q",
        (Tr, KeyQ) => "q",
        (En, KeyEsc) => "Esc",
        (Tr, KeyEsc) => "Esc",
        (En, FooterMove) => "move",
        (Tr, FooterMove) => "gez",
        (En, FooterPane) => "pane",
        (Tr, FooterPane) => "bölme",
        (En, FooterOpen) => "open",
        (Tr, FooterOpen) => "aç",
        (En, FooterLogs) => "logs",
        (Tr, FooterLogs) => "günlük",
        (En, FooterElevate) => "elevate",
        (Tr, FooterElevate) => "yönetici izni",
        (En, FooterSelect) => "select",
        (Tr, FooterSelect) => "seç",
        (En, FooterHelp) => "help",
        (Tr, FooterHelp) => "yardım",
        (En, RoleAdministrator) => "Administrator",
        (Tr, RoleAdministrator) => "Yönetici",
        (En, RoleStandardUser) => "Standard user",
        (Tr, RoleStandardUser) => "Standart kullanıcı",
        (En, MenuHintRunOnce) => "Run the discovery engine in this window; Ctrl+C stops it.",
        (Tr, MenuHintRunOnce) => "Keşif motorunu bu pencerede çalıştırın; Ctrl+C ile durdurun.",
        (En, MenuHintSelfTest) => "Safely test the WinDivert driver and packet path.",
        (Tr, MenuHintSelfTest) => "WinDivert sürücüsünü ve paket yolunu güvenli şekilde test edin.",
        (En, MenuHintInstallService) => "Install as a background service that starts with Windows.",
        (Tr, MenuHintInstallService) => "Arka planda, Windows ile birlikte başlayan bir hizmet olarak kurun.",
        (En, MenuHintUninstallService) => "Stop and remove the Bosphorus service.",
        (Tr, MenuHintUninstallService) => "Bosphorus hizmetini durdurun ve kaldırın.",
        (En, MenuHintShowStatus) => "Show service state and the newest learned profile.",
        (Tr, MenuHintShowStatus) => "Hizmet durumunu ve en son öğrenilen profili gösterin.",
        (En, MenuHintCheckFilters) => "Validate the WinDivert filter strings without administrator permission.",
        (Tr, MenuHintCheckFilters) => "Filtre dizelerini yönetici izni olmadan WinDivert derleyicisiyle doğrulayın.",
        (En, MenuHintProfileInfo) => "View ISPs, domain results, and logs.",
        (Tr, MenuHintProfileInfo) => "İSS'leri, alan adı sonuçlarını ve günlükleri görüntüleyin.",
        (En, MenuHintOpenDataFolder) => "Open the profile and log folder in Explorer.",
        (Tr, MenuHintOpenDataFolder) => "Profil ve günlük klasörünü Explorer'da açın.",
        (En, MenuHintAbout) => "Show version, components, and data paths.",
        (Tr, MenuHintAbout) => "Sürümü, bileşenleri ve veri yollarını gösterin.",
        (En, MenuHintToggleLang) => "Switch the interface language (EN / TR).",
        (Tr, MenuHintToggleLang) => "Arayüz dilini değiştirin (EN / TR).",
        (En, MenuHintQuit) => "Leave the launcher.",
        (Tr, MenuHintQuit) => "Menüden çıkın.",
        (En, LauncherExplorerOpened) => "Opened in Explorer.",
        (Tr, LauncherExplorerOpened) => "Explorer'da açıldı.",
        (En, LauncherExplorerFailed) => "Could not open Explorer.",
        (Tr, LauncherExplorerFailed) => "Explorer açılamadı.",
        (En, LauncherProfileViewerFailed) => "Could not open the profile viewer.",
        (Tr, LauncherProfileViewerFailed) => "Profil görüntüleyicisi açılamadı.",
        (En, LauncherServiceStatusFailed) => "Could not load service status.",
        (Tr, LauncherServiceStatusFailed) => "Hizmet durumu yüklenemedi.",
        (En, SvcLogHint) => "Get-WinEvent -ProviderName Bosphorus   # full service log",
        (Tr, SvcLogHint) => "Get-WinEvent -ProviderName Bosphorus   # tam hizmet günlüğü",
        (En, HelpSectionDetails) => "Details",
        (Tr, HelpSectionDetails) => "Ayrıntılar",
        (En, DetailPrefix) => "Detail",
        (Tr, DetailPrefix) => "Ayrıntı",
        (En, DetailsNone) => "No technical details.",
        (Tr, DetailsNone) => "Teknik ayrıntı yok.",
    }
}

pub fn t(msg: Msg) -> &'static str {
    text(get(), msg)
}

pub fn launcher_title(version: &str) -> String {
    format!("{} v{}", t(Msg::BrandName), sanitize_line(version))
}

pub fn launcher_subtitle(installed: bool, elevated: bool) -> String {
    let service = t(if installed {
        Msg::TuiSvcInstalled
    } else {
        Msg::TuiSvcNotInstalled
    });
    let role = t(if elevated {
        Msg::RoleAdministrator
    } else {
        Msg::RoleStandardUser
    });
    format!("{service}  |  {role}")
}

pub fn launcher_language_label(lang: Lang) -> String {
    format!(
        "{}: {}",
        t(Msg::MenuLanguage),
        uppercase_for(lang, lang_code(lang))
    )
}

pub fn launcher_plain_row(index: usize, label: &str) -> String {
    format!("  {:>2}) {}", index, sanitize_line(label))
}

pub fn launcher_plain_prompt() -> String {
    "\n  > ".to_string()
}

pub fn launcher_data_folder_line(dir: &str) -> String {
    format!("{}: {}", t(Msg::AboutRowDataFolder), sanitize_line(dir))
}

pub fn detail_line(detail: &str) -> String {
    format!("{}: {}", t(Msg::DetailPrefix), sanitize_line(detail))
}

pub fn action_detail_line(label: &str, value: &str) -> String {
    format!("{}: {}", sanitize_line(label), sanitize_line(value))
}

pub fn version_line(app_version: &str, core_version: &str) -> String {
    let app = sanitize_line(app_version);
    let core = sanitize_line(core_version);
    match get() {
        Lang::En => format!("v{app}  core {core}"),
        Lang::Tr => format!("v{app}  çekirdek {core}"),
    }
}

pub fn plain_version_line(app_version: Option<&str>, core_version: &str) -> String {
    let core = sanitize_line(core_version);
    match (get(), app_version) {
        (Lang::En, Some(app)) => format!("v{} core {core}", sanitize_line(app)),
        (Lang::Tr, Some(app)) => format!("v{} çekirdek {core}", sanitize_line(app)),
        (Lang::En, None) => format!("core {core}"),
        (Lang::Tr, None) => format!("çekirdek {core}"),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn header_stats_line(
    packets: u64,
    flows: usize,
    flow_cap: usize,
    active: usize,
    working: usize,
    dns: &str,
    mode: &str,
    quic: &str,
) -> String {
    let quic = sanitize_line(quic);
    match get() {
        Lang::En => format!(
            " packets {packets}  flows {flows}/{flow_cap}  targets {active} active, {working} working  {dns}  mode {mode}  QUIC {quic}"
        ),
        Lang::Tr => format!(
            " paket {packets}  akış {flows}/{flow_cap}  hedef {active} etkin, {working} çalışıyor  {dns}  mod {mode}  QUIC {quic}"
        ),
    }
}

pub fn header_dns_summary(queries: u64, rewritten: u64) -> String {
    match get() {
        Lang::En => format!("DNS {queries}q/{rewritten}fix"),
        Lang::Tr => format!("DNS {queries}s/{rewritten}düzeltme"),
    }
}

pub fn terminal_too_small_detail(width: u16, height: u16) -> String {
    match get() {
        Lang::En => format!("Current {width}x{height}; minimum 64x18. Resize or press q to quit."),
        Lang::Tr => {
            format!("Geçerli {width}x{height}; en az 64x18 gerekir. Yeniden boyutlandırın veya q ile çıkın.")
        }
    }
}

pub fn stores_scanned(count: usize) -> String {
    match get() {
        Lang::En => format!("Stores scanned: {count}"),
        Lang::Tr => format!("Taranan depolar: {count}"),
    }
}

pub fn sidebar_counts(sites: usize, active: usize, networks: usize) -> String {
    match get() {
        Lang::En => format!("{sites} site(s)  {active} active  {networks} net"),
        Lang::Tr => format!("{sites} alan adı  {active} etkin  {networks} ağ"),
    }
}

pub fn more_networks(count: usize) -> String {
    match get() {
        Lang::En => format!("+{count} more network profile(s)"),
        Lang::Tr => format!("+{count} daha fazla ağ profili"),
    }
}

pub fn sites_learned(count: usize) -> String {
    match get() {
        Lang::En => format!("Sites  ({count} learned)"),
        Lang::Tr => format!("Alan adları  ({count} öğrenildi)"),
    }
}

pub fn site_range(start: usize, end: usize, total: usize) -> String {
    match get() {
        Lang::En => format!(" {start}-{end} of {total} "),
        Lang::Tr => format!(" {start}-{end} / {total} "),
    }
}

pub fn logs_scope_site(host: &str) -> String {
    let host = sanitize_line(host);
    match get() {
        Lang::En => format!("site: {host}"),
        Lang::Tr => format!("alan adı: {host}"),
    }
}

pub fn logs_title(scope: &str, count: usize) -> String {
    let scope = sanitize_line(scope);
    match get() {
        Lang::En => format!("Logs - {scope}  ({count})  [a: toggle]"),
        Lang::Tr => format!("Günlükler - {scope}  ({count})  [a: değiştir]"),
    }
}

pub fn plain_live_line(
    packets: u64,
    flows: usize,
    flow_cap: usize,
    dns_queries: u64,
    dns_fixed: u64,
    targets: usize,
) -> String {
    match get() {
        Lang::En => format!(
            "LIVE: packets={packets} flows={flows}/{flow_cap} dns_queries={dns_queries} dns_fixed={dns_fixed} targets={targets}"
        ),
        Lang::Tr => format!(
            "CANLI: paket={packets} akış={flows}/{flow_cap} dns_sorgu={dns_queries} dns_düzeltme={dns_fixed} hedef={targets}"
        ),
    }
}

pub fn plain_notice(msg: &str) -> String {
    let msg = sanitize_line(msg);
    match get() {
        Lang::En => format!("NOTICE: {msg}"),
        Lang::Tr => format!("BİLDİRİM: {msg}"),
    }
}

pub fn plain_store(line: &str) -> String {
    let line = sanitize_line(line);
    match get() {
        Lang::En => format!("STORE: {line}"),
        Lang::Tr => format!("DEPO: {line}"),
    }
}

pub fn display_label_network_at(gateway: &str) -> String {
    let gateway = sanitize_line(gateway);
    match get() {
        Lang::En => format!("Network at {gateway}"),
        Lang::Tr => format!("Ağ: {gateway}"),
    }
}

pub fn display_label_unknown_network() -> String {
    match get() {
        Lang::En => "Unknown network".to_string(),
        Lang::Tr => "Bilinmeyen ağ".to_string(),
    }
}

pub fn display_label_network_short(short: &str) -> String {
    let short = sanitize_line(short);
    match get() {
        Lang::En => format!("Network {short}"),
        Lang::Tr => format!("Ağ {short}"),
    }
}

pub fn source_network_fallback_disabled() -> String {
    match get() {
        Lang::En => "network fallback (ISP lookup disabled)".to_string(),
        Lang::Tr => "varsayılan ağ etiketi (İSS adı araması kapalı)".to_string(),
    }
}

pub fn source_network_fallback_failed() -> String {
    match get() {
        Lang::En => "network fallback (ISP lookup failed)".to_string(),
        Lang::Tr => "varsayılan ağ etiketi (İSS adı araması başarısız)".to_string(),
    }
}

pub fn source_network_fallback() -> String {
    match get() {
        Lang::En => "network fallback".to_string(),
        Lang::Tr => "varsayılan ağ etiketi".to_string(),
    }
}

pub fn source_network_fallback_no_meta() -> String {
    match get() {
        Lang::En => "network fallback (no metadata)".to_string(),
        Lang::Tr => "varsayılan ağ etiketi (meta veri yok)".to_string(),
    }
}

pub fn connection_service_elevation() -> String {
    match get() {
        Lang::En => "Service live data requires administrator permission. Showing accessible profile stores; press E to request elevation.".to_string(),
        Lang::Tr => "Canlı hizmet verileri için yönetici izni gerekiyor. Erişilebilir profil depoları gösteriliyor; yönetici izni için E'ye basın.".to_string(),
    }
}

pub fn connection_service_notice() -> String {
    match get() {
        Lang::En => {
            "Service live data is unavailable until connected with administrator permission."
                .to_string()
        }
        Lang::Tr => {
            "Yönetici izniyle bağlanana kadar canlı hizmet verisi kullanılamaz.".to_string()
        }
    }
}

pub fn connection_engine_permission() -> String {
    match get() {
        Lang::En => {
            "Live engine connection requires permission. Showing accessible profile stores."
                .to_string()
        }
        Lang::Tr => {
            "Canlı motora bağlanmak için izin gerekiyor. Erişilebilir profil depoları gösteriliyor."
                .to_string()
        }
    }
}

pub fn connection_service_unreachable() -> String {
    match get() {
        Lang::En => "Service is not reachable and no interactive engine is running. Showing saved profiles from accessible stores.".to_string(),
        Lang::Tr => "Hizmete ulaşılamıyor ve etkileşimli motor çalışmıyor. Erişilebilir depolardaki kayıtlı profiller gösteriliyor.".to_string(),
    }
}

pub fn connection_no_engine() -> String {
    match get() {
        Lang::En => {
            "No live engine found. Showing saved profiles from accessible stores.".to_string()
        }
        Lang::Tr => {
            "Çalışan motor bulunamadı. Erişilebilir depolardaki kayıtlı profiller gösteriliyor."
                .to_string()
        }
    }
}

pub fn connection_lost() -> String {
    match get() {
        Lang::En => "Live connection lost. Showing saved profiles.".to_string(),
        Lang::Tr => "Canlı bağlantı koptu. Kayıtlı profiller gösteriliyor.".to_string(),
    }
}

pub fn connection_lost_retry() -> String {
    match get() {
        Lang::En => "Live connection lost. Retrying in the background.".to_string(),
        Lang::Tr => "Canlı bağlantı koptu. Arka planda yeniden deneniyor.".to_string(),
    }
}

pub fn connection_access_denied() -> String {
    match get() {
        Lang::En => "Live connection access denied. Showing accessible profile stores; press E to request elevation.".to_string(),
        Lang::Tr => "Canlı bağlantıya erişim reddedildi. Erişilebilir profil depoları gösteriliyor; yönetici izni için E'ye basın.".to_string(),
    }
}

pub fn flash_need_admin() -> String {
    match get() {
        Lang::En => "Administrator permission is required to connect to the service.".to_string(),
        Lang::Tr => "Hizmete bağlanmak için yönetici izni gerekir.".to_string(),
    }
}

pub fn flash_elevation_declined() -> String {
    match get() {
        Lang::En => {
            "Administrator permission was not granted; continuing with the user-level profile store."
                .to_string()
        }
        Lang::Tr => {
            "Yönetici izni verilmedi; kullanıcı düzeyindeki profil deposuyla devam ediliyor."
                .to_string()
        }
    }
}

pub fn flash_refreshing() -> String {
    match get() {
        Lang::En => "Refreshing profile stores...".to_string(),
        Lang::Tr => "Profil depoları yenileniyor...".to_string(),
    }
}

pub fn service_store_live() -> String {
    match get() {
        Lang::En => "service store (live connection)".to_string(),
        Lang::Tr => "hizmet deposu (canlı bağlantı)".to_string(),
    }
}

pub fn user_store_live() -> String {
    match get() {
        Lang::En => "user store (live connection)".to_string(),
        Lang::Tr => "kullanıcı deposu (canlı bağlantı)".to_string(),
    }
}

pub fn profile_path_not_written() -> String {
    match get() {
        Lang::En => "(profile not written yet)".to_string(),
        Lang::Tr => "(profil henüz yazılmadı)".to_string(),
    }
}

pub fn store_access_line(kind: &str, dir: &str, records: usize) -> String {
    let kind = sanitize_line(kind);
    let dir = sanitize_line(dir);
    match get() {
        Lang::En => format!("{kind}: {dir} ({records} profile(s))"),
        Lang::Tr => format!("{kind}: {dir} ({records} profil)"),
    }
}

pub fn store_unavailable_line(kind: &str, dir: &str, _error: &str) -> String {
    let kind = sanitize_line(kind);
    let dir = sanitize_line(dir);
    match get() {
        Lang::En => format!("{kind}: {dir} - unavailable"),
        Lang::Tr => format!("{kind}: {dir} - kullanılamıyor"),
    }
}

pub fn store_error_detail(kind: &str, dir: &str, error: &str) -> String {
    let kind = sanitize_line(kind);
    let dir = sanitize_line(dir);
    let error = sanitize_line(error);
    match get() {
        Lang::En => format!("Detail: {kind} ({dir}) — {error}"),
        Lang::Tr => format!("Ayrıntı: {kind} ({dir}) — {error}"),
    }
}

pub fn store_not_created_line(kind: &str, dir: &str) -> String {
    let kind = sanitize_line(kind);
    let dir = sanitize_line(dir);
    match get() {
        Lang::En => format!("{kind}: {dir} - not created yet"),
        Lang::Tr => format!("{kind}: {dir} - henüz oluşturulmadı"),
    }
}

pub fn status_discovering_progress(tried: usize, total: usize) -> String {
    match get() {
        Lang::En => format!("discovering {tried}/{total}"),
        Lang::Tr => format!("keşfediliyor {tried}/{total}"),
    }
}

pub fn status_failure(count: u8) -> String {
    match get() {
        Lang::En => format!("failure {count}"),
        Lang::Tr => format!("başarısızlık {count}"),
    }
}

pub fn status_combine(base: &str, extras: &[String]) -> String {
    if extras.is_empty() {
        base.to_string()
    } else {
        format!("{base} ({})", extras.join(", "))
    }
}

fn display_source_value(source: &str) -> String {
    match source.trim() {
        "encrypted DNS (DoH TXT ASN)" => t(Msg::SourceEncryptedDns).to_string(),
        other => sanitize_line(other),
    }
}

pub fn meta_source(source: &str) -> String {
    let source = display_source_value(source);
    match get() {
        Lang::En => format!("source: {source}"),
        Lang::Tr => format!("kaynak: {source}"),
    }
}

pub fn meta_asn(asn: &str) -> String {
    format!("ASN: {}", sanitize_line(asn))
}

pub fn meta_public_ip(shown: &str) -> String {
    let shown = sanitize_line(shown);
    match get() {
        Lang::En => format!("public IP: {shown}"),
        Lang::Tr => format!("genel IP: {shown}"),
    }
}

pub fn meta_detected(when: &str) -> String {
    let when = sanitize_line(when);
    match get() {
        Lang::En => format!("detected: {when}"),
        Lang::Tr => format!("algılandı: {when}"),
    }
}

pub fn meta_profile_label() -> &'static str {
    match get() {
        Lang::En => "profile ",
        Lang::Tr => "profil ",
    }
}

pub fn meta_stores(last: &str) -> String {
    let last = sanitize_line(last);
    match get() {
        Lang::En => format!("stores: {last}"),
        Lang::Tr => format!("depolar: {last}"),
    }
}

pub fn plain_isp_line(name: &str) -> String {
    let name = sanitize_line(name);
    match get() {
        Lang::En => format!("ISP: {name}"),
        Lang::Tr => format!("İSS: {name}"),
    }
}

pub fn plain_source_line(source: &str) -> String {
    let source = display_source_value(source);
    match get() {
        Lang::En => format!("Source: {source}"),
        Lang::Tr => format!("Kaynak: {source}"),
    }
}

pub fn plain_asn_line(asn: &str) -> String {
    match get() {
        Lang::En => format!("ASN: {}", sanitize_line(asn)),
        Lang::Tr => format!("ASN: {}", sanitize_line(asn)),
    }
}

pub fn plain_public_ip_line(shown: &str) -> String {
    let shown = sanitize_line(shown);
    match get() {
        Lang::En => format!("Public IP: {shown}"),
        Lang::Tr => format!("Genel IP: {shown}"),
    }
}

pub fn plain_profile_not_written(key: &str) -> String {
    let key = sanitize_line(key);
    match get() {
        Lang::En => format!("  {key} (not written yet)"),
        Lang::Tr => format!("  {key} (henüz yazılmadı)"),
    }
}

pub fn plain_isp_row(index: usize, name: &str, detected: bool, sites: usize) -> String {
    let name = sanitize_line(name);
    let badge = if detected {
        t(Msg::BadgeDetected)
    } else {
        t(Msg::BadgeFallback)
    };
    match get() {
        Lang::En => format!("  {}. {} [{}] - {} site(s)", index, name, badge, sites),
        Lang::Tr => format!("  {}. {} [{}] - {} alan adı", index, name, badge, sites),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn plain_site_line(
    host: &str,
    family: &str,
    status: &str,
    strategy: &str,
    learned: &str,
    verified: &str,
    successes: u32,
    trials: u32,
) -> String {
    let host = sanitize_line(host);
    let family = sanitize_line(family);
    let status = sanitize_line(status);
    let strategy = sanitize_line(strategy);
    let learned = sanitize_line(learned);
    let verified = sanitize_line(verified);
    match get() {
        Lang::En => format!(
            "  {host} [{family}]  status={status}  strategy={strategy}  learned={learned}  verified={verified}  ok/trials={successes}/{trials}"
        ),
        Lang::Tr => format!(
            "  {host} [{family}]  durum={status}  strateji={strategy}  öğrenme={learned}  doğrulama={verified}  başarı/deneme={successes}/{trials}"
        ),
    }
}

pub fn service_status_subtitle(version: &str) -> String {
    let version = sanitize_line(version);
    match get() {
        Lang::En => format!("Service status - v{version}"),
        Lang::Tr => format!("Hizmet durumu - v{version}"),
    }
}

pub fn service_last_write_value(name: &str, secs: u64) -> String {
    let name = sanitize_line(name);
    match get() {
        Lang::En => format!("{name} ({secs}s ago)"),
        Lang::Tr => format!("{name} ({secs} sn önce)"),
    }
}

pub fn service_log_title(file: &str) -> String {
    let file = sanitize_line(file);
    match get() {
        Lang::En => format!("Service logs - {file}"),
        Lang::Tr => format!("Hizmet günlüğü - {file}"),
    }
}

pub fn service_log_summary(file: &str, lines: usize) -> String {
    let file = sanitize_line(file);
    match get() {
        Lang::En => format!("{file} ({lines} line(s))"),
        Lang::Tr => format!("{file} ({lines} satır)"),
    }
}

pub fn service_log_detail(detail: &str) -> String {
    let detail = sanitize_line(detail);
    match get() {
        Lang::En => format!("Detail: {detail}"),
        Lang::Tr => format!("Ayrıntı: {detail}"),
    }
}

pub fn service_unavailable_detail(detail: &str) -> String {
    let detail = sanitize_line(detail);
    match get() {
        Lang::En => format!("unavailable: {detail}"),
        Lang::Tr => format!("kullanılamıyor: {detail}"),
    }
}

pub fn service_version_value(app_version: &str, core_version: &str) -> String {
    let app = sanitize_line(app_version);
    let core = sanitize_line(core_version);
    match get() {
        Lang::En => format!("v{app} / core {core}"),
        Lang::Tr => format!("v{app} / çekirdek {core}"),
    }
}

pub fn service_version_value_compact(app_version: &str, core_version: &str) -> String {
    let app = sanitize_line(app_version);
    let core = sanitize_line(core_version);
    format!("v{app}/{core}")
}

pub fn service_uptime(secs: u64) -> String {
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3_600;
    let minutes = (secs % 3_600) / 60;
    let seconds = secs % 60;
    match get() {
        Lang::En => {
            if days > 0 {
                format!("{days}d {hours}h {minutes}m")
            } else if hours > 0 {
                format!("{hours}h {minutes}m")
            } else if minutes > 0 {
                format!("{minutes}m {seconds}s")
            } else {
                format!("{seconds}s")
            }
        }
        Lang::Tr => {
            if days > 0 {
                format!("{days} gün {hours} sa {minutes} dk")
            } else if hours > 0 {
                format!("{hours} sa {minutes} dk")
            } else if minutes > 0 {
                format!("{minutes} dk {seconds} sn")
            } else {
                format!("{seconds} sn")
            }
        }
    }
}

pub fn service_status_terminal_too_small_detail(width: u16, height: u16) -> String {
    match get() {
        Lang::En => {
            format!("Current {width}x{height}; minimum 60x12. Resize or press q to quit.")
        }
        Lang::Tr => {
            format!("Geçerli {width}x{height}; en az 60x12 gerekir. Yeniden boyutlandırın veya q ile çıkın.")
        }
    }
}

pub fn action_terminal_too_small_detail(width: u16, height: u16) -> String {
    match get() {
        Lang::En => {
            format!("Current {width}x{height}; minimum 60x12. Resize or press q to quit.")
        }
        Lang::Tr => {
            format!("Geçerli {width}x{height}; en az 60x12 gerekir. Yeniden boyutlandırın veya q ile çıkın.")
        }
    }
}

pub fn action_scm_pending(raw: &str) -> String {
    let raw = sanitize_line(raw);
    match get() {
        Lang::En => format!("transitioning ({raw})"),
        Lang::Tr => format!("geçiş durumunda ({raw})"),
    }
}

pub fn action_scm_summary(state_label: &str) -> String {
    let state_label = sanitize_line(state_label);
    match get() {
        Lang::En => format!("Authoritative SCM state: {state_label}"),
        Lang::Tr => format!("Doğrulanmış SCM durumu: {state_label}"),
    }
}

pub fn action_purged(path: &str) -> String {
    let path = sanitize_line(path);
    match get() {
        Lang::En => format!("Service data purged: {path}"),
        Lang::Tr => format!("Hizmet verileri silindi: {path}"),
    }
}

pub fn action_rejected_clients(count: u32) -> String {
    match get() {
        Lang::En => format!("Rejected {count} connection(s) from an unexpected process."),
        Lang::Tr => format!("Beklenmeyen süreçten {count} bağlantı reddedildi."),
    }
}

pub fn action_source_verification_failed(detail: &str) -> String {
    let detail = sanitize_line(detail);
    match get() {
        Lang::En => format!("Install source could not be verified: {detail}"),
        Lang::Tr => format!("Kurulum kaynağı doğrulanamadı: {detail}"),
    }
}

pub fn install_path_acl_error(path: &str) -> String {
    let path = sanitize_line(path);
    match get() {
        Lang::En => format!("Refusing to use install path with unprotected ACL: {path}"),
        Lang::Tr => format!("Korumasız ACL'ye sahip kurulum yolu reddedildi: {path}"),
    }
}

pub fn install_path_reparse_error(path: &str) -> String {
    let path = sanitize_line(path);
    match get() {
        Lang::En => format!("Refusing reparse point or link in install path: {path}"),
        Lang::Tr => {
            format!("Kurulum yolunda sembolik bağlantı veya kavşak (junction) gibi bir yönlendirme öğesi reddedildi: {path}")
        }
    }
}

pub fn install_path_program_files_error(detail: &str) -> String {
    let detail = sanitize_line(detail);
    match get() {
        Lang::En => format!("Could not resolve the protected Program Files directory: {detail}"),
        Lang::Tr => format!("Korumalı Program Files dizini çözülemedi: {detail}"),
    }
}

pub fn install_path_not_protected_error(path: &str) -> String {
    let path = sanitize_line(path);
    match get() {
        Lang::En => format!("Install directory must be under Program Files: {path}"),
        Lang::Tr => format!("Kurulum dizini Program Files altında olmalı: {path}"),
    }
}

pub fn action_driver_reset_blocked(path: &str, detail: &str) -> String {
    let path = sanitize_line(path);
    let detail = sanitize_line(detail);
    match get() {
        Lang::En => format!(
            "WinDivert driver registration could not be recreated (other tools using WinDivert may be blocking it): {path} ({detail})"
        ),
        Lang::Tr => format!(
            "WinDivert sürücü kaydı yeniden oluşturulamadı (WinDivert kullanan diğer araçlar engelliyor olabilir): {path} ({detail})"
        ),
    }
}

pub fn action_driver_reset_failed(detail: &str) -> String {
    let detail = sanitize_line(detail);
    match get() {
        Lang::En => format!("WinDivert driver registration could not be recreated: {detail}"),
        Lang::Tr => format!("WinDivert sürücü kaydı yeniden oluşturulamadı: {detail}"),
    }
}

pub fn action_driver_path_outside_protected(path: &str, expected: &str) -> String {
    let path = sanitize_line(path);
    let expected = sanitize_line(expected);
    match get() {
        Lang::En => format!(
            "WinDivert driver path is outside the protected install folder: {path} (expected {expected}). Stop other WinDivert applications and run `service install` again."
        ),
        Lang::Tr => format!(
            "WinDivert sürücü yolu korumalı kurulum klasörünün dışında: {path} (beklenen {expected}). Diğer WinDivert uygulamalarını durdurup `service install` komutunu yeniden çalıştırın."
        ),
    }
}

pub fn action_driver_path_verify_failed(detail: &str) -> String {
    let detail = sanitize_line(detail);
    match get() {
        Lang::En => format!("WinDivert driver path could not be verified: {detail}"),
        Lang::Tr => format!("WinDivert sürücü yolu doğrulanamadı: {detail}"),
    }
}

pub fn action_helper_timed_out() -> String {
    match get() {
        Lang::En => "Timed out waiting for the elevated helper.".to_string(),
        Lang::Tr => "Yönetici yardımcısı beklenirken zaman aşımına uğradı.".to_string(),
    }
}

pub fn action_helper_launch_failed(detail: &str) -> String {
    let detail = sanitize_line(detail);
    match get() {
        Lang::En => format!("Could not launch the elevated helper: {detail}"),
        Lang::Tr => format!("Yönetici yardımcısı başlatılamadı: {detail}"),
    }
}

pub fn action_install_verification() -> String {
    match get() {
        Lang::En => "\nRun these to confirm the service and driver are running:\n\n\
             Get-Service Bosphorus                     # Status = Running\n\
             Get-Service WinDivert ; sc.exe query WinDivert\n\
             Get-WinEvent -LogName Application -MaxEvents 30 |\n\
             \x20\x20Where-Object ProviderName -eq 'Bosphorus' | Format-List TimeCreated,LevelDisplayName,Message\n\
             Get-WinEvent -LogName 'Microsoft-Windows-CodeIntegrity/Operational' -MaxEvents 20 |\n\
             \x20\x20Where-Object Message -match 'WinDivert'\n\
             Get-CimInstance -Namespace root\\Microsoft\\Windows\\DeviceGuard -ClassName Win32_DeviceGuard |\n\
             \x20\x20Select-Object -ExpandProperty SecurityServicesRunning       # '2' -> HVCI enabled\n\
             Get-ChildItem \"$env:ProgramData\\Bosphorus\\profiles\\*.json\" | Select-Object Name,LastWriteTime\n"
            .to_string(),
        Lang::Tr => "\nHizmetin ve sürücünün çalıştığını doğrulamak için şunları çalıştırın:\n\n\
             Get-Service Bosphorus                     # Durum = Çalışıyor olmalı\n\
             Get-Service WinDivert ; sc.exe query WinDivert\n\
             Get-WinEvent -LogName Application -MaxEvents 30 |\n\
             \x20\x20Where-Object ProviderName -eq 'Bosphorus' | Format-List TimeCreated,LevelDisplayName,Message\n\
             Get-WinEvent -LogName 'Microsoft-Windows-CodeIntegrity/Operational' -MaxEvents 20 |\n\
             \x20\x20Where-Object Message -match 'WinDivert'\n\
             Get-CimInstance -Namespace root\\Microsoft\\Windows\\DeviceGuard -ClassName Win32_DeviceGuard |\n\
             \x20\x20Select-Object -ExpandProperty SecurityServicesRunning       # '2' -> HVCI etkin\n\
             Get-ChildItem \"$env:ProgramData\\Bosphorus\\profiles\\*.json\" | Select-Object Name,LastWriteTime\n"
            .to_string(),
    }
}

pub fn age_label(unix: u64, now: u64) -> String {
    if unix == 0 {
        return match get() {
            Lang::En => "not recorded".to_string(),
            Lang::Tr => "kayıtlı değil".to_string(),
        };
    }
    let age = now.saturating_sub(unix);
    match get() {
        Lang::En => {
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
        Lang::Tr => {
            if age < 60 {
                format!("{age} sn önce")
            } else if age < 3_600 {
                format!("{} dk önce", age / 60)
            } else if age < 86_400 {
                format!("{} sa {} dk önce", age / 3_600, (age % 3_600) / 60)
            } else {
                format!("{} gün önce", age / 86_400)
            }
        }
    }
}

pub fn learned_via_label(via: &bosphorus_core::LearnedVia) -> String {
    use bosphorus_core::LearnedVia;
    match get() {
        Lang::En => sanitize_line(&via.describe()),
        Lang::Tr => match via {
            LearnedVia::GridSweep => "strateji listesi taraması".to_string(),
            LearnedVia::Seed { tier } => match tier.as_str() {
                "parent_inherited" => "tohum: üst alan adı".to_string(),
                "domain_sibling" => "tohum: ilgili alan adı".to_string(),
                "house_strategy" => "tohum: ortak strateji".to_string(),
                "session_evidence" => "tohum: oturum kanıtı".to_string(),
                "isp_pool" => "tohum: İSS havuzu".to_string(),
                other => format!("tohum: {}", sanitize_line(other)),
            },
            LearnedVia::Inherited { parent } => {
                format!("üst alan adından devralındı: {}", sanitize_line(parent))
            }
            LearnedVia::Forced => "sabit strateji".to_string(),
        },
    }
}

// --- parameterised lines --------------------------------------------------

pub fn engine_mode_auto(grid: usize) -> String {
    match get() {
        Lang::En => format!("engine mode = auto-discovery (grid: {grid} strategies)"),
        Lang::Tr => format!("motor modu = otomatik keşif ({grid} stratejilik grid)"),
    }
}

pub fn profile_line(path: &str) -> String {
    match get() {
        Lang::En => format!("profile: {path}"),
        Lang::Tr => format!("profil: {path}"),
    }
}

pub fn net_line(human: &str, restored: usize) -> String {
    match get() {
        Lang::En => format!("         net: {human}   ({restored} target(s) restored)"),
        Lang::Tr => format!("         ağ: {human}   ({restored} hedef geri yüklendi)"),
    }
}

pub fn run_timed(secs: u64) -> String {
    match get() {
        Lang::En => format!("run: {secs}s, then stops automatically"),
        Lang::Tr => format!("çalışma: {secs}s, sonra otomatik durur"),
    }
}

pub fn err_filter_build(e: &str) -> String {
    match get() {
        Lang::En => format!("filter build: {e}"),
        Lang::Tr => format!("filtre oluşturma: {e}"),
    }
}

pub fn err_filter_rejected(pos: u32, msg: &str) -> String {
    match get() {
        Lang::En => format!("main filter rejected at pos {pos}: {msg}"),
        Lang::Tr => format!("ana filtre {pos}. konumda reddedildi: {msg}"),
    }
}

pub fn err_windivert_open(e: &str, hint: &str) -> String {
    match get() {
        Lang::En => format!("WinDivertOpen failed: {e}{hint}"),
        Lang::Tr => format!("WinDivertOpen başarısız: {e}{hint}"),
    }
}

pub fn err_quic_block_open(e: &str) -> String {
    match get() {
        Lang::En => format!("could not start QUIC blocking: {e}"),
        Lang::Tr => format!("QUIC engellemesi başlatılamadı: {e}"),
    }
}

pub fn engine_finished(packets: u64, kb: u64, dropped: u64, batches: u64) -> String {
    match get() {
        Lang::En => {
            format!(
                "engine finished: {packets} packets, {kb} KB, {dropped} dropped, {batches} batched"
            )
        }
        Lang::Tr => {
            format!("motor bitti: {packets} paket, {kb} KB, {dropped} düşürüldü, {batches} yığın")
        }
    }
}

pub fn summary_title(grid: usize) -> String {
    match get() {
        Lang::En => format!("--- discovery summary ({grid}-strategy grid) ---"),
        Lang::Tr => format!("--- keşif özeti ({grid} stratejilik grid) ---"),
    }
}

/// `Exhausted` row body: "{tried}/{total} strategies tried, NONE succeeded".
pub fn summary_exhausted(tried: usize, total: usize) -> String {
    match get() {
        Lang::En => format!(
            "{tried}/{total} strategies tried, {}",
            t(Msg::NoneExhausted)
        ),
        Lang::Tr => format!(
            "{tried}/{total} strateji denendi, {}",
            t(Msg::NoneExhausted)
        ),
    }
}

/// `Active` (promoted strategy) row body: "active: {strategy}".
pub fn summary_active(strategy: &str) -> String {
    match get() {
        Lang::En => format!("active: {strategy}"),
        Lang::Tr => format!("aktif: {strategy}"),
    }
}

/// In-progress row body.
pub fn summary_progress(
    tried: usize,
    total: usize,
    in_flight: usize,
    age: &str,
    best: &str,
) -> String {
    match get() {
        Lang::En => {
            format!("{tried}/{total} tried (in_flight={in_flight}, last try {age}), {best}")
        }
        Lang::Tr => {
            format!("{tried}/{total} denendi (in_flight={in_flight}, son deneme {age}), {best}")
        }
    }
}

pub fn best_so_far(desc: &str, successes: u32, trials: u32) -> String {
    match get() {
        Lang::En => format!("best: {desc} ({successes}/{trials})"),
        Lang::Tr => format!("en iyi: {desc} ({successes}/{trials})"),
    }
}

pub fn secs_ago(secs: u64) -> String {
    match get() {
        Lang::En => format!("{secs}s ago"),
        Lang::Tr => format!("{secs}s önce"),
    }
}

// --- service (4a) -------------------------------------------------------------

pub fn svc_state_line(state: &str) -> String {
    match get() {
        Lang::En => format!("Bosphorus service: {state}"),
        Lang::Tr => format!("Bosphorus hizmeti: {state}"),
    }
}

pub fn svc_last_write(name: &str, secs: u64) -> String {
    let name = sanitize_line(name);
    match get() {
        Lang::En => format!("Last learning write: {name} ({secs}s ago)"),
        Lang::Tr => format!("Son öğrenme kaydı: {name} ({secs} sn önce)"),
    }
}

pub fn preflight_fail(err: &str) -> String {
    match get() {
        Lang::En => format!(
            "pre-flight WinDivertOpen failed: {err}\n{}",
            t(Msg::PreflightHvci)
        ),
        Lang::Tr => format!(
            "ön-kontrol WinDivertOpen başarısız: {err}\n{}",
            t(Msg::PreflightHvci)
        ),
    }
}

pub fn preflight_warn_forced(err: &str) -> String {
    match get() {
        Lang::En => format!("pre-flight WinDivertOpen failed: {err} — continuing anyway (--force)"),
        Lang::Tr => {
            format!("ön-kontrol WinDivertOpen başarısız: {err} — yine de devam ediliyor (--force)")
        }
    }
}

// --- interactive launcher (4b) ---------------------------------------------

/// User declined the UAC prompt.
pub fn launcher_elevate_cancelled() -> String {
    match get() {
        Lang::En => "Administrator permission was not granted.\nAction cancelled.".into(),
        Lang::Tr => "Yönetici izni verilmedi.\nİşlem iptal edildi.".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_catalog_has_both_languages_for_every_message() {
        fn language_independent(msg: Msg) -> bool {
            matches!(
                msg,
                Msg::BrandName
                    | Msg::OriginDisk
                    | Msg::OriginNew
                    | Msg::KeyTab
                    | Msg::KeyEnter
                    | Msg::KeyLogs
                    | Msg::KeyElevate
                    | Msg::KeyDetails
                    | Msg::KeyRefresh
                    | Msg::KeyHelp
                    | Msg::KeyQ
                    | Msg::KeyEsc
            )
        }
        for &msg in ALL {
            let en = text(Lang::En, msg);
            let tr = text(Lang::Tr, msg);
            assert!(!en.is_empty(), "{msg:?} En empty");
            assert!(!tr.is_empty(), "{msg:?} Tr empty");
            if !language_independent(msg) {
                assert_ne!(en, tr, "{msg:?} untranslated");
            }
        }
    }

    #[test]
    fn language_parse_and_code_round_trip() {
        assert_eq!(parse("tr"), Some(Lang::Tr));
        assert_eq!(parse("EN"), Some(Lang::En));
        assert_eq!(parse("de"), None);
        assert_eq!(lang_code(Lang::Tr), "tr");
        assert_eq!(lang_code(Lang::En), "en");
    }

    #[test]
    fn turkish_uppercase_maps_dotted_and_dotless_i() {
        assert_eq!(
            uppercase_for(Lang::Tr, "hizmet durumu işletme ışık"),
            "HİZMET DURUMU İŞLETME IŞIK"
        );
        assert_eq!(uppercase_for(Lang::En, "Running"), "RUNNING");
        assert_eq!(
            with_test_lang(Lang::Tr, || uppercase("yönetici izni gerekli")),
            "YÖNETİCİ İZNİ GEREKLİ"
        );
    }

    #[test]
    fn service_wording_and_helpers_follow_the_corrections() {
        assert_eq!(
            text(Lang::Tr, Msg::ServiceStateContinuePending),
            "Devam ettiriliyor"
        );
        assert_eq!(text(Lang::Tr, Msg::ServiceRowLastWrite), "Son profil kaydı");
        assert!(text(Lang::Tr, Msg::ServiceRowLog).contains("Hizmet"));
        assert!(!text(Lang::Tr, Msg::ServiceLogElevationTitle).contains("Servis"));
        assert!(!text(Lang::Tr, Msg::HeaderLiveService).contains("SERVİS"));
        assert_eq!(
            with_test_lang(Lang::En, || service_version_value("1.2.3", "1.2.1")),
            "v1.2.3 / core 1.2.1"
        );
        assert_eq!(
            with_test_lang(Lang::Tr, || service_version_value("1.2.3", "1.2.1")),
            "v1.2.3 / çekirdek 1.2.1"
        );
        assert_eq!(with_test_lang(Lang::En, || service_uptime(3_661)), "1h 1m");
        assert_eq!(
            with_test_lang(Lang::Tr, || service_uptime(3_661)),
            "1 sa 1 dk"
        );
        assert_eq!(
            with_test_lang(Lang::Tr, || action_scm_summary("Çalışıyor")),
            "Doğrulanmış SCM durumu: Çalışıyor"
        );
        assert_eq!(
            with_test_lang(Lang::Tr, || action_scm_pending("StartPending")),
            "geçiş durumunda (StartPending)"
        );
        assert_eq!(
            with_test_lang(Lang::Tr, || action_rejected_clients(2)),
            "Beklenmeyen süreçten 2 bağlantı reddedildi."
        );
        assert_eq!(
            text(Lang::Tr, Msg::ActionStepVerifyScm),
            "SCM durumunu doğrula"
        );
        assert_eq!(
            text(Lang::Tr, Msg::ActionDetailHelperPid),
            "Yönetici yardımcısı PID"
        );
        assert_eq!(
            text(Lang::Tr, Msg::ActionStepResetDriver),
            "WinDivert sürücü kaydını yeniden oluştur"
        );
        assert_eq!(
            text(Lang::Tr, Msg::ActionStepVerifyDriverPath),
            "WinDivert sürücü yolunu doğrula"
        );
        assert_eq!(
            text(Lang::Tr, Msg::ActionStepUpdateService),
            "Hizmet dosyalarını güncelle"
        );
        assert_eq!(
            with_test_lang(Lang::Tr, || action_driver_path_outside_protected(
                "C:\\dist\\WinDivert64.sys",
                "C:\\Program Files\\Bosphorus\\WinDivert64.sys"
            )),
            "WinDivert sürücü yolu korumalı kurulum klasörünün dışında: C:\\dist\\WinDivert64.sys (beklenen C:\\Program Files\\Bosphorus\\WinDivert64.sys). Diğer WinDivert uygulamalarını durdurup `service install` komutunu yeniden çalıştırın."
        );
        assert_eq!(
            with_test_lang(Lang::Tr, || action_driver_reset_blocked(
                "C:\\dist\\WinDivert64.sys",
                "stop timed out"
            )),
            "WinDivert sürücü kaydı yeniden oluşturulamadı (WinDivert kullanan diğer araçlar engelliyor olabilir): C:\\dist\\WinDivert64.sys (stop timed out)"
        );
    }

    #[test]
    fn approved_about_and_wording_corrections_are_in_the_catalog() {
        assert_eq!(
            text(Lang::En, Msg::MenuProfile),
            "Discovery profile (view only)"
        );
        assert_eq!(
            text(Lang::Tr, Msg::MenuProfile),
            "Keşif profili (yalnızca görüntüle)"
        );
        assert_eq!(
            with_test_lang(Lang::En, launcher_elevate_cancelled),
            "Administrator permission was not granted.\nAction cancelled."
        );
        assert_eq!(
            with_test_lang(Lang::Tr, launcher_elevate_cancelled),
            "Yönetici izni verilmedi.\nİşlem iptal edildi."
        );
        assert_eq!(
            with_test_lang(Lang::En, || err_quic_block_open("boom")),
            "could not start QUIC blocking: boom"
        );
        assert_eq!(
            with_test_lang(Lang::Tr, || err_quic_block_open("boom")),
            "QUIC engellemesi başlatılamadı: boom"
        );
        assert!(
            with_test_lang(Lang::Tr, || install_path_reparse_error("C:\\x"))
                .contains("sembolik bağlantı veya kavşak (junction) gibi bir yönlendirme öğesi")
        );
        assert_eq!(
            with_test_lang(Lang::Tr, || text(Lang::Tr, Msg::AboutTagline)),
            "Kendini öğrenen DPI atlatma"
        );
    }

    #[test]
    fn parameterized_helpers_sanitize_hostile_values() {
        let hostile = "\x1b[31mEVIL\x1b[0m\u{202e}";
        for line in [
            logs_scope_site(hostile),
            action_driver_reset_blocked(hostile, hostile),
            action_driver_reset_failed(hostile),
            action_driver_path_outside_protected(hostile, hostile),
            action_driver_path_verify_failed(hostile),
            action_source_verification_failed(hostile),
            plain_isp_line(hostile),
            plain_source_line(hostile),
            plain_asn_line(hostile),
            plain_site_line(hostile, hostile, hostile, hostile, hostile, hostile, 1, 2),
            store_access_line(hostile, hostile, 1),
            store_error_detail(hostile, hostile, hostile),
            meta_source(hostile),
            meta_asn(hostile),
            meta_public_ip(hostile),
            display_label_network_at(hostile),
            display_label_network_short(hostile),
            version_line(hostile, hostile),
            plain_version_line(Some(hostile), hostile),
        ] {
            assert!(line.contains("EVIL"), "{line:?}");
            assert!(!line.contains('\x1b'), "{line:?}");
            assert!(!line.contains('\u{202e}'), "{line:?}");
        }
    }
}
