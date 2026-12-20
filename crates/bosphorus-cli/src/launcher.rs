//! Interactive entry point (4c).
//!
//! When `bosphorus.exe` is launched from Explorer — no arguments, and this
//! process owns its console — there is no shell to type into. Instead of a
//! plain menu we take over the console with the shared ratatui terminal menu
//! offering "run once", service install/uninstall, status, diagnostics and the
//! ISP/profile viewer, with a live language toggle.
//!
//! Both actions self-elevate through UAC (`ShellExecuteW "runas"`) when the
//! process is not already Administrator: "run once" re-spawns `--engine` in a
//! new window, "install"/"uninstall" run through the verified elevated result
//! channel and show the resulting ActionReport in a MessageBox.
//!
//! Running `bosphorus` with no arguments *from a shell* is unchanged: print
//! the CLI usage and exit 2.

use std::ffi::{c_void, OsString};
use std::io::{self, IsTerminal, Write};
use std::time::Duration;

use bosphorus_ui::about_screen::{AboutInfo, AboutLogs, AboutScreen};
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;
use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{CloseHandle, HANDLE, HWND};
use windows::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
use windows::Win32::System::Console::GetConsoleProcessList;
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::{
    MessageBoxW, MB_ICONERROR, MB_ICONINFORMATION, MB_ICONWARNING, MB_OK, MESSAGEBOX_STYLE,
    SW_HIDE, SW_SHOWNORMAL,
};

use crate::i18n::{self, Msg};

fn action_args(action: &str, lang: i18n::Lang) -> Vec<String> {
    vec![
        "service".into(),
        action.into(),
        "--lang".into(),
        lang_code(lang).into(),
    ]
}

// --------------------------------------------------------------------------- //
//  Pure decision layer (unit-tested)
// --------------------------------------------------------------------------- //

/// Which top-level screen the no-arguments entry point shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    /// Started from a shell: print CLI usage and exit 2.
    Usage,
    /// Double-clicked: run the interactive menu.
    Tui,
}

/// The only routing input: did Explorer create our console (double-click) or
/// were we started from an existing shell?
pub fn decide(double_click: bool) -> Screen {
    if double_click {
        Screen::Tui
    } else {
        Screen::Usage
    }
}

/// A row in the menu. Split by how it's handled:
///   * "exit" rows end the menu and `run()` acts on them (possibly elevating);
///   * "inline" rows run inside the menu loop and return to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MenuItem {
    // exit rows
    RunOnce,
    SelfTest,
    InstallService,
    UninstallService,
    Quit,
    // inline rows
    ShowStatus,
    CheckFilters,
    ProfileInfo,
    OpenDataFolder,
    About,
    ToggleLang,
}

impl MenuItem {
    /// Inline rows are handled without leaving the menu.
    fn is_inline(self) -> bool {
        matches!(
            self,
            MenuItem::ShowStatus
                | MenuItem::CheckFilters
                | MenuItem::ProfileInfo
                | MenuItem::OpenDataFolder
                | MenuItem::About
                | MenuItem::ToggleLang
        )
    }
}

/// What the user picked to leave the menu with. Inline rows (status,
/// check-filters, profile, folder, about, language) never produce one — they
/// run inside the menu loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LauncherChoice {
    RunOnce,
    SelfTest,
    InstallService,
    UninstallService,
    Quit,
}

/// A concrete thing `run()` then does. Split from the choice so the
/// elevate-vs-do-here fork stays a pure function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolvedAction {
    RunEngineHere,
    ElevateAndRun,
    RunSelfTestHere,
    ElevateAndSelfTest,
    InstallHere,
    ElevateAndInstall,
    UninstallHere,
    ElevateAndUninstall,
    Exit,
}

/// The menu contents + cursor. `items_for` is the whole "installed vs not"
/// branch; keeping it a pure function is what makes it testable.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct MenuModel {
    pub items: Vec<MenuItem>,
    pub cursor: usize,
}

#[allow(dead_code)]
impl MenuModel {
    pub fn new(installed: bool) -> Self {
        Self {
            items: Self::items_for(installed),
            cursor: 0,
        }
    }

    pub fn items_for(installed: bool) -> Vec<MenuItem> {
        let mut v = vec![
            MenuItem::RunOnce,
            MenuItem::CheckFilters,
            MenuItem::SelfTest,
        ];
        if installed {
            v.push(MenuItem::ShowStatus);
            v.push(MenuItem::UninstallService);
        } else {
            v.push(MenuItem::InstallService);
        }
        v.push(MenuItem::ProfileInfo);
        v.push(MenuItem::OpenDataFolder);
        v.push(MenuItem::About);
        v.push(MenuItem::ToggleLang);
        v.push(MenuItem::Quit);
        v
    }

    pub fn up(&mut self) {
        let n = self.items.len();
        self.cursor = (self.cursor + n - 1) % n;
    }
    pub fn down(&mut self) {
        self.cursor = (self.cursor + 1) % self.items.len();
    }
    pub fn selected(&self) -> MenuItem {
        self.items[self.cursor]
    }
}

/// The elevate-vs-run-here fork. Every "install/uninstall/run" needs
/// Administrator; "show status" and "quit" do not.
pub fn dispatch_choice(choice: LauncherChoice, elevated: bool) -> ResolvedAction {
    use LauncherChoice as C;
    use ResolvedAction as R;
    match (choice, elevated) {
        (C::RunOnce, true) => R::RunEngineHere,
        (C::RunOnce, false) => R::ElevateAndRun,
        (C::SelfTest, true) => R::RunSelfTestHere,
        (C::SelfTest, false) => R::ElevateAndSelfTest,
        (C::InstallService, true) => R::InstallHere,
        (C::InstallService, false) => R::ElevateAndInstall,
        (C::UninstallService, true) => R::UninstallHere,
        (C::UninstallService, false) => R::ElevateAndUninstall,
        (C::Quit, _) => R::Exit,
    }
}

fn lang_code(l: i18n::Lang) -> &'static str {
    match l {
        i18n::Lang::En => "en",
        i18n::Lang::Tr => "tr",
    }
}

/// Elevated re-spawn argv for "install as a service".
#[cfg(test)]
pub fn elevated_install_args(lang: i18n::Lang) -> Vec<OsString> {
    action_args("install", lang)
        .into_iter()
        .map(OsString::from)
        .collect()
}

/// Elevated re-spawn argv for "uninstall the service".
#[cfg(test)]
pub fn elevated_uninstall_args(lang: i18n::Lang) -> Vec<OsString> {
    action_args("uninstall", lang)
        .into_iter()
        .map(OsString::from)
        .collect()
}

/// Elevated re-spawn argv for "run once" — straight into `--engine`, no
/// launcher marker (the engine path never shows a TUI).
pub fn elevated_run_args(lang: i18n::Lang) -> Vec<OsString> {
    vec!["--engine".into(), "--lang".into(), lang_code(lang).into()]
}

/// Elevated re-spawn argv for the WinDivert self-test.
pub fn elevated_selftest_args(lang: i18n::Lang) -> Vec<OsString> {
    vec!["--selftest".into(), "--lang".into(), lang_code(lang).into()]
}

// --------------------------------------------------------------------------- //
//  Entry point
// --------------------------------------------------------------------------- //

pub fn run() -> anyhow::Result<()> {
    match decide(is_double_click()) {
        Screen::Usage => {
            crate::usage();
            std::process::exit(2);
        }
        Screen::Tui => {}
    }

    let installed = crate::service::is_installed();
    let elevated = is_elevated();

    // NB: unlike 4b we do NOT FreeConsole() — the TUI lives in this console.
    match dispatch_choice(tui_menu(installed, elevated), elevated) {
        ResolvedAction::Exit => Ok(()),

        ResolvedAction::RunEngineHere => {
            let res = crate::engine_cmd::run_engine(crate::engine_cmd::EngineOpts::default());
            pause();
            res
        }
        ResolvedAction::ElevateAndRun => elevate(elevated_run_args(i18n::get()), false),

        ResolvedAction::RunSelfTestHere => {
            let res = crate::selftest::run_all();
            pause();
            res
        }
        ResolvedAction::ElevateAndSelfTest => elevate(elevated_selftest_args(i18n::get()), false),

        ResolvedAction::InstallHere => {
            let report = crate::service::actions::run_local_action(
                crate::service::actions::ServiceAction::Install,
                &action_args("install", i18n::get()),
            );
            show_action_report(&report);
            crate::service::actions::report_result(&report)
        }
        ResolvedAction::ElevateAndInstall => {
            let report = crate::service::actions::run_elevated_action(
                crate::service::actions::ServiceAction::Install,
                &action_args("install", i18n::get()),
            );
            show_action_report(&report);
            crate::service::actions::report_result(&report)
        }

        ResolvedAction::UninstallHere => {
            let report = crate::service::actions::run_local_action(
                crate::service::actions::ServiceAction::Uninstall,
                &action_args("uninstall", i18n::get()),
            );
            show_action_report(&report);
            crate::service::actions::report_result(&report)
        }
        ResolvedAction::ElevateAndUninstall => {
            let report = crate::service::actions::run_elevated_action(
                crate::service::actions::ServiceAction::Uninstall,
                &action_args("uninstall", i18n::get()),
            );
            show_action_report(&report);
            crate::service::actions::report_result(&report)
        }
    }
}

fn show_action_report(report: &bosphorus_ui::action_report::ActionReport) {
    let body = report.plain_lines().join("\n");
    match report.outcome {
        bosphorus_ui::action_report::ActionOutcome::Success
        | bosphorus_ui::action_report::ActionOutcome::Warning => info_box(&body),
        bosphorus_ui::action_report::ActionOutcome::Failed => error_box(&body),
    }
}

/// `ShellExecuteW "runas"` self re-spawn. `hidden` = the re-spawn shows its own
/// MessageBox (service install/uninstall); otherwise it gets a visible window
/// (the engine's live log).
fn elevate(args: Vec<OsString>, hidden: bool) -> anyhow::Result<()> {
    let exe = std::env::current_exe()?;
    let params = shell_parameters(&args);
    let exe_w = wide_os(exe.as_os_str());
    let params_w = wide(&params);
    let show = if hidden { SW_HIDE } else { SW_SHOWNORMAL };
    // SAFETY: both wide strings are NUL-terminated and outlive the call; a null
    // owner HWND / working directory are documented as valid.
    let h = unsafe {
        ShellExecuteW(
            HWND::default(),
            w!("runas"),
            PCWSTR(exe_w.as_ptr()),
            PCWSTR(params_w.as_ptr()),
            PCWSTR::null(),
            show,
        )
    };
    // > 32 means it launched; a smaller value is an error, most often 1223
    // (ERROR_CANCELLED — the user declined the UAC prompt).
    if h.0 as isize > 32 {
        if !hidden {
            println!("{}", i18n::t(Msg::TuiElevatedStarted));
        }
        Ok(())
    } else if hidden {
        warn_box(&i18n::launcher_elevate_cancelled());
        Ok(())
    } else {
        println!("{}", i18n::launcher_elevate_cancelled());
        pause();
        Ok(())
    }
}

/// Encode argv for ShellExecuteW's lpParameters using Windows command-line quoting.
fn shell_parameters(args: &[OsString]) -> String {
    args.iter()
        .map(|a| quote_shell_arg(&a.to_string_lossy()))
        .collect::<Vec<_>>()
        .join(" ")
}

fn quote_shell_arg(arg: &str) -> String {
    // A trailing backslash is special too: inside quotes it must be doubled so
    // it cannot escape the closing quote when the CRT parses lpParameters.
    if arg.is_empty() || arg.ends_with('\\') || arg.chars().any(|c| c.is_whitespace() || c == '"') {
        let mut out = String::with_capacity(arg.len() + 2);
        out.push('"');
        let mut bs = 0usize;
        for ch in arg.chars() {
            match ch {
                '\\' => bs += 1,
                '"' => {
                    for _ in 0..(bs * 2 + 1) {
                        out.push('\\');
                    }
                    out.push('"');
                    bs = 0;
                }
                _ => {
                    for _ in 0..bs {
                        out.push('\\');
                    }
                    out.push(ch);
                    bs = 0;
                }
            }
        }
        for _ in 0..(bs * 2) {
            out.push('\\');
        }
        out.push('"');
        out
    } else {
        arg.to_string()
    }
}

fn toggle_lang() {
    i18n::set(match i18n::get() {
        i18n::Lang::En => i18n::Lang::Tr,
        i18n::Lang::Tr => i18n::Lang::En,
    });
}

fn pause() {
    println!("\n{}", i18n::t(Msg::TuiPressKey));
    let mut s = String::new();
    let _ = std::io::stdin().read_line(&mut s);
}

// --------------------------------------------------------------------------- //
//  The TUI itself (not unit-tested — terminal I/O, like the MessageBox helpers)
// --------------------------------------------------------------------------- //

/// Runs the arrow-key menu and returns the user's choice (`Quit` on Esc/Q).
/// Inline rows (status, check-filters, profile, folder, about, language) run
/// without leaving the menu. Falls back to a plain numbered prompt when the
/// console has no virtual-terminal support.
fn tui_menu(installed: bool, elevated: bool) -> LauncherChoice {
    loop {
        let model = MenuModel::new(installed);
        let lang = i18n::get();
        let subtitle = format!(
            "{}  |  {}",
            if installed {
                i18n::t(Msg::TuiSvcInstalled)
            } else {
                i18n::t(Msg::TuiSvcNotInstalled)
            },
            match (lang, elevated) {
                (i18n::Lang::Tr, true) => "Yonetici",
                (i18n::Lang::Tr, false) => "Standart kullanici",
                (i18n::Lang::En, true) => "Administrator",
                (i18n::Lang::En, false) => "Standard user",
            }
        );
        let rows: Vec<bosphorus_ui::tui::MenuRow> = model
            .items
            .iter()
            .map(|item| bosphorus_ui::tui::MenuRow {
                label: item_label(*item, lang),
                hint: item_hint(*item, lang).to_string(),
            })
            .collect();
        let ascii = std::env::var_os("BOSPHORUS_ASCII").is_some();
        let title = format!("BOSPHORUS v{}", crate::VERSION);
        let selection = match bosphorus_ui::tui::run_menu(&title, &subtitle, &rows, ascii) {
            Ok(Some(idx)) => idx,
            Ok(None) => return LauncherChoice::Quit,
            Err(_) => return plain_menu(installed, elevated),
        };
        let item = model.items[selection];
        if item == MenuItem::ToggleLang {
            toggle_lang();
            continue;
        }
        if item.is_inline() {
            run_inline(item);
            continue;
        }
        return match item {
            MenuItem::RunOnce => LauncherChoice::RunOnce,
            MenuItem::SelfTest => LauncherChoice::SelfTest,
            MenuItem::InstallService => LauncherChoice::InstallService,
            MenuItem::UninstallService => LauncherChoice::UninstallService,
            MenuItem::Quit => LauncherChoice::Quit,
            _ => LauncherChoice::Quit,
        };
    }
}

/// Runs an inline menu row (its output goes to the normal screen; the caller
/// has left raw mode). Every branch ends with a "press Enter" pause so the
/// user can read it before the menu repaints.
fn run_inline(item: MenuItem) {
    match item {
        MenuItem::ShowStatus => {
            let _ = crate::service::status::run(&[]);
            pause();
        }
        MenuItem::CheckFilters => {
            let _ = crate::engine_cmd::check_filters(&[]);
        }
        MenuItem::ProfileInfo => {
            if let Err(e) = crate::tui_cmd::run(&["tui".to_string()]) {
                println!("\n  {e}");
                pause();
            }
        }
        MenuItem::OpenDataFolder => {
            let dir = current_data_dir();
            let _ = std::process::Command::new("explorer.exe").arg(&dir).spawn();
            println!("\n  {}", dir.display());
            pause();
        }
        MenuItem::About => show_about(),
        _ => {}
    }
}

fn user_data_dir() -> std::path::PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("Bosphorus")
}

/// `%ProgramData%\Bosphorus` once the service is installed, else
/// `%LOCALAPPDATA%\Bosphorus` (the interactive data root).
fn current_data_dir() -> std::path::PathBuf {
    if crate::service::is_installed() {
        crate::service::data_dir()
    } else {
        user_data_dir()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct AboutPaths {
    data_dir: std::path::PathBuf,
    profiles_dir: std::path::PathBuf,
    logs: AboutLogs,
}

fn about_paths_from(
    installed: bool,
    service_data_dir: std::path::PathBuf,
    service_logs_dir: std::path::PathBuf,
    user_data_dir: std::path::PathBuf,
) -> AboutPaths {
    if installed {
        AboutPaths {
            profiles_dir: service_data_dir.join("profiles"),
            data_dir: service_data_dir,
            logs: AboutLogs::Path(service_logs_dir.display().to_string()),
        }
    } else {
        AboutPaths {
            profiles_dir: user_data_dir.join("profiles"),
            data_dir: user_data_dir,
            // Interactive runs write logs to the console/dashboard only.
            logs: AboutLogs::Console,
        }
    }
}

fn about_paths(installed: bool) -> AboutPaths {
    about_paths_from(
        installed,
        crate::service::data_dir(),
        crate::service::logs_dir(),
        user_data_dir(),
    )
}

fn about_info(installed: bool) -> AboutInfo {
    about_info_with_paths(about_paths(installed))
}

fn about_info_with_paths(paths: AboutPaths) -> AboutInfo {
    AboutInfo {
        app_version: crate::VERSION.to_string(),
        core_version: crate::CORE_VERSION.to_string(),
        windivert_version: crate::WINDIVERT_VERSION.to_string(),
        service_name: crate::service::SERVICE_NAME.to_string(),
        data_dir: paths.data_dir.display().to_string(),
        profiles_dir: paths.profiles_dir.display().to_string(),
        logs: paths.logs,
    }
}

pub(crate) fn is_elevated() -> bool {
    // SAFETY: standard OpenProcessToken / GetTokenInformation dance; `token` is
    // closed on every path, the out-params are correctly sized.
    unsafe {
        let mut token = HANDLE::default();
        if !OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).as_bool() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut c_void),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
        .as_bool();
        let _ = CloseHandle(token);
        ok && elevation.TokenIsElevated != 0
    }
}

/// Launch a new elevated copy of this executable for the TUI. Returns true if
/// the UAC prompt was accepted and the process started; false if declined.
pub(crate) fn try_elevate_tui(args: &[String]) -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let args_os: Vec<OsString> = args.iter().map(OsString::from).collect();
    let params = shell_parameters(&args_os);
    let exe_w = wide_os(exe.as_os_str());
    let params_w = wide(&params);
    // SAFETY: both wide strings are NUL-terminated and outlive the call; a null
    // owner HWND / working directory are documented as valid.
    let h = unsafe {
        ShellExecuteW(
            HWND::default(),
            w!("runas"),
            PCWSTR(exe_w.as_ptr()),
            PCWSTR(params_w.as_ptr()),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    h.0 as isize > 32
}

struct AboutTermGuard;

impl AboutTermGuard {
    fn enter() -> anyhow::Result<Self> {
        enable_raw_mode()?;
        if let Err(e) = execute!(io::stdout(), EnterAlternateScreen) {
            let _ = disable_raw_mode();
            return Err(e.into());
        }
        Ok(Self)
    }
}

impl Drop for AboutTermGuard {
    fn drop(&mut self) {
        let mut stdout = io::stdout();
        let _ = execute!(stdout, LeaveAlternateScreen);
        let _ = disable_raw_mode();
    }
}

fn render_about_interactive(screen: &AboutScreen, ascii: bool) -> anyhow::Result<()> {
    let guard = AboutTermGuard::enter()?;
    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal = Terminal::new(backend)?;
    let result = (|| -> anyhow::Result<()> {
        loop {
            terminal.draw(|frame| {
                let area = frame.area();
                screen.render(frame, area, ascii);
            })?;
            if event::poll(Duration::from_millis(100))? {
                match event::read()? {
                    Event::Key(key) if key.kind != KeyEventKind::Release => {
                        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
                        match key.code {
                            KeyCode::Char('q')
                            | KeyCode::Char('Q')
                            | KeyCode::Esc
                            | KeyCode::Enter => break,
                            KeyCode::Char('c') if ctrl => break,
                            _ => {}
                        }
                    }
                    Event::Resize(_, _) => {}
                    _ => {}
                }
            }
        }
        Ok(())
    })();
    drop(guard);
    result
}

fn show_about() {
    let installed = crate::service::is_installed();
    let screen = AboutScreen::new(about_info(installed));
    let ascii = std::env::var_os("BOSPHORUS_ASCII").is_some();
    if !io::stdout().is_terminal() {
        for line in screen.plain_lines() {
            println!("{line}");
        }
        return;
    }
    if render_about_interactive(&screen, ascii).is_err() {
        for line in screen.plain_lines() {
            println!("{line}");
        }
        pause();
    }
}

fn item_label(item: MenuItem, lang: i18n::Lang) -> String {
    match item {
        MenuItem::RunOnce => i18n::t(Msg::MenuRunOnce).to_string(),
        MenuItem::SelfTest => i18n::t(Msg::MenuSelfTest).to_string(),
        MenuItem::InstallService => i18n::t(Msg::MenuInstall).to_string(),
        MenuItem::UninstallService => i18n::t(Msg::MenuUninstall).to_string(),
        MenuItem::ShowStatus => i18n::t(Msg::MenuStatus).to_string(),
        MenuItem::CheckFilters => i18n::t(Msg::MenuCheckFilters).to_string(),
        MenuItem::ProfileInfo => i18n::t(Msg::MenuProfile).to_string(),
        MenuItem::OpenDataFolder => i18n::t(Msg::MenuOpenFolder).to_string(),
        MenuItem::About => i18n::t(Msg::MenuAbout).to_string(),
        MenuItem::ToggleLang => format!(
            "{}: {}",
            i18n::t(Msg::MenuLanguage),
            bosphorus_ui::i18n::uppercase(lang_code(lang))
        ),
        MenuItem::Quit => i18n::t(Msg::MenuQuit).to_string(),
    }
}

fn item_hint(item: MenuItem, lang: i18n::Lang) -> &'static str {
    match lang {
        i18n::Lang::Tr => match item {
            MenuItem::RunOnce => "Keşif motorunu bu pencerede çalıştırır; Ctrl+C ile durur.",
            MenuItem::SelfTest => "WinDivert sürücüsünü ve paket yolunu güvenli test eder.",
            MenuItem::InstallService => {
                "Arka planda LocalSystem hizmeti olarak kurar; Windows ile başlar."
            }
            MenuItem::UninstallService => "Bosphorus hizmetini durdurur ve sistemden kaldırır.",
            MenuItem::ShowStatus => "Hizmet durumunu ve son öğrenilen profili gösterir.",
            MenuItem::CheckFilters => "Filtre dizgelerini WinDivert derleyicisiyle doğrular.",
            MenuItem::ProfileInfo => "İSS'leri, alan adı sonuçlarını ve günlükleri görüntüler.",
            MenuItem::OpenDataFolder => "Profil ve günlük klasörünü Explorer'da açar.",
            MenuItem::About => "Sürüm, bileşenler ve veri yolları hakkında bilgi.",
            MenuItem::ToggleLang => "Arayüz dilini değiştirir (EN / TR).",
            MenuItem::Quit => "Menüden çıkar.",
        },
        i18n::Lang::En => match item {
            MenuItem::RunOnce => "Run the discovery engine in this window; Ctrl+C stops it.",
            MenuItem::SelfTest => "Safely test the WinDivert driver and packet path.",
            MenuItem::InstallService => {
                "Install as a background LocalSystem service that starts with Windows."
            }
            MenuItem::UninstallService => "Stop and remove the Bosphorus service.",
            MenuItem::ShowStatus => "Show service state and the newest learned profile.",
            MenuItem::CheckFilters => {
                "Validate the WinDivert filter strings without Administrator."
            }
            MenuItem::ProfileInfo => {
                "Open the ISP and profile viewer with per-site results and logs."
            }
            MenuItem::OpenDataFolder => "Open the profile and log folder in Explorer.",
            MenuItem::About => "Version, components, and data paths.",
            MenuItem::ToggleLang => "Switch the interface language (EN / TR).",
            MenuItem::Quit => "Leave the launcher.",
        },
    }
}

/// VT-unavailable fallback: a numbered prompt. Rarely reached (VT processing
/// has shipped in the Windows console since 2015).
fn plain_menu(installed: bool, elevated: bool) -> LauncherChoice {
    let model = MenuModel::new(installed);
    println!("\n  BOSPHORUS v{}", crate::VERSION);
    println!(
        "  {}  ·  {}",
        if installed {
            i18n::t(Msg::TuiSvcInstalled)
        } else {
            i18n::t(Msg::TuiSvcNotInstalled)
        },
        if elevated {
            "Administrator"
        } else {
            "Standard user"
        }
    );
    println!();
    for (i, item) in model.items.iter().enumerate() {
        println!("  {:>2}) {}", i + 1, item_label(*item, i18n::get()));
    }
    print!("\n  > ");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    if std::io::stdin().read_line(&mut line).is_err() {
        return LauncherChoice::Quit;
    }
    let idx = match line.trim().parse::<usize>() {
        Ok(n) if (1..=model.items.len()).contains(&n) => n - 1,
        _ => return LauncherChoice::Quit,
    };
    let item = model.items[idx];
    if item == MenuItem::ToggleLang {
        toggle_lang();
        return plain_menu(installed, elevated);
    }
    if item.is_inline() {
        run_inline(item);
        return plain_menu(installed, elevated);
    }
    match item {
        MenuItem::RunOnce => LauncherChoice::RunOnce,
        MenuItem::SelfTest => LauncherChoice::SelfTest,
        MenuItem::InstallService => LauncherChoice::InstallService,
        MenuItem::UninstallService => LauncherChoice::UninstallService,
        _ => LauncherChoice::Quit,
    }
}

// --------------------------------------------------------------------------- //
//  Win32 probes (thin wrappers; the routing they feed is what's tested)
// --------------------------------------------------------------------------- //

/// True when this process is the only one attached to its console — i.e. the
/// console was created because Explorer launched the exe, or (same shape)
/// because `elevate()`'s `ShellExecuteW "runas"` spawned a fresh elevated
/// process with its own new console. `> 1` means we share a console with a
/// shell that was already there (typed at a prompt) — used by `main`'s
/// `finish()` to decide whether a window would otherwise vanish with no
/// prompt to return to.
pub(crate) fn is_double_click() -> bool {
    let mut list = [0u32; 4];
    // SAFETY: `list` is a valid, writable buffer of `list.len()` u32s.
    let n = unsafe { GetConsoleProcessList(&mut list) };
    n <= 1
}

// --- MessageBox helpers ---------------------------------------------------

fn message_box(body: &str, style: MESSAGEBOX_STYLE) {
    let body_w = wide(body);
    // SAFETY: null owner HWND is allowed; both wide strings are NUL-terminated.
    unsafe {
        MessageBoxW(
            HWND::default(),
            PCWSTR(body_w.as_ptr()),
            w!("Bosphorus"),
            MB_OK | style,
        );
    }
}
fn info_box(body: &str) {
    message_box(body, MB_ICONINFORMATION);
}
fn warn_box(body: &str) {
    message_box(body, MB_ICONWARNING);
}
fn error_box(body: &str) {
    message_box(body, MB_ICONERROR);
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn wide_os(s: &std::ffi::OsStr) -> Vec<u16> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        s.encode_wide().chain(std::iter::once(0)).collect()
    }
    #[cfg(not(windows))]
    {
        wide(&s.to_string_lossy())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::Lang;

    fn as_strs(v: &[OsString]) -> Vec<String> {
        v.iter().map(|o| o.to_string_lossy().into_owned()).collect()
    }

    #[test]
    fn from_a_shell_no_args_always_shows_usage() {
        assert_eq!(decide(false), Screen::Usage);
        assert_eq!(decide(true), Screen::Tui);
    }

    #[test]
    fn menu_items_depend_on_installed_state() {
        let not_installed = MenuModel::items_for(false);
        let installed = MenuModel::items_for(true);
        // the install-vs-status/uninstall swap is the whole "already installed" branch
        assert!(not_installed.contains(&MenuItem::InstallService));
        assert!(!not_installed.contains(&MenuItem::ShowStatus));
        assert!(!not_installed.contains(&MenuItem::UninstallService));
        assert!(!installed.contains(&MenuItem::InstallService));
        assert!(installed.contains(&MenuItem::ShowStatus));
        assert!(installed.contains(&MenuItem::UninstallService));
        // rows present in both, order stable at the ends
        for m in [&not_installed, &installed] {
            assert_eq!(m.first(), Some(&MenuItem::RunOnce));
            assert_eq!(m.last(), Some(&MenuItem::Quit));
            assert!(m.contains(&MenuItem::CheckFilters));
            assert!(m.contains(&MenuItem::SelfTest));
            assert!(m.contains(&MenuItem::ProfileInfo));
            assert!(m.contains(&MenuItem::About));
            assert!(m.contains(&MenuItem::ToggleLang));
        }
    }

    #[test]
    fn menu_cursor_wraps_both_ways() {
        let mut m = MenuModel::new(false);
        let n = m.items.len();
        assert_eq!(m.cursor, 0);
        m.up();
        assert_eq!(m.cursor, n - 1);
        assert_eq!(m.selected(), MenuItem::Quit);
        m.down();
        assert_eq!(m.cursor, 0);
        assert_eq!(m.selected(), MenuItem::RunOnce);
    }

    #[test]
    fn inline_vs_exit_rows_are_classified() {
        for i in [
            MenuItem::ShowStatus,
            MenuItem::CheckFilters,
            MenuItem::ProfileInfo,
            MenuItem::OpenDataFolder,
            MenuItem::About,
            MenuItem::ToggleLang,
        ] {
            assert!(i.is_inline(), "{i:?}");
        }
        for i in [
            MenuItem::RunOnce,
            MenuItem::SelfTest,
            MenuItem::InstallService,
            MenuItem::UninstallService,
            MenuItem::Quit,
        ] {
            assert!(!i.is_inline(), "{i:?}");
        }
    }

    #[test]
    fn dispatch_choice_matrix_covers_the_4b_routing_plus_two_way_elevation() {
        use LauncherChoice as C;
        use ResolvedAction as R;
        // 4b: install decision, now at the (choice, elevated) seam
        assert_eq!(
            dispatch_choice(C::InstallService, false),
            R::ElevateAndInstall
        );
        assert_eq!(dispatch_choice(C::InstallService, true), R::InstallHere);
        // new two-way elevation: run once + self-test behave like install
        assert_eq!(dispatch_choice(C::RunOnce, false), R::ElevateAndRun);
        assert_eq!(dispatch_choice(C::RunOnce, true), R::RunEngineHere);
        assert_eq!(dispatch_choice(C::SelfTest, false), R::ElevateAndSelfTest);
        assert_eq!(dispatch_choice(C::SelfTest, true), R::RunSelfTestHere);
        // uninstall
        assert_eq!(
            dispatch_choice(C::UninstallService, false),
            R::ElevateAndUninstall
        );
        assert_eq!(dispatch_choice(C::UninstallService, true), R::UninstallHere);
        // quit is quit (status / check-filters / profile / about run inline, never here)
        assert_eq!(dispatch_choice(C::Quit, false), R::Exit);
        assert_eq!(dispatch_choice(C::Quit, true), R::Exit);
    }

    #[test]
    fn about_paths_follow_the_current_mode() {
        let service_data = std::path::PathBuf::from(r"C:\ProgramData\Bosphorus");
        let service_logs = service_data.join("logs");
        let user_data = std::path::PathBuf::from(r"C:\Users\me\AppData\Local\Bosphorus");

        let installed = about_paths_from(
            true,
            service_data.clone(),
            service_logs.clone(),
            user_data.clone(),
        );
        assert_eq!(installed.data_dir, service_data);
        assert_eq!(installed.profiles_dir, service_data.join("profiles"));
        assert_eq!(
            installed.logs,
            AboutLogs::Path(service_logs.display().to_string())
        );

        let interactive = about_paths_from(false, service_data, service_logs, user_data.clone());
        assert_eq!(interactive.data_dir, user_data);
        assert_eq!(interactive.profiles_dir, user_data.join("profiles"));
        assert_eq!(interactive.logs, AboutLogs::Console);
    }

    #[test]
    fn about_info_uses_shared_versions_and_service_name() {
        let paths = AboutPaths {
            data_dir: std::path::PathBuf::from(r"C:\Users\me\AppData\Local\Bosphorus"),
            profiles_dir: std::path::PathBuf::from(r"C:\Users\me\AppData\Local\Bosphorus\profiles"),
            logs: AboutLogs::Console,
        };
        let info = about_info_with_paths(paths);
        assert_eq!(info.app_version, crate::VERSION);
        assert_eq!(info.core_version, crate::CORE_VERSION);
        assert_eq!(info.windivert_version, crate::WINDIVERT_VERSION);
        assert_eq!(info.service_name, crate::service::SERVICE_NAME);
        assert_eq!(info.logs, AboutLogs::Console);
    }

    #[test]
    fn elevated_reinvoke_argv_per_action() {
        assert_eq!(
            as_strs(&elevated_install_args(Lang::En)),
            ["service", "install", "--lang", "en"]
        );
        assert_eq!(
            as_strs(&elevated_uninstall_args(Lang::Tr)),
            ["service", "uninstall", "--lang", "tr"]
        );
        assert_eq!(
            as_strs(&elevated_run_args(Lang::En)),
            ["--engine", "--lang", "en"]
        );
        assert_eq!(
            as_strs(&elevated_selftest_args(Lang::En)),
            ["--selftest", "--lang", "en"]
        );
        assert_eq!(elevated_run_args(Lang::Tr)[2], "tr");
    }

    #[test]
    fn shell_parameters_quote_args_for_windows() {
        assert_eq!(
            shell_parameters(&elevated_install_args(Lang::En)),
            "service install --lang en"
        );
        assert_eq!(
            shell_parameters(&[
                OsString::from("--profile-dir"),
                OsString::from("C:\\Program Files\\Bosphorus"),
            ]),
            "--profile-dir \"C:\\Program Files\\Bosphorus\""
        );
        assert_eq!(
            shell_parameters(&[OsString::from("say"), OsString::from("he said \"hi\"")]),
            "say \"he said \\\"hi\\\"\""
        );
        assert_eq!(
            shell_parameters(&[OsString::from("C:\\dir\\")]),
            "\"C:\\dir\\\\\""
        );
    }
}
