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
//! channel and show the resulting ActionReport in this terminal.
//!
//! Running `bosphorus` with no arguments *from a shell* is unchanged: print
//! the CLI usage and exit 2.

use std::ffi::{c_void, OsString};
use std::io::{self, IsTerminal, Write};
use std::time::Duration;

use bosphorus_ui::about_screen::{AboutInfo, AboutLogs, AboutScreen};
use bosphorus_ui::launcher_inline;
use bosphorus_ui::launcher_menu::{self, MenuItem, MenuModel};
use bosphorus_ui::wait_policy::{wait_for_enter, WaitPolicy};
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
    MessageBoxW, MB_ICONWARNING, MB_OK, MESSAGEBOX_STYLE, SW_HIDE, SW_SHOWNORMAL,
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LauncherMode {
    Tui,
    Plain,
}

pub fn select_mode(
    plain_arg: bool,
    env_plain: bool,
    stdout_is_terminal: bool,
    stdin_is_terminal: bool,
) -> LauncherMode {
    if plain_arg || env_plain || !stdout_is_terminal || !stdin_is_terminal {
        LauncherMode::Plain
    } else {
        LauncherMode::Tui
    }
}

fn env_plain_requested() -> bool {
    std::env::var_os("BOSPHORUS_PLAIN").is_some()
        || std::env::var("TERM")
            .map(|t| t.eq_ignore_ascii_case("dumb"))
            .unwrap_or(false)
}

fn wait_policy(window_would_close: bool) -> WaitPolicy {
    WaitPolicy::new(
        io::stdout().is_terminal(),
        io::stdin().is_terminal(),
        window_would_close,
    )
}

fn pause_if_needed(window_would_close: bool) {
    let _ = wait_for_enter(wait_policy(window_would_close), i18n::t(Msg::TuiPressKey));
}

pub fn run(args: &[String]) -> anyhow::Result<()> {
    let plain_arg = args.iter().any(|a| a == "--plain");
    let env_plain = env_plain_requested();
    if !plain_arg && !env_plain {
        match decide(is_double_click()) {
            Screen::Usage => {
                crate::usage();
                std::process::exit(2);
            }
            Screen::Tui => {}
        }
    }

    let installed = crate::service::is_installed();
    let elevated = is_elevated();
    let mode = select_mode(
        plain_arg,
        env_plain,
        io::stdout().is_terminal(),
        io::stdin().is_terminal(),
    );
    let plain = mode == LauncherMode::Plain;
    let choice = match mode {
        LauncherMode::Plain => plain_menu(installed, elevated),
        LauncherMode::Tui => tui_menu(installed, elevated),
    };

    // NB: unlike 4b we do NOT FreeConsole() — the TUI lives in this console.
    match dispatch_choice(choice, elevated) {
        ResolvedAction::Exit => Ok(()),

        ResolvedAction::RunEngineHere => {
            let res = crate::engine_cmd::run_engine(crate::engine_cmd::EngineOpts::default());
            pause_if_needed(is_double_click());
            res
        }
        ResolvedAction::ElevateAndRun => elevate(elevated_run_args(i18n::get()), false),

        ResolvedAction::RunSelfTestHere => {
            let res = crate::selftest::run_all();
            pause_if_needed(is_double_click());
            res
        }
        ResolvedAction::ElevateAndSelfTest => elevate(elevated_selftest_args(i18n::get()), false),

        ResolvedAction::InstallHere => {
            let report = crate::service::actions::run_local_action(
                crate::service::actions::ServiceAction::Install,
                &action_args("install", i18n::get()),
            );
            finish_action_report(&report, plain)
        }
        ResolvedAction::ElevateAndInstall => {
            let report = crate::service::actions::run_elevated_action(
                crate::service::actions::ServiceAction::Install,
                &action_args("install", i18n::get()),
            );
            finish_action_report(&report, plain)
        }

        ResolvedAction::UninstallHere => {
            let report = crate::service::actions::run_local_action(
                crate::service::actions::ServiceAction::Uninstall,
                &action_args("uninstall", i18n::get()),
            );
            finish_action_report(&report, plain)
        }
        ResolvedAction::ElevateAndUninstall => {
            let report = crate::service::actions::run_elevated_action(
                crate::service::actions::ServiceAction::Uninstall,
                &action_args("uninstall", i18n::get()),
            );
            finish_action_report(&report, plain)
        }
    }
}

fn show_action_report(report: &bosphorus_ui::action_report::ActionReport, plain: bool) {
    let args: Vec<String> = if plain {
        vec!["--plain".to_string()]
    } else {
        Vec::new()
    };
    let _ = crate::service::actions::display_report(report, &args);
}

fn finish_action_report(
    report: &bosphorus_ui::action_report::ActionReport,
    plain: bool,
) -> anyhow::Result<()> {
    show_action_report(report, plain);
    if crate::service::actions::report_result(report).is_err() {
        std::process::exit(1);
    }
    Ok(())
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
        pause_if_needed(is_double_click());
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
        let rows = launcher_menu::menu_rows(&model);
        let ascii = std::env::var_os("BOSPHORUS_ASCII").is_some();
        let title = launcher_menu::title(crate::VERSION);
        let subtitle = launcher_menu::subtitle(installed, elevated);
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
            run_inline(item, false);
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

fn print_inline_lines(lines: &[String]) {
    if lines.is_empty() {
        return;
    }
    println!();
    for line in lines {
        println!("  {line}");
    }
}

/// Runs an inline menu row and returns to the menu. Inline screens handle
/// their own selected output; no extra Enter pause is added.
fn run_inline(item: MenuItem, plain: bool) {
    match item {
        MenuItem::ShowStatus => {
            let args = if plain {
                vec!["--plain".to_string()]
            } else {
                Vec::new()
            };
            if crate::service::status::run(&args).is_err() {
                print_inline_lines(&launcher_inline::service_status_failure_lines());
            }
        }
        MenuItem::CheckFilters => {
            let args = if plain {
                vec!["--plain".to_string()]
            } else {
                Vec::new()
            };
            let _ = crate::engine_cmd::check_filters(&args);
        }
        MenuItem::ProfileInfo => {
            let args = if plain {
                vec!["tui".to_string(), "--plain".to_string()]
            } else {
                vec!["tui".to_string()]
            };
            if crate::tui_cmd::run(&args).is_err() {
                print_inline_lines(&launcher_inline::profile_viewer_failure_lines());
            }
        }
        MenuItem::OpenDataFolder => {
            let dir = current_data_dir();
            let opened = std::process::Command::new("explorer.exe")
                .arg(&dir)
                .spawn()
                .is_ok();
            print_inline_lines(&launcher_inline::data_folder_result_lines(
                &dir.display().to_string(),
                opened,
            ));
        }
        MenuItem::About => show_about(plain),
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
    let mut show_details = false;
    let result = (|| -> anyhow::Result<()> {
        loop {
            terminal.draw(|frame| {
                let area = frame.area();
                screen.render_with_details(frame, area, ascii, show_details);
            })?;
            if event::poll(Duration::from_millis(100))? {
                match event::read()? {
                    Event::Key(key) if key.kind != KeyEventKind::Release => {
                        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
                        if ctrl && matches!(key.code, KeyCode::Char('c') | KeyCode::Char('C')) {
                            break;
                        }
                        if show_details {
                            match key.code {
                                KeyCode::Char('q')
                                | KeyCode::Char('Q')
                                | KeyCode::Esc
                                | KeyCode::Enter => break,
                                KeyCode::Char('d') | KeyCode::Char('D') => show_details = false,
                                _ => {}
                            }
                        } else {
                            match key.code {
                                KeyCode::Char('q')
                                | KeyCode::Char('Q')
                                | KeyCode::Esc
                                | KeyCode::Enter => break,
                                KeyCode::Char('d') | KeyCode::Char('D') => show_details = true,
                                _ => {}
                            }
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

fn show_about(plain: bool) {
    let installed = crate::service::is_installed();
    let screen = AboutScreen::new(about_info(installed));
    let ascii = std::env::var_os("BOSPHORUS_ASCII").is_some();
    if plain || !io::stdout().is_terminal() {
        for line in screen.plain_lines() {
            println!("{line}");
        }
        return;
    }
    if render_about_interactive(&screen, ascii).is_err() {
        for line in screen.plain_lines() {
            println!("{line}");
        }
    }
}

/// VT-unavailable / forced-plain fallback: a fully localized numbered prompt.
fn plain_menu(installed: bool, elevated: bool) -> LauncherChoice {
    let model = MenuModel::new(installed);
    loop {
        for line in launcher_menu::plain_lines(&model, installed, elevated, crate::VERSION) {
            println!("{line}");
        }
        print!("{}", launcher_menu::plain_prompt());
        let _ = io::stdout().flush();
        let mut line = String::new();
        let read = io::stdin().read_line(&mut line).unwrap_or(0);
        if read == 0 {
            return LauncherChoice::Quit;
        }
        let trimmed = line.trim();
        if trimmed.eq_ignore_ascii_case("q") {
            return LauncherChoice::Quit;
        }
        let Ok(index) = trimmed.parse::<usize>() else {
            return LauncherChoice::Quit;
        };
        if index == 0 || index > model.items.len() {
            return LauncherChoice::Quit;
        }
        let item = model.items[index - 1];
        if item == MenuItem::ToggleLang {
            toggle_lang();
            continue;
        }
        if item.is_inline() {
            run_inline(item, true);
            continue;
        }
        return match item {
            MenuItem::RunOnce => LauncherChoice::RunOnce,
            MenuItem::SelfTest => LauncherChoice::SelfTest,
            MenuItem::InstallService => LauncherChoice::InstallService,
            MenuItem::UninstallService => LauncherChoice::UninstallService,
            _ => LauncherChoice::Quit,
        };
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
fn warn_box(body: &str) {
    message_box(body, MB_ICONWARNING);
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
    fn plain_mode_is_forced_by_flag_env_or_redirected_streams() {
        assert_eq!(select_mode(false, false, true, true), LauncherMode::Tui);
        assert_eq!(select_mode(true, false, true, true), LauncherMode::Plain);
        assert_eq!(select_mode(false, true, true, true), LauncherMode::Plain);
        assert_eq!(select_mode(false, false, false, true), LauncherMode::Plain);
        assert_eq!(select_mode(false, false, true, false), LauncherMode::Plain);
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
