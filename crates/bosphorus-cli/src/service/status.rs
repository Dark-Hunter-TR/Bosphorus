//! `bosphorus service status` — no elevation required for the service query.
//!
//! Interactive terminals get a full status screen with a service/log panel.
//! Non-TTY, `--plain`, `TERM=dumb` and script invocations keep the legacy
//! plain output line-for-line so scripts never see terminal escapes or waits.

use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, IsTerminal, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use bosphorus_ui::status_screen::{ServiceLogPanel, ServiceState, ServiceStatusScreen};
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;
use windows_service::service::ServiceAccess;
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

const LOG_TAIL_BYTES: u64 = 64 * 1024;
const MAX_LOG_LINES: usize = 64;
const LOG_PREFIX: &str = "bosphorus.log";

pub fn run(args: &[String]) -> anyhow::Result<()> {
    let ascii =
        args.iter().any(|a| a == "--ascii") || std::env::var_os("BOSPHORUS_ASCII").is_some();
    let plain = args.iter().any(|a| a == "--plain")
        || std::env::var_os("BOSPHORUS_PLAIN").is_some()
        || std::env::var("TERM")
            .map(|t| t.eq_ignore_ascii_case("dumb"))
            .unwrap_or(false)
        || !io::stdout().is_terminal()
        || !io::stdin().is_terminal();
    if plain {
        return run_plain();
    }
    let guard = match TermGuard::enter() {
        Ok(g) => g,
        Err(_) => return run_plain(),
    };
    let result = run_interactive(ascii);
    drop(guard);
    result
}

fn collect_status(include_logs: bool) -> anyhow::Result<ServiceStatusScreen> {
    let service =
        match ServiceManager::local_computer(None::<&OsStr>, ServiceManagerAccess::CONNECT) {
            Ok(mgr) => match mgr.open_service(
                super::SERVICE_NAME,
                ServiceAccess::QUERY_STATUS | ServiceAccess::QUERY_CONFIG,
            ) {
                Ok(svc) => {
                    let st = svc.query_status().map_err(super::map_scm_err)?;
                    ServiceState::from_scm_debug(&format!("{:?}", st.current_state))
                }
                Err(_) => ServiceState::NotInstalled,
            },
            Err(e) => return Err(super::map_scm_err(e)),
        };
    let logs = if include_logs {
        log_panel_from_dir(&super::logs_dir())
    } else {
        ServiceLogPanel::Missing
    };
    Ok(ServiceStatusScreen {
        service,
        last_write: newest_profile(),
        logs,
    })
}

fn run_plain() -> anyhow::Result<()> {
    let screen = collect_status(false)?;
    for line in plain_lines(&screen) {
        println!("{line}");
    }
    Ok(())
}

fn plain_lines(screen: &ServiceStatusScreen) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    match &screen.service {
        ServiceState::NotInstalled => {
            lines.push(crate::i18n::t(crate::i18n::Msg::SvcNotInstalled).to_string());
        }
        state => lines.push(crate::i18n::svc_state_line(state.scm_label())),
    }
    if let Some((name, age)) = &screen.last_write {
        lines.push(crate::i18n::svc_last_write(name, *age));
    }
    lines.push("Get-WinEvent -ProviderName Bosphorus   # full service log".to_string());
    lines
}

struct TermGuard;

impl TermGuard {
    fn enter() -> anyhow::Result<Self> {
        enable_raw_mode()?;
        if let Err(e) = execute!(io::stdout(), EnterAlternateScreen) {
            let _ = disable_raw_mode();
            return Err(e.into());
        }
        Ok(Self)
    }
}

impl Drop for TermGuard {
    fn drop(&mut self) {
        let mut stdout = io::stdout();
        let _ = execute!(stdout, LeaveAlternateScreen);
        let _ = disable_raw_mode();
    }
}

fn run_interactive(ascii: bool) -> anyhow::Result<()> {
    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal = Terminal::new(backend)?;
    let mut screen = collect_status(true)?;
    loop {
        terminal.draw(|frame| {
            let area = frame.area();
            screen.render(frame, area, ascii, crate::VERSION);
        })?;
        if event::poll(Duration::from_millis(250))? {
            match event::read()? {
                Event::Key(key) if key.kind != KeyEventKind::Release => {
                    let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
                    match key.code {
                        KeyCode::Char('q') | KeyCode::Char('Q') | KeyCode::Esc | KeyCode::Enter => {
                            break
                        }
                        KeyCode::Char('c') if ctrl => break,
                        KeyCode::Char('r') | KeyCode::Char('R') => {
                            if let Ok(next) = collect_status(true) {
                                screen = next;
                            }
                        }
                        _ => {}
                    }
                }
                Event::Resize(_, _) => {}
                _ => {}
            }
        }
    }
    Ok(())
}

fn log_panel_from_dir(dir: &Path) -> ServiceLogPanel {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) => return log_error(e),
    };
    let mut newest: Option<(String, PathBuf, SystemTime)> = None;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with(LOG_PREFIX) {
            continue;
        }
        let Ok(meta) = entry.metadata() else { continue };
        if !meta.is_file() {
            continue;
        }
        let Ok(mtime) = meta.modified() else { continue };
        if newest.as_ref().is_none_or(|(_, _, t)| mtime > *t) {
            newest = Some((name, entry.path(), mtime));
        }
    }
    let Some((file, path, _)) = newest else {
        return ServiceLogPanel::Missing;
    };
    match read_tail_lines(&path) {
        Ok(lines) if lines.is_empty() => ServiceLogPanel::Missing,
        Ok(lines) => ServiceLogPanel::Lines { file, lines },
        Err(e) => log_error(e),
    }
}

fn log_error(err: io::Error) -> ServiceLogPanel {
    match err.kind() {
        io::ErrorKind::NotFound => ServiceLogPanel::Missing,
        io::ErrorKind::PermissionDenied => ServiceLogPanel::ElevationRequired {
            detail: err.to_string(),
        },
        _ => ServiceLogPanel::Unavailable {
            detail: err.to_string(),
        },
    }
}

fn read_tail_lines(path: &Path) -> io::Result<Vec<String>> {
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    let start = len.saturating_sub(LOG_TAIL_BYTES);
    file.seek(SeekFrom::Start(start))?;
    let mut buf = Vec::with_capacity((len - start) as usize);
    file.read_to_end(&mut buf)?;
    let text = String::from_utf8_lossy(&buf);
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    if start > 0 && !lines.is_empty() {
        lines.remove(0);
    }
    let skip = lines.len().saturating_sub(MAX_LOG_LINES);
    lines.drain(..skip);
    while lines.last().is_some_and(|l| l.trim().is_empty()) {
        lines.pop();
    }
    Ok(lines)
}

fn newest_profile() -> Option<(String, u64)> {
    newest_profile_in(&super::profiles_dir())
}

/// Newest `*.json` in `dir` as `(file name, age in seconds)`. `None` if the
/// directory is missing / unreadable or holds no JSON file.
fn newest_profile_in(dir: &std::path::Path) -> Option<(String, u64)> {
    let mut best: Option<(String, SystemTime)> = None;
    for entry in std::fs::read_dir(dir).ok()?.flatten() {
        if entry.path().extension() != Some(OsStr::new("json")) {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("dns-sinkholes-") || name.starts_with("isp-") {
            continue;
        }
        let Ok(mtime) = entry.metadata().and_then(|m| m.modified()) else {
            continue;
        };
        if best.as_ref().is_none_or(|(_, t)| mtime > *t) {
            best = Some((name, mtime));
        }
    }
    let (name, mtime) = best?;
    let age = SystemTime::now()
        .duration_since(mtime)
        .unwrap_or_default()
        .as_secs();
    Some((name, age))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::{lock_lang, Lang};
    use std::time::Duration;

    fn scratch(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("bosphorus-status-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn none_when_dir_missing_or_empty_or_only_non_json() {
        let d = scratch("empty");
        assert!(newest_profile_in(&d).is_none(), "missing dir");

        std::fs::create_dir_all(&d).unwrap();
        assert!(newest_profile_in(&d).is_none(), "empty dir");

        std::fs::write(d.join("notes.txt"), b"x").unwrap();
        assert!(newest_profile_in(&d).is_none(), "no .json present");

        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn picks_the_most_recently_written_json_and_ignores_others() {
        let d = scratch("newest");
        std::fs::create_dir_all(&d).unwrap();

        std::fs::write(d.join("aaaa.json"), b"{}").unwrap();
        std::thread::sleep(Duration::from_millis(25));
        std::fs::write(d.join("bbbb.json"), b"{}").unwrap();
        std::fs::write(d.join("ignore.txt"), b"x").unwrap();

        let (name, age) = newest_profile_in(&d).expect("a json profile is found");
        assert_eq!(name, "bbbb.json", "newest by mtime wins");
        assert!(age < 60, "age looks sane: {age}s");

        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn log_panel_reads_the_newest_service_log_tail() {
        let d = scratch("logs");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("bosphorus.log.2026-12-19"), b"old line\n").unwrap();
        std::thread::sleep(Duration::from_millis(25));
        std::fs::write(
            d.join("bosphorus.log.2026-12-20"),
            b"first\nsecond\nthird\n",
        )
        .unwrap();
        std::fs::write(d.join("other.txt"), b"ignore me\n").unwrap();

        match log_panel_from_dir(&d) {
            ServiceLogPanel::Lines { file, lines } => {
                assert_eq!(file, "bosphorus.log.2026-12-20");
                assert_eq!(lines, vec!["first", "second", "third"]);
            }
            other => panic!("expected log lines, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn missing_or_empty_log_dir_reports_missing_state() {
        let d = scratch("log-empty");
        assert_eq!(log_panel_from_dir(&d), ServiceLogPanel::Missing);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("not-a-log.txt"), b"x").unwrap();
        assert_eq!(log_panel_from_dir(&d), ServiceLogPanel::Missing);
        std::fs::write(d.join("bosphorus.log.2026-12-20"), b"").unwrap();
        assert_eq!(log_panel_from_dir(&d), ServiceLogPanel::Missing);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn tail_reader_drops_partial_first_line_and_caps_line_count() {
        let d = scratch("tail");
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("bosphorus.log.2026-12-20");
        let mut content = String::new();
        for i in 0..(MAX_LOG_LINES + 10) {
            content.push_str(&format!("line {i}\n"));
        }
        std::fs::write(&p, content).unwrap();
        let lines = read_tail_lines(&p).unwrap();
        assert_eq!(lines.len(), MAX_LOG_LINES);
        assert_eq!(lines[0], "line 10");
        assert_eq!(
            lines.last().unwrap(),
            &format!("line {}", MAX_LOG_LINES + 9)
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn permission_errors_are_classified_as_elevation_required() {
        let denied = io::Error::new(io::ErrorKind::PermissionDenied, "access denied");
        assert!(matches!(
            log_error(denied),
            ServiceLogPanel::ElevationRequired { .. }
        ));
        let other = io::Error::other("disk error");
        assert!(matches!(
            log_error(other),
            ServiceLogPanel::Unavailable { .. }
        ));
    }

    #[test]
    fn plain_output_keeps_the_legacy_status_lines() {
        let _guard = lock_lang();
        crate::i18n::set(Lang::En);
        let running = ServiceStatusScreen {
            service: ServiceState::Running,
            last_write: Some(("abc.json".into(), 12)),
            logs: ServiceLogPanel::ElevationRequired {
                detail: "denied".into(),
            },
        };
        assert_eq!(
            plain_lines(&running),
            vec![
                "Bosphorus service: Running".to_string(),
                "last learning write: abc.json (12s ago)".to_string(),
                "Get-WinEvent -ProviderName Bosphorus   # full service log".to_string(),
            ]
        );
        crate::i18n::set(Lang::Tr);
        assert_eq!(
            plain_lines(&running),
            vec![
                "Bosphorus hizmeti: Running".to_string(),
                "son öğrenme yazımı: abc.json (12s önce)".to_string(),
                "Get-WinEvent -ProviderName Bosphorus   # full service log".to_string(),
            ]
        );
        let missing = ServiceStatusScreen {
            service: ServiceState::NotInstalled,
            last_write: None,
            logs: ServiceLogPanel::Missing,
        };
        assert_eq!(
            plain_lines(&missing),
            vec![
                "Bosphorus hizmeti: kurulu değil.".to_string(),
                "Get-WinEvent -ProviderName Bosphorus   # full service log".to_string(),
            ]
        );
        crate::i18n::set(Lang::En);
        assert_eq!(
            plain_lines(&missing),
            vec![
                "Bosphorus service: not installed.".to_string(),
                "Get-WinEvent -ProviderName Bosphorus   # full service log".to_string(),
            ]
        );
    }

    #[test]
    fn scm_state_names_round_trip_to_the_plain_label() {
        for state in [
            "Running",
            "Stopped",
            "StartPending",
            "StopPending",
            "ContinuePending",
            "PausePending",
            "Paused",
            "CustomState",
        ] {
            let mapped = ServiceState::from_scm_debug(state);
            assert_eq!(mapped.scm_label(), state);
        }
    }
}
