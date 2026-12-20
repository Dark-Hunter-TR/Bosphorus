//! `bosphorus service status` — no elevation required for the service query.
//!
//! Interactive terminals get a full status screen with service, IPC, ISP and
//! log panels. Non-TTY, `--plain`, `TERM=dumb` and script invocations use the
//! localized plain lines without terminal escapes or waits. Only the raw SCM
//! state token (for example `Running`) on the first line stays script-facing.

use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, IsTerminal, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use bosphorus_ui::ipc::{self, IpcError};
use bosphorus_ui::paths::{resolve_mask_public_ip, stores_with_override, user_data_dir};
use bosphorus_ui::profiles::scan_stores;
use bosphorus_ui::snapshot::RuntimeSnapshot;
use bosphorus_ui::status_screen::{
    IpcState, IspLabelState, LastWriteState, ServiceLogPanel, ServiceState, ServiceStatusScreen,
    UpdateStatus, UptimeState,
};
use bosphorus_ui::util::{mask_ips_in_text, now_unix};
use bosphorus_ui::view::{build_view, IspView, ViewData};
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;
use windows::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ACCESS_DENIED, FILETIME, WIN32_ERROR,
};
use windows::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows_service::service::ServiceAccess;
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

const LOG_TAIL_BYTES: u64 = 64 * 1024;
const MAX_LOG_LINES: usize = 64;
const LOG_PREFIX: &str = "bosphorus.log";
const IPC_HELLO_TIMEOUT: Duration = Duration::from_millis(400);
const IPC_SNAPSHOT_TIMEOUT: Duration = Duration::from_millis(900);

struct ServiceBasics {
    service: ServiceState,
    process_id: Option<u32>,
    last_write: LastWriteState,
}

pub fn run(args: &[String]) -> anyhow::Result<()> {
    let ascii =
        args.iter().any(|a| a == "--ascii") || std::env::var_os("BOSPHORUS_ASCII").is_some();
    let mask_cli = args.iter().any(|a| a == "--mask-public-ip").then_some(true);
    let mask_public_ip = resolve_mask_public_ip(mask_cli, &user_data_dir());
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
    let result = run_interactive(ascii, mask_public_ip);
    drop(guard);
    result
}

fn collect_basics() -> anyhow::Result<ServiceBasics> {
    let (service, process_id) =
        match ServiceManager::local_computer(None::<&OsStr>, ServiceManagerAccess::CONNECT) {
            Ok(mgr) => match mgr.open_service(
                super::SERVICE_NAME,
                ServiceAccess::QUERY_STATUS | ServiceAccess::QUERY_CONFIG,
            ) {
                Ok(svc) => {
                    let st = svc.query_status().map_err(super::map_scm_err)?;
                    (
                        ServiceState::from_scm_debug(&format!("{:?}", st.current_state)),
                        st.process_id,
                    )
                }
                Err(_) => (ServiceState::NotInstalled, None),
            },
            Err(e) => return Err(super::map_scm_err(e)),
        };
    Ok(ServiceBasics {
        service,
        process_id,
        last_write: newest_profile_state(),
    })
}

fn collect_status(mask_public_ip: bool) -> anyhow::Result<ServiceStatusScreen> {
    let basics = collect_basics()?;
    let (ipc, snapshot) = probe_ipc(&basics.service);
    let uptime = service_uptime(&basics.service, basics.process_id);
    let ipc_permission_required = matches!(ipc, IpcState::PermissionRequired);
    let isp_label = detect_isp_label(snapshot.as_ref(), mask_public_ip, ipc_permission_required);
    let logs = log_panel_from_dir(&super::logs_dir());
    Ok(ServiceStatusScreen {
        service: basics.service,
        ipc,
        uptime,
        isp_label,
        update: UpdateStatus::NotChecked,
        last_write: basics.last_write,
        logs,
    })
}

fn probe_ipc(service: &ServiceState) -> (IpcState, Option<RuntimeSnapshot>) {
    match service {
        ServiceState::NotInstalled => return (IpcState::NotInstalled, None),
        ServiceState::Running => {}
        _ => return (IpcState::NotRunning, None),
    }
    let endpoint = ipc::service_endpoint();
    match ipc::call_hello(&endpoint, IPC_HELLO_TIMEOUT) {
        Ok(hello) => {
            let snapshot = ipc::call_snapshot(&endpoint, IPC_SNAPSHOT_TIMEOUT).ok();
            (
                IpcState::Connected {
                    app_version: hello.app_version,
                    core_version: hello.core_version,
                    ready: hello.ready,
                },
                snapshot,
            )
        }
        Err(IpcError::AccessDenied(_)) => (IpcState::PermissionRequired, None),
        Err(_) => (IpcState::NotReachable, None),
    }
}

fn service_uptime(service: &ServiceState, pid: Option<u32>) -> UptimeState {
    match service {
        ServiceState::NotInstalled => UptimeState::NotInstalled,
        ServiceState::Running => match pid {
            Some(pid) => process_uptime(pid),
            None => UptimeState::Unavailable {
                detail: String::new(),
            },
        },
        _ => UptimeState::NotRunning,
    }
}

/// Read the service process creation time from the OS.
///
/// Verified on Windows: from a non-elevated process, `OpenProcess` with
/// `PROCESS_QUERY_LIMITED_INFORMATION` on the LocalSystem service process fails
/// with `ERROR_ACCESS_DENIED` (5), so that outcome maps to the explicit
/// administrator-permission-required row instead of an error or blank.
fn process_uptime(pid: u32) -> UptimeState {
    let handle = match unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) } {
        Ok(handle) => handle,
        Err(e) => {
            if WIN32_ERROR::from_error(&e) == Some(ERROR_ACCESS_DENIED) {
                return UptimeState::ElevationRequired;
            }
            return UptimeState::Unavailable {
                detail: format!("OpenProcess: {e}"),
            };
        }
    };
    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    let ok = unsafe {
        GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user).as_bool()
    };
    let last_error = if ok {
        None
    } else {
        Some(unsafe { GetLastError() })
    };
    unsafe {
        let _ = CloseHandle(handle);
    }
    if !ok {
        if last_error == Some(ERROR_ACCESS_DENIED) {
            return UptimeState::ElevationRequired;
        }
        return UptimeState::Unavailable {
            detail: format!("GetProcessTimes: {last_error:?}"),
        };
    }
    let created_unix = filetime_to_unix(creation);
    UptimeState::Running {
        secs: now_unix().saturating_sub(created_unix),
    }
}

fn filetime_to_unix(ft: FILETIME) -> u64 {
    let ticks = ((ft.dwHighDateTime as u64) << 32) | ft.dwLowDateTime as u64;
    const EPOCH_DIFF_100NS: u64 = 116_444_736_000_000_000;
    ticks.saturating_sub(EPOCH_DIFF_100NS) / 10_000_000
}

fn detect_isp_label(
    snapshot: Option<&RuntimeSnapshot>,
    mask_public_ip: bool,
    ipc_permission_required: bool,
) -> IspLabelState {
    let stores = stores_with_override(None);
    let scans = scan_stores(&stores);
    isp_label_from_scans(&scans, snapshot, mask_public_ip, ipc_permission_required)
}

fn isp_label_from_scans(
    scans: &[bosphorus_ui::profiles::StoreScan],
    snapshot: Option<&RuntimeSnapshot>,
    mask_public_ip: bool,
    ipc_permission_required: bool,
) -> IspLabelState {
    let view = build_view(scans, snapshot);
    if let Some(isp) = pick_isp(&view, snapshot) {
        let label = display_isp_label(&isp.name, mask_public_ip);
        if !label.trim().is_empty() {
            return IspLabelState::Label(label);
        }
    }
    let store_needs_admin = scans
        .iter()
        .any(|s| s.dir_exists && !s.accessible && s.error.is_some());
    if ipc_permission_required || store_needs_admin {
        IspLabelState::PermissionRequired
    } else {
        IspLabelState::NoneYet
    }
}

fn pick_isp<'a>(view: &'a ViewData, snapshot: Option<&RuntimeSnapshot>) -> Option<&'a IspView> {
    if let Some(key) = snapshot.and_then(|s| s.net_key.as_deref()) {
        if let Some(isp) = view
            .isps
            .iter()
            .find(|isp| isp.networks.iter().any(|n| n.net_key == key))
        {
            return Some(isp);
        }
    }
    view.isps.first()
}

fn display_isp_label(label: &str, mask_public_ip: bool) -> String {
    if mask_public_ip {
        mask_ips_in_text(label)
    } else {
        label.to_string()
    }
}

fn run_plain() -> anyhow::Result<()> {
    let basics = collect_basics()?;
    for line in plain_lines(&basics.service, &basics.last_write) {
        println!("{line}");
    }
    Ok(())
}

fn plain_lines(service: &ServiceState, last_write: &LastWriteState) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    match service {
        ServiceState::NotInstalled => {
            lines.push(crate::i18n::t(crate::i18n::Msg::SvcNotInstalled).to_string());
        }
        state => lines.push(crate::i18n::svc_state_line(state.scm_label())),
    }
    if let LastWriteState::Recorded { name, secs } = last_write {
        lines.push(crate::i18n::svc_last_write(name, *secs));
    }
    lines.push(crate::i18n::t(crate::i18n::Msg::SvcLogHint).to_string());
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

fn run_interactive(ascii: bool, mask_public_ip: bool) -> anyhow::Result<()> {
    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal = Terminal::new(backend)?;
    let mut screen = collect_status(mask_public_ip)?;
    let mut show_details = false;
    loop {
        terminal.draw(|frame| {
            let area = frame.area();
            screen.render_with_details(frame, area, ascii, crate::VERSION, show_details);
        })?;
        if event::poll(Duration::from_millis(250))? {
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
                            KeyCode::Char('r') | KeyCode::Char('R') => {
                                if let Ok(next) = collect_status(mask_public_ip) {
                                    screen = next;
                                }
                            }
                            _ => {}
                        }
                    } else {
                        match key.code {
                            KeyCode::Char('q')
                            | KeyCode::Char('Q')
                            | KeyCode::Esc
                            | KeyCode::Enter => break,
                            KeyCode::Char('d') | KeyCode::Char('D') => show_details = true,
                            KeyCode::Char('r') | KeyCode::Char('R') => {
                                if let Ok(next) = collect_status(mask_public_ip) {
                                    screen = next;
                                }
                            }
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

fn newest_profile_state() -> LastWriteState {
    newest_profile_state_in(&super::profiles_dir())
}

fn newest_profile_state_in(dir: &std::path::Path) -> LastWriteState {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) => return profile_read_error(e),
    };
    let mut best: Option<(String, SystemTime)> = None;
    for entry in entries.flatten() {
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
    let Some((name, mtime)) = best else {
        return LastWriteState::NoneYet;
    };
    let secs = SystemTime::now()
        .duration_since(mtime)
        .unwrap_or_default()
        .as_secs();
    LastWriteState::Recorded { name, secs }
}

fn profile_read_error(err: io::Error) -> LastWriteState {
    match err.kind() {
        io::ErrorKind::NotFound => LastWriteState::NoneYet,
        io::ErrorKind::PermissionDenied => LastWriteState::ElevationRequired,
        _ => LastWriteState::Unavailable {
            detail: err.to_string(),
        },
    }
}

/// Newest `*.json` in `dir` as `(file name, age in seconds)`. `None` if the
/// directory is missing / unreadable or holds no JSON file.
#[cfg(test)]
fn newest_profile_in(dir: &std::path::Path) -> Option<(String, u64)> {
    match newest_profile_state_in(dir) {
        LastWriteState::Recorded { name, secs } => Some((name, secs)),
        _ => None,
    }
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
        let denied = io::Error::new(io::ErrorKind::PermissionDenied, "access denied");
        assert_eq!(
            profile_read_error(denied),
            LastWriteState::ElevationRequired
        );
        let other = io::Error::other("disk error");
        assert!(matches!(
            log_error(other),
            ServiceLogPanel::Unavailable { .. }
        ));
    }

    #[test]
    fn plain_output_snapshot_both_languages_preserves_raw_state_token() {
        let _guard = lock_lang();
        crate::i18n::set(Lang::En);
        let last_write = LastWriteState::Recorded {
            name: "abc.json".to_string(),
            secs: 12,
        };
        let running = ServiceState::Running;
        assert_eq!(
            plain_lines(&running, &last_write),
            vec![
                "Bosphorus service: Running".to_string(),
                "Last learning write: abc.json (12s ago)".to_string(),
                "Get-WinEvent -ProviderName Bosphorus   # full service log".to_string(),
            ]
        );
        let missing = ServiceState::NotInstalled;
        assert_eq!(
            plain_lines(&missing, &LastWriteState::NoneYet),
            vec![
                "Bosphorus service: not installed.".to_string(),
                "Get-WinEvent -ProviderName Bosphorus   # full service log".to_string(),
            ]
        );

        crate::i18n::set(Lang::Tr);
        assert_eq!(
            plain_lines(&running, &last_write),
            vec![
                "Bosphorus hizmeti: Running".to_string(),
                "Son öğrenme kaydı: abc.json (12 sn önce)".to_string(),
                "Get-WinEvent -ProviderName Bosphorus   # tam hizmet günlüğü".to_string(),
            ]
        );
        assert_eq!(
            plain_lines(&missing, &LastWriteState::NoneYet),
            vec![
                "Bosphorus hizmeti: kurulu değil.".to_string(),
                "Get-WinEvent -ProviderName Bosphorus   # tam hizmet günlüğü".to_string(),
            ]
        );
        crate::i18n::set(Lang::En);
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

    #[test]
    fn uptime_states_follow_service_state_and_process_probe() {
        assert_eq!(
            service_uptime(&ServiceState::NotInstalled, None),
            UptimeState::NotInstalled
        );
        assert_eq!(
            service_uptime(&ServiceState::Stopped, Some(1234)),
            UptimeState::NotRunning
        );
        assert!(matches!(
            service_uptime(&ServiceState::Running, None),
            UptimeState::Unavailable { .. }
        ));
        // The current process is readable without elevation; this exercises the
        // real OpenProcess/GetProcessTimes path on Windows.
        let current = service_uptime(&ServiceState::Running, Some(std::process::id()));
        assert!(
            matches!(current, UptimeState::Running { .. }),
            "current process uptime: {current:?}"
        );
    }

    #[test]
    fn filetime_conversion_matches_unix_epoch() {
        let unix = 1_700_000_000u64;
        let ticks = unix * 10_000_000 + 116_444_736_000_000_000;
        let ft = FILETIME {
            dwLowDateTime: (ticks & 0xFFFF_FFFF) as u32,
            dwHighDateTime: (ticks >> 32) as u32,
        };
        assert_eq!(filetime_to_unix(ft), unix);
    }

    #[test]
    fn isp_label_masking_applies_to_ips_only_when_enabled() {
        let label = "Network at 192.168.1.5";
        assert_eq!(display_isp_label(label, true), "Network at 192.168.x.x");
        assert_eq!(display_isp_label(label, false), label);
        assert_eq!(
            display_isp_label("Example Telecom", true),
            "Example Telecom"
        );
    }

    fn meta(name: Option<&str>, human: &str, lookup: &str) -> bosphorus_ui::profiles::NetworkMeta {
        bosphorus_ui::profiles::NetworkMeta {
            version: 1,
            net_key: "netkey123".into(),
            network_human: human.into(),
            lookup: lookup.into(),
            isp_name: name.map(str::to_string),
            asn: None,
            public_ip: None,
            lookup_error: None,
            detected_at_unix: 0,
            source: String::new(),
        }
    }

    fn scan_with_meta(
        meta: bosphorus_ui::profiles::NetworkMeta,
    ) -> bosphorus_ui::profiles::StoreScan {
        bosphorus_ui::profiles::StoreScan {
            spec: bosphorus_ui::paths::StoreSpec {
                kind: bosphorus_ui::paths::StoreKind::User,
                dir: std::env::temp_dir(),
            },
            dir_exists: true,
            accessible: true,
            error: None,
            records: vec![],
            meta_only: vec![meta],
        }
    }

    #[test]
    fn detected_isp_label_comes_from_snapshot_or_profile_metadata() {
        let _guard = lock_lang();
        crate::i18n::set(Lang::En);
        let snapshot = RuntimeSnapshot {
            net_key: Some("netkey123".into()),
            meta: Some(meta(Some("Example Telecom"), "", "ok")),
            ..RuntimeSnapshot::default()
        };
        assert_eq!(
            isp_label_from_scans(&[], Some(&snapshot), false, false),
            IspLabelState::Label("Example Telecom".into())
        );
        let fallback_scan = scan_with_meta(meta(None, "v2;if4=Ethernet;gw4=192.168.1.5", "failed"));
        assert_eq!(
            isp_label_from_scans(std::slice::from_ref(&fallback_scan), None, false, false),
            IspLabelState::Label("Ethernet (192.168.1.5)".into())
        );
        assert_eq!(
            isp_label_from_scans(&[fallback_scan], None, true, false),
            IspLabelState::Label("Ethernet (192.168.x.x)".into())
        );
        assert_eq!(
            isp_label_from_scans(&[], None, false, true),
            IspLabelState::PermissionRequired
        );
        assert_eq!(
            isp_label_from_scans(&[], None, false, false),
            IspLabelState::NoneYet
        );
        crate::i18n::set(Lang::Tr);
        let fallback_scan = scan_with_meta(meta(None, "v2;gw4=192.168.1.5", "failed"));
        assert_eq!(
            isp_label_from_scans(&[fallback_scan], None, false, false),
            IspLabelState::Label("Ağ: 192.168.1.5".into())
        );
        crate::i18n::set(Lang::En);
    }
}
