//! Dark-first terminal UI for profiles / ISPs, rendered with ratatui.
//!
//! All engine/network access happens in a background worker. The render loop
//! only reads an in-memory snapshot and never waits on IPC, files or lookup.

use std::io::{self, BufRead, IsTerminal, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use anyhow::Context;
use crossterm::event::{
    self, DisableMouseCapture, EnableMouseCapture, Event, KeyCode, KeyEvent, KeyEventKind,
    MouseButton, MouseEventKind,
};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::symbols::border as border_symbols;
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Wrap};
use ratatui::{Frame, Terminal};

use crate::i18n::{self, Msg};
use crate::ipc::{self, IpcError};
use crate::keymap::{self, Action as KeyAction, Layer as KeyLayer};
use crate::paths::stores_with_override;
use crate::profiles::scan_stores;
use crate::theme::DARK;
use crate::util::{format_unix_utc, mask_ip_str, mask_public_ips_in_text, now_unix, sanitize_line};
use crate::view::{
    build_view, store_access_lines, store_error_details, ConnectionState, ConnectionView, IspView,
    LiveSource, SiteView, ViewData,
};

const REFRESH_INTERVAL: Duration = Duration::from_millis(450);
const SCAN_INTERVAL: Duration = Duration::from_secs(2);
const IPC_TIMEOUT: Duration = Duration::from_millis(1200);
const CONNECT_TIMEOUT: Duration = Duration::from_millis(250);
const RECONNECT_INTERVAL: Duration = Duration::from_secs(2);

pub type ElevationFn = Arc<dyn Fn() -> bool + Send + Sync>;

#[derive(Clone)]
pub struct TuiOptions {
    pub ascii: bool,
    pub plain: bool,
    pub mask_public_ip: bool,
    pub profile_dir_override: Option<PathBuf>,
    pub service_installed: bool,
    pub elevated: bool,
    pub request_elevation: Option<ElevationFn>,
}

impl Default for TuiOptions {
    fn default() -> Self {
        Self {
            ascii: std::env::var_os("BOSPHORUS_ASCII").is_some(),
            plain: std::env::var_os("BOSPHORUS_PLAIN").is_some(),
            mask_public_ip: false,
            profile_dir_override: None,
            service_installed: false,
            elevated: false,
            request_elevation: None,
        }
    }
}

#[derive(Default)]
struct Desired {
    /// `None` = all logs; `Some(host)` = logs for the selected site.
    log_site: Option<String>,
}

struct SharedState {
    view: ViewData,
    connection: ConnectionView,
    logs: Vec<String>,
    generation: u64,
}

struct Shared {
    state: Mutex<SharedState>,
    desired: Mutex<Desired>,
    force_scan: AtomicBool,
    stop: AtomicBool,
}

impl Shared {
    fn new(service_installed: bool, elevated: bool) -> Self {
        let connection = ConnectionView {
            state: ConnectionState::Connecting,
            service_installed,
            elevated,
            notice: None,
            detail: None,
        };
        Self {
            state: Mutex::new(SharedState {
                view: ViewData::default(),
                connection,
                logs: Vec::new(),
                generation: 0,
            }),
            desired: Mutex::new(Desired::default()),
            force_scan: AtomicBool::new(true),
            stop: AtomicBool::new(false),
        }
    }
}

struct Worker {
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}

impl Worker {
    fn spawn(shared: Arc<Shared>, opts_stores: Vec<crate::paths::StoreSpec>) -> Self {
        let thread_shared = Arc::clone(&shared);
        let thread = thread::Builder::new()
            .name("bosphorus-tui-data".into())
            .spawn(move || worker_loop(thread_shared, opts_stores))
            .ok();
        Self { shared, thread }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

#[derive(Clone)]
struct LiveConn {
    source: LiveSource,
    endpoint: ipc::Endpoint,
}

fn try_connect(service_installed: bool) -> Result<LiveConn, ConnectionView> {
    let base = ConnectionView {
        state: ConnectionState::Connecting,
        service_installed,
        elevated: false,
        notice: None,
        detail: None,
    };
    if service_installed {
        let service_ep = ipc::service_endpoint();
        match ipc::call_hello(&service_ep, CONNECT_TIMEOUT) {
            Ok(_) => {
                return Ok(LiveConn {
                    source: LiveSource::Service,
                    endpoint: service_ep,
                })
            }
            Err(IpcError::AccessDenied(msg)) => {
                let mut c = base;
                c.state = ConnectionState::ElevationNeeded(i18n::connection_service_elevation());
                c.notice = Some(i18n::connection_service_notice());
                c.detail = Some(msg);
                return Err(c);
            }
            Err(other) => {
                let _ = other;
            }
        }
    }
    let user_ep = ipc::user_endpoint();
    match ipc::call_hello(&user_ep, CONNECT_TIMEOUT) {
        Ok(_) => Ok(LiveConn {
            source: LiveSource::Engine,
            endpoint: user_ep,
        }),
        Err(IpcError::AccessDenied(msg)) => {
            let mut c = base;
            c.state = ConnectionState::ElevationNeeded(i18n::connection_engine_permission());
            c.detail = Some(msg);
            Err(c)
        }
        Err(other) => {
            let mut c = base;
            let msg = if service_installed {
                i18n::connection_service_unreachable()
            } else {
                i18n::connection_no_engine()
            };
            c.state = ConnectionState::FilesOnly(msg.clone());
            c.notice = Some(msg);
            c.detail = Some(other.to_string());
            Err(c)
        }
    }
}

fn worker_loop(shared: Arc<Shared>, stores: Vec<crate::paths::StoreSpec>) {
    let mut live: Option<LiveConn> = None;
    let mut next_connect = Instant::now();
    let mut last_scan = Instant::now() - SCAN_INTERVAL;
    let mut scans = Vec::new();
    let mut snapshot: Option<crate::snapshot::RuntimeSnapshot> = None;
    let mut connection = {
        let st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
        st.connection.clone()
    };
    let service_installed = connection.service_installed;
    let elevated = connection.elevated;
    let mut last_log_site: Option<Option<String>> = None;
    let mut logs: Vec<String> = Vec::new();

    while !shared.stop.load(Ordering::SeqCst) {
        let now = Instant::now();
        let force_scan = shared.force_scan.swap(false, Ordering::SeqCst);
        if force_scan || now.duration_since(last_scan) >= SCAN_INTERVAL {
            scans = scan_stores(&stores);
            last_scan = Instant::now();
        }

        if live.is_none() && Instant::now() >= next_connect {
            match try_connect(service_installed) {
                Ok(conn) => {
                    live = Some(conn);
                    connection.service_installed = service_installed;
                    connection.elevated = elevated;
                }
                Err(mut view) => {
                    view.service_installed = service_installed;
                    view.elevated = elevated;
                    if matches!(view.state, ConnectionState::ElevationNeeded(_)) {
                        // Re-check less often, but still allow a later
                        // elevation/retry without spinning.
                        next_connect = Instant::now() + RECONNECT_INTERVAL;
                    } else {
                        next_connect = Instant::now() + RECONNECT_INTERVAL;
                    }
                    connection = view;
                    snapshot = None;
                    logs.clear();
                    last_log_site = None;
                }
            }
        }

        if let Some(conn) = &live {
            match ipc::call_snapshot(&conn.endpoint, IPC_TIMEOUT) {
                Ok(snap) => {
                    snapshot = Some(snap);
                    connection.service_installed = service_installed;
                    connection.elevated = elevated;
                    connection.notice = None;
                    connection.detail = None;
                    connection.state = ConnectionState::Live(conn.source);
                }
                Err(err) => {
                    live = None;
                    snapshot = None;
                    logs.clear();
                    last_log_site = None;
                    next_connect = Instant::now() + RECONNECT_INTERVAL;
                    let detail = err.to_string();
                    let mut view = ConnectionView {
                        state: ConnectionState::FilesOnly(i18n::connection_lost()),
                        service_installed,
                        elevated,
                        notice: Some(i18n::connection_lost_retry()),
                        detail: Some(detail),
                    };
                    if matches!(err, IpcError::AccessDenied(_)) {
                        view.state =
                            ConnectionState::ElevationNeeded(i18n::connection_access_denied());
                    }
                    connection = view;
                }
            }
        }

        if let Some(conn) = &live {
            let log_site = shared
                .desired
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .log_site
                .clone();
            let need_logs = last_log_site.as_ref() != Some(&log_site);
            if need_logs || log_site.is_none() || last_log_site.as_ref() == Some(&log_site) {
                match ipc::call_logs(&conn.endpoint, log_site.clone(), 220, IPC_TIMEOUT) {
                    Ok(lines) => {
                        logs = lines.into_iter().map(|l| l.text).collect();
                        last_log_site = Some(log_site);
                    }
                    Err(_) => {
                        // Keep the last successful log view; snapshot failure
                        // handling above will drop the connection on its own.
                    }
                }
            }
        }

        let view = build_view(&scans, snapshot.as_ref());
        {
            let mut st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
            st.view = view;
            st.view.live_source = live.as_ref().map(|c| c.source);
            st.connection = connection.clone();
            st.logs = logs.clone();
            st.generation = st.generation.wrapping_add(1);
        }

        // Sleep in small slices so shutdown is immediate.
        let mut slept = 0u64;
        while slept < REFRESH_INTERVAL.as_millis() as u64 {
            if shared.stop.load(Ordering::SeqCst) {
                break;
            }
            let slice = 50u64.min(REFRESH_INTERVAL.as_millis() as u64 - slept);
            thread::sleep(Duration::from_millis(slice));
            slept += slice;
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Focus {
    Isps,
    Sites,
    Logs,
}

#[derive(Clone, Copy, Debug)]
enum HitKind {
    Isp(usize),
    Site(usize),
    Logs,
    SitesArea,
    SidebarArea,
}

#[derive(Clone, Copy, Debug)]
struct Hit {
    rect: Rect,
    kind: HitKind,
}

pub struct App {
    shared: Arc<Shared>,
    opts: TuiOptions,
    focus: Focus,
    selected_isp: usize,
    selected_site: usize,
    site_scroll: usize,
    log_scroll: usize,
    logs_all: bool,
    help: bool,
    details: bool,
    ascii: bool,
    exit: bool,
    flash: Option<String>,
    hits: Vec<Hit>,
    last_site_rows: usize,
    last_logs_rows: usize,
    last_gen: u64,
    last_logs_rect: Rect,
    last_sites_rect: Rect,
    last_sidebar_rect: Rect,
    dirty: bool,
}

impl App {
    fn new(shared: Arc<Shared>, opts: TuiOptions) -> Self {
        let ascii = opts.ascii;
        Self {
            shared,
            opts,
            focus: Focus::Isps,
            selected_isp: 0,
            selected_site: 0,
            site_scroll: 0,
            log_scroll: 0,
            logs_all: false,
            help: false,
            details: false,
            ascii,
            exit: false,
            flash: None,
            hits: Vec::new(),
            last_site_rows: 1,
            last_logs_rows: 1,
            last_gen: 0,
            last_logs_rect: Rect::default(),
            last_sites_rect: Rect::default(),
            last_sidebar_rect: Rect::default(),
            dirty: true,
        }
    }

    fn border_set(&self) -> border_symbols::Set {
        DARK.border_set(self.ascii)
    }

    fn sync_desired(&self) {
        let st = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
        let isp = st.view.isps.get(self.selected_isp);
        let flattened = isp.map(flatten_sites).unwrap_or_default();
        let host = flattened
            .get(self.selected_site)
            .map(|(_, site)| site.host.clone());
        let log_site = if self.logs_all { None } else { host };
        drop(st);
        let mut desired = self
            .shared
            .desired
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        desired.log_site = log_site;
    }

    fn attempt_elevate(&mut self) {
        let Some(callback) = &self.opts.request_elevation else {
            self.flash = Some(i18n::flash_need_admin());
            return;
        };
        if callback() {
            self.exit = true;
        } else {
            self.flash = Some(i18n::flash_elevation_declined());
        }
    }

    fn validate_selection(&mut self, view: &ViewData) {
        if self.selected_isp >= view.isps.len() {
            self.selected_isp = 0;
        }
        if let Some(isp) = view.isps.get(self.selected_isp) {
            let sites = flatten_sites(isp);
            if self.selected_site >= sites.len() {
                self.selected_site = sites.len().saturating_sub(1);
            }
        } else {
            self.selected_site = 0;
        }
    }

    fn site_count(&self) -> usize {
        let st = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
        st.view
            .isps
            .get(self.selected_isp)
            .map(|isp| flatten_sites(isp).len())
            .unwrap_or(0)
    }

    fn isp_count(&self) -> usize {
        self.shared
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .view
            .isps
            .len()
    }

    fn move_isp(&mut self, delta: isize) {
        let n = self.isp_count();
        if n == 0 {
            return;
        }
        let cur = self.selected_isp as isize;
        self.selected_isp = (cur + delta).rem_euclid(n as isize) as usize;
        self.selected_site = 0;
        self.site_scroll = 0;
        self.log_scroll = 0;
        self.sync_desired();
    }

    fn move_site(&mut self, delta: isize) {
        let n = self.site_count();
        if n == 0 {
            return;
        }
        let cur = self.selected_site as isize;
        self.selected_site = (cur + delta).clamp(0, (n - 1) as isize) as usize;
        self.log_scroll = 0;
        self.sync_desired();
    }

    fn handle_key(&mut self, key: KeyEvent) {
        if key.kind == KeyEventKind::Release {
            return;
        }
        self.dirty = true;
        self.flash = None;
        let mut layers = vec![KeyLayer::Screen];
        if self.help {
            layers.push(KeyLayer::Help);
        } else if self.details {
            layers.push(KeyLayer::Details);
        }
        let overlay = self.help || self.details;
        match keymap::resolve(&layers, &key) {
            KeyAction::Quit => {
                self.exit = true;
                return;
            }
            KeyAction::Back => {
                if self.help {
                    self.help = false;
                } else if self.details {
                    self.details = false;
                }
                return;
            }
            KeyAction::ToggleHelp => {
                self.details = false;
                self.help = true;
                return;
            }
            KeyAction::ToggleDetails => {
                self.help = false;
                self.details = true;
                return;
            }
            KeyAction::Input => return,
            KeyAction::Pass => {}
        }
        if overlay {
            return;
        }
        match key.code {
            KeyCode::Char('a') | KeyCode::Char('A') => {
                self.logs_all = !self.logs_all;
                self.log_scroll = 0;
                self.sync_desired();
            }
            KeyCode::Char('E') | KeyCode::Char('e') => self.attempt_elevate(),
            KeyCode::Char('r') | KeyCode::Char('R') => {
                self.shared.force_scan.store(true, Ordering::SeqCst);
                self.flash = Some(i18n::flash_refreshing());
            }
            KeyCode::Char('i') | KeyCode::Char('I') => self.focus = Focus::Isps,
            KeyCode::Char('s') | KeyCode::Char('S') | KeyCode::Char('t') | KeyCode::Char('T') => {
                self.focus = Focus::Sites
            }
            KeyCode::Char('l') | KeyCode::Char('L') => self.focus = Focus::Logs,
            KeyCode::Tab => {
                self.focus = match self.focus {
                    Focus::Isps => Focus::Sites,
                    Focus::Sites => Focus::Logs,
                    Focus::Logs => Focus::Isps,
                }
            }
            KeyCode::BackTab => {
                self.focus = match self.focus {
                    Focus::Isps => Focus::Logs,
                    Focus::Sites => Focus::Isps,
                    Focus::Logs => Focus::Sites,
                }
            }
            KeyCode::Enter => {
                self.focus = match self.focus {
                    Focus::Isps => Focus::Sites,
                    Focus::Sites => Focus::Logs,
                    Focus::Logs => Focus::Logs,
                }
            }
            KeyCode::Up | KeyCode::Char('k') => match self.focus {
                Focus::Isps => self.move_isp(-1),
                Focus::Sites => self.move_site(-1),
                Focus::Logs => self.log_scroll = self.log_scroll.saturating_add(1),
            },
            KeyCode::Down | KeyCode::Char('j') => match self.focus {
                Focus::Isps => self.move_isp(1),
                Focus::Sites => self.move_site(1),
                Focus::Logs => self.log_scroll = self.log_scroll.saturating_sub(1),
            },
            KeyCode::PageUp => match self.focus {
                Focus::Logs => {
                    self.log_scroll = self.log_scroll.saturating_add(self.last_logs_rows.max(1))
                }
                Focus::Sites => {
                    let step = self.last_site_rows.max(1) as isize;
                    self.move_site(-step);
                }
                Focus::Isps => self.move_isp(-5),
            },
            KeyCode::PageDown => match self.focus {
                Focus::Logs => {
                    self.log_scroll = self.log_scroll.saturating_sub(self.last_logs_rows.max(1))
                }
                Focus::Sites => {
                    let step = self.last_site_rows.max(1) as isize;
                    self.move_site(step);
                }
                Focus::Isps => self.move_isp(5),
            },
            KeyCode::Home => match self.focus {
                Focus::Logs => self.log_scroll = usize::MAX / 4,
                Focus::Sites => {
                    self.selected_site = 0;
                    self.sync_desired();
                }
                Focus::Isps => {
                    self.selected_isp = 0;
                    self.selected_site = 0;
                    self.sync_desired();
                }
            },
            KeyCode::End => match self.focus {
                Focus::Logs => self.log_scroll = 0,
                Focus::Sites => {
                    let n = self.site_count();
                    self.selected_site = n.saturating_sub(1);
                    self.sync_desired();
                }
                Focus::Isps => {
                    let n = self.isp_count();
                    self.selected_isp = n.saturating_sub(1);
                    self.selected_site = 0;
                    self.sync_desired();
                }
            },
            KeyCode::Char('g') => {
                if self.focus == Focus::Logs {
                    self.log_scroll = usize::MAX / 4;
                }
            }
            KeyCode::Char('G') if self.focus == Focus::Logs => self.log_scroll = 0,
            _ => {}
        }
    }

    fn handle_mouse(&mut self, kind: MouseEventKind, col: u16, row: u16) {
        self.dirty = true;
        let point = (col, row);
        let inside = |r: Rect| -> bool {
            point.0 >= r.x && point.0 < r.x + r.width && point.1 >= r.y && point.1 < r.y + r.height
        };
        match kind {
            MouseEventKind::Down(MouseButton::Left) => {
                let hit = self.hits.iter().find(|h| inside(h.rect)).map(|h| h.kind);
                match hit {
                    Some(HitKind::Isp(idx)) => {
                        if idx != self.selected_isp {
                            self.selected_isp = idx;
                            self.selected_site = 0;
                            self.site_scroll = 0;
                            self.log_scroll = 0;
                        }
                        self.focus = Focus::Sites;
                        self.sync_desired();
                    }
                    Some(HitKind::Site(idx)) => {
                        self.selected_site = idx;
                        self.focus = Focus::Sites;
                        self.log_scroll = 0;
                        self.sync_desired();
                    }
                    Some(HitKind::Logs) => self.focus = Focus::Logs,
                    Some(HitKind::SitesArea) => self.focus = Focus::Sites,
                    Some(HitKind::SidebarArea) => self.focus = Focus::Isps,
                    None => {}
                }
            }
            MouseEventKind::ScrollDown => {
                if inside(self.last_logs_rect) {
                    self.focus = Focus::Logs;
                    self.log_scroll = self.log_scroll.saturating_sub(3);
                } else if inside(self.last_sites_rect) {
                    self.focus = Focus::Sites;
                    self.move_site(3);
                } else if inside(self.last_sidebar_rect) {
                    self.focus = Focus::Isps;
                    self.move_isp(1);
                }
            }
            MouseEventKind::ScrollUp => {
                if inside(self.last_logs_rect) {
                    self.focus = Focus::Logs;
                    self.log_scroll = self.log_scroll.saturating_add(3);
                } else if inside(self.last_sites_rect) {
                    self.focus = Focus::Sites;
                    self.move_site(-3);
                } else if inside(self.last_sidebar_rect) {
                    self.focus = Focus::Isps;
                    self.move_isp(-1);
                }
            }
            _ => {}
        }
    }

    fn draw(&mut self, frame: &mut Frame, view: &ViewData, conn: &ConnectionView, logs: &[String]) {
        let area = frame.area();
        self.hits.clear();
        self.last_sites_rect = Rect::default();
        self.last_logs_rect = Rect::default();
        self.last_sidebar_rect = Rect::default();
        frame.render_widget(Block::default().style(Style::default().bg(DARK.bg)), area);

        if area.width < 64 || area.height < 18 {
            let msg = Text::from(vec![
                Line::from(Span::styled(
                    "BOSPHORUS",
                    Style::default()
                        .fg(DARK.accent)
                        .add_modifier(Modifier::BOLD),
                )),
                Line::from(i18n::t(Msg::TerminalTooSmall)),
                Line::from(i18n::terminal_too_small_detail(area.width, area.height)),
            ]);
            frame.render_widget(
                Paragraph::new(msg)
                    .style(Style::default().fg(DARK.text).bg(DARK.bg))
                    .wrap(Wrap { trim: true }),
                area,
            );
            return;
        }

        let outer = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(2),
                Constraint::Min(8),
                Constraint::Length(1),
            ])
            .split(area);

        self.draw_header(frame, outer[0], conn, view, logs);
        let body = outer[1];
        let sidebar_w = (body.width * 29 / 100).clamp(25, 38);
        let columns = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Length(sidebar_w), Constraint::Min(30)])
            .split(body);
        self.last_sidebar_rect = columns[0];
        self.hits.push(Hit {
            rect: columns[0],
            kind: HitKind::SidebarArea,
        });
        self.draw_sidebar(frame, columns[0], view);
        self.draw_detail(frame, columns[1], view, conn, logs);
        self.draw_footer(frame, outer[2]);

        if self.help {
            self.draw_help(frame, area);
        } else if self.details {
            self.draw_details(frame, area, conn, view);
        }
    }

    fn draw_header(
        &self,
        frame: &mut Frame,
        area: Rect,
        conn: &ConnectionView,
        view: &ViewData,
        logs: &[String],
    ) {
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(58), Constraint::Percentage(42)])
            .split(area);
        let app_version = view
            .snapshot
            .as_ref()
            .map(|s| s.hello.app_version.clone())
            .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string());
        let core_version = view
            .snapshot
            .as_ref()
            .map(|s| s.hello.core_version.clone())
            .unwrap_or_else(|| bosphorus_core::VERSION.to_string());
        let left = Line::from(vec![
            Span::styled(
                " BOSPHORUS ",
                Style::default()
                    .fg(DARK.bg)
                    .bg(DARK.accent)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(" "),
            Span::styled(
                i18n::version_line(&app_version, &core_version),
                Style::default().fg(DARK.muted),
            ),
        ]);
        frame.render_widget(
            Paragraph::new(left).style(Style::default().bg(DARK.bg)),
            Rect {
                x: cols[0].x,
                y: cols[0].y,
                width: cols[0].width,
                height: 1,
            },
        );

        let (badge, badge_style) = match &conn.state {
            ConnectionState::Connecting => (
                format!(" {} ", i18n::t(Msg::HeaderConnecting)),
                Style::default().fg(DARK.bg).bg(DARK.muted),
            ),
            ConnectionState::Live(src) => (
                format!(
                    " {} ",
                    match src {
                        LiveSource::Service => i18n::t(Msg::HeaderLiveService),
                        LiveSource::Engine => i18n::t(Msg::HeaderLiveEngine),
                    }
                ),
                Style::default().fg(DARK.bg).bg(DARK.green),
            ),
            ConnectionState::ElevationNeeded(_) => (
                format!(" {} ", i18n::t(Msg::HeaderElevationNeeded)),
                Style::default().fg(DARK.bg).bg(DARK.amber),
            ),
            ConnectionState::FilesOnly(_) => (
                format!(" {} ", i18n::t(Msg::HeaderSavedProfiles)),
                Style::default().fg(DARK.bg).bg(DARK.amber),
            ),
        };
        let right = Line::from(vec![
            Span::styled(badge, badge_style.add_modifier(Modifier::BOLD)),
            Span::raw(" "),
            if self.ascii {
                Span::styled("[ASCII]", Style::default().fg(DARK.muted))
            } else {
                Span::styled("UTF-8", Style::default().fg(DARK.muted))
            },
        ])
        .alignment(Alignment::Right);
        frame.render_widget(
            Paragraph::new(right).style(Style::default().bg(DARK.bg)),
            Rect {
                x: cols[1].x,
                y: cols[1].y,
                width: cols[1].width,
                height: 1,
            },
        );

        let line2 = if let Some(snap) = &view.snapshot {
            let active = snap
                .targets
                .iter()
                .filter(|t| t.phase == bosphorus_core::NetPhase::Active && !t.active_is_passthrough)
                .count();
            let working = snap
                .targets
                .iter()
                .filter(|t| {
                    matches!(
                        t.phase,
                        bosphorus_core::NetPhase::Probe | bosphorus_core::NetPhase::Discover
                    )
                })
                .count();
            let dns = i18n::header_dns_summary(snap.stats.dns_queries, snap.stats.dns_rewritten);
            let notice = self
                .flash
                .as_deref()
                .or(conn.notice.as_deref())
                .unwrap_or("");
            if notice.is_empty() {
                let mode = if snap.config.forced {
                    i18n::t(Msg::ModeForced)
                } else {
                    i18n::t(Msg::ModeAuto)
                };
                i18n::header_stats_line(
                    snap.stats.packets,
                    snap.stats.flows,
                    snap.stats.flow_cap,
                    active,
                    working,
                    &dns,
                    mode,
                    &snap.config.quic,
                )
            } else {
                format!(" {}", sanitize_line(notice))
            }
        } else {
            let notice = self
                .flash
                .clone()
                .or_else(|| match &conn.state {
                    ConnectionState::ElevationNeeded(msg) => Some(msg.clone()),
                    ConnectionState::FilesOnly(msg) => Some(msg.clone()),
                    ConnectionState::Connecting => Some(i18n::t(Msg::NoticeConnecting).to_string()),
                    ConnectionState::Live(_) => None,
                })
                .or_else(|| conn.notice.clone())
                .unwrap_or_else(|| i18n::t(Msg::NoticeNoLiveEngine).to_string());
            let notice = sanitize_line(&notice);
            let log_hint = if logs.is_empty() {
                String::new()
            } else {
                format!("  {}", i18n::t(Msg::NoticeLiveLogs))
            };
            format!(" {notice}{log_hint}")
        };
        let style =
            if self.flash.is_some() || matches!(conn.state, ConnectionState::ElevationNeeded(_)) {
                Style::default().fg(DARK.amber)
            } else {
                Style::default().fg(DARK.muted)
            };
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(line2, style)))
                .style(Style::default().bg(DARK.bg)),
            Rect {
                x: area.x,
                y: area.y + 1,
                width: area.width,
                height: 1,
            },
        );
    }

    fn block(&self, title: &str, focused: bool) -> Block<'static> {
        Block::default()
            .borders(Borders::ALL)
            .border_set(self.border_set())
            .border_style(Style::default().fg(if focused { DARK.accent } else { DARK.border }))
            .style(Style::default().bg(DARK.panel).fg(DARK.text))
            .title(Span::styled(
                format!(" {} ", sanitize_line(title)),
                Style::default()
                    .fg(if focused { DARK.accent } else { DARK.text })
                    .add_modifier(Modifier::BOLD),
            ))
    }

    fn draw_sidebar(&mut self, frame: &mut Frame, area: Rect, view: &ViewData) {
        let focused = self.focus == Focus::Isps && !self.help;
        let block = self.block(i18n::t(Msg::SidebarTitle), focused);
        let inner = block.inner(area);
        frame.render_widget(block, area);
        if view.isps.is_empty() {
            let lines = vec![
                Line::from(Span::styled(
                    i18n::t(Msg::NoIspTitle),
                    Style::default().fg(DARK.text).add_modifier(Modifier::BOLD),
                )),
                Line::from(""),
                Line::from(Span::styled(
                    i18n::t(Msg::NoIspHelp),
                    Style::default().fg(DARK.muted),
                )),
                Line::from(""),
                Line::from(Span::styled(
                    i18n::stores_scanned(view.stores.len()),
                    Style::default().fg(DARK.muted),
                )),
            ];
            frame.render_widget(
                Paragraph::new(Text::from(lines)).wrap(Wrap { trim: false }),
                inner,
            );
            return;
        }
        let item_height = 2usize;
        let rows = (inner.height as usize / item_height).max(1);
        let mut start = 0usize;
        if self.selected_isp >= rows {
            start = self.selected_isp + 1 - rows;
        }
        let mut y = inner.y;
        for (offset, isp) in view.isps.iter().enumerate().skip(start).take(rows) {
            let selected = offset == self.selected_isp;
            let row_rect = Rect {
                x: inner.x,
                y,
                width: inner.width,
                height: item_height as u16,
            };
            self.hits.push(Hit {
                rect: row_rect,
                kind: HitKind::Isp(offset),
            });
            let style = if selected {
                Style::default()
                    .fg(DARK.text)
                    .bg(DARK.panel_alt)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(DARK.text).bg(DARK.panel)
            };
            let marker = if selected { ">" } else { " " };
            let badge = if isp.detected {
                i18n::t(Msg::BadgeDetected)
            } else {
                i18n::t(Msg::BadgeFallback)
            };
            let badge_color = if isp.detected { DARK.green } else { DARK.amber };
            let name = sanitize_line(&isp.name);
            let line1 = Line::from(vec![
                Span::styled(
                    format!(
                        "{marker} {}",
                        truncate(&name, inner.width.saturating_sub(2) as usize)
                    ),
                    style,
                ),
                Span::raw(" "),
                Span::styled(
                    badge,
                    Style::default()
                        .fg(badge_color)
                        .bg(style.bg.unwrap_or(DARK.panel)),
                ),
            ]);
            let line2 = Line::from(Span::styled(
                format!(
                    "  {}",
                    i18n::sidebar_counts(isp.site_count(), isp.active_count(), isp.networks.len())
                ),
                Style::default()
                    .fg(DARK.muted)
                    .bg(style.bg.unwrap_or(DARK.panel)),
            ));
            frame.render_widget(
                Paragraph::new(Text::from(vec![line1, line2])).style(style),
                row_rect,
            );
            y += item_height as u16;
            if y >= inner.y + inner.height {
                break;
            }
        }
    }

    fn draw_detail(
        &mut self,
        frame: &mut Frame,
        area: Rect,
        view: &ViewData,
        conn: &ConnectionView,
        logs: &[String],
    ) {
        let Some(isp) = view.isps.get(self.selected_isp) else {
            let block = self.block(i18n::t(Msg::ProfilesTitle), false);
            let inner = block.inner(area);
            frame.render_widget(block, area);
            let mut lines = vec![
                Line::from(Span::styled(
                    i18n::t(Msg::NoDataTitle),
                    Style::default().fg(DARK.text).add_modifier(Modifier::BOLD),
                )),
                Line::from(""),
                Line::from(i18n::t(Msg::NoDataHelp)),
                Line::from(""),
                Line::from(Span::styled(
                    i18n::t(Msg::ProfileStoresTitle),
                    Style::default().fg(DARK.accent),
                )),
            ];
            for line in store_access_lines(&view.stores) {
                lines.push(Line::from(line));
            }
            if let ConnectionState::ElevationNeeded(msg) = &conn.state {
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    sanitize_line(msg),
                    Style::default().fg(DARK.amber),
                )));
            }
            frame.render_widget(
                Paragraph::new(Text::from(lines))
                    .style(Style::default().fg(DARK.text).bg(DARK.panel))
                    .wrap(Wrap { trim: false }),
                inner,
            );
            return;
        };

        let network_lines = isp.networks.len().min(3);
        let info_h = (5 + network_lines as u16).clamp(6, 10);
        let logs_h = ((area.height as usize * 30 / 100).clamp(6, 12)) as u16;
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(info_h),
                Constraint::Min(5),
                Constraint::Length(logs_h),
            ])
            .split(area);
        self.draw_info(frame, chunks[0], isp, view);
        self.draw_sites(frame, chunks[1], isp, view);
        self.draw_logs(frame, chunks[2], isp, conn, logs, view);
    }

    fn draw_info(&self, frame: &mut Frame, area: Rect, isp: &IspView, view: &ViewData) {
        let block = self.block(i18n::t(Msg::OverviewTitle), false);
        let inner = block.inner(area);
        frame.render_widget(block, area);
        let mut lines: Vec<Line> = Vec::new();
        lines.push(Line::from(vec![
            Span::styled(
                sanitize_line(&isp.name),
                Style::default().fg(DARK.text).add_modifier(Modifier::BOLD),
            ),
            Span::raw("  "),
            Span::styled(
                if isp.detected {
                    i18n::t(Msg::DetectedLabel)
                } else {
                    i18n::t(Msg::NetworkFallbackLabel)
                },
                Style::default().fg(if isp.detected { DARK.green } else { DARK.amber }),
            ),
        ]));
        let mut meta_bits = vec![i18n::meta_source(&isp.source)];
        if let Some(asn) = &isp.asn {
            meta_bits.push(i18n::meta_asn(asn));
        }
        if let Some(ip) = &isp.public_ip {
            let shown = if self.opts.mask_public_ip {
                mask_ip_str(ip)
            } else {
                ip.clone()
            };
            meta_bits.push(i18n::meta_public_ip(&shown));
        }
        if isp.detected_at_unix > 0 {
            meta_bits.push(i18n::meta_detected(&format_unix_utc(isp.detected_at_unix)));
        }
        lines.push(Line::from(Span::styled(
            meta_bits.join("  |  "),
            Style::default().fg(DARK.muted),
        )));
        if !isp.detected {
            let detail = isp
                .networks
                .iter()
                .filter_map(|n| n.meta.as_ref())
                .find_map(|m| match m.lookup.as_str() {
                    "failed" => Some(i18n::t(Msg::LookupFailedDetail).to_string()),
                    "disabled" => Some(i18n::t(Msg::LookupDisabledDetail).to_string()),
                    _ => None,
                })
                .unwrap_or_else(|| i18n::t(Msg::NetworkFingerprintDetail).to_string());
            lines.push(Line::from(Span::styled(
                format!("  {detail}"),
                Style::default().fg(DARK.amber),
            )));
        }
        for net in isp.networks.iter().take(3) {
            let paths = if net.profile_paths.is_empty() {
                i18n::t(Msg::ProfileNotWritten).to_string()
            } else {
                sanitize_line(&net.profile_paths.join("  |  "))
            };
            lines.push(Line::from(vec![
                Span::styled(i18n::meta_profile_label(), Style::default().fg(DARK.muted)),
                Span::styled(
                    format!("[{}]", sanitize_line(&net.net_key)),
                    Style::default().fg(DARK.accent),
                ),
                Span::raw(" "),
                Span::styled(
                    format!(
                        "{}{}",
                        paths,
                        if net.live {
                            format!("  {}", i18n::t(Msg::LiveSuffix))
                        } else {
                            String::new()
                        }
                    ),
                    Style::default().fg(DARK.text),
                ),
            ]));
        }
        if isp.networks.len() > 3 {
            lines.push(Line::from(Span::styled(
                format!("  {}", i18n::more_networks(isp.networks.len() - 3)),
                Style::default().fg(DARK.muted),
            )));
        }
        if lines.len() < inner.height as usize {
            let stores = store_access_lines(&view.stores);
            if let Some(last) = stores.last() {
                lines.push(Line::from(Span::styled(
                    i18n::meta_stores(last),
                    Style::default().fg(DARK.muted),
                )));
            }
        }
        frame.render_widget(
            Paragraph::new(Text::from(lines)).style(Style::default().bg(DARK.panel)),
            inner,
        );
    }

    fn draw_sites(&mut self, frame: &mut Frame, area: Rect, isp: &IspView, _view: &ViewData) {
        let focused = self.focus == Focus::Sites && !self.help;
        let sites = flatten_sites(isp);
        let block = self.block(&i18n::sites_learned(sites.len()), focused);
        let inner = block.inner(area);
        frame.render_widget(block, area);
        self.last_sites_rect = area;
        self.hits.push(Hit {
            rect: area,
            kind: HitKind::SitesArea,
        });
        if sites.is_empty() {
            let lines = vec![
                Line::from(Span::styled(
                    i18n::t(Msg::NoSitesTitle),
                    Style::default().fg(DARK.text).add_modifier(Modifier::BOLD),
                )),
                Line::from(""),
                Line::from(i18n::t(Msg::NoSitesHelp)),
                Line::from(""),
                Line::from(Span::styled(
                    i18n::t(Msg::NoSitesHint),
                    Style::default().fg(DARK.muted),
                )),
            ];
            frame.render_widget(
                Paragraph::new(Text::from(lines))
                    .style(Style::default().fg(DARK.text).bg(DARK.panel))
                    .wrap(Wrap { trim: false }),
                inner,
            );
            return;
        }
        let row_count = inner.height.saturating_sub(1) as usize;
        self.last_site_rows = row_count.max(1);
        if self.selected_site >= sites.len() {
            self.selected_site = sites.len() - 1;
        }
        if self.selected_site < self.site_scroll {
            self.site_scroll = self.selected_site;
        } else if row_count > 0 && self.selected_site >= self.site_scroll + row_count {
            self.site_scroll = self.selected_site + 1 - row_count;
        }
        let w = inner.width as usize;
        let host_w = (w * 22 / 100).max(8);
        let status_w = (w * 15 / 100).max(7);
        let strategy_w = (w * 23 / 100).max(8);
        let learned_w = (w * 15 / 100).max(7);
        let verified_w = (w * 12 / 100).max(12);
        let succ_w = w
            .saturating_sub(host_w + status_w + strategy_w + learned_w + verified_w)
            .max(5);
        let header = Line::from(Span::styled(
            format!(
                "{} {} {} {} {} {}",
                pad_col(i18n::t(Msg::ColHost), host_w),
                pad_col(i18n::t(Msg::ColStatus), status_w),
                pad_col(i18n::t(Msg::ColStrategy), strategy_w),
                pad_col(i18n::t(Msg::ColLearned), learned_w),
                pad_col(i18n::t(Msg::ColVerified), verified_w),
                pad_col(i18n::t(Msg::ColOkTrial), succ_w),
            ),
            Style::default().fg(DARK.muted).add_modifier(Modifier::BOLD),
        ));
        frame.render_widget(
            Paragraph::new(header).style(Style::default().bg(DARK.panel)),
            Rect {
                x: inner.x,
                y: inner.y,
                width: inner.width,
                height: 1,
            },
        );
        let now = now_unix();
        let mut y = inner.y + 1;
        for (index, (_, site)) in sites
            .iter()
            .enumerate()
            .skip(self.site_scroll)
            .take(row_count)
        {
            let selected = index == self.selected_site;
            let row_rect = Rect {
                x: inner.x,
                y,
                width: inner.width,
                height: 1,
            };
            self.hits.push(Hit {
                rect: row_rect,
                kind: HitKind::Site(index),
            });
            let base = if selected {
                Style::default()
                    .fg(DARK.text)
                    .bg(DARK.panel_alt)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(DARK.text).bg(DARK.panel)
            };
            let status_color = match site.phase {
                bosphorus_core::NetPhase::Active if !site.is_attention() => DARK.green,
                bosphorus_core::NetPhase::Exhausted => DARK.red,
                _ => DARK.amber,
            };
            let host_label = format!(
                "{}{}",
                site.host,
                if site.family == "IPv6" { " v6" } else { "" }
            );
            let host_label = sanitize_line(&host_label);
            let status_text = sanitize_line(&site.status_label());
            let strategy_text = sanitize_line(&site.strategy_label());
            let learned_text = sanitize_line(&site.learned_label());
            let verified_text = sanitize_line(&site.verified_label(now));
            let line = Line::from(vec![
                Span::styled(pad_col(truncate(&host_label, host_w), host_w), base),
                Span::styled(
                    pad_col(truncate(&status_text, status_w), status_w),
                    Style::default()
                        .fg(status_color)
                        .bg(base.bg.unwrap_or(DARK.panel)),
                ),
                Span::styled(
                    pad_col(truncate(&strategy_text, strategy_w), strategy_w),
                    base,
                ),
                Span::styled(
                    pad_col(truncate(&learned_text, learned_w), learned_w),
                    Style::default()
                        .fg(DARK.muted)
                        .bg(base.bg.unwrap_or(DARK.panel)),
                ),
                Span::styled(
                    pad_col(truncate(&verified_text, verified_w), verified_w),
                    Style::default()
                        .fg(DARK.muted)
                        .bg(base.bg.unwrap_or(DARK.panel)),
                ),
                Span::styled(
                    pad_col(
                        truncate(&format!("{}/{}", site.successes, site.trials), succ_w),
                        succ_w,
                    ),
                    Style::default()
                        .fg(DARK.muted)
                        .bg(base.bg.unwrap_or(DARK.panel)),
                ),
            ]);
            frame.render_widget(Paragraph::new(line).style(base), row_rect);
            y += 1;
            if y >= inner.y + inner.height {
                break;
            }
        }
        if sites.len() > row_count && row_count > 0 {
            let scroll_hint = i18n::site_range(
                self.site_scroll + 1,
                (self.site_scroll + row_count).min(sites.len()),
                sites.len(),
            );
            frame.render_widget(
                Paragraph::new(Line::from(Span::styled(
                    scroll_hint,
                    Style::default().fg(DARK.muted).bg(DARK.panel),
                )))
                .alignment(Alignment::Right),
                Rect {
                    x: inner.x,
                    y: inner.y + inner.height.saturating_sub(1),
                    width: inner.width,
                    height: 1,
                },
            );
        }
    }

    fn draw_logs(
        &mut self,
        frame: &mut Frame,
        area: Rect,
        isp: &IspView,
        conn: &ConnectionView,
        logs: &[String],
        view: &ViewData,
    ) {
        let focused = self.focus == Focus::Logs && !self.help;
        let sites = flatten_sites(isp);
        let selected_host = sites.get(self.selected_site).map(|(_, s)| s.host.clone());
        let scope = if self.logs_all {
            i18n::t(Msg::LogsScopeAll).to_string()
        } else if let Some(host) = &selected_host {
            i18n::logs_scope_site(host)
        } else {
            i18n::t(Msg::LogsScopeAll).to_string()
        };
        let block = self.block(&i18n::logs_title(&scope, logs.len()), focused);
        let inner = block.inner(area);
        frame.render_widget(block, area);
        self.last_logs_rect = inner;
        self.hits.push(Hit {
            rect: inner,
            kind: HitKind::Logs,
        });
        if logs.is_empty() {
            let msg = match &conn.state {
                ConnectionState::Live(_) => {
                    if self.logs_all || selected_host.is_none() {
                        i18n::t(Msg::NoRuntimeLogs).to_string()
                    } else {
                        i18n::t(Msg::NoSiteLogs).to_string()
                    }
                }
                ConnectionState::ElevationNeeded(_) => i18n::t(Msg::LogsNeedElevation).to_string(),
                _ => i18n::t(Msg::NoLiveLogs).to_string(),
            };
            frame.render_widget(
                Paragraph::new(Line::from(Span::styled(
                    msg,
                    Style::default().fg(DARK.muted).bg(DARK.panel),
                )))
                .wrap(Wrap { trim: false }),
                inner,
            );
            return;
        }
        let rows = inner.height as usize;
        self.last_logs_rows = rows.max(1);
        let max_scroll = logs.len().saturating_sub(rows);
        if self.log_scroll > max_scroll {
            self.log_scroll = max_scroll;
        }
        let end = logs.len().saturating_sub(self.log_scroll);
        let start = end.saturating_sub(rows);
        let width = inner.width as usize;
        let public_ips = if self.opts.mask_public_ip {
            view.isps
                .iter()
                .filter_map(|i| i.public_ip.clone())
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        let lines: Vec<Line> = logs[start..end]
            .iter()
            .map(|line| {
                let display = sanitize_line(&mask_public_ips_in_text(line, &public_ips));
                let lower = display.to_ascii_lowercase();
                let color = if lower.contains("error") || lower.contains("exhausted") {
                    DARK.red
                } else if lower.contains("warn") || lower.contains("demoted") {
                    DARK.amber
                } else if display.contains("promoted") || display.contains("applied") {
                    DARK.green
                } else {
                    DARK.text
                };
                Line::from(Span::styled(
                    truncate(&display, width),
                    Style::default().fg(color).bg(DARK.panel),
                ))
            })
            .collect();
        frame.render_widget(
            Paragraph::new(Text::from(lines)).style(Style::default().bg(DARK.panel)),
            inner,
        );
    }

    fn draw_footer(&self, frame: &mut Frame, area: Rect) {
        keymap::profile_viewer_footer().render(frame, area, &DARK);
    }

    fn draw_help(&self, frame: &mut Frame, area: Rect) {
        let w = area.width.min(76);
        let h = area.height.min(26);
        let popup = Rect {
            x: area.x + (area.width.saturating_sub(w)) / 2,
            y: area.y + (area.height.saturating_sub(h)) / 2,
            width: w,
            height: h,
        };
        frame.render_widget(Clear, popup);
        let block = Block::default()
            .borders(Borders::ALL)
            .border_set(self.border_set())
            .border_style(Style::default().fg(DARK.accent))
            .style(Style::default().bg(DARK.panel).fg(DARK.text))
            .title(Span::styled(
                format!(" {} ", i18n::t(Msg::HelpTitle)),
                Style::default()
                    .fg(DARK.accent)
                    .add_modifier(Modifier::BOLD),
            ));
        let inner = block.inner(popup);
        frame.render_widget(block, popup);
        let heading = |msg: Msg| {
            Line::from(Span::styled(
                i18n::t(msg),
                Style::default()
                    .fg(DARK.accent)
                    .add_modifier(Modifier::BOLD),
            ))
        };
        let lines = vec![
            heading(Msg::HelpSectionNavigation),
            Line::from(i18n::t(Msg::HelpMove)),
            Line::from(i18n::t(Msg::HelpTab)),
            Line::from(i18n::t(Msg::HelpEnter)),
            Line::from(i18n::t(Msg::HelpEsc)),
            Line::from(i18n::t(Msg::HelpPage)),
            Line::from(i18n::t(Msg::HelpMouse)),
            Line::from(""),
            heading(Msg::HelpSectionActions),
            Line::from(i18n::t(Msg::HelpLogs)),
            Line::from(i18n::t(Msg::HelpElevate)),
            Line::from(i18n::t(Msg::HelpRefresh)),
            Line::from(i18n::t(Msg::HelpDetails)),
            Line::from(i18n::t(Msg::HelpQuit)),
            Line::from(""),
            heading(Msg::HelpSectionNotes),
            Line::from(i18n::t(Msg::HelpNoteLabels)),
            Line::from(i18n::t(Msg::HelpNoteFallback)),
            Line::from(i18n::t(Msg::HelpNoteOldProfiles)),
            Line::from(""),
            Line::from(Span::styled(
                i18n::t(Msg::HelpClose),
                Style::default().fg(DARK.muted),
            )),
        ];
        frame.render_widget(
            Paragraph::new(Text::from(lines))
                .style(Style::default().bg(DARK.panel).fg(DARK.text))
                .wrap(Wrap { trim: false }),
            inner,
        );
    }

    fn draw_details(&self, frame: &mut Frame, area: Rect, conn: &ConnectionView, view: &ViewData) {
        let w = area.width.min(76);
        let h = area.height.min(24);
        let popup = Rect {
            x: area.x + (area.width.saturating_sub(w)) / 2,
            y: area.y + (area.height.saturating_sub(h)) / 2,
            width: w,
            height: h,
        };
        frame.render_widget(Clear, popup);
        let block = Block::default()
            .borders(Borders::ALL)
            .border_set(self.border_set())
            .border_style(Style::default().fg(DARK.accent))
            .style(Style::default().bg(DARK.panel).fg(DARK.text))
            .title(Span::styled(
                format!(" {} ", i18n::t(Msg::ActionDetailsTitle)),
                Style::default()
                    .fg(DARK.accent)
                    .add_modifier(Modifier::BOLD),
            ));
        let inner = block.inner(popup);
        frame.render_widget(block, popup);
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(0), Constraint::Length(1)])
            .split(inner);
        let mut lines: Vec<Line> = details_overlay_lines(conn, view)
            .into_iter()
            .map(|line| Line::from(sanitize_line(&line)))
            .collect();
        if lines.is_empty() {
            lines.push(Line::from(i18n::t(Msg::DetailsNone)));
        }
        frame.render_widget(
            Paragraph::new(Text::from(lines))
                .style(Style::default().bg(DARK.panel).fg(DARK.text))
                .wrap(Wrap { trim: true }),
            chunks[0],
        );
        keymap::detail_footer().render(frame, chunks[1], &DARK);
    }
}

fn details_overlay_lines(conn: &ConnectionView, view: &ViewData) -> Vec<String> {
    let mut details: Vec<String> = Vec::new();
    if let Some(detail) = &conn.detail {
        details.push(i18n::detail_line(detail));
    }
    for isp in &view.isps {
        for net in &isp.networks {
            if let Some(err) = net.meta.as_ref().and_then(|m| m.lookup_error.as_deref()) {
                if !err.trim().is_empty() {
                    details.push(format!(
                        "{}: {}",
                        sanitize_line(&isp.name),
                        i18n::detail_line(err)
                    ));
                }
            }
        }
    }
    details.extend(store_error_details(&view.stores));
    details
}

fn flatten_sites(isp: &IspView) -> Vec<(usize, &SiteView)> {
    let mut out = Vec::new();
    for (ni, net) in isp.networks.iter().enumerate() {
        for site in &net.sites {
            out.push((ni, site));
        }
    }
    out.sort_by(|a, b| {
        a.1.host
            .cmp(&b.1.host)
            .then_with(|| a.1.family.cmp(&b.1.family))
            .then_with(|| a.0.cmp(&b.0))
    });
    out
}

fn truncate(s: &str, max: usize) -> String {
    if max == 0 {
        return String::new();
    }
    if s.chars().count() <= max {
        return s.to_string();
    }
    if max <= 1 {
        return s.chars().take(1).collect();
    }
    let mut out: String = s.chars().take(max - 1).collect();
    out.push('~');
    out
}

fn pad_col(s: impl AsRef<str>, width: usize) -> String {
    let s = s.as_ref();
    let count = s.chars().count();
    if count >= width {
        return s.chars().take(width).collect();
    }
    let mut out = s.to_string();
    out.push_str(&" ".repeat(width - count));
    out
}

struct TermGuard {
    mouse_captured: bool,
}

impl TermGuard {
    fn enter() -> anyhow::Result<Self> {
        enable_raw_mode().context("enabling terminal raw mode")?;
        let mut stdout = io::stdout();
        execute!(stdout, EnterAlternateScreen).context("entering alternate screen")?;
        let mouse_captured = execute!(stdout, EnableMouseCapture).is_ok();
        Ok(Self { mouse_captured })
    }
}

impl Drop for TermGuard {
    fn drop(&mut self) {
        let mut stdout = io::stdout();
        if self.mouse_captured {
            let _ = execute!(stdout, DisableMouseCapture);
        }
        let _ = execute!(stdout, LeaveAlternateScreen);
        let _ = disable_raw_mode();
    }
}

pub fn run_profiles(opts: TuiOptions) -> anyhow::Result<()> {
    let plain = opts.plain
        || std::env::var("TERM")
            .map(|t| t.eq_ignore_ascii_case("dumb"))
            .unwrap_or(false)
        || !io::stdout().is_terminal();
    if plain {
        return run_plain(opts);
    }

    let guard = match TermGuard::enter() {
        Ok(g) => g,
        Err(_) => return run_plain(opts),
    };
    let stores = stores_with_override(opts.profile_dir_override.as_deref());
    let shared = Arc::new(Shared::new(opts.service_installed, opts.elevated));
    let worker = Worker::spawn(Arc::clone(&shared), stores);
    let mut app = App::new(Arc::clone(&shared), opts);

    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal = Terminal::new(backend)?;
    let result = (|| -> anyhow::Result<()> {
        loop {
            let gen = {
                let st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
                st.generation
            };
            if gen != app.last_gen {
                app.last_gen = gen;
                app.sync_desired();
                app.dirty = true;
            }
            if app.dirty {
                let (view, conn, logs) = {
                    let st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
                    (st.view.clone(), st.connection.clone(), st.logs.clone())
                };
                app.validate_selection(&view);
                terminal.draw(|f| app.draw(f, &view, &conn, &logs))?;
                app.dirty = false;
            }
            if event::poll(Duration::from_millis(80))? {
                match event::read()? {
                    Event::Key(k) => app.handle_key(k),
                    Event::Mouse(m) => app.handle_mouse(m.kind, m.column, m.row),
                    Event::Resize(_, _) => app.dirty = true,
                    _ => {}
                }
            }
            if app.exit {
                break;
            }
        }
        Ok(())
    })();
    // Restore the terminal before the worker join can delay exit.
    drop(guard);
    drop(worker);
    result
}

fn plain_text(
    view: &ViewData,
    conn: &ConnectionView,
    logs: &[String],
    selected: Option<usize>,
    mask_public_ip: bool,
) -> String {
    let mut out = String::new();
    let version = match &view.snapshot {
        Some(s) => i18n::plain_version_line(Some(&s.hello.app_version), &s.hello.core_version),
        None => i18n::plain_version_line(None, bosphorus_core::VERSION),
    };
    out.push_str(&format!(
        "BOSPHORUS {}  [{}]\n",
        version,
        match &conn.state {
            ConnectionState::Live(LiveSource::Service) => i18n::t(Msg::PlainLiveService),
            ConnectionState::Live(LiveSource::Engine) => i18n::t(Msg::PlainLiveEngine),
            ConnectionState::Connecting => i18n::t(Msg::PlainConnecting),
            ConnectionState::ElevationNeeded(_) => i18n::t(Msg::PlainElevationNeeded),
            ConnectionState::FilesOnly(_) => i18n::t(Msg::PlainSavedProfiles),
        }
    ));
    out.push_str("----------------------------------------------------------------\n");
    match &conn.state {
        ConnectionState::ElevationNeeded(msg) | ConnectionState::FilesOnly(msg) => {
            out.push_str(&format!("{}\n", i18n::plain_notice(msg)));
        }
        _ => {}
    }
    for line in store_access_lines(&view.stores) {
        out.push_str(&format!("{}\n", i18n::plain_store(&line)));
    }
    if let Some(snap) = &view.snapshot {
        out.push_str(&format!(
            "{}\n",
            i18n::plain_live_line(
                snap.stats.packets,
                snap.stats.flows,
                snap.stats.flow_cap,
                snap.stats.dns_queries,
                snap.stats.dns_rewritten,
                snap.targets.len()
            )
        ));
    }
    if view.isps.is_empty() {
        out.push_str(&format!("\n{}\n", i18n::t(Msg::PlainNoIsps)));
        return out;
    }
    out.push_str(&format!("\n{}\n", i18n::t(Msg::PlainIspsTitle)));
    for (i, isp) in view.isps.iter().enumerate() {
        out.push_str(&format!(
            "{}\n",
            i18n::plain_isp_row(i + 1, &isp.name, isp.detected, isp.site_count())
        ));
    }
    if let Some(isp) = selected.and_then(|i| view.isps.get(i)) {
        out.push_str(&format!("\n{}\n", i18n::plain_isp_line(&isp.name)));
        out.push_str(&format!("{}\n", i18n::plain_source_line(&isp.source)));
        if let Some(asn) = &isp.asn {
            out.push_str(&format!("{}\n", i18n::plain_asn_line(asn)));
        }
        if let Some(ip) = &isp.public_ip {
            let shown = if mask_public_ip {
                mask_ip_str(ip)
            } else {
                ip.clone()
            };
            out.push_str(&format!("{}\n", i18n::plain_public_ip_line(&shown)));
        }
        out.push_str(&format!("{}\n", i18n::t(Msg::PlainProfileFiles)));
        for net in &isp.networks {
            if net.profile_paths.is_empty() {
                out.push_str(&format!(
                    "{}\n",
                    i18n::plain_profile_not_written(&net.net_key)
                ));
            } else {
                for path in &net.profile_paths {
                    out.push_str(&format!(
                        "  {}  [{}]\n",
                        sanitize_line(path),
                        sanitize_line(&net.net_key)
                    ));
                }
            }
        }
        let sites = flatten_sites(isp);
        if sites.is_empty() {
            out.push_str(&format!("\n{}\n", i18n::t(Msg::PlainNoSites)));
        } else {
            out.push_str(&format!("\n{}\n", i18n::t(Msg::PlainSitesTitle)));
            let now = now_unix();
            for (_, site) in sites {
                out.push_str(&format!(
                    "{}\n",
                    i18n::plain_site_line(
                        &site.host,
                        &site.family,
                        &site.status_label(),
                        &site.strategy_label(),
                        &site.learned_label(),
                        &site.verified_label(now),
                        site.successes,
                        site.trials
                    )
                ));
            }
        }
        if !logs.is_empty() {
            out.push_str(&format!("\n{}\n", i18n::t(Msg::PlainLogsTitle)));
            let public_ips = if mask_public_ip {
                view.isps
                    .iter()
                    .filter_map(|i| i.public_ip.clone())
                    .collect::<Vec<_>>()
            } else {
                Vec::new()
            };
            for line in logs {
                let display = sanitize_line(&mask_public_ips_in_text(line, &public_ips));
                out.push_str(&format!("  {display}\n"));
            }
        }
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PlainSelect {
    Quit,
    Invalid,
    Show(usize),
}

/// Classify one line from the interactive plain profile prompt: `q` quits,
/// valid ISP numbers open detail, and empty/invalid input re-prompts.
fn classify_plain_select(line: &str, isp_count: usize) -> PlainSelect {
    let trimmed = line.trim();
    if keymap::is_plain_quit(trimmed) {
        return PlainSelect::Quit;
    }
    match trimmed.parse::<usize>() {
        Ok(n) if n >= 1 && n <= isp_count => PlainSelect::Show(n - 1),
        _ => PlainSelect::Invalid,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PlainContinue {
    Continue,
    Quit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PlainPause {
    Continue,
    Quit,
    Invalid,
}

/// Classify one line from the plain detail pause: Enter continues, `q` quits,
/// and other input re-prompts.
fn classify_plain_pause(line: &str) -> PlainPause {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        PlainPause::Continue
    } else if keymap::is_plain_quit(trimmed) {
        PlainPause::Quit
    } else {
        PlainPause::Invalid
    }
}

fn read_plain_line<R: BufRead>(reader: &mut R) -> Option<String> {
    let mut line = String::new();
    match reader.read_line(&mut line) {
        Ok(0) | Err(_) => None,
        Ok(_) => Some(line),
    }
}

/// Read the next profile choice: print the prompt before every read, re-prompt
/// on empty/invalid input, and return `None` when stdin closes (quit).
fn next_plain_select<R: BufRead>(
    reader: &mut R,
    isp_count: usize,
    mut prompt: impl FnMut(),
) -> Option<PlainSelect> {
    loop {
        prompt();
        let line = read_plain_line(reader)?;
        match classify_plain_select(&line, isp_count) {
            PlainSelect::Invalid => continue,
            other => return Some(other),
        }
    }
}

/// Read the detail pause: re-prompt on invalid input, and return `None` on
/// EOF/closed stdin so the caller exits the loop.
fn next_plain_pause<R: BufRead>(reader: &mut R, mut prompt: impl FnMut()) -> Option<PlainContinue> {
    loop {
        prompt();
        let line = read_plain_line(reader)?;
        match classify_plain_pause(&line) {
            PlainPause::Invalid => continue,
            PlainPause::Continue => return Some(PlainContinue::Continue),
            PlainPause::Quit => return Some(PlainContinue::Quit),
        }
    }
}

fn run_plain(opts: TuiOptions) -> anyhow::Result<()> {
    let stores = stores_with_override(opts.profile_dir_override.as_deref());
    let shared = Arc::new(Shared::new(opts.service_installed, opts.elevated));
    let worker = Worker::spawn(Arc::clone(&shared), stores);
    // Let the worker load profiles and make one short IPC attempt.
    thread::sleep(Duration::from_millis(900));
    let (mut view, mut conn, mut logs) = {
        let st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
        (st.view.clone(), st.connection.clone(), st.logs.clone())
    };
    let interactive = io::stdin().is_terminal() && io::stdout().is_terminal();
    if !interactive {
        println!(
            "{}",
            plain_text(
                &view,
                &conn,
                &logs,
                (!view.isps.is_empty()).then_some(0),
                opts.mask_public_ip,
            )
        );
        shared.stop.store(true, Ordering::SeqCst);
        drop(worker);
        return Ok(());
    }
    let stdin = io::stdin();
    let mut input = stdin.lock();
    'screens: loop {
        {
            let st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
            view = st.view.clone();
            conn = st.connection.clone();
            logs = st.logs.clone();
        }
        print!(
            "\x1b[2J\x1b[H{}",
            plain_text(&view, &conn, &logs, None, opts.mask_public_ip)
        );
        let choice = next_plain_select(&mut input, view.isps.len(), || {
            print!("\n{}", i18n::t(Msg::PlainSelectPrompt));
            let _ = io::stdout().flush();
        });
        let idx = match choice {
            None | Some(PlainSelect::Quit) => break,
            Some(PlainSelect::Show(idx)) => idx,
            Some(PlainSelect::Invalid) => unreachable!("invalid input is re-prompted"),
        };
        {
            let mut desired = shared.desired.lock().unwrap_or_else(|e| e.into_inner());
            let sites = flatten_sites(&view.isps[idx]);
            desired.log_site = sites.first().map(|(_, s)| s.host.clone());
        }
        thread::sleep(Duration::from_millis(600));
        {
            let st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
            view = st.view.clone();
            conn = st.connection.clone();
            logs = st.logs.clone();
        }
        print!(
            "\x1b[2J\x1b[H{}",
            plain_text(&view, &conn, &logs, Some(idx), opts.mask_public_ip)
        );
        let paused = next_plain_pause(&mut input, || {
            print!("\n{}", i18n::t(Msg::PlainContinuePrompt));
            let _ = io::stdout().flush();
        });
        match paused {
            None | Some(PlainContinue::Quit) => break 'screens,
            Some(PlainContinue::Continue) => {}
        }
    }
    shared.stop.store(true, Ordering::SeqCst);
    drop(worker);
    Ok(())
}

use crate::launcher_menu::MenuRow;

/// Modern dark-first menu used by the Windows launcher. Returns the selected
/// index, or `None` when the user quits with q/Esc. The caller handles the
/// selected action after the terminal is restored.
pub fn run_menu(
    title: &str,
    subtitle: &str,
    rows: &[MenuRow],
    ascii: bool,
) -> anyhow::Result<Option<usize>> {
    let guard = TermGuard::enter()?;
    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal = Terminal::new(backend)?;
    let border_set = DARK.border_set(ascii);
    let mut selected = 0usize;
    let result = (|| -> anyhow::Result<Option<usize>> {
        loop {
            let mut hits: Vec<(Rect, usize)> = Vec::new();
            terminal.draw(|frame| {
                let area = frame.area();
                frame.render_widget(Block::default().style(Style::default().bg(DARK.bg)), area);
                if area.width < 50 || area.height < 12 {
                    frame.render_widget(
                        Paragraph::new(format!(
                            "{}\n{}",
                            i18n::t(Msg::BrandName),
                            i18n::t(Msg::TerminalTooSmall)
                        ))
                        .style(Style::default().fg(DARK.text).bg(DARK.bg)),
                        area,
                    );
                    return;
                }
                let w = area.width.min(86);
                let h = area.height.min((rows.len() as u16 + 9).max(12));
                let rect = Rect {
                    x: area.x + (area.width - w) / 2,
                    y: area.y + (area.height - h) / 2,
                    width: w,
                    height: h,
                };
                let block = Block::default()
                    .borders(Borders::ALL)
                    .border_set(border_set)
                    .border_style(Style::default().fg(DARK.accent))
                    .style(Style::default().bg(DARK.panel).fg(DARK.text))
                    .title(Span::styled(
                        format!(" {} ", sanitize_line(title)),
                        Style::default()
                            .fg(DARK.accent)
                            .add_modifier(Modifier::BOLD),
                    ));
                let inner = block.inner(rect);
                frame.render_widget(block, rect);
                let chunks = Layout::default()
                    .direction(Direction::Vertical)
                    .constraints([
                        Constraint::Length(2),
                        Constraint::Min((rows.len() as u16).max(1)),
                        Constraint::Length(2),
                    ])
                    .split(inner);
                let subtitle = sanitize_line(subtitle);
                frame.render_widget(
                    Paragraph::new(Line::from(Span::styled(
                        truncate(&subtitle, chunks[0].width as usize),
                        Style::default().fg(DARK.muted),
                    )))
                    .style(Style::default().bg(DARK.panel)),
                    chunks[0],
                );
                for (idx, row) in rows.iter().enumerate() {
                    let y = chunks[1].y + idx as u16;
                    if y >= chunks[1].y + chunks[1].height {
                        break;
                    }
                    let row_rect = Rect {
                        x: chunks[1].x,
                        y,
                        width: chunks[1].width,
                        height: 1,
                    };
                    hits.push((row_rect, idx));
                    let sel = idx == selected;
                    let style = if sel {
                        Style::default()
                            .fg(DARK.text)
                            .bg(DARK.panel_alt)
                            .add_modifier(Modifier::BOLD)
                    } else {
                        Style::default().fg(DARK.text).bg(DARK.panel)
                    };
                    let label = sanitize_line(&row.label);
                    let line = Line::from(format!(
                        "{} {:>2}. {}",
                        if sel { ">" } else { " " },
                        idx + 1,
                        truncate(&label, chunks[1].width.saturating_sub(8) as usize)
                    ))
                    .style(style);
                    frame.render_widget(Paragraph::new(line).style(style), row_rect);
                }
                let hint = sanitize_line(rows.get(selected).map(|r| r.hint.as_str()).unwrap_or(""));
                let footer = vec![
                    Line::from(Span::styled(
                        truncate(&format!("  {hint}"), chunks[2].width as usize),
                        Style::default().fg(DARK.muted),
                    )),
                    Line::from(Span::styled(
                        keymap::launcher_menu_footer().fitted_line(chunks[2].width),
                        Style::default().fg(DARK.muted).bg(DARK.panel),
                    )),
                ];
                frame.render_widget(
                    Paragraph::new(Text::from(footer)).style(Style::default().bg(DARK.panel)),
                    chunks[2],
                );
            })?;
            if event::poll(Duration::from_millis(120))? {
                match event::read()? {
                    Event::Key(k) if k.kind != KeyEventKind::Release => {
                        match keymap::resolve(&[KeyLayer::LauncherMenu], &k) {
                            KeyAction::Quit => return Ok(None),
                            KeyAction::Pass => match k.code {
                                KeyCode::Up | KeyCode::Char('k') => {
                                    selected = (selected + rows.len().saturating_sub(1))
                                        % rows.len().max(1);
                                }
                                KeyCode::Down | KeyCode::Char('j') => {
                                    selected = (selected + 1) % rows.len().max(1);
                                }
                                KeyCode::Enter => return Ok(Some(selected)),
                                _ => {}
                            },
                            _ => {}
                        }
                    }
                    Event::Mouse(m) if m.kind == MouseEventKind::Down(MouseButton::Left) => {
                        if let Some((_, idx)) = hits.iter().find(|(r, _)| {
                            m.column >= r.x
                                && m.column < r.x + r.width
                                && m.row >= r.y
                                && m.row < r.y + r.height
                        }) {
                            selected = *idx;
                            return Ok(Some(selected));
                        }
                    }
                    Event::Resize(_, _) => {}
                    _ => {}
                }
            }
        }
    })();
    drop(guard);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    macro_rules! snapshot {
        ($($line:expr),* $(,)?) => {
            vec![$($line.to_string()),*]
        };
    }

    #[test]
    fn truncation_and_padding_respect_widths() {
        assert_eq!(truncate("abcdef", 4), "abc~");
        assert_eq!(truncate("abc", 4), "abc");
        assert_eq!(pad_col("ab", 4), "ab  ");
        assert_eq!(pad_col("abcdef", 4), "abcd");
    }

    #[test]
    fn plain_text_has_friendly_empty_state() {
        let view = ViewData::default();
        let conn = ConnectionView::default();
        let text = plain_text(&view, &conn, &[], None, false);
        assert!(text.contains("No ISP profiles found"));
        assert!(text.contains("No sites learned yet"));
        assert!(!text.contains('┌'));
    }

    #[test]
    fn plain_snapshots_cover_english_and_turkish() {
        use crate::i18n::{with_test_lang, Lang};

        let empty = ViewData::default();
        let connecting = ConnectionView::default();
        let sep = "----------------------------------------------------------------";
        let en_empty = with_test_lang(Lang::En, || {
            plain_text(&empty, &connecting, &[], None, false)
        });
        assert_eq!(
            en_empty.lines().collect::<Vec<_>>(),
            snapshot![
                format!("BOSPHORUS core {}  [connecting]", bosphorus_core::VERSION),
                sep,
                "",
                "No ISP profiles found. No sites learned yet.",
            ]
        );
        let tr_empty = with_test_lang(Lang::Tr, || {
            plain_text(&empty, &connecting, &[], None, false)
        });
        assert_eq!(
            tr_empty.lines().collect::<Vec<_>>(),
            snapshot![
                format!(
                    "BOSPHORUS çekirdek {}  [bağlanıyor]",
                    bosphorus_core::VERSION
                ),
                sep,
                "",
                "İSS profili bulunamadı. Henüz alan adı öğrenilmedi.",
            ]
        );

        let mut view = sample_view();
        view.isps[0].networks[0].sites[0].last_verified_unix = 0;
        let conn = ConnectionView {
            state: ConnectionState::Live(LiveSource::Service),
            service_installed: true,
            elevated: true,
            notice: None,
            detail: None,
        };
        let en = with_test_lang(Lang::En, || plain_text(&view, &conn, &[], Some(0), false));
        assert_eq!(
            en.lines().collect::<Vec<_>>(),
            snapshot![
                format!("BOSPHORUS core {}  [live service]", bosphorus_core::VERSION),
                sep,
                "",
                "ISPs / networks:",
                "  1. Example Telecom [detected] - 1 site(s)",
                "",
                "ISP: Example Telecom",
                "Source: encrypted DNS lookup",
                "ASN: AS64500",
                "Public IP: 203.0.113.7",
                "Profile files:",
                r"  C:\ProgramData\Bosphorus\profiles\abc123.json  [abc123]",
                "",
                "Sites:",
                "  discord.com [IPv4]  status=active  strategy=fake(ttl=5)+frag@2(rev)  learned=seed: sibling  verified=not recorded  ok/trials=27/27",
            ]
        );
        let tr = with_test_lang(Lang::Tr, || plain_text(&view, &conn, &[], Some(0), false));
        assert_eq!(
            tr.lines().collect::<Vec<_>>(),
            snapshot![
                format!("BOSPHORUS çekirdek {}  [canlı hizmet]", bosphorus_core::VERSION),
                sep,
                "",
                "İSS'ler / ağlar:",
                "  1. Example Telecom [algılandı] - 1 alan adı",
                "",
                "İSS: Example Telecom",
                "Kaynak: şifreli DNS araması",
                "ASN: AS64500",
                "Genel IP: 203.0.113.7",
                "Profil dosyaları:",
                r"  C:\ProgramData\Bosphorus\profiles\abc123.json  [abc123]",
                "",
                "Alan adları:",
                "  discord.com [IPv4]  durum=etkin  strateji=fake(ttl=5)+frag@2(rev)  öğrenme=tohum: ilgili alan adı  doğrulama=kayıtlı değil  başarı/deneme=27/27",
            ]
        );
    }

    #[test]
    fn plain_notice_snapshot_both_languages_hides_raw_error() {
        use crate::i18n::{with_test_lang, Lang};
        let sep = "----------------------------------------------------------------";
        let raw = "raw backend error 5";
        let empty = ViewData::default();
        let en = with_test_lang(Lang::En, || {
            let conn = ConnectionView {
                state: ConnectionState::FilesOnly(i18n::connection_no_engine()),
                service_installed: false,
                elevated: false,
                notice: Some(i18n::connection_no_engine()),
                detail: Some(raw.into()),
            };
            plain_text(&empty, &conn, &[], None, false)
        });
        assert_eq!(
            en.lines().collect::<Vec<_>>(),
            snapshot![
                format!(
                    "BOSPHORUS core {}  [saved profiles]",
                    bosphorus_core::VERSION
                ),
                sep,
                "NOTICE: No live engine found. Showing saved profiles from accessible stores.",
                "",
                "No ISP profiles found. No sites learned yet.",
            ]
        );
        assert!(!en.contains(raw));

        let tr = with_test_lang(Lang::Tr, || {
            let conn = ConnectionView {
                state: ConnectionState::FilesOnly(i18n::connection_no_engine()),
                service_installed: false,
                elevated: false,
                notice: Some(i18n::connection_no_engine()),
                detail: Some(raw.into()),
            };
            plain_text(&empty, &conn, &[], None, false)
        });
        assert_eq!(
            tr.lines().collect::<Vec<_>>(),
            snapshot![
                format!("BOSPHORUS çekirdek {}  [kayıtlı profiller]", bosphorus_core::VERSION),
                sep,
                "BİLDİRİM: Çalışan motor bulunamadı. Erişilebilir depolardaki kayıtlı profiller gösteriliyor.",
                "",
                "İSS profili bulunamadı. Henüz alan adı öğrenilmedi.",
            ]
        );
        assert!(!tr.contains(raw));
    }

    fn sample_view() -> ViewData {
        use crate::profiles::NetworkMeta;
        use crate::view::{IspView, NetworkView};
        use bosphorus_core::LearnedVia;
        let meta = NetworkMeta {
            version: 1,
            net_key: "abc123".into(),
            network_human: "v2;if=x;name=Wi-Fi;gw4=192.168.1.1".into(),
            lookup: "ok".into(),
            isp_name: Some("Example Telecom".into()),
            asn: Some("AS64500".into()),
            public_ip: Some("203.0.113.7".into()),
            lookup_error: None,
            detected_at_unix: 1_700_000_000,
            source: "encrypted DNS (DoH TXT ASN)".into(),
        };
        let site = SiteView {
            key: "discord.com".into(),
            host: "discord.com".into(),
            family: "IPv4".into(),
            phase: bosphorus_core::NetPhase::Active,
            active_strategy: Some("fake(ttl=5)+frag@2(rev)".into()),
            active_is_passthrough: false,
            learned_via: Some(LearnedVia::Seed {
                tier: "domain_sibling".into(),
            }),
            last_verified_unix: 1_700_000_050,
            last_failure_unix: 0,
            consecutive_failure: 0,
            probation: false,
            trials: 27,
            successes: 27,
            tried: 1,
            total: 27,
            in_flight: 0,
            from_disk: false,
            best: None,
            live: true,
        };
        let network = NetworkView {
            net_key: "abc123".into(),
            display_name: "Example Telecom".into(),
            network_human: meta.network_human.clone(),
            meta: Some(meta),
            profile_paths: vec!["C:\\ProgramData\\Bosphorus\\profiles\\abc123.json".into()],
            stores: vec!["service store".into()],
            modified_unix: 1_700_000_050,
            live: true,
            sites: vec![site],
        };
        let isp = IspView {
            id: "isp:example telecom".into(),
            name: "Example Telecom".into(),
            source: "encrypted DNS (DoH TXT ASN)".into(),
            detected: true,
            asn: Some("AS64500".into()),
            public_ip: Some("203.0.113.7".into()),
            detected_at_unix: 1_700_000_000,
            networks: vec![network],
        };
        ViewData {
            isps: vec![isp],
            stores: vec![],
            snapshot: None,
            live_source: Some(LiveSource::Service),
            generated_unix: 1_700_000_060,
        }
    }

    fn render_to_text(
        view: &ViewData,
        conn: &ConnectionView,
        logs: &[String],
        ascii: bool,
    ) -> String {
        render_to_text_masked(view, conn, logs, ascii, false)
    }

    fn render_to_text_masked(
        view: &ViewData,
        conn: &ConnectionView,
        logs: &[String],
        ascii: bool,
        mask_public_ip: bool,
    ) -> String {
        let shared = Arc::new(Shared::new(false, true));
        {
            let mut st = shared.state.lock().unwrap();
            st.view = view.clone();
            st.connection = conn.clone();
            st.logs = logs.to_vec();
        }
        let mut app = App::new(
            Arc::clone(&shared),
            TuiOptions {
                ascii,
                plain: false,
                mask_public_ip,
                profile_dir_override: None,
                service_installed: false,
                elevated: true,
                request_elevation: None,
            },
        );
        app.validate_selection(view);
        let backend = ratatui::backend::TestBackend::new(140, 34);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| app.draw(f, view, conn, logs)).unwrap();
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
    fn detail_view_renders_isp_profile_sites_and_logs() {
        let view = sample_view();
        let conn = ConnectionView {
            state: ConnectionState::Live(LiveSource::Service),
            service_installed: true,
            elevated: true,
            notice: None,
            detail: None,
        };
        let logs = vec![
            "[live] 2023-11-14 22:13:20Z INFO [strategy] [discord.com] applied fake(ttl=5)+frag@2(rev)".to_string(),
        ];
        let text = render_to_text(&view, &conn, &logs, false);
        assert!(text.contains("BOSPHORUS"), "{text}");
        assert!(text.contains("LIVE SERVICE"), "{text}");
        assert!(text.contains("Example Telecom"), "{text}");
        assert!(text.contains("AS64500"), "{text}");
        assert!(text.contains("abc123.json"), "{text}");
        assert!(text.contains("discord.com"), "{text}");
        assert!(text.contains("fake(ttl=5)"), "{text}");
        assert!(text.contains("seed: sibling"), "{text}");
        assert!(text.contains("applied"), "{text}");
        assert!(text.contains("203.0.113.7"), "{text}");

        let ascii = render_to_text(&view, &conn, &logs, true);
        assert!(
            ascii.contains('+'),
            "ASCII mode must draw + corners: {ascii}"
        );
        assert!(
            !ascii.contains('╭'),
            "ASCII mode must not emit rounded box glyphs"
        );
    }

    #[test]
    fn mask_option_hides_public_ip_in_overview_logs_and_plain_output() {
        let view = sample_view();
        let conn = ConnectionView {
            state: ConnectionState::Live(LiveSource::Service),
            service_installed: true,
            elevated: true,
            notice: None,
            detail: None,
        };
        let logs = vec!["[live] lookup public_ip=203.0.113.7".to_string()];
        let masked = render_to_text_masked(&view, &conn, &logs, true, true);
        assert!(masked.contains("203.0.x.x"), "{masked}");
        assert!(!masked.contains("203.0.113.7"), "{masked}");
        let plain = plain_text(&view, &conn, &logs, Some(0), true);
        assert!(plain.contains("203.0.x.x"), "{plain}");
        assert!(!plain.contains("203.0.113.7"), "{plain}");
        let plain_unmasked = plain_text(&view, &conn, &logs, Some(0), false);
        assert!(plain_unmasked.contains("203.0.113.7"));
    }

    fn render_to_text_help(
        view: &ViewData,
        conn: &ConnectionView,
        logs: &[String],
        ascii: bool,
        mask_public_ip: bool,
        help: bool,
        details: bool,
    ) -> String {
        let shared = Arc::new(Shared::new(false, true));
        {
            let mut st = shared.state.lock().unwrap();
            st.view = view.clone();
            st.connection = conn.clone();
            st.logs = logs.to_vec();
        }
        let mut app = App::new(
            Arc::clone(&shared),
            TuiOptions {
                ascii,
                plain: false,
                mask_public_ip,
                profile_dir_override: None,
                service_installed: false,
                elevated: true,
                request_elevation: None,
            },
        );
        app.help = help;
        app.details = details;
        app.validate_selection(view);
        let backend = ratatui::backend::TestBackend::new(140, 40);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| app.draw(f, view, conn, logs)).unwrap();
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
    fn raw_connection_error_is_only_shown_in_details() {
        use crate::i18n::{with_test_lang, Lang};
        let raw = "Access is denied. (os error 5)";
        let view = sample_view();
        let conn = ConnectionView {
            state: ConnectionState::ElevationNeeded(i18n::connection_service_elevation()),
            service_installed: true,
            elevated: false,
            notice: Some(i18n::connection_service_notice()),
            detail: Some(raw.to_string()),
        };
        let rich = with_test_lang(Lang::En, || {
            render_to_text_help(&view, &conn, &[], true, false, false, false)
        });
        assert!(
            !rich.contains(raw),
            "raw error leaked into main view: {rich}"
        );
        assert!(rich.contains("administrator permission"), "{rich}");
        assert!(rich.contains("d details"), "{rich}");
        assert!(rich.contains("? help"), "{rich}");
        assert!(rich.contains("q / Esc quit"), "{rich}");
        let help = with_test_lang(Lang::En, || {
            render_to_text_help(&view, &conn, &[], true, false, true, false)
        });
        assert!(help.contains("Keyboard & mouse"), "{help}");
        assert!(help.contains("back one layer / close screen"), "{help}");
        assert!(help.contains("close screen / quit program"), "{help}");
        assert!(!help.contains("Detail: Access is denied."), "{help}");
        assert!(!help.contains(raw), "{help}");
        let details = with_test_lang(Lang::En, || {
            render_to_text_help(&view, &conn, &[], true, false, false, true)
        });
        assert!(details.contains("Details"), "{details}");
        assert!(details.contains("Detail: Access is denied."), "{details}");
        assert!(details.contains("Esc back"), "{details}");
        assert!(details.contains("q quit"), "{details}");
        let plain = with_test_lang(Lang::En, || plain_text(&view, &conn, &[], None, false));
        assert!(!plain.contains(raw), "raw error leaked into plain: {plain}");
        assert!(
            plain.contains("NOTICE: Service live data requires administrator permission"),
            "{plain}"
        );

        let tr_plain = with_test_lang(Lang::Tr, || {
            let tr_conn = ConnectionView {
                state: ConnectionState::ElevationNeeded(i18n::connection_service_elevation()),
                service_installed: true,
                elevated: false,
                notice: Some(i18n::connection_service_notice()),
                detail: Some(raw.to_string()),
            };
            plain_text(&view, &tr_conn, &[], None, false)
        });
        assert!(!tr_plain.contains(raw), "{tr_plain}");
        assert!(
            tr_plain.contains("BİLDİRİM: Canlı hizmet verileri için yönetici izni gerekiyor"),
            "{tr_plain}"
        );
    }

    #[test]
    fn raw_lookup_error_is_only_shown_in_details() {
        use crate::i18n::{with_test_lang, Lang};
        let raw = "upstream DNS timeout (os error 11001)";
        let mut view = sample_view();
        view.isps[0].detected = false;
        let meta = view.isps[0].networks[0].meta.as_mut().unwrap();
        meta.lookup = "failed".into();
        meta.lookup_error = Some(raw.into());
        let conn = ConnectionView::default();
        let rich = with_test_lang(Lang::En, || {
            render_to_text_help(&view, &conn, &[], true, false, false, false)
        });
        assert!(!rich.contains(raw), "raw lookup error leaked: {rich}");
        assert!(
            rich.contains("ISP label lookup failed; showing network fallback"),
            "{rich}"
        );
        let details = with_test_lang(Lang::En, || {
            render_to_text_help(&view, &conn, &[], true, false, false, true)
        });
        assert!(details.contains("Details"), "{details}");
        assert!(details.contains("upstream DNS timeout"), "{details}");
        let plain = with_test_lang(Lang::En, || plain_text(&view, &conn, &[], Some(0), false));
        assert!(!plain.contains(raw), "{plain}");
    }

    #[test]
    fn hostile_profile_strings_are_sanitized_in_rich_and_plain_renderers() {
        let hostile = "\x1b[31mEVIL\x1b[0m\x1b]0;title\x07\u{202e}\r\nNEXT";
        let mut view = sample_view();
        view.isps[0].name = format!("ISP {hostile}");
        view.isps[0].source = hostile.into();
        view.isps[0].asn = Some(hostile.into());
        view.isps[0].detected = false;
        let net = &mut view.isps[0].networks[0];
        net.net_key = hostile.into();
        net.profile_paths = vec![format!("C:\\profiles\\{hostile}.json")];
        let meta = net.meta.as_mut().unwrap();
        meta.lookup = "failed".into();
        meta.lookup_error = Some(hostile.into());
        meta.source = hostile.into();
        let site = &mut net.sites[0];
        site.host = format!("host-{hostile}.example");
        site.active_strategy = Some(format!("strat-{hostile}"));
        site.learned_via = Some(bosphorus_core::LearnedVia::Inherited {
            parent: hostile.into(),
        });
        let conn = ConnectionView {
            state: ConnectionState::Live(LiveSource::Service),
            service_installed: true,
            elevated: true,
            notice: None,
            detail: None,
        };
        let logs = vec![format!("log {hostile}")];
        let rich = render_to_text(&view, &conn, &logs, true);
        let plain = plain_text(&view, &conn, &logs, Some(0), false);
        for text in [&rich, &plain] {
            assert!(text.contains("EVIL"), "sanitized text missing: {text}");
            assert!(!text.contains('\x1b'), "ESC leaked: {text:?}");
            assert!(!text.contains('\x07'), "BEL leaked: {text:?}");
            assert!(!text.contains('\u{202e}'), "bidi control leaked: {text:?}");
        }
    }

    #[test]
    fn detail_view_renders_friendly_empty_site_state() {
        let mut view = sample_view();
        view.isps[0].networks[0].sites.clear();
        let conn = ConnectionView {
            state: ConnectionState::FilesOnly("no live engine".into()),
            service_installed: false,
            elevated: false,
            notice: None,
            detail: None,
        };
        let text = render_to_text(&view, &conn, &[], true);
        assert!(
            text.contains("No sites learned yet for this ISP."),
            "{text}"
        );
        assert!(text.contains("SAVED PROFILES"), "{text}");
    }

    #[test]
    fn plain_loops_reprompt_on_empty_input_and_stop_on_closed_stdin() {
        use std::io::Cursor;

        let mut reader = Cursor::new(b"\n\n".to_vec());
        let mut prompts = 0;
        let select = next_plain_select(&mut reader, 2, || prompts += 1);
        assert_eq!(select, None);
        assert_eq!(
            prompts, 3,
            "two empty lines re-prompt twice, then EOF quits the loop"
        );

        let mut reader = Cursor::new(b"bad\n1\n".to_vec());
        let mut prompts = 0;
        let select = next_plain_select(&mut reader, 2, || prompts += 1);
        assert_eq!(select, Some(PlainSelect::Show(0)));
        assert_eq!(prompts, 2);

        let mut reader = Cursor::new(b"3\nq\n".to_vec());
        let mut prompts = 0;
        let select = next_plain_select(&mut reader, 2, || prompts += 1);
        assert_eq!(select, Some(PlainSelect::Quit));
        assert_eq!(prompts, 2);

        let mut reader = Cursor::new(b"\n".to_vec());
        let mut prompts = 0;
        let paused = next_plain_pause(&mut reader, || prompts += 1);
        assert_eq!(paused, Some(PlainContinue::Continue));
        assert_eq!(prompts, 1);

        let mut reader = Cursor::new(b"maybe\n\n".to_vec());
        let mut prompts = 0;
        let paused = next_plain_pause(&mut reader, || prompts += 1);
        assert_eq!(paused, Some(PlainContinue::Continue));
        assert_eq!(prompts, 2, "invalid pause input re-prompts");

        let mut reader = Cursor::new(Vec::new());
        let mut prompts = 0;
        let paused = next_plain_pause(&mut reader, || prompts += 1);
        assert_eq!(paused, None);
        assert_eq!(prompts, 1, "closed stdin ends the pause loop");

        let mut reader = Cursor::new(b"q\n".to_vec());
        assert_eq!(
            next_plain_pause(&mut reader, || {}),
            Some(PlainContinue::Quit)
        );
    }

    #[test]
    fn profile_viewer_keys_follow_shared_map() {
        use crate::i18n::{with_test_lang, Lang};
        use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

        with_test_lang(Lang::En, || {
            let shared = Arc::new(Shared::new(false, true));
            let new_app = || {
                App::new(
                    Arc::clone(&shared),
                    TuiOptions {
                        ascii: true,
                        plain: false,
                        mask_public_ip: false,
                        profile_dir_override: None,
                        service_installed: false,
                        elevated: true,
                        request_elevation: None,
                    },
                )
            };
            let press = |app: &mut App, code: KeyCode| {
                app.handle_key(KeyEvent::new(code, KeyModifiers::empty()));
            };

            let mut app = new_app();
            press(&mut app, KeyCode::Enter);
            assert!(!app.exit, "Enter no longer closes the screen");
            press(&mut app, KeyCode::Char('?'));
            assert!(app.help && !app.details);
            press(&mut app, KeyCode::Esc);
            assert!(!app.help && !app.exit, "Esc closes help only");
            press(&mut app, KeyCode::Char('d'));
            assert!(app.details && !app.help);
            press(&mut app, KeyCode::Char('d'));
            assert!(!app.details && !app.exit, "d goes back from details");
            press(&mut app, KeyCode::Char('q'));
            assert!(app.exit, "q closes the profile viewer");

            let mut app = new_app();
            press(&mut app, KeyCode::Esc);
            assert!(app.exit, "Esc at top level closes the profile viewer");

            let mut app = new_app();
            press(&mut app, KeyCode::Char('?'));
            press(&mut app, KeyCode::Char('q'));
            assert!(app.exit, "q quits from the help overlay");

            let mut app = new_app();
            press(&mut app, KeyCode::Char('d'));
            press(&mut app, KeyCode::Char('q'));
            assert!(app.exit, "q quits from the details overlay");
        });
    }

    #[test]
    fn mouse_clicks_and_wheel_still_drive_selection_and_scroll() {
        use crate::i18n::{with_test_lang, Lang};
        use crossterm::event::{MouseButton, MouseEventKind};

        with_test_lang(Lang::En, || {
            let view = sample_view();
            let conn = ConnectionView {
                state: ConnectionState::Live(LiveSource::Service),
                service_installed: true,
                elevated: true,
                notice: None,
                detail: None,
            };
            let logs: Vec<String> = (0..60).map(|i| format!("[live] line {i}")).collect();
            let shared = Arc::new(Shared::new(false, true));
            {
                let mut st = shared.state.lock().unwrap();
                st.view = view.clone();
                st.connection = conn.clone();
                st.logs = logs.clone();
            }
            let mut app = App::new(
                Arc::clone(&shared),
                TuiOptions {
                    ascii: true,
                    plain: false,
                    mask_public_ip: false,
                    profile_dir_override: None,
                    service_installed: false,
                    elevated: true,
                    request_elevation: None,
                },
            );
            app.validate_selection(&view);
            let mut terminal = Terminal::new(ratatui::backend::TestBackend::new(140, 34)).unwrap();
            terminal.draw(|f| app.draw(f, &view, &conn, &logs)).unwrap();

            let logs_rect = app.last_logs_rect;
            app.handle_mouse(MouseEventKind::ScrollUp, logs_rect.x + 1, logs_rect.y + 1);
            assert_eq!(app.focus, Focus::Logs);
            assert_eq!(app.log_scroll, 3);
            app.handle_mouse(MouseEventKind::ScrollDown, logs_rect.x + 1, logs_rect.y + 1);
            assert_eq!(app.log_scroll, 0);

            let site_rect = app
                .hits
                .iter()
                .find(|hit| matches!(hit.kind, HitKind::Site(0)))
                .expect("site hit")
                .rect;
            app.handle_mouse(
                MouseEventKind::Down(MouseButton::Left),
                site_rect.x + 1,
                site_rect.y,
            );
            assert_eq!(app.focus, Focus::Sites);
            assert_eq!(app.selected_site, 0);

            let sidebar = app.last_sidebar_rect;
            app.handle_mouse(MouseEventKind::ScrollUp, sidebar.x + 1, sidebar.y + 1);
            assert_eq!(app.focus, Focus::Isps);
        });
    }
}
