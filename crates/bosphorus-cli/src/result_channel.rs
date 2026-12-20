//! One-way elevated-result channel for service actions.
//!
//! Parent creates a random, single-instance named pipe whose DACL allows only
//! LocalSystem, Administrators and the launching user. The elevated child
//! connects as write client, writes one bounded JSON report, and exits. The
//! parent verifies the pipe client PID against the PID returned by
//! `ShellExecuteExW`; a mismatch disconnects that client and continues
//! listening until the deadline or child exit.
//!
//! Reports are display-only. Callers verify authoritative SCM state separately.

use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use bosphorus_ui::action_report::ActionReport;
use serde::{Deserialize, Serialize};
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, GetLastError, BOOL, ERROR_BROKEN_PIPE, ERROR_CANCELLED, ERROR_IO_PENDING,
    ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, ERROR_PIPE_LISTENING, GENERIC_WRITE, HANDLE, HLOCAL,
    WAIT_OBJECT_0, WAIT_TIMEOUT, WIN32_ERROR,
};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
};
use windows::Win32::Security::Cryptography::{
    BCryptGenRandom, BCRYPT_ALG_HANDLE, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
};
use windows::Win32::Security::{
    GetTokenInformation, TokenUser, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY,
    TOKEN_USER,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FlushFileBuffers, ReadFile, WriteFile, FILE_ATTRIBUTE_NORMAL,
    FILE_FLAGS_AND_ATTRIBUTES, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED,
    FILE_SHARE_MODE, OPEN_EXISTING, PIPE_ACCESS_INBOUND,
};
use windows::Win32::System::Memory::LocalFree;
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    NAMED_PIPE_MODE, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetProcessId, OpenProcessToken, WaitForSingleObject, INFINITE,
};
use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows::Win32::UI::Shell::{
    ShellExecuteExW, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
};
use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;

pub const RESULT_PROTOCOL_VERSION: u32 = 1;
pub const MAX_REPORT_BYTES: usize = 64 * 1024;

const PIPE_BUFFER: u32 = 8 * 1024;
const WAIT_SLICE_MS: u32 = 50;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireActionReport {
    pub version: u32,
    pub action: String,
    pub report: ActionReport,
}

#[derive(Debug)]
pub enum ReportParseError {
    TooLarge(usize),
    InvalidUtf8,
    InvalidJson(String),
    UnsupportedVersion(u32),
    ActionMismatch { expected: String, got: String },
}

impl std::fmt::Display for ReportParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReportParseError::TooLarge(n) => write!(f, "report too large: {n} bytes"),
            ReportParseError::InvalidUtf8 => write!(f, "report is not valid UTF-8"),
            ReportParseError::InvalidJson(e) => write!(f, "invalid report JSON: {e}"),
            ReportParseError::UnsupportedVersion(v) => {
                write!(f, "unsupported report protocol version {v}")
            }
            ReportParseError::ActionMismatch { expected, got } => {
                write!(f, "report action mismatch: expected {expected}, got {got}")
            }
        }
    }
}

impl std::error::Error for ReportParseError {}

pub fn parse_wire_report(
    bytes: &[u8],
    expected_action: &str,
) -> Result<ActionReport, ReportParseError> {
    if bytes.len() > MAX_REPORT_BYTES {
        return Err(ReportParseError::TooLarge(bytes.len()));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| ReportParseError::InvalidUtf8)?;
    let line = text
        .split_once('\n')
        .map(|(line, _)| line.trim_end_matches('\r'))
        .unwrap_or_else(|| text.trim_end_matches(['\r', '\n']));
    let wire: WireActionReport =
        serde_json::from_str(line).map_err(|e| ReportParseError::InvalidJson(e.to_string()))?;
    if wire.version != RESULT_PROTOCOL_VERSION {
        return Err(ReportParseError::UnsupportedVersion(wire.version));
    }
    if wire.action != expected_action {
        return Err(ReportParseError::ActionMismatch {
            expected: expected_action.to_string(),
            got: wire.action,
        });
    }
    Ok(wire.report)
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn wide_os(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

fn last_error() -> WIN32_ERROR {
    unsafe { GetLastError() }
}

fn win_code(err: windows::core::Error) -> u32 {
    (err.code().0 as u32) & 0xFFFF
}

struct OwnedHandle(HANDLE);

impl OwnedHandle {
    fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

struct PipeSecurity {
    sd: PSECURITY_DESCRIPTOR,
}

impl PipeSecurity {
    fn new() -> io::Result<Self> {
        let sddl = format!("D:P(A;;GA;;;SY)(A;;GA;;;BA){}", user_ace());
        let wide_sddl = wide(&sddl);
        let mut sd = PSECURITY_DESCRIPTOR::default();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(wide_sddl.as_ptr()),
                1,
                &mut sd,
                None,
            )
        };
        if !ok.as_bool() || sd.is_invalid() {
            return Err(io::Error::other(format!(
                "failed to build result-pipe security descriptor: {}",
                last_error().0
            )));
        }
        Ok(Self { sd })
    }

    fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.sd.0,
            bInheritHandle: BOOL(0),
        }
    }
}

impl Drop for PipeSecurity {
    fn drop(&mut self) {
        if !self.sd.is_invalid() {
            unsafe {
                let _ = LocalFree(HLOCAL(self.sd.0 as isize));
            }
        }
    }
}

fn current_user_sid_string() -> Option<String> {
    unsafe {
        let mut token = HANDLE::default();
        if !OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).as_bool() {
            return None;
        }
        let mut len = 0u32;
        let _ = GetTokenInformation(token, TokenUser, None, 0, &mut len);
        if len == 0 {
            let _ = CloseHandle(token);
            return None;
        }
        let mut buf = vec![0u8; len as usize];
        let ok = GetTokenInformation(
            token,
            TokenUser,
            Some(buf.as_mut_ptr().cast()),
            len,
            &mut len,
        );
        let _ = CloseHandle(token);
        if !ok.as_bool() {
            return None;
        }
        let user = &*(buf.as_ptr() as *const TOKEN_USER);
        let mut sid_str = PWSTR::null();
        if !ConvertSidToStringSidW(user.User.Sid, &mut sid_str).as_bool() {
            return None;
        }
        let sid = sid_str.to_string().ok();
        let _ = LocalFree(HLOCAL(sid_str.0 as isize));
        sid
    }
}

fn user_ace() -> String {
    match current_user_sid_string() {
        Some(sid) if !sid.is_empty() => format!("(A;;GA;;;{sid})"),
        _ => String::new(),
    }
}

#[cfg(test)]
fn sddl_preview_for_tests() -> String {
    format!("D:P(A;;GA;;;SY)(A;;GA;;;BA){}", user_ace())
}

fn random_hex_token() -> io::Result<String> {
    let mut bytes = [0u8; 32];
    unsafe {
        BCryptGenRandom(
            BCRYPT_ALG_HANDLE::default(),
            &mut bytes,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    }
    .map_err(|e| io::Error::other(format!("BCryptGenRandom failed: {e}")))?;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    Ok(out)
}

pub fn random_pipe_name() -> io::Result<String> {
    let token = random_hex_token()?;
    Ok(format!(r"\\.\pipe\bosphorus-result-{token}"))
}

pub struct ResultPipe {
    handle: OwnedHandle,
    path: String,
}

impl ResultPipe {
    pub fn create() -> io::Result<Self> {
        let path = random_pipe_name()?;
        let security = PipeSecurity::new()?;
        let sa = security.attributes();
        let name = wide(&path);
        let open_mode = FILE_FLAGS_AND_ATTRIBUTES(
            PIPE_ACCESS_INBOUND.0 | FILE_FLAG_FIRST_PIPE_INSTANCE.0 | FILE_FLAG_OVERLAPPED.0,
        );
        let pipe_mode = NAMED_PIPE_MODE(
            PIPE_TYPE_BYTE.0 | PIPE_READMODE_BYTE.0 | PIPE_WAIT.0 | PIPE_REJECT_REMOTE_CLIENTS.0,
        );
        let handle = unsafe {
            CreateNamedPipeW(
                PCWSTR(name.as_ptr()),
                open_mode,
                pipe_mode,
                1,
                PIPE_BUFFER,
                PIPE_BUFFER,
                0,
                Some(&sa),
            )
        };
        if handle.is_invalid() {
            return Err(io::Error::other(format!(
                "CreateNamedPipeW failed: {}",
                last_error().0
            )));
        }
        Ok(Self {
            handle: OwnedHandle(handle),
            path,
        })
    }

    pub fn path(&self) -> &str {
        &self.path
    }
}

fn open_child_client(path: &str, timeout: Duration) -> io::Result<OwnedHandle> {
    let name = wide(path);
    let deadline = Instant::now() + timeout;
    loop {
        let res = unsafe {
            CreateFileW(
                PCWSTR(name.as_ptr()),
                GENERIC_WRITE.0,
                FILE_SHARE_MODE(0),
                None,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                None,
            )
        };
        match res {
            Ok(handle) => return Ok(OwnedHandle(handle)),
            Err(e) => {
                let code = win_code(e);
                if code == ERROR_PIPE_BUSY.0 || code == 2 {
                    if Instant::now() >= deadline {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            format!("timed out connecting to result pipe: {code}"),
                        ));
                    }
                    thread::sleep(Duration::from_millis(25));
                    continue;
                }
                return Err(io::Error::other(format!(
                    "CreateFileW result pipe failed: {code}"
                )));
            }
        }
    }
}

fn write_all(handle: HANDLE, bytes: &[u8]) -> io::Result<()> {
    let mut offset = 0usize;
    while offset < bytes.len() {
        let mut wrote = 0u32;
        let ok = unsafe { WriteFile(handle, Some(&bytes[offset..]), Some(&mut wrote), None) };
        if !ok.as_bool() || wrote == 0 {
            return Err(io::Error::other(format!(
                "WriteFile result pipe failed: {}",
                last_error().0
            )));
        }
        offset += wrote as usize;
    }
    Ok(())
}

pub fn send_action_report(
    pipe_path: &str,
    action: &str,
    report: ActionReport,
    timeout: Duration,
) -> io::Result<()> {
    let wire = WireActionReport {
        version: RESULT_PROTOCOL_VERSION,
        action: action.to_string(),
        report,
    };
    let mut bytes = serde_json::to_vec(&wire).map_err(io::Error::other)?;
    if bytes.len() > MAX_REPORT_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "action report exceeds result channel limit",
        ));
    }
    bytes.push(b'\n');
    let handle = open_child_client(pipe_path, timeout)?;
    write_all(handle.raw(), &bytes)?;
    let _ = unsafe { FlushFileBuffers(handle.raw()) };
    Ok(())
}

pub struct ChildProcess {
    handle: HANDLE,
    pid: u32,
}

// Windows process handles are kernel objects usable from any thread.
unsafe impl Send for ChildProcess {}
unsafe impl Sync for ChildProcess {}

impl ChildProcess {
    pub fn pid(&self) -> u32 {
        self.pid
    }

    fn is_exited(&self) -> bool {
        unsafe { WaitForSingleObject(self.handle, 0) == WAIT_OBJECT_0 }
    }

    fn wait_bounded(&self, timeout: Duration) -> bool {
        let ms = timeout.as_millis().min(u32::MAX as u128) as u32;
        unsafe { WaitForSingleObject(self.handle, ms) == WAIT_OBJECT_0 }
    }
}

impl Drop for ChildProcess {
    fn drop(&mut self) {
        if self.handle.is_invalid() {
            return;
        }
        if self.is_exited() {
            unsafe {
                let _ = CloseHandle(self.handle);
            }
            return;
        }
        // Keep the handle open until the child actually exits, even if the
        // caller timed out, so the PID cannot be reused while still referenced.
        let raw = self.handle.0;
        let _ = thread::Builder::new()
            .name("bosphorus-child-reaper".into())
            .spawn(move || {
                let handle = HANDLE(raw);
                unsafe {
                    let _ = WaitForSingleObject(handle, INFINITE);
                    let _ = CloseHandle(handle);
                }
            });
    }
}

pub struct LaunchedChild {
    process: Arc<ChildProcess>,
}

impl LaunchedChild {
    pub fn pid(&self) -> u32 {
        self.process.pid()
    }

    pub fn process(&self) -> Arc<ChildProcess> {
        Arc::clone(&self.process)
    }
}

#[derive(Debug)]
pub enum LaunchError {
    Cancelled,
    Failed(String),
}

impl std::fmt::Display for LaunchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LaunchError::Cancelled => write!(f, "UAC elevation was cancelled"),
            LaunchError::Failed(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for LaunchError {}

pub fn launch_elevated(
    exe: &std::path::Path,
    args: &[OsString],
) -> Result<LaunchedChild, LaunchError> {
    launch_with_verb(exe, args, Some("runas"))
}

fn launch_with_verb(
    exe: &std::path::Path,
    args: &[OsString],
    verb: Option<&str>,
) -> Result<LaunchedChild, LaunchError> {
    let params = shell_parameters(args);
    let verb_w = verb.map(wide);
    let exe_w = wide_os(exe.as_os_str());
    let params_w = wide(&params);
    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        lpVerb: verb_w
            .as_ref()
            .map(|v| PCWSTR(v.as_ptr()))
            .unwrap_or(PCWSTR::null()),
        lpFile: PCWSTR(exe_w.as_ptr()),
        lpParameters: PCWSTR(params_w.as_ptr()),
        lpDirectory: PCWSTR::null(),
        nShow: SW_HIDE.0 as i32,
        ..Default::default()
    };
    let ok = unsafe { ShellExecuteExW(&mut info) };
    if !ok.as_bool() {
        let err = last_error();
        if err == ERROR_CANCELLED {
            return Err(LaunchError::Cancelled);
        }
        return Err(LaunchError::Failed(format!(
            "ShellExecuteExW(runas) failed: {}",
            err.0
        )));
    }
    if info.hProcess.is_invalid() {
        return Err(LaunchError::Failed(
            "ShellExecuteExW(runas) returned no process handle".to_string(),
        ));
    }
    let pid = unsafe { GetProcessId(info.hProcess) };
    if pid == 0 {
        unsafe {
            let _ = CloseHandle(info.hProcess);
        }
        return Err(LaunchError::Failed(
            "could not read elevated process pid".to_string(),
        ));
    }
    Ok(LaunchedChild {
        process: Arc::new(ChildProcess {
            handle: info.hProcess,
            pid,
        }),
    })
}

pub(crate) fn quote_shell_arg(arg: &str) -> String {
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

pub(crate) fn shell_parameters(args: &[OsString]) -> String {
    args.iter()
        .map(|a| quote_shell_arg(&a.to_string_lossy()))
        .collect::<Vec<_>>()
        .join(" ")
}

#[derive(Debug)]
pub enum ChannelOutcome {
    Report {
        report: ActionReport,
        rejected_clients: u32,
    },
    Timeout {
        rejected_clients: u32,
    },
    ChildExitedWithoutReport {
        rejected_clients: u32,
    },
    InvalidReport {
        rejected_clients: u32,
    },
    IoError {
        rejected_clients: u32,
    },
}

impl ChannelOutcome {
    pub fn rejected_clients(&self) -> u32 {
        match self {
            ChannelOutcome::Report {
                rejected_clients, ..
            }
            | ChannelOutcome::Timeout {
                rejected_clients, ..
            }
            | ChannelOutcome::ChildExitedWithoutReport {
                rejected_clients, ..
            }
            | ChannelOutcome::InvalidReport {
                rejected_clients, ..
            }
            | ChannelOutcome::IoError {
                rejected_clients, ..
            } => *rejected_clients,
        }
    }
}

enum ServerResult {
    Report(ActionReport),
    Timeout,
    ChildExitedBeforeReport,
    Invalid,
    Io,
}

enum WaitResult {
    Complete,
    Timeout,
    ChildExited,
    Error(String),
}

fn wait_overlapped(
    handle: HANDLE,
    deadline: Instant,
    child_exited: &dyn Fn() -> bool,
) -> WaitResult {
    loop {
        if child_exited() {
            return WaitResult::ChildExited;
        }
        let now = Instant::now();
        if now >= deadline {
            return WaitResult::Timeout;
        }
        let remaining = deadline.saturating_duration_since(now);
        let slice = remaining.as_millis().min(WAIT_SLICE_MS as u128).max(1) as u32;
        let wait = unsafe { WaitForSingleObject(handle, slice) };
        if wait == WAIT_OBJECT_0 {
            return WaitResult::Complete;
        }
        if wait != WAIT_TIMEOUT {
            return WaitResult::Error(format!("WaitForSingleObject failed: {}", wait.0));
        }
    }
}

fn connect_once(handle: HANDLE, deadline: Instant, child_exited: &dyn Fn() -> bool) -> WaitResult {
    let mut ov = OVERLAPPED::default();
    let ok = unsafe { ConnectNamedPipe(handle, Some(&mut ov)) };
    if ok.as_bool() {
        return WaitResult::Complete;
    }
    let code = last_error();
    if code == ERROR_PIPE_CONNECTED {
        return WaitResult::Complete;
    }
    if code == ERROR_IO_PENDING {
        return match wait_overlapped(handle, deadline, child_exited) {
            WaitResult::Complete => {
                let mut bytes = 0u32;
                let ok = unsafe { GetOverlappedResult(handle, &ov, &mut bytes, false) };
                if ok.as_bool() || last_error() == ERROR_PIPE_CONNECTED {
                    WaitResult::Complete
                } else {
                    let code = last_error();
                    let _ = unsafe { CancelIoEx(handle, Some(&ov)) };
                    WaitResult::Error(format!("ConnectNamedPipe completion failed: {}", code.0))
                }
            }
            WaitResult::Timeout => {
                let _ = unsafe { CancelIoEx(handle, Some(&ov)) };
                WaitResult::Timeout
            }
            WaitResult::ChildExited => {
                let _ = unsafe { CancelIoEx(handle, Some(&ov)) };
                WaitResult::ChildExited
            }
            WaitResult::Error(msg) => {
                let _ = unsafe { CancelIoEx(handle, Some(&ov)) };
                WaitResult::Error(msg)
            }
        };
    }
    if code == ERROR_PIPE_LISTENING {
        thread::sleep(Duration::from_millis(25));
        return WaitResult::Timeout;
    }
    WaitResult::Error(format!("ConnectNamedPipe failed: {}", code.0))
}

fn read_report_bytes(handle: HANDLE, deadline: Instant) -> Result<Vec<u8>, (bool, String)> {
    let mut out: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if Instant::now() >= deadline {
            return Err((true, "timed out reading elevated helper report".to_string()));
        }
        let mut ov = OVERLAPPED::default();
        let mut immediate = 0u32;
        let ok = unsafe {
            ReadFile(
                handle,
                Some(chunk.as_mut_ptr().cast()),
                chunk.len() as u32,
                Some(&mut immediate),
                Some(&mut ov),
            )
        };
        let n = if ok.as_bool() {
            immediate
        } else {
            let code = last_error();
            if code == ERROR_BROKEN_PIPE {
                break;
            }
            if code == ERROR_IO_PENDING {
                loop {
                    let now = Instant::now();
                    if now >= deadline {
                        let _ = unsafe { CancelIoEx(handle, Some(&ov)) };
                        return Err((true, "timed out reading elevated helper report".to_string()));
                    }
                    let remaining = deadline.saturating_duration_since(now);
                    let slice = remaining.as_millis().min(WAIT_SLICE_MS as u128).max(1) as u32;
                    let wait = unsafe { WaitForSingleObject(handle, slice) };
                    if wait == WAIT_OBJECT_0 {
                        break;
                    }
                    if wait != WAIT_TIMEOUT {
                        let _ = unsafe { CancelIoEx(handle, Some(&ov)) };
                        return Err((false, format!("WaitForSingleObject failed: {}", wait.0)));
                    }
                }
                let mut bytes = 0u32;
                let ok = unsafe { GetOverlappedResult(handle, &ov, &mut bytes, false) };
                if !ok.as_bool() {
                    let code = last_error();
                    if code == ERROR_BROKEN_PIPE {
                        break;
                    }
                    return Err((false, format!("GetOverlappedResult failed: {}", code.0)));
                }
                bytes
            } else {
                return Err((false, format!("ReadFile result pipe failed: {}", code.0)));
            }
        };
        if n == 0 {
            break;
        }
        out.extend_from_slice(&chunk[..n as usize]);
        if out.len() > MAX_REPORT_BYTES {
            return Err((
                false,
                format!("elevated helper report exceeds {MAX_REPORT_BYTES} bytes"),
            ));
        }
        if out.contains(&b'\n') {
            break;
        }
    }
    Ok(out)
}

fn server_phase(
    handle: HANDLE,
    expected_pid: u32,
    expected_action: &str,
    deadline: Instant,
    child_exited: &dyn Fn() -> bool,
) -> (ServerResult, u32) {
    let mut rejected = 0u32;
    loop {
        if child_exited() {
            return (ServerResult::ChildExitedBeforeReport, rejected);
        }
        if Instant::now() >= deadline {
            return (ServerResult::Timeout, rejected);
        }
        match connect_once(handle, deadline, child_exited) {
            WaitResult::Complete => {}
            WaitResult::Timeout => {
                if Instant::now() >= deadline {
                    return (ServerResult::Timeout, rejected);
                }
                continue;
            }
            WaitResult::ChildExited => {
                return (ServerResult::ChildExitedBeforeReport, rejected);
            }
            WaitResult::Error(_) => return (ServerResult::Io, rejected),
        }

        let mut client_pid = 0u32;
        let ok = unsafe { GetNamedPipeClientProcessId(handle, &mut client_pid) };
        if !ok.as_bool() || client_pid != expected_pid {
            rejected = rejected.saturating_add(1);
            let _ = unsafe { DisconnectNamedPipe(handle) };
            continue;
        }

        let bytes = match read_report_bytes(handle, deadline) {
            Ok(bytes) => bytes,
            Err((true, _)) => return (ServerResult::Timeout, rejected),
            Err((false, _)) => return (ServerResult::Io, rejected),
        };
        let _ = unsafe { DisconnectNamedPipe(handle) };
        if bytes.is_empty() {
            return (ServerResult::ChildExitedBeforeReport, rejected);
        }
        return match parse_wire_report(&bytes, expected_action) {
            Ok(report) => (ServerResult::Report(report), rejected),
            Err(_) => (ServerResult::Invalid, rejected),
        };
    }
}

const DEFAULT_PIPE_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_CHILD_EXIT_TIMEOUT: Duration = Duration::from_secs(5);

pub struct PendingAction {
    rx: Receiver<ChannelOutcome>,
    join: Option<JoinHandle<()>>,
}

impl PendingAction {
    pub fn wait_bounded(mut self, timeout: Duration) -> ChannelOutcome {
        match self.rx.recv_timeout(timeout) {
            Ok(outcome) => {
                if let Some(join) = self.join.take() {
                    let _ = join.join();
                }
                outcome
            }
            Err(_) => ChannelOutcome::Timeout {
                rejected_clients: 0,
            },
        }
    }
}

pub fn start_result_channel(
    pipe: ResultPipe,
    child: LaunchedChild,
    expected_action: String,
) -> PendingAction {
    let process = child.process();
    let pid = child.pid();
    let (tx, rx) = mpsc::channel();
    let worker_process = Arc::clone(&process);
    let join = thread::Builder::new()
        .name("bosphorus-result-channel".into())
        .spawn(move || {
            let deadline = Instant::now() + DEFAULT_PIPE_TIMEOUT;
            let handle = pipe.handle.raw();
            let exited = || worker_process.is_exited();
            let (result, rejected) = server_phase(handle, pid, &expected_action, deadline, &exited);
            let _ = worker_process.wait_bounded(DEFAULT_CHILD_EXIT_TIMEOUT);
            let outcome = match result {
                ServerResult::Report(report) => ChannelOutcome::Report {
                    report,
                    rejected_clients: rejected,
                },
                ServerResult::Timeout => ChannelOutcome::Timeout {
                    rejected_clients: rejected,
                },
                ServerResult::ChildExitedBeforeReport => ChannelOutcome::ChildExitedWithoutReport {
                    rejected_clients: rejected,
                },
                ServerResult::Invalid => ChannelOutcome::InvalidReport {
                    rejected_clients: rejected,
                },
                ServerResult::Io => ChannelOutcome::IoError {
                    rejected_clients: rejected,
                },
            };
            let _ = tx.send(outcome);
        })
        .ok();
    PendingAction { rx, join }
}

pub fn default_wait_timeout() -> Duration {
    DEFAULT_PIPE_TIMEOUT + DEFAULT_CHILD_EXIT_TIMEOUT + Duration::from_secs(2)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bosphorus_ui::action_report::ActionOutcome;
    use bosphorus_ui::components::{Step, StepStatus};

    fn sample_report() -> ActionReport {
        ActionReport {
            action: "Start service".into(),
            outcome: ActionOutcome::Success,
            summary: "Service started.".into(),
            steps: vec![Step::new("Start", StepStatus::Ok)],
            details: vec![("SCM state".into(), "Running".into())],
            notes: vec![],
        }
    }

    #[test]
    fn pipe_name_is_random_and_prefixed() {
        let a = random_pipe_name().unwrap();
        let b = random_pipe_name().unwrap();
        assert!(a.starts_with(r"\\.\pipe\bosphorus-result-"));
        assert_eq!(a.len(), r"\\.\pipe\bosphorus-result-".len() + 64);
        assert_ne!(a, b);
        assert!(a
            .rsplit('-')
            .next()
            .unwrap()
            .chars()
            .all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn sddl_has_restrictive_admin_system_and_user_aces() {
        let sddl = sddl_preview_for_tests();
        assert!(sddl.starts_with("D:P"));
        assert!(sddl.contains("(A;;GA;;;SY)"), "{sddl}");
        assert!(sddl.contains("(A;;GA;;;BA)"), "{sddl}");
        assert!(!sddl.contains(";;;WD)"), "{sddl}");
        assert!(current_user_sid_string().is_some_and(|s| s.starts_with("S-1-")));
    }

    #[test]
    fn report_schema_rejects_bad_version_action_size_and_unknown_fields() {
        let wire = WireActionReport {
            version: RESULT_PROTOCOL_VERSION,
            action: "install".into(),
            report: sample_report(),
        };
        let mut bytes = serde_json::to_vec(&wire).unwrap();
        bytes.push(b'\n');
        assert_eq!(
            parse_wire_report(&bytes, "install").unwrap(),
            sample_report()
        );
        assert!(matches!(
            parse_wire_report(&bytes, "start"),
            Err(ReportParseError::ActionMismatch { .. })
        ));
        let mut bad_version = wire.clone();
        bad_version.version = 99;
        let bytes = serde_json::to_vec(&bad_version).unwrap();
        assert!(matches!(
            parse_wire_report(&bytes, "install"),
            Err(ReportParseError::UnsupportedVersion(99))
        ));
        let json = String::from_utf8(bytes).unwrap();
        let extra = json.replacen("\"version\"", "\"extra\":1,\"version\"", 1);
        assert!(matches!(
            parse_wire_report(extra.as_bytes(), "install"),
            Err(ReportParseError::InvalidJson(_))
        ));
        let oversized = vec![b' '; MAX_REPORT_BYTES + 1];
        assert!(matches!(
            parse_wire_report(&oversized, "install"),
            Err(ReportParseError::TooLarge(_))
        ));
    }

    #[test]
    fn pipe_round_trip_verifies_client_pid() {
        let pipe = ResultPipe::create().unwrap();
        let path = pipe.path().to_string();
        let handle = pipe.handle.raw();
        let expected_pid = std::process::id();
        let server = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(5);
            let (res, rejected) = server_phase(handle, expected_pid, "start", deadline, &|| false);
            unsafe {
                let _ = DisconnectNamedPipe(handle);
            }
            (res, rejected)
        });
        let report = sample_report();
        send_action_report(&path, "start", report.clone(), Duration::from_secs(3)).unwrap();
        let (res, rejected) = server.join().unwrap();
        match res {
            ServerResult::Report(got) => assert_eq!(got, report),
            other => panic!("unexpected server result: {}", describe(&other)),
        }
        assert_eq!(rejected, 0);
    }

    #[test]
    fn rogue_pid_is_disconnected_and_real_client_still_delivered() {
        let pipe = ResultPipe::create().unwrap();
        let path = pipe.path().to_string();
        let handle = pipe.handle.raw();
        let expected_pid = std::process::id();
        let server = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(8);
            let (res, rejected) = server_phase(handle, expected_pid, "start", deadline, &|| false);
            unsafe {
                let _ = DisconnectNamedPipe(handle);
            }
            (res, rejected)
        });
        // A different process (same user, allowed by the DACL) writes garbage
        // first; the server must reject it, disconnect, and keep listening.
        let rogue_cmd = format!("echo rogue>{}", path);
        let _ = std::process::Command::new("cmd.exe")
            .args(["/C", &rogue_cmd])
            .output();
        let report = sample_report();
        send_action_report(&path, "start", report.clone(), Duration::from_secs(3)).unwrap();
        let (res, rejected) = server.join().unwrap();
        match res {
            ServerResult::Report(got) => assert_eq!(got, report),
            other => panic!("unexpected server result: {}", describe(&other)),
        }
        assert!(rejected >= 1, "rogue client should have been rejected");
    }

    #[test]
    fn wait_is_bounded_and_missing_report_is_reported() {
        let pipe = ResultPipe::create().unwrap();
        let handle = pipe.handle.raw();
        let deadline = Instant::now() + Duration::from_millis(150);
        let started = Instant::now();
        let (res, _) = server_phase(handle, 1, "install", deadline, &|| false);
        assert!(matches!(res, ServerResult::Timeout));
        assert!(started.elapsed() < Duration::from_secs(2));
        let (res, _) = server_phase(
            handle,
            1,
            "install",
            Instant::now() + Duration::from_secs(1),
            &|| true,
        );
        assert!(matches!(res, ServerResult::ChildExitedBeforeReport));
    }

    fn describe(res: &ServerResult) -> String {
        match res {
            ServerResult::Report(r) => format!("Report({:?})", r.action),
            ServerResult::Timeout => "Timeout".into(),
            ServerResult::ChildExitedBeforeReport => "ChildExitedBeforeReport".into(),
            ServerResult::Invalid => "Invalid".into(),
            ServerResult::Io => "Io".into(),
        }
    }

    fn shell_execute_pipe_round_trip(verb: Option<&str>) -> ChannelOutcome {
        let pipe = ResultPipe::create().unwrap();
        let path = pipe.path().to_string();
        let wire = WireActionReport {
            version: RESULT_PROTOCOL_VERSION,
            action: "start".into(),
            report: sample_report(),
        };
        let json = serde_json::to_string(&wire).unwrap();
        let tmp = std::env::temp_dir().join(format!(
            "bosphorus-result-test-{}-{}.json",
            std::process::id(),
            rand_suffix()
        ));
        std::fs::write(&tmp, format!("{json}\n")).unwrap();
        let cmd_line = format!("type {}>{}", tmp.display(), path);
        let args = vec![OsString::from("/C"), OsString::from(cmd_line)];
        let comspec = std::env::var_os("ComSpec").unwrap_or_else(|| OsString::from("cmd.exe"));
        let exe = std::path::Path::new(&comspec);
        let child = launch_with_verb(exe, &args, verb).expect("ShellExecuteExW launch");
        let pid = child.pid();
        assert_ne!(pid, 0);
        let pending = start_result_channel(pipe, child, "start".into());
        let outcome = pending.wait_bounded(Duration::from_secs(15));
        let _ = std::fs::remove_file(&tmp);
        outcome
    }

    fn rand_suffix() -> u64 {
        let mut b = [0u8; 8];
        let _ = unsafe {
            BCryptGenRandom(
                BCRYPT_ALG_HANDLE::default(),
                &mut b,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        u64::from_le_bytes(b)
    }

    #[test]
    #[ignore = "live ShellExecuteExW PID/pipe test; run manually"]
    fn live_shell_execute_exe_pid_matches_pipe_writer() {
        let outcome = shell_execute_pipe_round_trip(None);
        match outcome {
            ChannelOutcome::Report {
                report,
                rejected_clients,
            } => {
                assert_eq!(report, sample_report());
                assert_eq!(rejected_clients, 0);
            }
            other => panic!("unexpected channel outcome: {other:?}"),
        }
    }

    #[test]
    #[ignore = "live ShellExecuteExW runas PID/pipe test requires accepting UAC"]
    fn live_runas_shell_execute_exe_pid_matches_pipe_writer() {
        let outcome = shell_execute_pipe_round_trip(Some("runas"));
        match outcome {
            ChannelOutcome::Report {
                report,
                rejected_clients,
            } => {
                assert_eq!(report, sample_report());
                assert_eq!(rejected_clients, 0);
            }
            other => panic!("unexpected channel outcome: {other:?}"),
        }
    }
}
