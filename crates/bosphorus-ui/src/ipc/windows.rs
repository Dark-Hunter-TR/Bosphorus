//! Windows named-pipe transport for the IPC protocol.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use windows::core::PCWSTR;
use windows::Win32::Foundation::{
    CloseHandle, GetLastError, BOOL, GENERIC_READ, GENERIC_WRITE, HANDLE, HLOCAL,
};
use windows::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FlushFileBuffers, ReadFile, WriteFile, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_MODE,
    OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
};
use windows::Win32::System::Memory::LocalFree;
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PeekNamedPipe, WaitNamedPipeW,
    NAMED_PIPE_MODE, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
};

use super::{dispatch_request, IpcError, SnapshotProvider, MAX_MESSAGE_BYTES};

pub type Endpoint = String;

const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_BROKEN_PIPE: u32 = 109;
const ERROR_PIPE_BUSY: u32 = 231;
const ERROR_PIPE_CONNECTED: u32 = 535;
const ERROR_PIPE_LISTENING: u32 = 536;
const PIPE_BUFFER: u32 = 128 * 1024;

pub fn service_endpoint() -> Endpoint {
    r"\\.\pipe\bosphorus-v1".to_string()
}

pub fn user_endpoint() -> Endpoint {
    let user = std::env::var("USERNAME").unwrap_or_else(|_| "user".to_string());
    let clean: String = user
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!(r"\\.\pipe\bosphorus-v1-user-{clean}")
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn last_error() -> u32 {
    unsafe { GetLastError().0 }
}

fn win_code(err: windows::core::Error) -> u32 {
    (err.code().0 as u32) & 0xFFFF
}

struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

struct AdminSecurity {
    _sd: PSECURITY_DESCRIPTOR,
}

impl AdminSecurity {
    fn new() -> Option<Self> {
        // Protected DACL: full control to LocalSystem and Administrators only.
        let sddl = wide("D:P(A;;GA;;;SY)(A;;GA;;;BA)");
        let mut sd = PSECURITY_DESCRIPTOR::default();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(sddl.as_ptr()),
                1,
                &mut sd,
                None,
            )
        };
        if !ok.as_bool() || sd.is_invalid() {
            return None;
        }
        Some(Self { _sd: sd })
    }

    fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self._sd.0,
            bInheritHandle: BOOL(0),
        }
    }
}

impl Drop for AdminSecurity {
    fn drop(&mut self) {
        if !self._sd.is_invalid() {
            unsafe {
                let _ = LocalFree(HLOCAL(self._sd.0 as isize));
            }
        }
    }
}

fn create_pipe(endpoint: &str, admin_only: bool) -> io::Result<OwnedHandle> {
    let name = wide(endpoint);
    let security = if admin_only {
        Some(
            AdminSecurity::new()
                .ok_or_else(|| io::Error::other("failed to build pipe security descriptor"))?,
        )
    } else {
        None
    };
    let sa = security.as_ref().map(|s| s.attributes());
    let sa_ptr = sa.as_ref().map(|a| a as *const SECURITY_ATTRIBUTES);
    let mode = NAMED_PIPE_MODE(
        PIPE_TYPE_BYTE.0 | PIPE_READMODE_BYTE.0 | PIPE_WAIT.0 | PIPE_REJECT_REMOTE_CLIENTS.0,
    );
    let handle = unsafe {
        CreateNamedPipeW(
            PCWSTR(name.as_ptr()),
            PIPE_ACCESS_DUPLEX,
            mode,
            1,
            PIPE_BUFFER,
            PIPE_BUFFER,
            0,
            sa_ptr,
        )
    };
    if handle.is_invalid() {
        return Err(io::Error::other(format!(
            "CreateNamedPipeW failed: {}",
            last_error()
        )));
    }
    Ok(OwnedHandle(handle))
}

fn open_client(endpoint: &str, timeout: Duration) -> Result<OwnedHandle, IpcError> {
    let name = wide(endpoint);
    let deadline = Instant::now() + timeout;
    loop {
        let res = unsafe {
            CreateFileW(
                PCWSTR(name.as_ptr()),
                GENERIC_READ.0 | GENERIC_WRITE.0,
                FILE_SHARE_MODE(0),
                None,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                None,
            )
        };
        match res {
            Ok(h) => return Ok(OwnedHandle(h)),
            Err(e) => {
                let code = win_code(e);
                match code {
                    ERROR_ACCESS_DENIED => {
                        return Err(IpcError::AccessDenied(endpoint.to_string()))
                    }
                    ERROR_FILE_NOT_FOUND => return Err(IpcError::NotFound(endpoint.to_string())),
                    ERROR_PIPE_BUSY => {
                        let now = Instant::now();
                        if now >= deadline {
                            return Err(IpcError::Timeout(endpoint.to_string()));
                        }
                        let remaining = deadline
                            .duration_since(now)
                            .as_millis()
                            .min(u32::MAX as u128) as u32;
                        let _ = unsafe { WaitNamedPipeW(PCWSTR(name.as_ptr()), remaining.max(1)) };
                    }
                    _ => return Err(IpcError::Io(format!("CreateFileW pipe error {code}"))),
                }
            }
        }
    }
}

fn read_line(
    handle: HANDLE,
    timeout: Duration,
    stop: Option<&AtomicBool>,
) -> Result<String, IpcError> {
    let deadline = Instant::now() + timeout;
    let mut line = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if stop.is_some_and(|s| s.load(Ordering::Relaxed)) {
            return Err(IpcError::Timeout("stopped".into()));
        }
        let mut avail: u32 = 0;
        let ok = unsafe {
            PeekNamedPipe(
                handle,
                Some(chunk.as_mut_ptr().cast()),
                chunk.len() as u32,
                None,
                Some(&mut avail as *mut u32),
                None,
            )
        };
        if !ok.as_bool() {
            let code = last_error();
            if code == ERROR_BROKEN_PIPE || code == 232 || code == 233 {
                if line.is_empty() {
                    return Err(IpcError::Io("pipe closed".into()));
                }
                break;
            }
            return Err(IpcError::Io(format!("PeekNamedPipe failed: {code}")));
        }
        if avail > 0 {
            let want = (avail as usize).min(chunk.len()).min(MAX_MESSAGE_BYTES);
            let mut read: u32 = 0;
            let ok = unsafe {
                ReadFile(
                    handle,
                    Some(chunk.as_mut_ptr().cast()),
                    want as u32,
                    Some(&mut read as *mut u32),
                    None,
                )
            };
            if !ok.as_bool() {
                let code = last_error();
                if code == ERROR_BROKEN_PIPE {
                    break;
                }
                return Err(IpcError::Io(format!("ReadFile pipe failed: {code}")));
            }
            line.extend_from_slice(&chunk[..read as usize]);
            if let Some(pos) = line.iter().position(|&b| b == b'\n') {
                line.truncate(pos);
                return String::from_utf8(line)
                    .map_err(|e| IpcError::Protocol(format!("non-UTF-8 message: {e}")));
            }
            if line.len() > MAX_MESSAGE_BYTES {
                return Err(IpcError::Protocol("message exceeds 1 MiB limit".into()));
            }
        } else {
            if Instant::now() >= deadline {
                return Err(IpcError::Timeout("pipe read timed out".into()));
            }
            thread::sleep(Duration::from_millis(5));
        }
    }
    String::from_utf8(line).map_err(|e| IpcError::Protocol(format!("non-UTF-8 message: {e}")))
}

fn write_all(handle: HANDLE, bytes: &[u8]) -> Result<(), IpcError> {
    let mut written = 0usize;
    while written < bytes.len() {
        let mut n: u32 = 0;
        let ok = unsafe {
            WriteFile(
                handle,
                Some(&bytes[written..]),
                Some(&mut n as *mut u32),
                None,
            )
        };
        if !ok.as_bool() {
            return Err(IpcError::Io(format!(
                "WriteFile pipe failed: {}",
                last_error()
            )));
        }
        if n == 0 {
            return Err(IpcError::Io("WriteFile wrote zero bytes".into()));
        }
        written += n as usize;
    }
    let _ = unsafe { FlushFileBuffers(handle) };
    Ok(())
}

/// After a response is written, keep the pipe connected until the client reads
/// and closes its handle; `DisconnectNamedPipe` would discard unread bytes.
fn wait_client_close(handle: HANDLE) {
    let deadline = Instant::now() + Duration::from_millis(100);
    let mut junk = [0u8; 8];
    loop {
        let mut avail: u32 = 0;
        let ok = unsafe {
            PeekNamedPipe(
                handle,
                Some(junk.as_mut_ptr().cast()),
                junk.len() as u32,
                None,
                Some(&mut avail as *mut u32),
                None,
            )
        };
        if !ok.as_bool() {
            return;
        }
        if Instant::now() >= deadline {
            return;
        }
        thread::sleep(Duration::from_millis(5));
    }
}

pub(super) fn call(
    endpoint: &Endpoint,
    request_line: &str,
    timeout: Duration,
) -> Result<String, IpcError> {
    let handle = open_client(endpoint, timeout)?;
    write_all(handle.0, request_line.as_bytes())?;
    // Reading for a request uses a fresh deadline after the write.
    let response = read_line(handle.0, timeout, None)?;
    Ok(response)
}

pub struct IpcServer {
    endpoint: Endpoint,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl IpcServer {
    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = open_client(&self.endpoint, Duration::from_millis(300));
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for IpcServer {
    fn drop(&mut self) {
        self.stop();
    }
}

pub fn start_server(
    provider: Arc<dyn SnapshotProvider>,
    endpoint: Endpoint,
    admin_only: bool,
) -> io::Result<IpcServer> {
    let stop = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop);
    let thread_endpoint = endpoint.clone();
    let (ready_tx, ready_rx) = mpsc::channel::<io::Result<()>>();
    let thread = thread::Builder::new()
        .name("bosphorus-ipc".into())
        .spawn(move || {
            let handle = match create_pipe(&thread_endpoint, admin_only) {
                Ok(h) => {
                    let _ = ready_tx.send(Ok(()));
                    h
                }
                Err(e) => {
                    let _ = ready_tx.send(Err(e));
                    return;
                }
            };
            while !thread_stop.load(Ordering::SeqCst) {
                let connected = unsafe { ConnectNamedPipe(handle.0, None) };
                if !connected.as_bool() {
                    let code = last_error();
                    if code != ERROR_PIPE_CONNECTED && code != ERROR_PIPE_LISTENING {
                        thread::sleep(Duration::from_millis(25));
                        continue;
                    }
                }
                if thread_stop.load(Ordering::SeqCst) {
                    let _ = unsafe { DisconnectNamedPipe(handle.0) };
                    break;
                }
                let request =
                    read_line(handle.0, Duration::from_secs(2), Some(thread_stop.as_ref()));
                if let Ok(line) = request {
                    let response = dispatch_request(&provider, &line);
                    if write_all(handle.0, response.as_bytes()).is_ok() {
                        wait_client_close(handle.0);
                    }
                }
                let _ = unsafe { DisconnectNamedPipe(handle.0) };
            }
        })?;

    match ready_rx.recv() {
        Ok(Ok(())) => Ok(IpcServer {
            endpoint,
            stop,
            thread: Some(thread),
        }),
        Ok(Err(e)) => {
            let _ = thread.join();
            Err(e)
        }
        Err(_) => {
            let _ = thread.join();
            Err(io::Error::other("IPC server thread exited before starting"))
        }
    }
}
