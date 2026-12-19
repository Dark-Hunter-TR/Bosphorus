//! Unix-domain-socket transport for the IPC protocol.

use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use super::{dispatch_request, IpcError, SnapshotProvider, MAX_MESSAGE_BYTES};

pub type Endpoint = PathBuf;

pub fn service_endpoint() -> Endpoint {
    PathBuf::from("/run/bosphorus/bosphorus.sock")
}

pub fn user_endpoint() -> Endpoint {
    if let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR") {
        return PathBuf::from(runtime).join("bosphorus.sock");
    }
    let user = std::env::var("USER").unwrap_or_else(|_| "user".to_string());
    PathBuf::from(format!("/tmp/bosphorus-{user}.sock"))
}

fn classify_io(e: &io::Error, endpoint: &Endpoint) -> IpcError {
    match e.kind() {
        io::ErrorKind::PermissionDenied => {
            IpcError::AccessDenied(endpoint.to_string_lossy().into_owned())
        }
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => {
            IpcError::NotFound(endpoint.to_string_lossy().into_owned())
        }
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => {
            IpcError::Timeout(endpoint.to_string_lossy().into_owned())
        }
        _ => IpcError::Io(e.to_string()),
    }
}

fn read_limited_line<R: BufRead>(reader: &mut R) -> Result<String, IpcError> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match reader.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {
                line.push(byte[0]);
                if byte[0] == b'\n' {
                    break;
                }
                if line.len() > MAX_MESSAGE_BYTES {
                    return Err(IpcError::Protocol("message exceeds 1 MiB limit".into()));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Err(IpcError::Timeout("socket read timed out".into()))
            }
            Err(e) => {
                if e.kind() == io::ErrorKind::ConnectionReset {
                    break;
                }
                return Err(IpcError::Io(e.to_string()));
            }
        }
    }
    if line.last() == Some(&b'\n') {
        line.pop();
    }
    String::from_utf8(line).map_err(|e| IpcError::Protocol(format!("non-UTF-8 message: {e}")))
}

pub(super) fn call(
    endpoint: &Endpoint,
    request_line: &str,
    timeout: Duration,
) -> Result<String, IpcError> {
    let mut stream = UnixStream::connect(endpoint).map_err(|e| classify_io(&e, endpoint))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    stream
        .write_all(request_line.as_bytes())
        .map_err(|e| classify_io(&e, endpoint))?;
    stream.flush().map_err(|e| classify_io(&e, endpoint))?;
    let mut reader = BufReader::new(stream);
    read_limited_line(&mut reader)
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
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        let _ = std::fs::remove_file(&self.endpoint);
    }
}

impl Drop for IpcServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn serve_connection(provider: &Arc<dyn SnapshotProvider>, stream: UnixStream) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let mut writer = match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut reader = BufReader::new(stream);
    let Ok(line) = read_limited_line(&mut reader) else {
        return;
    };
    let response = dispatch_request(provider, &line);
    let _ = writer.write_all(response.as_bytes());
    let _ = writer.write_all(b"\n");
    let _ = writer.flush();
}

pub fn start_server(
    provider: Arc<dyn SnapshotProvider>,
    endpoint: Endpoint,
    service_mode: bool,
) -> io::Result<IpcServer> {
    if let Some(parent) = endpoint.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            std::fs::create_dir_all(parent)?;
            if service_mode {
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
        }
    }
    if endpoint.exists() {
        if UnixStream::connect(&endpoint).is_ok() {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                "IPC socket already has a live listener",
            ));
        }
        let _ = std::fs::remove_file(&endpoint);
    }
    let listener = UnixListener::bind(&endpoint)?;
    std::fs::set_permissions(&endpoint, std::fs::Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;

    let stop = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop);
    let (ready_tx, ready_rx) = mpsc::channel::<()>();
    let thread = thread::Builder::new()
        .name("bosphorus-ipc".into())
        .spawn(move || {
            let _ = ready_tx.send(());
            while !thread_stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        serve_connection(&provider, stream);
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(50));
                    }
                    Err(_) => thread::sleep(Duration::from_millis(50)),
                }
            }
        })?;
    let _ = ready_rx.recv();
    Ok(IpcServer {
        endpoint,
        stop,
        thread: Some(thread),
    })
}
