//! Line-delimited JSON IPC between a running engine and the terminal UI.
//!
//! Windows uses a named pipe (`\\.\pipe\bosphorus-v1` for the service, with a
//! SYSTEM/Administrators-only DACL); Linux uses a mode-0600 Unix domain socket
//! (`/run/bosphorus/bosphorus.sock` for the service). Both transports speak the
//! same JSON protocol and enforce the same 1 MiB message cap.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::snapshot::{HelloInfo, LogLine, RuntimeSnapshot};

pub const MAX_MESSAGE_BYTES: usize = 1024 * 1024;

#[derive(Debug)]
pub enum IpcError {
    AccessDenied(String),
    NotFound(String),
    Timeout(String),
    Io(String),
    Protocol(String),
}

impl fmt::Display for IpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IpcError::AccessDenied(m) => write!(f, "access denied: {m}"),
            IpcError::NotFound(m) => write!(f, "not available: {m}"),
            IpcError::Timeout(m) => write!(f, "timed out: {m}"),
            IpcError::Io(m) => write!(f, "I/O error: {m}"),
            IpcError::Protocol(m) => write!(f, "protocol error: {m}"),
        }
    }
}

impl std::error::Error for IpcError {}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Request {
    pub v: u32,
    pub id: u64,
    #[serde(flatten)]
    pub method: RequestMethod,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum RequestMethod {
    Hello,
    Snapshot,
    Logs {
        #[serde(default)]
        site: Option<String>,
        #[serde(default = "default_log_limit")]
        limit: usize,
    },
}

fn default_log_limit() -> usize {
    200
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Response {
    pub v: u32,
    pub id: u64,
    pub ok: bool,
    #[serde(default)]
    pub data: Option<Value>,
    #[serde(default)]
    pub error: Option<String>,
}

/// Data source served to IPC clients. Implementations must be non-blocking
/// (snapshots read atomics/locks only; log queries read a bounded ring/tail).
pub trait SnapshotProvider: Send + Sync + 'static {
    fn hello(&self) -> HelloInfo;
    fn snapshot(&self) -> RuntimeSnapshot;
    fn logs(&self, site: Option<&str>, limit: usize) -> Vec<LogLine>;
}

pub fn dispatch_request(provider: &Arc<dyn SnapshotProvider>, line: &str) -> String {
    let req: Request = match serde_json::from_str(line) {
        Ok(r) => r,
        Err(e) => {
            let resp = Response {
                v: crate::snapshot::PROTOCOL_VERSION,
                id: 0,
                ok: false,
                data: None,
                error: Some(format!("invalid request: {e}")),
            };
            return serde_json::to_string(&resp).unwrap_or_else(|_| "{}".to_string());
        }
    };
    let id = req.id;
    if req.v != crate::snapshot::PROTOCOL_VERSION {
        let resp = Response {
            v: crate::snapshot::PROTOCOL_VERSION,
            id,
            ok: false,
            data: None,
            error: Some(format!("unsupported protocol version {}", req.v)),
        };
        return serde_json::to_string(&resp).unwrap_or_else(|_| "{}".to_string());
    }
    let result: Result<Value, String> = match req.method {
        RequestMethod::Hello => serde_json::to_value(provider.hello()).map_err(|e| e.to_string()),
        RequestMethod::Snapshot => {
            serde_json::to_value(provider.snapshot()).map_err(|e| e.to_string())
        }
        RequestMethod::Logs { site, limit } => {
            serde_json::to_value(provider.logs(site.as_deref(), limit.clamp(1, 500)))
                .map_err(|e| e.to_string())
        }
    };
    let resp = match result {
        Ok(data) => Response {
            v: crate::snapshot::PROTOCOL_VERSION,
            id,
            ok: true,
            data: Some(data),
            error: None,
        },
        Err(error) => Response {
            v: crate::snapshot::PROTOCOL_VERSION,
            id,
            ok: false,
            data: None,
            error: Some(error),
        },
    };
    serde_json::to_string(&resp).unwrap_or_else(|_| "{}".to_string())
}

pub fn encode_request(id: u64, method: &RequestMethod) -> Result<String, IpcError> {
    let req = Request {
        v: crate::snapshot::PROTOCOL_VERSION,
        id,
        method: method.clone(),
    };
    let mut line = serde_json::to_string(&req).map_err(|e| IpcError::Protocol(e.to_string()))?;
    line.push('\n');
    Ok(line)
}

pub fn decode_response(line: &str) -> Result<Value, IpcError> {
    let resp: Response =
        serde_json::from_str(line).map_err(|e| IpcError::Protocol(format!("bad response: {e}")))?;
    if resp.v != crate::snapshot::PROTOCOL_VERSION {
        return Err(IpcError::Protocol(format!(
            "unsupported protocol version {}",
            resp.v
        )));
    }
    if !resp.ok {
        return Err(IpcError::Protocol(
            resp.error.unwrap_or_else(|| "request failed".to_string()),
        ));
    }
    resp.data
        .ok_or_else(|| IpcError::Protocol("missing response data".to_string()))
}

pub fn call(
    endpoint: &Endpoint,
    method: &RequestMethod,
    timeout: Duration,
) -> Result<Value, IpcError> {
    let line = encode_request(1, method)?;
    let response = transport::call(endpoint, &line, timeout)?;
    decode_response(response.trim_end())
}

pub fn call_hello(endpoint: &Endpoint, timeout: Duration) -> Result<HelloInfo, IpcError> {
    let value = call(endpoint, &RequestMethod::Hello, timeout)?;
    serde_json::from_value(value).map_err(|e| IpcError::Protocol(e.to_string()))
}

pub fn call_snapshot(endpoint: &Endpoint, timeout: Duration) -> Result<RuntimeSnapshot, IpcError> {
    let value = call(endpoint, &RequestMethod::Snapshot, timeout)?;
    serde_json::from_value(value).map_err(|e| IpcError::Protocol(e.to_string()))
}

pub fn call_logs(
    endpoint: &Endpoint,
    site: Option<String>,
    limit: usize,
    timeout: Duration,
) -> Result<Vec<LogLine>, IpcError> {
    let value = call(endpoint, &RequestMethod::Logs { site, limit }, timeout)?;
    serde_json::from_value(value).map_err(|e| IpcError::Protocol(e.to_string()))
}

#[cfg(windows)]
#[path = "windows.rs"]
mod transport;
#[cfg(windows)]
pub use transport::{service_endpoint, start_server, user_endpoint, Endpoint, IpcServer};

#[cfg(not(windows))]
#[path = "unix.rs"]
mod transport;
#[cfg(not(windows))]
pub use transport::{service_endpoint, start_server, user_endpoint, Endpoint, IpcServer};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_wire_shape_is_line_delimited_and_tagged() {
        let line = encode_request(
            7,
            &RequestMethod::Logs {
                site: Some("discord.com".into()),
                limit: 50,
            },
        )
        .unwrap();
        assert!(line.ends_with('\n'));
        let back: Request = serde_json::from_str(line.trim()).unwrap();
        assert_eq!(back.id, 7);
        assert!(
            matches!(back.method, RequestMethod::Logs { ref site, limit } if site.as_deref() == Some("discord.com") && limit == 50)
        );
    }

    #[test]
    fn response_errors_are_surfaced() {
        let resp = r#"{"v":1,"id":1,"ok":false,"error":"nope"}"#;
        match decode_response(resp) {
            Err(IpcError::Protocol(msg)) => assert!(msg.contains("nope")),
            other => panic!("unexpected {other:?}"),
        }
    }
}
