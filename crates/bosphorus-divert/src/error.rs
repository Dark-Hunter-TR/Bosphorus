use std::fmt;

use windows::Win32::Foundation::GetLastError;

/// A Win32 error code captured from `GetLastError()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WinError(pub u32);

impl WinError {
    /// Snapshot `GetLastError()` right after a failed FFI call.
    pub(crate) fn last() -> Self {
        // SAFETY: `GetLastError` has no preconditions and no side effects beyond
        // reading the calling thread's last-error slot.
        WinError(unsafe { GetLastError().0 })
    }
}

impl fmt::Display for WinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Win32 error {} (0x{:08X})", self.0, self.0)
    }
}

impl DivertError {
    /// True when a receive failure means one packet was lost/truncated, not
    /// that the handle is unusable. The capture loop warns and keeps going so
    /// a single oversized or memory-starved receive cannot stop the bypass.
    ///
    /// [`DivertError::ShutDown`] is not transient: it is the normal loop exit.
    pub fn is_transient_recv(&self) -> bool {
        // Win32 ERROR_NOT_ENOUGH_MEMORY, ERROR_OUTOFMEMORY, and
        // ERROR_NO_SYSTEM_RESOURCES. ERROR_INSUFFICIENT_BUFFER is already
        // mapped to `RecvBufferTooSmall` by `WinDivertHandle::recv`.
        const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;
        const ERROR_OUTOFMEMORY: u32 = 14;
        const ERROR_NO_SYSTEM_RESOURCES: u32 = 1450;

        match self {
            DivertError::RecvBufferTooSmall(_) => true,
            DivertError::Recv(WinError(code)) => matches!(
                *code,
                ERROR_NOT_ENOUGH_MEMORY | ERROR_OUTOFMEMORY | ERROR_NO_SYSTEM_RESOURCES
            ),
            _ => false,
        }
    }
}

/// Errors surfaced by the WinDivert wrapper.
#[derive(Debug, thiserror::Error)]
pub enum DivertError {
    #[error("WinDivertOpen failed: {0}")]
    Open(WinError),
    #[error("WinDivertRecv failed: {0}")]
    Recv(WinError),
    #[error("recv buffer too small: packet larger than {0} bytes")]
    RecvBufferTooSmall(usize),
    /// `WinDivertRecv` returned `ERROR_NO_DATA` after `WinDivertShutdown` — the
    /// handle is drained and closed for receiving. Normal loop-exit signal.
    #[error("handle shut down")]
    ShutDown,
    #[error("WinDivertSend failed: {0}")]
    Send(WinError),
    #[error("WinDivertSetParam/GetParam failed: {0}")]
    Param(WinError),
    #[error("WinDivertShutdown failed: {0}")]
    Shutdown(WinError),
    #[error("WinDivertHelperCalcChecksums failed: {0}")]
    Checksum(WinError),
    #[error("WinDivertHelperEvalFilter failed: {0}")]
    Filter(WinError),
    #[error("WinDivert runtime load failed: {0}")]
    Load(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recv_buffer_and_memory_failures_are_transient() {
        assert!(DivertError::RecvBufferTooSmall(65_535).is_transient_recv());
        assert!(DivertError::Recv(WinError(8)).is_transient_recv());
        assert!(DivertError::Recv(WinError(14)).is_transient_recv());
        assert!(DivertError::Recv(WinError(1450)).is_transient_recv());
    }

    #[test]
    fn shutdown_and_handle_errors_are_not_transient() {
        assert!(!DivertError::ShutDown.is_transient_recv());
        assert!(!DivertError::Recv(WinError(6)).is_transient_recv());
        assert!(!DivertError::Send(WinError(14)).is_transient_recv());
        assert!(!DivertError::Open(WinError(5)).is_transient_recv());
    }
}
