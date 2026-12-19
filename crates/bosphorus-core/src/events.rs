//! Structured runtime events for local viewers (terminal dashboard / IPC).
//!
//! These events are kept in memory only and never replace the redacted tracing
//! log. The platform runtime installs a sink; the core has no UI dependency.

use serde::{Deserialize, Serialize};

/// One structured engine event. `site` may carry the SNI hostname so a local
/// viewer can show per-site history; persistence remains redacted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineLogEvent {
    pub unix: u64,
    pub level: String,
    pub category: String,
    pub site: Option<String>,
    pub message: String,
}

impl EngineLogEvent {
    pub fn new(
        level: impl Into<String>,
        category: impl Into<String>,
        site: Option<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            unix: unix_now(),
            level: level.into(),
            category: category.into(),
            site,
            message: message.into(),
        }
    }
}

/// In-memory event sink supplied by the platform runtime.
pub trait EngineEventSink: Send + Sync {
    fn emit(&self, event: EngineLogEvent);
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
