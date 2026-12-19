//! Bounded in-memory ring of structured engine events.

use std::collections::VecDeque;
use std::sync::Mutex;

use bosphorus_core::{EngineEventSink, EngineLogEvent};

const DEFAULT_CAPACITY: usize = 600;

pub struct EventRing {
    inner: Mutex<VecDeque<EngineLogEvent>>,
    capacity: usize,
}

impl EventRing {
    pub fn new(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        Self {
            inner: Mutex::new(VecDeque::with_capacity(capacity)),
            capacity,
        }
    }

    pub fn query(&self, site: Option<&str>, limit: usize) -> Vec<EngineLogEvent> {
        let limit = limit.clamp(1, 1000);
        let filter = site
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let ring = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let filtered: Vec<&EngineLogEvent> = ring
            .iter()
            .filter(|ev| match &filter {
                None => true,
                Some(site) => ev
                    .site
                    .as_deref()
                    .is_some_and(|s| s.eq_ignore_ascii_case(site)),
            })
            .collect();
        let skip = filtered.len().saturating_sub(limit);
        filtered.into_iter().skip(skip).cloned().collect::<Vec<_>>()
    }

    pub fn len(&self) -> usize {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Default for EventRing {
    fn default() -> Self {
        Self::new(DEFAULT_CAPACITY)
    }
}

impl EngineEventSink for EventRing {
    fn emit(&self, event: EngineLogEvent) {
        let mut ring = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if ring.len() >= self.capacity {
            ring.pop_front();
        }
        ring.push_back(event);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_by_site_and_keeps_newest() {
        let ring = EventRing::new(3);
        ring.emit(EngineLogEvent::new(
            "info",
            "strategy",
            Some("a.test".into()),
            "one",
        ));
        ring.emit(EngineLogEvent::new(
            "info",
            "strategy",
            Some("b.test".into()),
            "two",
        ));
        ring.emit(EngineLogEvent::new(
            "info",
            "strategy",
            Some("a.test".into()),
            "three",
        ));
        ring.emit(EngineLogEvent::new(
            "warn",
            "discovery",
            Some("a.test".into()),
            "four",
        ));
        assert_eq!(ring.len(), 3);
        let a = ring.query(Some("A.TEST"), 10);
        assert_eq!(a.len(), 2);
        assert_eq!(a[1].message, "four");
        let all = ring.query(None, 2);
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].message, "three");
    }
}
