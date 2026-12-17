//! Polling route watcher for Linux network changes.
//!
//! The watcher compares the stable network identity instead of depending on a
//! specific network manager. This covers NetworkManager, systemd-networkd,
//! DHCP renewals, and VPN route changes without shelling out to external tools.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::netkey;

const POLL_INTERVAL: Duration = Duration::from_secs(2);

pub struct NetWatch {
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl NetWatch {
    pub fn start(on_change: impl Fn() + Send + Sync + 'static) -> std::io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let on_change = Arc::new(on_change);
        let worker = thread::Builder::new()
            .name("bosphorus-netwatch".into())
            .spawn(move || {
                let mut previous = netkey::compute().key;
                while !worker_stop.load(Ordering::Acquire) {
                    thread::sleep(POLL_INTERVAL);
                    if worker_stop.load(Ordering::Acquire) {
                        break;
                    }
                    let current = netkey::compute().key;
                    if current != previous {
                        previous = current;
                        on_change();
                    }
                }
            })?;

        Ok(Self {
            stop,
            worker: Some(worker),
        })
    }
}

impl Drop for NetWatch {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
