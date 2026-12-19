//! In-process runtime wiring shared by `--engine` and the Windows service:
//! structured event ring, IPC server and the background ISP-label worker.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use bosphorus_core::Engine;
use bosphorus_ui::event_ring::EventRing;
use bosphorus_ui::ipc::{self, IpcServer, SnapshotProvider};
use bosphorus_ui::isp_lookup::{self, IspWorker};
use bosphorus_ui::paths;
use bosphorus_ui::snapshot::RuntimeProvider;

pub struct RuntimeUiGuard {
    server: Option<IpcServer>,
    isp_worker: Option<IspWorker>,
}

pub fn attach(
    engine: Arc<Engine>,
    profile_dir: PathBuf,
    data_root: &Path,
    net: Option<(String, String)>,
    service_mode: bool,
    log_dir: Option<PathBuf>,
    isp_lookup: Option<bool>,
) -> anyhow::Result<RuntimeUiGuard> {
    let enabled = paths::resolve_isp_lookup(isp_lookup, data_root);
    let events = Arc::new(EventRing::new(600));
    engine.set_event_sink(Arc::clone(&events) as Arc<dyn bosphorus_core::EngineEventSink>);

    let provider: Arc<dyn SnapshotProvider> = Arc::new(RuntimeProvider::new(
        Arc::clone(&engine),
        Arc::clone(&events),
        crate::VERSION,
        std::env::consts::OS,
        service_mode,
        log_dir,
        enabled,
    ));
    let endpoint = if service_mode {
        ipc::service_endpoint()
    } else {
        ipc::user_endpoint()
    };
    let server = ipc::start_server(provider, endpoint, service_mode)?;

    let isp_worker = net.map(|(key, human)| {
        let identity: Arc<dyn Fn() -> (String, String) + Send + Sync> = Arc::new(|| {
            let id = crate::netkey::compute();
            (id.key, id.human)
        });
        isp_lookup::spawn_worker(profile_dir, enabled, key, human, identity)
    });

    Ok(RuntimeUiGuard {
        server: Some(server),
        isp_worker,
    })
}

impl Drop for RuntimeUiGuard {
    fn drop(&mut self) {
        if let Some(mut worker) = self.isp_worker.take() {
            worker.stop();
        }
        if let Some(mut server) = self.server.take() {
            server.stop();
        }
    }
}
