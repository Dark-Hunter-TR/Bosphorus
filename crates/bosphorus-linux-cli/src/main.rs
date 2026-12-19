//! Linux runtime entry point for Bosphorus.
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use bosphorus_core::{Engine, EvasionConfig, PacketSource, ProfilePaths};
use bosphorus_linux::netwatch::NetWatch;
use bosphorus_linux::nfqueue::{NfQueueConfig, NfQueuePair};
use bosphorus_ui::event_ring::EventRing;
use bosphorus_ui::ipc::{self, IpcServer, SnapshotProvider};
use bosphorus_ui::isp_lookup::{self, IspWorker};
use bosphorus_ui::paths;
use bosphorus_ui::snapshot::RuntimeProvider;
use bosphorus_ui::tui::{run_profiles, TuiOptions};

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn data_dir() -> PathBuf {
    std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state")))
        .unwrap_or_else(std::env::temp_dir)
        .join("bosphorus")
}

fn state_dir() -> PathBuf {
    data_dir().join("profiles")
}

fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

fn service_installed() -> bool {
    PathBuf::from("/etc/systemd/system/bosphorus.service").exists()
        || PathBuf::from("/usr/lib/systemd/system/bosphorus.service").exists()
        || PathBuf::from("/run/bosphorus/bosphorus.sock").exists()
}

fn usage() {
    eprintln!("bosphorus {VERSION} (Linux)");
    eprintln!("Usage:");
    eprintln!("  bosphorus --version");
    eprintln!("  bosphorus tui [--ascii] [--plain] [--mask-public-ip] [--profile-dir DIR]");
    eprintln!("  sudo bosphorus run [--queue N] [--isp-lookup auto|off] [--profile-dir DIR]");
    eprintln!("  sudo bosphorus run --service   (systemd service mode)");
    eprintln!();
    eprintln!("The run command expects the bundled host-local nftables rules to queue");
    eprintln!("TLS handshake/teardown traffic and outbound QUIC attempts to the selected");
    eprintln!("NFQUEUE number.");
}

fn run_tui(args: &[String]) -> Result<()> {
    let ascii =
        args.iter().any(|a| a == "--ascii") || std::env::var_os("BOSPHORUS_ASCII").is_some();
    let plain =
        args.iter().any(|a| a == "--plain") || std::env::var_os("BOSPHORUS_PLAIN").is_some();
    let mask_cli = args.iter().any(|a| a == "--mask-public-ip").then_some(true);
    let mask_public_ip = paths::resolve_mask_public_ip(mask_cli, &paths::user_data_dir());
    let profile_dir = args
        .iter()
        .position(|a| a == "--profile-dir")
        .and_then(|i| args.get(i + 1))
        .map(PathBuf::from);
    let opts = TuiOptions {
        ascii,
        plain,
        mask_public_ip,
        profile_dir_override: profile_dir,
        service_installed: service_installed(),
        elevated: is_root(),
        request_elevation: None,
    };
    run_profiles(opts)
}

struct RuntimeGuard {
    server: Option<IpcServer>,
    worker: Option<IspWorker>,
}

impl Drop for RuntimeGuard {
    fn drop(&mut self) {
        if let Some(mut worker) = self.worker.take() {
            worker.stop();
        }
        if let Some(mut server) = self.server.take() {
            server.stop();
        }
    }
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("bosphorus {VERSION} (core {})", bosphorus_core::VERSION);
        return Ok(());
    }
    if args.first().map(String::as_str) == Some("tui") {
        return run_tui(&args);
    }
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(true)
        .init();

    if args.first().map(String::as_str) != Some("run") {
        usage();
        anyhow::bail!("missing command: run or tui");
    }

    let queue_num = args
        .windows(2)
        .find(|w| w[0] == "--queue")
        .map(|w| w[1].parse::<u16>())
        .transpose()
        .context("invalid --queue value")?
        .unwrap_or(200);
    let profile_dir = args
        .windows(2)
        .find(|w| w[0] == "--profile-dir")
        .map(|w| PathBuf::from(&w[1]))
        .unwrap_or_else(state_dir);
    let service_mode = args.iter().any(|a| a == "--service");
    let isp_lookup = args
        .windows(2)
        .find(|w| w[0] == "--isp-lookup")
        .map(|w| {
            paths::parse_isp_lookup_arg(&w[1])
                .ok_or_else(|| anyhow::anyhow!("unknown --isp-lookup value {:?}", w[1]))
        })
        .transpose()?;

    let identity = bosphorus_linux::netkey::compute();
    let (initial_key, initial_human) = (identity.key.clone(), identity.human.clone());
    let cfg = EvasionConfig {
        profile: Some(ProfilePaths {
            dir: profile_dir.clone(),
            net_key: identity.key,
        }),
        ..Default::default()
    };
    let engine = Arc::new(Engine::with_live_netkey(
        cfg,
        Arc::new(bosphorus_linux::netkey::compute),
    ));

    let (mut source, mut sink) = NfQueuePair::open(NfQueueConfig {
        queue_num,
        ..Default::default()
    })
    .context("opening NFQUEUE; run as root or grant CAP_NET_ADMIN")?;
    let shutdown = source.shutdown_handle();
    ctrlc::set_handler(move || shutdown.request()).context("installing Ctrl-C handler")?;

    let data_root = profile_dir
        .parent()
        .map(PathBuf::from)
        .unwrap_or_else(|| profile_dir.clone());
    let enabled = paths::resolve_isp_lookup(isp_lookup, &data_root);
    let events = Arc::new(EventRing::new(600));
    engine.set_event_sink(Arc::clone(&events) as Arc<dyn bosphorus_core::EngineEventSink>);
    let provider: Arc<dyn SnapshotProvider> = Arc::new(RuntimeProvider::new(
        Arc::clone(&engine),
        events,
        VERSION,
        "linux",
        service_mode,
        None,
        enabled,
    ));
    let endpoint = if service_mode {
        ipc::service_endpoint()
    } else {
        ipc::user_endpoint()
    };
    let server = match ipc::start_server(provider, endpoint, service_mode) {
        Ok(server) => Some(server),
        Err(error) => {
            tracing::warn!(error = %error, "IPC server unavailable; TUI will fall back to saved profiles");
            None
        }
    };
    let identity_fn: Arc<dyn Fn() -> (String, String) + Send + Sync> = Arc::new(|| {
        let id = bosphorus_linux::netkey::compute();
        (id.key, id.human)
    });
    let worker = isp_lookup::spawn_worker(
        profile_dir,
        enabled,
        initial_key,
        initial_human,
        identity_fn,
    );
    let _runtime_guard = RuntimeGuard {
        server,
        worker: Some(worker),
    };

    let tick_engine = Arc::clone(&engine);
    let ticker = std::thread::Builder::new()
        .name("bosphorus-tick".into())
        .spawn(move || {
            while !TICK_STOP.load(std::sync::atomic::Ordering::Acquire) {
                tick_engine.tick(Instant::now());
                std::thread::sleep(Duration::from_millis(250));
            }
        })?;

    let watch_engine = Arc::clone(&engine);
    let _watch = NetWatch::start(move || watch_engine.mark_netkey_dirty())
        .context("starting Linux route watcher")?;

    tracing::info!(queue = queue_num, "Bosphorus Linux runtime started");
    let result = engine.run_main(&mut source, &mut sink, &bosphorus_core::StopFlag::new());
    drop(_runtime_guard);
    engine.persist_now();
    let shutdown_result = source.shutdown();
    TICK_STOP.store(true, std::sync::atomic::Ordering::Release);
    let _ = ticker.join();
    let stats = match result {
        Ok(stats) => stats,
        Err(error) => {
            if let Err(shutdown_error) = shutdown_result {
                tracing::warn!(
                    error = %shutdown_error,
                    "failed to cleanly shut down NFQUEUE after engine error"
                );
            }
            return Err(
                anyhow::Error::new(error).context("Linux packet engine stopped with an error")
            );
        }
    };
    shutdown_result.context("shutting down NFQUEUE")?;
    tracing::info!(
        packets = stats.packets,
        injected = stats.injected,
        dropped = stats.dropped,
        "runtime stopped"
    );
    Ok(())
}

static TICK_STOP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
