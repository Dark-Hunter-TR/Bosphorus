//! Linux runtime entry point for Bosphorus.
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use bosphorus_core::{Engine, EvasionConfig, PacketSource, ProfilePaths};
use bosphorus_linux::netwatch::NetWatch;
use bosphorus_linux::nfqueue::{NfQueueConfig, NfQueuePair};

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn state_dir() -> PathBuf {
    std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state")))
        .unwrap_or_else(std::env::temp_dir)
        .join("bosphorus")
        .join("profiles")
}

fn usage() {
    eprintln!("bosphorus {VERSION} (Linux)");
    eprintln!("Usage:");
    eprintln!("  bosphorus --version");
    eprintln!("  sudo bosphorus run [--queue N] [--profile-dir DIR]");
    eprintln!();
    eprintln!("The run command expects the bundled host-local nftables rules to queue");
    eprintln!("TLS handshake/teardown traffic and outbound QUIC attempts to the selected");
    eprintln!("NFQUEUE number.");
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("bosphorus {VERSION} (core {})", bosphorus_core::VERSION);
        return Ok(());
    }
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(true)
        .init();

    if args.first().map(String::as_str) != Some("run") {
        usage();
        anyhow::bail!("missing command: run");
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

    let identity = bosphorus_linux::netkey::compute();
    let cfg = EvasionConfig {
        profile: Some(ProfilePaths {
            dir: profile_dir,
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
