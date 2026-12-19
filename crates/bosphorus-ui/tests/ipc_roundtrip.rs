//! Real transport round-trip tests for the IPC layer (named pipe on Windows,
//! Unix socket everywhere else).

use std::sync::Arc;
use std::time::Duration;

use bosphorus_ui::ipc::{
    call_hello, call_logs, call_snapshot, start_server, IpcError, SnapshotProvider,
};
use bosphorus_ui::snapshot::{
    HelloInfo, LogLine, RuntimeConfig, RuntimeSnapshot, RuntimeStats, PROTOCOL_VERSION,
};

struct FakeProvider;

impl SnapshotProvider for FakeProvider {
    fn hello(&self) -> HelloInfo {
        HelloInfo {
            protocol: PROTOCOL_VERSION,
            app_version: "9.9.9-test".into(),
            core_version: "1.2.3-test".into(),
            platform: "test".into(),
            pid: 4242,
            uptime_secs: 12,
            ready: true,
            service_mode: true,
            net_key: Some("abc123".into()),
            net_human: Some("v2;name=TestNet".into()),
            isp_lookup: true,
        }
    }

    fn snapshot(&self) -> RuntimeSnapshot {
        RuntimeSnapshot {
            hello: self.hello(),
            stats: RuntimeStats {
                packets: 17,
                flows: 2,
                flow_cap: 100,
                ..Default::default()
            },
            config: RuntimeConfig {
                forced: false,
                capture_all_tls_ports: true,
                quic: "blocked".into(),
                dns_enabled: true,
                isp_lookup: true,
            },
            net_key: Some("abc123".into()),
            net_human: Some("v2;name=TestNet".into()),
            profile_path: Some("/tmp/abc123.json".into()),
            profile_dir: Some("/tmp".into()),
            meta: None,
            targets: vec![],
            generated_unix: 1,
        }
    }

    fn logs(&self, site: Option<&str>, limit: usize) -> Vec<LogLine> {
        let all = vec![
            LogLine {
                text: "[live] a [discord.com] applied strategy".into(),
            },
            LogLine {
                text: "[live] b [roblox.com] flow classified".into(),
            },
        ];
        all.into_iter()
            .filter(|l| site.is_none_or(|s| l.text.contains(s)))
            .take(limit)
            .collect()
    }
}

#[test]
fn ipc_round_trip_over_real_transport() {
    let endpoint = unique_endpoint();
    let mut server =
        start_server(Arc::new(FakeProvider), endpoint.clone(), false).expect("start IPC");
    assert_eq!(server.endpoint(), &endpoint);

    let timeout = Duration::from_secs(2);
    let hello = call_hello(&endpoint, timeout).expect("hello");
    assert_eq!(hello.app_version, "9.9.9-test");
    assert!(hello.service_mode);

    let snapshot = call_snapshot(&endpoint, timeout).expect("snapshot");
    assert_eq!(snapshot.stats.packets, 17);
    assert_eq!(snapshot.net_key.as_deref(), Some("abc123"));

    let logs = call_logs(&endpoint, Some("discord.com".into()), 10, timeout).expect("logs");
    assert_eq!(logs.len(), 1);
    assert!(logs[0].text.contains("discord.com"));

    let logs_all = call_logs(&endpoint, None, 1, timeout).expect("logs all");
    assert_eq!(logs_all.len(), 1);

    server.stop();
    match call_hello(&endpoint, Duration::from_millis(300)) {
        Err(IpcError::NotFound(_)) | Err(IpcError::Timeout(_)) => {}
        Err(IpcError::Io(_)) => {}
        other => panic!("closed server should not answer: {other:?}"),
    }
}

#[test]
fn second_server_on_same_endpoint_fails_cleanly() {
    let endpoint = unique_endpoint();
    let _server =
        start_server(Arc::new(FakeProvider), endpoint.clone(), false).expect("first server");
    // A second bind must fail rather than steal the first endpoint.
    let second = start_server(Arc::new(FakeProvider), endpoint.clone(), false);
    assert!(second.is_err());
}

#[cfg(windows)]
fn unique_endpoint() -> String {
    format!(
        r"\\.\pipe\bosphorus-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    )
}

#[cfg(not(windows))]
fn unique_endpoint() -> bosphorus_ui::ipc::Endpoint {
    let dir = std::env::temp_dir().join(format!(
        "bosphorus-ipc-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("ipc.sock")
}
