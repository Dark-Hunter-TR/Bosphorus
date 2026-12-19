//! Integration: every filter string `bosphorus-core` builds must be accepted by
//! WinDivert's own compiler (`WinDivertHelperCompileFilter`, user-mode).

use std::net::{IpAddr, Ipv4Addr};

use bosphorus_core::config::{DnsPolicy, QuicPolicy};
use bosphorus_core::{filter, EvasionConfig};
use bosphorus_divert::{compile_filter, eval_filter, Address, Layer};

#[test]
fn default_filters_compile() {
    let f = filter::build(&EvasionConfig::default()).expect("build");
    compile_filter(&f.main, Layer::Network).expect("main filter accepted");
}

/// Every policy's filter, including the selective QUIC clause the engine needs
/// captured and the blanket drop clause only `all` opens.
#[test]
fn every_quic_policy_produces_filters_windivert_accepts() {
    for policy in [QuicPolicy::Off, QuicPolicy::Blocked, QuicPolicy::All] {
        let cfg = EvasionConfig {
            quic: policy,
            ..Default::default()
        };
        let f = filter::build(&cfg).expect("build");
        compile_filter(&f.main, Layer::Network)
            .unwrap_or_else(|e| panic!("main filter for {policy:?} rejected: {e:?}"));
        if let Some(q) = &f.quic_drop {
            compile_filter(q, Layer::Network)
                .unwrap_or_else(|e| panic!("quic-drop filter for {policy:?} rejected: {e:?}"));
        }
    }
}

/// The selective clause has to reach the engine, so a missing piece here is a
/// silently disabled feature rather than a loud failure.
#[test]
fn the_selective_quic_clause_is_present_and_version_agnostic() {
    let f = filter::build(&EvasionConfig::default()).expect("build");
    let s = f.main.to_str().unwrap();
    assert!(s.contains("udp.DstPort == 443"), "no QUIC capture: {s}");
    assert!(s.contains("udp.PayloadLength >= 1200"));
    assert!(
        s.contains("udp.Payload[0] >= 0x80"),
        "must capture greased long headers: {s}"
    );
    assert!(
        !s.contains("udp.Payload[0] >= 0xC0"),
        "fixed-bit requirement would miss greased Initials: {s}"
    );
    assert!(
        !s.contains("udp.Payload32[1b]"),
        "pinning the version would miss QUIC v2 and the drafts"
    );
    assert!(
        f.quic_drop.is_none(),
        "selective mode must not also blanket-drop"
    );
}

#[test]
fn filter_matches_linux_tls_prefix_capture_and_includes_inbound_fin() {
    let f = filter::build(&EvasionConfig::default()).expect("build");
    let s = f.main.to_str().unwrap();
    assert!(
        s.contains("tcp.Ack and tcp.PayloadLength > 0 and tcp.Payload[0] == 0x16"),
        "Windows must capture the same TLS record prefix as Linux: {s}"
    );
    assert!(
        !s.contains("tcp.PayloadLength >= 6"),
        "capture must not reject a TLS record whose header is split across TCP segments: {s}"
    );
    assert!(
        !s.contains("tcp.Payload[5] == 0x01"),
        "the platform filter must not duplicate core ClientHello parsing: {s}"
    );
    assert!(
        s.contains("((tcp.Syn and tcp.Ack) or tcp.Rst or tcp.Fin or"),
        "inbound FIN is a verdict signal: {s}"
    );
    compile_filter(&f.main, Layer::Network)
        .expect("Linux-parity main filter accepted by WinDivert");
}

#[test]
fn quic_all_drop_covers_all_configured_tls_ports_and_compiles() {
    let cfg = EvasionConfig {
        quic: QuicPolicy::All,
        ..Default::default()
    };
    let f = filter::build(&cfg).expect("build");
    let drop = f
        .quic_drop
        .as_ref()
        .expect("blanket drop handle")
        .to_str()
        .unwrap();
    assert!(
        drop.contains("udp.Payload[0] >= 0x80"),
        "blanket drop must include greased long headers: {drop}"
    );
    assert!(
        !drop.contains("udp.Payload[0] >= 0xC0"),
        "blanket drop must not require the strict fixed bit: {drop}"
    );
    for p in ["443", "2053", "2083", "2087", "2096", "8443"] {
        assert!(
            drop.contains(&format!("udp.DstPort == {p}")),
            "drop missing {p}: {drop}"
        );
    }
    compile_filter(f.quic_drop.as_ref().unwrap(), Layer::Network)
        .expect("blanket QUIC drop filter accepted by WinDivert");
}

#[test]
fn quic_scopes_follow_custom_tls_ports() {
    let ports = vec![443, 9443];
    for policy in [QuicPolicy::Blocked, QuicPolicy::All] {
        let cfg = EvasionConfig {
            quic: policy,
            tls_ports: ports.clone(),
            ..Default::default()
        };
        let f = filter::build(&cfg).expect("build");
        match policy {
            QuicPolicy::Blocked => {
                let s = f.main.to_str().unwrap();
                assert!(
                    s.contains("udp.DstPort == 9443"),
                    "selective missing custom port: {s}"
                );
                assert!(
                    !s.contains("udp.DstPort == 2083"),
                    "selective leaked default port: {s}"
                );
                compile_filter(&f.main, Layer::Network)
                    .expect("custom-port selective filter accepted by WinDivert");
            }
            QuicPolicy::All => {
                let drop = f.quic_drop.as_ref().unwrap().to_str().unwrap();
                assert!(
                    drop.contains("udp.DstPort == 9443"),
                    "blanket missing custom port: {drop}"
                );
                assert!(
                    !drop.contains("udp.DstPort == 2083"),
                    "blanket leaked default port: {drop}"
                );
                compile_filter(f.quic_drop.as_ref().unwrap(), Layer::Network)
                    .expect("custom-port blanket filter accepted by WinDivert");
            }
            QuicPolicy::Off => {}
        }
    }
}

#[test]
fn dns_auto_filter_captures_queries_and_responses_and_compiles() {
    let cfg = EvasionConfig {
        dns: DnsPolicy::Auto,
        ..Default::default()
    };
    let f = filter::build(&cfg).expect("build");
    let s = f.main.to_str().unwrap();
    assert!(
        s.contains("outbound and udp.DstPort == 53"),
        "must capture outbound DNS queries for prefetch: {s}"
    );
    assert!(
        s.contains("inbound and udp.SrcPort == 53"),
        "must capture inbound DNS responses for repair: {s}"
    );
    assert!(
        !s.contains("udp.DstPort == 53 and (ip.DstAddr"),
        "router/ISP DNS lives on private addresses and must still be captured: {s}"
    );
    assert!(
        s.contains("ip.DstAddr != 1.1.1.1") && s.contains("ip.SrcAddr != 1.1.1.1"),
        "own DoH TCP traffic must be excluded to avoid capture-loop deadlock: {s}"
    );
    // Evaluate the self-exclusion: DoH TCP/443 to/from its resolver IPs must
    // not match, while ordinary TLS traffic still does.
    let payload = [
        0x16, 0x03, 0x01, 0x00, 0x10, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    let make = |src: [u8; 4], dst: [u8; 4]| {
        let mut p = vec![0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 6, 0, 0];
        p.extend_from_slice(&src);
        p.extend_from_slice(&dst);
        p.extend_from_slice(&50000u16.to_be_bytes());
        p.extend_from_slice(&443u16.to_be_bytes());
        p.extend_from_slice(&1u32.to_be_bytes());
        p.extend_from_slice(&0u32.to_be_bytes());
        p.extend_from_slice(&[0x50, 0x18, 0xff, 0xff, 0, 0, 0, 0]);
        p.extend_from_slice(&payload);
        let total = p.len() as u16;
        p[2..4].copy_from_slice(&total.to_be_bytes());
        p
    };
    let mut out = Address::default();
    out.set_outbound(true);
    let inb = Address::default();
    assert!(
        !eval_filter(&f.main, &make([10, 0, 0, 5], [1, 1, 1, 1]), &out).expect("eval"),
        "DoH TCP/443 to 1.1.1.1 must be excluded"
    );
    assert!(
        !eval_filter(&f.main, &make([1, 1, 1, 1], [10, 0, 0, 5]), &inb).expect("eval"),
        "DoH TCP/443 from 1.1.1.1 must be excluded"
    );
    assert!(
        eval_filter(&f.main, &make([10, 0, 0, 5], [162, 159, 135, 232]), &out).expect("eval"),
        "normal TLS to other hosts must still match"
    );
    compile_filter(&f.main, Layer::Network)
        .expect("DNS poisoning guard filter accepted by WinDivert");
}

fn ipv6_tcp_payload(dst: [u8; 16], dport: u16, payload: &[u8]) -> Vec<u8> {
    let src = "2001:db8::5"
        .parse::<std::net::Ipv6Addr>()
        .unwrap()
        .octets();
    let mut tcp = Vec::new();
    tcp.extend_from_slice(&50000u16.to_be_bytes());
    tcp.extend_from_slice(&dport.to_be_bytes());
    tcp.extend_from_slice(&1u32.to_be_bytes());
    tcp.extend_from_slice(&0u32.to_be_bytes());
    tcp.push(0x50);
    tcp.push(0x18);
    tcp.extend_from_slice(&[0xff, 0xff, 0, 0, 0, 0]);
    tcp.extend_from_slice(payload);
    let mut p = Vec::new();
    p.extend_from_slice(&[0x60, 0, 0, 0]);
    p.extend_from_slice(&(tcp.len() as u16).to_be_bytes());
    p.push(6);
    p.push(64);
    p.extend_from_slice(&src);
    p.extend_from_slice(&dst);
    p.extend_from_slice(&tcp);
    p
}

fn ipv6_udp(src: [u8; 16], dst: [u8; 16], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let mut udp = Vec::new();
    udp.extend_from_slice(&sport.to_be_bytes());
    udp.extend_from_slice(&dport.to_be_bytes());
    udp.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    udp.extend_from_slice(&[0, 0]);
    udp.extend_from_slice(payload);
    let mut p = Vec::new();
    p.extend_from_slice(&[0x60, 0, 0, 0]);
    p.extend_from_slice(&(udp.len() as u16).to_be_bytes());
    p.push(17);
    p.push(64);
    p.extend_from_slice(&src);
    p.extend_from_slice(&dst);
    p.extend_from_slice(&udp);
    p
}

#[test]
fn ipv6_tls_and_dns_traffic_is_captured_by_win_parity_filters() {
    let cfg = EvasionConfig {
        dns: DnsPolicy::Auto,
        ..Default::default()
    };
    let f = filter::build(&cfg).expect("build");
    let public: [u8; 16] = "2606:4700:4700::1111"
        .parse::<std::net::Ipv6Addr>()
        .unwrap()
        .octets();
    let local: [u8; 16] = "2001:db8::5"
        .parse::<std::net::Ipv6Addr>()
        .unwrap()
        .octets();
    let ula: [u8; 16] = "fd00::1".parse::<std::net::Ipv6Addr>().unwrap().octets();

    let mut out6 = Address::default();
    out6.set_outbound(true);
    out6.set_ipv6(true);
    let mut in6 = Address::default();
    in6.set_ipv6(true);

    let ch = ipv6_tcp_payload(
        public,
        443,
        &[
            0x16, 0x03, 0x01, 0x00, 0x10, 0x01, 0x00, 0x00, 0x0c, 0x03, 0x03, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0,
        ],
    );
    assert!(
        eval_filter(&f.main, &ch, &out6).expect("filter eval"),
        "IPv6 outbound ClientHello to a public destination must match"
    );
    let custom_port_ch = ipv6_tcp_payload(
        public,
        9443,
        &[
            0x16, 0x03, 0x01, 0x00, 0x10, 0x01, 0x00, 0x00, 0x0c, 0x03, 0x03, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0,
        ],
    );
    assert!(
        eval_filter(&f.main, &custom_port_ch, &out6).expect("filter eval"),
        "IPv6 ClientHello on a custom TLS port must match too"
    );
    let local_net_ch = ipv6_tcp_payload(
        ula,
        443,
        &[
            0x16, 0x03, 0x01, 0x00, 0x10, 0x01, 0x00, 0x00, 0x0c, 0x03, 0x03, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0,
        ],
    );
    assert!(
        !eval_filter(&f.main, &local_net_ch, &out6).expect("filter eval"),
        "ULA/local IPv6 destinations stay excluded"
    );

    let dns_payload = [
        0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 3, b'w', b'w', b'w', 0, 0, 1, 0, 1,
    ];
    let q = ipv6_udp(local, public, 50000, 53, &dns_payload);
    assert!(
        eval_filter(&f.main, &q, &out6).expect("filter eval"),
        "IPv6 outbound DNS query must match"
    );
    let r = ipv6_udp(public, local, 53, 50000, &dns_payload);
    assert!(
        eval_filter(&f.main, &r, &in6).expect("filter eval"),
        "IPv6 inbound DNS response must match"
    );
}

#[test]
fn dns_upstream_is_rejected() {
    let cfg = EvasionConfig {
        dns_upstream: Some(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))),
        ..Default::default()
    };
    let err = match filter::build(&cfg) {
        Ok(_) => panic!("dns_upstream must be rejected"),
        Err(e) => e,
    };
    let msg = err.to_string();
    assert!(msg.contains("dns_upstream"), "msg: {msg}");
    assert!(msg.contains("not supported"), "msg: {msg}");
}

#[test]
fn custom_max_payload_compiles() {
    let cfg = EvasionConfig {
        max_payload_filter: 800,
        ..Default::default()
    };
    let f = filter::build(&cfg).expect("build");
    compile_filter(&f.main, Layer::Network).expect("main filter accepted");
}

#[test]
fn default_filter_is_tcp_port_agnostic_and_quic_keeps_alt_ports() {
    let f = filter::build(&EvasionConfig::default()).expect("build");
    let s = f.main.to_str().unwrap();
    assert!(
        !s.contains("tcp.DstPort == 443") && !s.contains("tcp.SrcPort == 443"),
        "TCP TLS capture should cover any port, not only a fixed allowlist: {s}"
    );
    for p in ["443", "2053", "2083", "2087", "2096", "8443"] {
        assert!(
            s.contains(&format!("udp.DstPort == {p}")),
            "QUIC capture missing {p}"
        );
    }
    compile_filter(&f.main, Layer::Network)
        .expect("port-agnostic main filter accepted by WinDivert");
}

#[test]
fn a_wide_custom_tls_port_set_still_compiles() {
    let cfg = EvasionConfig {
        tls_ports: vec![443, 2053, 2083, 2087, 2096, 8443],
        ..Default::default()
    };
    let f = filter::build(&cfg).expect("build");
    compile_filter(&f.main, Layer::Network).expect("6-port main filter accepted by WinDivert");
}
