use std::ffi::CString;

use crate::config::{DnsPolicy, EvasionConfig};
use crate::error::CoreError;
use crate::filter::templates as t;

/// The WinDivert filter strings for a run.
pub struct Filters {
    /// Main capture handle (divert mode): outbound TLS record prefixes for
    /// shared-core ClientHello classification, selected QUIC attempts, and
    /// inbound verdict signals (SYN-ACK, RST, FIN, or the first TLS record byte).
    pub main: CString,
    /// QUIC-drop handle (`WINDIVERT_FLAG_DROP`), when enabled.
    pub quic_drop: Option<CString>,
}

/// `(tcp.DstPort == 443 or tcp.DstPort == 2083 or ...)` for `field`
/// (`tcp.DstPort` / `tcp.SrcPort`) over every configured TLS port.
fn port_clause(ports: &[u16], field: &str) -> String {
    let inner = ports
        .iter()
        .map(|p| format!("{field} == {p}"))
        .collect::<Vec<_>>()
        .join(" or ");
    format!("({inner})")
}

/// Build the filter strings from config. String assembly only — call
/// `bosphorus_divert::compile_filter` to check them against WinDivert.
pub fn build(cfg: &EvasionConfig) -> Result<Filters, CoreError> {
    if cfg.dns_upstream.is_some() {
        return Err(CoreError::Config(
            "dns_upstream is not supported: UDP/53 redirect is not implemented; remove dns_upstream"
                .into(),
        ));
    }
    if cfg.dns != DnsPolicy::Off {
        return Err(CoreError::Config(format!(
            "DNS interception is not implemented: --dns {} cannot be honored. \
             Use --dns off; the engine reports the OS DNS servers instead of rewriting them",
            cfg.dns.as_arg()
        )));
    }
    let maxpayload = t::MAXPAYLOAD_FMT.replace("{n}", &cfg.max_payload_filter.to_string());
    let ports = cfg.effective_tls_ports();

    // Inbound verdict clause: SYN-ACK (passive TTL, M7), RST (DpiReset), FIN
    // (DpiReset before ServerHello), and the first inbound TLS record byte
    // conntrack classifies (0x16 ServerHello, 0x17 app data -> Success, 0x15
    // alert -> TlsError/LateReset). The max-payload clause outside keeps full
    // TLS application-data segments out of the capture path.
    let inbound = format!(
        "(inbound and {src_ports} and \
           ((tcp.Syn and tcp.Ack) or tcp.Rst or tcp.Fin or (tcp.PayloadLength > 0 and (tcp.Payload[0] == 0x16 or tcp.Payload[0] == 0x17 or tcp.Payload[0] == 0x15))) \
           and ({v4src} or {v6src}))",
        src_ports = port_clause(ports, "tcp.SrcPort"),
        v4src = t::NO_LOCALNETS_V4_SRC,
        v6src = t::NO_LOCALNETS_V6_SRC,
    );

    // Outbound clause: mirror the Linux nftables capture boundary. Capture
    // any non-empty TLS handshake record prefix on a configured port; the
    // shared core validates the complete ClientHello before applying a
    // strategy. Requiring all six handshake bytes here is too strict because
    // TCP may segment the record header across packets, causing Windows to
    // miss traffic that Linux delivers to the engine.
    let outbound = format!(
        "(outbound and {dst_ports} and tcp.Ack and tcp.PayloadLength > 0 and tcp.Payload[0] == 0x16 \
           and ({v4dst} or {v6dst}))",
        dst_ports = port_clause(ports, "tcp.DstPort"),
        v4dst = t::NO_LOCALNETS_V4_DST,
        v6dst = t::NO_LOCALNETS_V6_DST,
    );

    let mut main =
        format!("(tcp and !impostor and !loopback {maxpayload} and ({inbound} or {outbound}))");
    if cfg.quic.wants_selective_capture() {
        // The engine decides per destination, so these have to be captured
        // rather than dropped in the driver.
        main.push_str(" or ");
        main.push_str(
            &t::QUIC_SELECTIVE_FMT
                .replace("{dst_ports}", &port_clause(ports, "udp.DstPort"))
                .replace("{v4dst}", t::NO_LOCALNETS_V4_DST)
                .replace("{v6dst}", t::NO_LOCALNETS_V6_DST),
        );
    }

    let main =
        CString::new(main).map_err(|_| CoreError::Filter("main filter has interior NUL".into()))?;
    let quic_drop = if cfg.quic.wants_blanket_drop() {
        Some(
            CString::new(
                t::QUIC_DROP_FMT
                    .replace("{dst_ports}", &port_clause(ports, "udp.DstPort"))
                    .replace("{v4dst}", t::NO_LOCALNETS_V4_DST)
                    .replace("{v6dst}", t::NO_LOCALNETS_V6_DST),
            )
            .map_err(|_| CoreError::Filter("quic filter has interior NUL".into()))?,
        )
    } else {
        None
    };

    Ok(Filters { main, quic_drop })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::QuicPolicy;
    use std::net::{IpAddr, Ipv4Addr};

    fn count(s: &str, ch: char) -> usize {
        s.chars().filter(|c| *c == ch).count()
    }

    #[test]
    fn parens_balanced_default() {
        let f = build(&EvasionConfig::default()).unwrap();
        let s = f.main.to_str().unwrap();
        assert_eq!(count(s, '('), count(s, ')'), "main: {s}");
        assert!(
            f.quic_drop.is_none(),
            "selective QUIC needs capture, not a drop handle"
        );
    }

    #[test]
    fn verbatim_fragments_present() {
        let s = build(&EvasionConfig::default())
            .unwrap()
            .main
            .into_string()
            .unwrap();
        assert!(s.contains(t::NO_LOCALNETS_V4_SRC));
        assert!(s.contains(t::NO_LOCALNETS_V6_DST));
        for ct in ["0x16", "0x17", "0x15"] {
            assert!(
                s.contains(&format!("tcp.Payload[0] == {ct}")),
                "missing {ct}: {s}"
            );
        }
        assert!(s.contains("tcp.PayloadLength < 1200")); // {n} substituted
        assert!(!s.contains("udp.SrcPort == 53")); // no DNS clause by default
    }

    #[test]
    fn selective_quic_is_captured_by_the_main_filter() {
        let s = build(&EvasionConfig::default())
            .unwrap()
            .main
            .into_string()
            .unwrap();
        assert!(s.contains("udp.DstPort == 443"));
        assert!(s.contains("udp.PayloadLength >= 1200"));
        assert!(s.contains("udp.Payload[0] >= 0x80"));
        assert!(
            !s.contains("udp.Payload[0] >= 0xC0"),
            "the fixed-bit requirement would miss greased Initials"
        );
        assert!(
            !s.contains("udp.Payload32[1b]"),
            "the version pin would miss QUIC v2 and the drafts"
        );
        assert_eq!(count(&s, '('), count(&s, ')'));
    }

    #[test]
    fn selective_quic_clause_captures_greased_initials() {
        let s = build(&EvasionConfig::default())
            .unwrap()
            .main
            .into_string()
            .unwrap();
        assert!(
            s.contains("udp.Payload[0] >= 0x80"),
            "a greased fixed bit (0x80-0xBF long header) must still reach the engine: {s}"
        );
        assert!(
            !s.contains("udp.Payload[0] >= 0xC0"),
            "the fixed-bit requirement would miss greased Initials: {s}"
        );
    }

    #[test]
    fn selective_quic_covers_all_configured_tls_ports() {
        let cfg = EvasionConfig {
            tls_ports: vec![443, 9443],
            ..Default::default()
        };
        let s = build(&cfg).unwrap().main.into_string().unwrap();
        assert!(s.contains("udp.DstPort == 443"), "missing 443: {s}");
        assert!(
            s.contains("udp.DstPort == 9443"),
            "missing custom port: {s}"
        );
        assert!(
            !s.contains("udp.DstPort == 2083"),
            "default ports leaked: {s}"
        );
        assert_eq!(count(&s, '('), count(&s, ')'));
    }

    #[test]
    fn quic_off_touches_neither_the_filter_nor_the_drop_handle() {
        let cfg = EvasionConfig {
            quic: QuicPolicy::Off,
            ..Default::default()
        };
        let f = build(&cfg).unwrap();
        let s = f.main.to_str().unwrap();
        assert!(!s.contains("udp"), "no UDP capture at all: {s}");
        assert!(f.quic_drop.is_none());
    }

    #[test]
    fn quic_all_drops_in_the_driver_instead_of_capturing() {
        let cfg = EvasionConfig {
            quic: QuicPolicy::All,
            ..Default::default()
        };
        let f = build(&cfg).unwrap();
        assert!(!f.main.to_str().unwrap().contains("udp"));
        let drop = f.quic_drop.unwrap().into_string().unwrap();
        assert!(
            drop.contains("udp.Payload[0] >= 0x80"),
            "must drop greased long headers too: {drop}"
        );
        assert!(
            !drop.contains("udp.Payload[0] >= 0xC0"),
            "the strict fixed-bit requirement would miss greased Initials: {drop}"
        );
        assert!(drop.contains("udp.PayloadLength >= 1200"));
        assert!(
            !drop.contains("udp.Payload32[1b]"),
            "the version pin would miss QUIC v2 and the drafts"
        );
        for p in [443u16, 2053, 2083, 2087, 2096, 8443] {
            assert!(
                drop.contains(&format!("udp.DstPort == {p}")),
                "blanket drop missing {p}: {drop}"
            );
        }
        assert_eq!(count(&drop, '('), count(&drop, ')'));
    }

    #[test]
    fn quic_all_drop_covers_custom_tls_ports() {
        let cfg = EvasionConfig {
            quic: QuicPolicy::All,
            tls_ports: vec![443, 9443],
            ..Default::default()
        };
        let drop = build(&cfg)
            .unwrap()
            .quic_drop
            .unwrap()
            .into_string()
            .unwrap();
        assert!(drop.contains("udp.DstPort == 443"), "missing 443: {drop}");
        assert!(
            drop.contains("udp.DstPort == 9443"),
            "missing custom port: {drop}"
        );
        assert!(
            !drop.contains("udp.DstPort == 2083"),
            "default ports leaked: {drop}"
        );
        assert_eq!(count(&drop, '('), count(&drop, ')'));
    }

    #[test]
    fn dns_upstream_is_rejected() {
        let cfg = EvasionConfig {
            dns_upstream: Some(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))),
            ..Default::default()
        };
        let err = match build(&cfg) {
            Ok(_) => panic!("dns_upstream must be rejected"),
            Err(e) => e,
        };
        assert!(matches!(err, CoreError::Config(_)), "err: {err:?}");
        let msg = err.to_string();
        assert!(msg.contains("dns_upstream"), "msg: {msg}");
        assert!(msg.contains("not supported"), "msg: {msg}");
        assert!(
            msg.contains("UDP/53 redirect is not implemented"),
            "msg: {msg}"
        );
    }

    #[test]
    fn dns_policies_other_than_off_are_rejected() {
        let auto = EvasionConfig {
            dns: DnsPolicy::Auto,
            ..Default::default()
        };
        let err = match build(&auto) {
            Ok(_) => panic!("--dns auto must be rejected"),
            Err(e) => e,
        };
        let msg = err.to_string();
        assert!(msg.contains("not implemented"), "msg: {msg}");
        assert!(msg.contains("--dns auto"), "msg: {msg}");

        let custom = EvasionConfig {
            dns: DnsPolicy::Custom("1.1.1.1:1253".parse().unwrap()),
            ..Default::default()
        };
        let err = match build(&custom) {
            Ok(_) => panic!("--dns <ip> must be rejected"),
            Err(e) => e,
        };
        let msg = err.to_string();
        assert!(msg.contains("not implemented"), "msg: {msg}");
        assert!(msg.contains("1.1.1.1:1253"), "msg: {msg}");

        // The default is Off, so a default config still builds.
        assert_eq!(EvasionConfig::default().dns, DnsPolicy::Off);
        assert!(build(&EvasionConfig::default()).is_ok());
    }

    #[test]
    fn default_filter_covers_the_cloudflare_https_alt_ports() {
        let s = build(&EvasionConfig::default())
            .unwrap()
            .main
            .into_string()
            .unwrap();
        for p in [443u16, 2053, 2083, 2087, 2096, 8443] {
            assert!(
                s.contains(&format!("tcp.DstPort == {p}")),
                "outbound missing {p}: {s}"
            );
            assert!(
                s.contains(&format!("tcp.SrcPort == {p}")),
                "inbound missing {p}: {s}"
            );
        }
        assert_eq!(count(&s, '('), count(&s, ')'), "unbalanced: {s}");
    }

    #[test]
    fn tls_ports_are_configurable_and_empty_falls_back_to_443() {
        let custom = EvasionConfig {
            tls_ports: vec![443, 9443],
            ..Default::default()
        };
        let s = build(&custom).unwrap().main.into_string().unwrap();
        assert!(s.contains("tcp.DstPort == 9443"));
        assert!(!s.contains("2096"), "default set not used when overridden");

        let cleared = EvasionConfig {
            tls_ports: vec![],
            ..Default::default()
        };
        let s = build(&cleared).unwrap().main.into_string().unwrap();
        assert!(s.contains("(tcp.DstPort == 443)"));
        assert!(!s.contains("2083"));
        assert_eq!(count(&s, '('), count(&s, ')'));
    }

    #[test]
    fn outbound_capture_accepts_segmented_tls_record_prefixes() {
        let s = build(&EvasionConfig::default())
            .unwrap()
            .main
            .into_string()
            .unwrap();
        assert!(
            s.contains("tcp.Ack and tcp.PayloadLength > 0 and tcp.Payload[0] == 0x16"),
            "outbound must capture a TLS record prefix even when TCP splits its header: {s}"
        );
        assert!(
            !s.contains("tcp.PayloadLength >= 6"),
            "the kernel filter must not require the full TLS handshake header: {s}"
        );
        assert!(
            !s.contains("tcp.Payload[5] == 0x01"),
            "ClientHello classification belongs in the shared core, not the capture filter: {s}"
        );
        assert_eq!(count(&s, '('), count(&s, ')'));
    }

    #[test]
    fn inbound_capture_includes_fin_for_pre_serverhello_resets() {
        let s = build(&EvasionConfig::default())
            .unwrap()
            .main
            .into_string()
            .unwrap();
        assert!(
            s.contains("((tcp.Syn and tcp.Ack) or tcp.Rst or tcp.Fin or"),
            "inbound FIN is a verdict signal conntrack classifies: {s}"
        );
    }

    #[test]
    fn port_clause_shape() {
        assert_eq!(
            port_clause(&[443, 2096], "tcp.DstPort"),
            "(tcp.DstPort == 443 or tcp.DstPort == 2096)"
        );
        assert_eq!(port_clause(&[443], "tcp.SrcPort"), "(tcp.SrcPort == 443)");
    }
}
