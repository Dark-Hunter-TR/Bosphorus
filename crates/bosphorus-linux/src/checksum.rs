//! Checksum repair for packets emitted through Linux raw sockets or NFQUEUE.

use bosphorus_core::packet::PacketView;
use bosphorus_core::{CaptureMeta, ChecksumWhich, CoreError};

/// Recompute requested IPv4 and TCP/UDP checksums in-place.
pub fn recalculate(
    packet: &mut [u8],
    meta: &mut CaptureMeta,
    which: ChecksumWhich,
) -> Result<(), CoreError> {
    // Copy all parsed metadata out before mutating the packet. PacketView
    // borrows the input slice, so keeping it alive would prevent checksum writes.
    let (ipv6, tcp, udp, protocol, l4_start) = {
        let view = PacketView::parse(packet).map_err(|e| {
            CoreError::Sink(format!("cannot parse packet for checksum repair: {e}"))
        })?;
        (
            view.is_ipv6(),
            view.is_tcp(),
            view.is_udp(),
            view.protocol(),
            view.l4_header_range().start,
        )
    };
    if ipv6 != meta.ipv6 {
        return Err(CoreError::Sink(
            "packet IP version does not match capture metadata".into(),
        ));
    }

    validate_packet_length(packet, ipv6)?;

    if matches!(which, ChecksumWhich::Ip | ChecksumWhich::IpAndL4) {
        if !ipv6 {
            let header_len = (packet[0] as usize & 0x0f) * 4;
            packet[10] = 0;
            packet[11] = 0;
            let value = internet_checksum(&packet[..header_len]);
            packet[10..12].copy_from_slice(&value.to_be_bytes());
        }
        meta.ip_checksum_valid = true;
    }

    if matches!(which, ChecksumWhich::L4 | ChecksumWhich::IpAndL4) {
        reject_fragmented_packet(packet, ipv6, l4_start)?;
        if !tcp && !udp {
            return Err(CoreError::Sink(
                "Linux checksum repair supports TCP and UDP packets only".into(),
            ));
        }

        let l4_len = packet.len() - l4_start;
        if l4_len > u16::MAX as usize && !ipv6 {
            return Err(CoreError::Sink(
                "IPv4 transport segment is too large".into(),
            ));
        }

        let checksum_offset = if tcp { 16 } else { 6 };
        let checksum_at = l4_start + checksum_offset;
        if checksum_at + 2 > packet.len() {
            return Err(CoreError::Sink("truncated transport checksum field".into()));
        }

        if udp {
            let udp_len = u16::from_be_bytes([packet[l4_start + 4], packet[l4_start + 5]]) as usize;
            if udp_len != l4_len {
                return Err(CoreError::Sink(
                    "UDP length does not match the captured transport segment".into(),
                ));
            }
        }

        packet[checksum_at] = 0;
        packet[checksum_at + 1] = 0;
        let mut pseudo = Vec::with_capacity(if ipv6 { 40 + l4_len } else { 12 + l4_len });
        if ipv6 {
            pseudo.extend_from_slice(&packet[8..40]);
            pseudo.extend_from_slice(&(l4_len as u32).to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, protocol]);
        } else {
            pseudo.extend_from_slice(&packet[12..20]);
            pseudo.extend_from_slice(&[0, protocol]);
            pseudo.extend_from_slice(&(l4_len as u16).to_be_bytes());
        }
        pseudo.extend_from_slice(&packet[l4_start..]);
        let mut value = internet_checksum(&pseudo);
        // A computed UDP checksum of zero is transmitted as all ones.
        if udp && value == 0 {
            value = 0xffff;
        }
        packet[checksum_at..checksum_at + 2].copy_from_slice(&value.to_be_bytes());

        if tcp {
            meta.tcp_checksum_valid = true;
        } else {
            meta.udp_checksum_valid = true;
        }
    }

    Ok(())
}

fn validate_packet_length(packet: &[u8], ipv6: bool) -> Result<(), CoreError> {
    if ipv6 {
        let payload_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
        if payload_len == 0 && packet.len() > 40 {
            return Err(CoreError::Sink(
                "IPv6 jumbograms are not supported by checksum repair".into(),
            ));
        }
        if payload_len + 40 != packet.len() {
            return Err(CoreError::Sink(
                "IPv6 payload length does not match packet size".into(),
            ));
        }
    } else {
        let header_len = (packet[0] as usize & 0x0f) * 4;
        if !(20..=packet.len()).contains(&header_len) {
            return Err(CoreError::Sink("invalid IPv4 header length".into()));
        }
        let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
        if total_len != packet.len() {
            return Err(CoreError::Sink(
                "IPv4 total length does not match packet size".into(),
            ));
        }
    }
    Ok(())
}

fn reject_fragmented_packet(packet: &[u8], ipv6: bool, l4_start: usize) -> Result<(), CoreError> {
    if !ipv6 {
        let fragment = u16::from_be_bytes([packet[6], packet[7]]);
        if fragment & 0x3fff != 0 {
            return Err(CoreError::Sink(
                "cannot recompute transport checksum on fragmented IPv4 packet".into(),
            ));
        }
        return Ok(());
    }

    let mut next = packet[6];
    let mut offset = 40usize;
    while offset < l4_start {
        match next {
            0 | 43 | 60 => {
                let len = (packet[offset + 1] as usize + 1) * 8;
                next = packet[offset];
                offset += len;
            }
            44 => {
                return Err(CoreError::Sink(
                    "cannot recompute transport checksum on fragmented IPv6 packet".into(),
                ));
            }
            51 => {
                let len = (packet[offset + 1] as usize + 2) * 4;
                next = packet[offset];
                offset += len;
            }
            _ => break,
        }
    }
    Ok(())
}

fn internet_checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0u64;
    let mut chunks = bytes.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u64;
    }
    if let Some(&last) = chunks.remainder().first() {
        sum += (last as u64) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4_tcp() -> Vec<u8> {
        let mut p = vec![
            0x45, 0, 0, 40, 0, 1, 0x40, 0, 64, 6, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2, 0x30, 0x39, 0x01,
            0xbb, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x10, 0xff, 0xff, 0, 0, 0, 0,
        ];
        let packet_len = p.len() as u16;
        p[2..4].copy_from_slice(&packet_len.to_be_bytes());
        p
    }

    fn ipv6_udp() -> Vec<u8> {
        let mut p = vec![0u8; 48];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&8u16.to_be_bytes());
        p[6] = 17;
        p[7] = 64;
        p[8..24].copy_from_slice(&[0x20, 1, 0xdb, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        p[24..40].copy_from_slice(&[0x20, 1, 0xdb, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        p[40..48].copy_from_slice(&[0x30, 0x39, 0, 53, 0, 8, 0, 0]);
        p
    }

    fn checksum_is_zero(bytes: &[u8]) -> bool {
        internet_checksum(bytes) == 0
    }

    #[test]
    fn repairs_ipv4_and_tcp_checksums() {
        let mut packet = ipv4_tcp();
        let mut meta = CaptureMeta::default();
        recalculate(&mut packet, &mut meta, ChecksumWhich::IpAndL4).unwrap();
        assert!(checksum_is_zero(&packet[..20]));
        let mut pseudo = packet[12..20].to_vec();
        pseudo.extend_from_slice(&[0, 6]);
        pseudo.extend_from_slice(&20u16.to_be_bytes());
        pseudo.extend_from_slice(&packet[20..]);
        assert!(checksum_is_zero(&pseudo));
        assert!(meta.ip_checksum_valid);
        assert!(meta.tcp_checksum_valid);
    }

    #[test]
    fn repairs_ipv6_udp_checksum() {
        let mut packet = ipv6_udp();
        let mut meta = CaptureMeta {
            ipv6: true,
            ..CaptureMeta::default()
        };
        recalculate(&mut packet, &mut meta, ChecksumWhich::L4).unwrap();
        let mut pseudo = packet[8..40].to_vec();
        pseudo.extend_from_slice(&8u32.to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, 17]);
        pseudo.extend_from_slice(&packet[40..]);
        assert!(checksum_is_zero(&pseudo));
        assert!(meta.udp_checksum_valid);
    }

    #[test]
    fn refuses_fragmented_ipv4_transport_checksum() {
        let mut packet = ipv4_tcp();
        packet[6] = 0x20; // more fragments
        let mut meta = CaptureMeta::default();
        assert!(recalculate(&mut packet, &mut meta, ChecksumWhich::L4).is_err());
    }

    #[test]
    fn repairs_ipv6_tcp_checksum() {
        let mut packet = vec![0u8; 40 + 20];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&20u16.to_be_bytes());
        packet[6] = 6;
        packet[7] = 64;
        packet[8..24].copy_from_slice(
            &"2001:db8::1"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        );
        packet[24..40].copy_from_slice(
            &"2606:4700:4700::1111"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        );
        packet[40..60].copy_from_slice(&[
            0x30, 0x39, 0x01, 0xbb, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x10, 0xff, 0xff, 0, 0, 0, 0,
        ]);
        let mut meta = CaptureMeta {
            ipv6: true,
            ..CaptureMeta::default()
        };
        recalculate(&mut packet, &mut meta, ChecksumWhich::IpAndL4).unwrap();
        assert!(meta.tcp_checksum_valid);
        let mut pseudo = packet[8..40].to_vec();
        pseudo.extend_from_slice(&20u32.to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, 6]);
        pseudo.extend_from_slice(&packet[40..]);
        assert!(checksum_is_zero(&pseudo));
    }

    #[test]
    fn repairs_ipv6_tcp_checksum_with_hop_by_hop_header() {
        let mut packet = vec![0u8; 40 + 8 + 20];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&28u16.to_be_bytes());
        packet[6] = 0; // Hop-by-Hop
        packet[7] = 64;
        packet[8..24].copy_from_slice(
            &"2001:db8::1"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        );
        packet[24..40].copy_from_slice(
            &"2606:4700:4700::1111"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        );
        packet[40..48].copy_from_slice(&[6, 0, 0, 0, 0, 0, 0, 0]);
        packet[48..68].copy_from_slice(&[
            0x30, 0x39, 0x01, 0xbb, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x10, 0xff, 0xff, 0, 0, 0, 0,
        ]);
        let mut meta = CaptureMeta {
            ipv6: true,
            ..CaptureMeta::default()
        };
        recalculate(&mut packet, &mut meta, ChecksumWhich::L4).unwrap();
        let mut pseudo = packet[8..40].to_vec();
        pseudo.extend_from_slice(&20u32.to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, 6]);
        pseudo.extend_from_slice(&packet[48..]);
        assert!(checksum_is_zero(&pseudo));
    }
}
