use crate::error::{DivertError, WinError};
use crate::Address;

pub use windivert_sys::ChecksumFlags;

/// Recompute IP/TCP/UDP checksums in-place over `packet`.
///
/// Mirrors GoodbyeDPI's use of `WinDivertHelperCalcChecksums` after packet
/// mutation. Pass `ChecksumFlags::new()` to recompute everything. When `addr`
/// is `Some`, WinDivert also sets the matching `*Checksum` valid-bits on the
/// address so a later `send` does not recompute them again.
pub fn calc_checksums(
    packet: &mut [u8],
    addr: Option<&mut Address>,
    flags: ChecksumFlags,
) -> Result<(), DivertError> {
    let addr_ptr = match addr {
        Some(a) => a.as_mut_ptr(),
        None => std::ptr::null_mut(),
    };
    let api = crate::dll::api().map_err(DivertError::Load)?;
    // SAFETY: `packet` is a valid mutable region of exactly `packet.len()`
    // bytes; `addr_ptr` is null or a valid `WINDIVERT_ADDRESS`.
    let ok = unsafe {
        (api.helper_calc_checksums)(
            packet.as_mut_ptr().cast(),
            packet.len() as u32,
            addr_ptr,
            flags,
        )
    };
    if ok.as_bool() {
        Ok(())
    } else {
        Err(DivertError::Checksum(WinError::last()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Address;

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

    #[test]
    fn recomputes_ipv6_udp_checksum() {
        let mut packet = vec![0u8; 40 + 8 + 12];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&(20u16).to_be_bytes());
        packet[6] = 17;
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
        packet[40..48].copy_from_slice(&[0x30, 0x39, 0, 53, 0, 20, 0, 0]);
        packet[48..].copy_from_slice(&[0u8; 12]);

        let mut addr = Address::default();
        addr.set_ipv6(true);
        calc_checksums(&mut packet, Some(&mut addr), ChecksumFlags::new())
            .expect("IPv6 checksum calculation");
        let mut pseudo = packet[8..40].to_vec();
        pseudo.extend_from_slice(&20u32.to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, 17]);
        pseudo.extend_from_slice(&packet[40..]);
        assert_eq!(internet_checksum(&pseudo), 0);
        assert!(addr.udp_checksum_valid());
    }
}
