//! The seam between the engine and the network. A backend (WinDivert today,
//! nfqueue conceivable later) implements [`PacketSource`] + [`PacketSink`].

use crate::error::CoreError;

/// Opaque capture token carried from `recv` to the matching verdict.
///
/// The variants keep backend-specific metadata out of the engine while making
/// it impossible to mistake an NFQUEUE packet ID for a WinDivert address.
/// Generated batch packets must not reuse the original capture token.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum RawAddr {
    /// No backend token (used by pure engine tests and synthetic packets).
    #[default]
    None,
    /// Serialized `WINDIVERT_ADDRESS` owned by the WinDivert backend.
    WinDivert([u8; 80]),
    /// NFQUEUE packet identity. Packet IDs are scoped to their queue number.
    Nfqueue { queue_num: u16, packet_id: u32 },
}

/// Direction + checksum-validity + the opaque backend address for one packet.
#[derive(Clone, Copy, Default)]
pub struct CaptureMeta {
    pub outbound: bool,
    pub ipv6: bool,
    pub impostor: bool,
    pub loopback: bool,
    pub ip_checksum_valid: bool,
    pub tcp_checksum_valid: bool,
    pub udp_checksum_valid: bool,
    pub raw: RawAddr,
}

/// A received packet: a prefix of the caller's buffer plus its metadata.
pub struct Captured<'a> {
    pub data: &'a mut [u8],
    pub meta: CaptureMeta,
}

pub trait PacketSource: Send {
    /// Blocking receive into `buf`. Returns [`CoreError::SourceShutdown`] once
    /// the source has been shut down.
    fn recv<'b>(&mut self, buf: &'b mut [u8]) -> Result<Captured<'b>, CoreError>;
    /// Unblock any in-flight `recv` and stop receiving.
    fn shutdown(&mut self) -> Result<(), CoreError>;
}

/// Which checksums to recompute over a mutated packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChecksumWhich {
    /// IP + transport (the normal case after a mutation).
    IpAndL4,
    /// IP header only.
    Ip,
    /// Transport (TCP/UDP) only.
    L4,
}

pub trait PacketSink: Send {
    /// Forward the captured original, optionally replacing its bytes.
    ///
    /// This operation resolves the original capture exactly once. A queued
    /// backend must send one ACCEPT verdict with the replacement payload. If
    /// the backend cannot determine whether that verdict was committed, it
    /// must fail the capture session and return an error; the engine will not
    /// blindly retry with a second verdict.
    fn inject(&mut self, packet: &[u8], meta: &CaptureMeta) -> Result<(), CoreError>;
    /// Explicitly discard a captured packet.
    ///
    /// Resolve the original capture without forwarding it. This is mandatory:
    /// queued backends must issue an explicit kernel verdict, and non-queued
    /// backends must explicitly document their discard semantics.
    fn drop_packet(&mut self, meta: &CaptureMeta) -> Result<(), CoreError>;
    /// Inject generated packets in order (fake packets, fragments …).
    ///
    /// This does not resolve the original capture. The backend must use a
    /// separate reinjection path for batch items that cannot be represented by
    /// the single original-packet verdict.
    fn inject_batch(&mut self, batch: &SendBatch) -> Result<(), CoreError>;
    /// Recompute checksums in-place over a mutated packet and refresh the
    /// checksum-valid bits in `meta` (so a following `inject` is correct).
    /// Mirrors GoodbyeDPI's `WinDivertHelperCalcChecksums` after mutation.
    fn recalc_checksums(
        &mut self,
        packet: &mut [u8],
        meta: &mut CaptureMeta,
        which: ChecksumWhich,
    ) -> Result<(), CoreError>;
}

/// What the engine should do to a batch item's checksums before injecting it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ChecksumOp {
    /// Recompute IP + TCP/UDP checksums (the normal case).
    #[default]
    Recompute,
    /// Recompute, then flip the TCP checksum by 1 (GoodbyeDPI `--wrong-chksum`).
    RecomputeThenBreakTcp,
    /// Leave the bytes exactly as the transform produced them.
    Keep,
}

/// Ordered list of packets to inject.
#[derive(Default)]
pub struct SendBatch {
    pub items: Vec<SendItem>,
}

pub struct SendItem {
    pub bytes: Vec<u8>,
    pub meta: CaptureMeta,
    pub checksum: ChecksumOp,
}

impl SendBatch {
    pub fn new() -> Self {
        Self::default()
    }
    /// Push an item whose checksums the engine will recompute.
    pub fn push(&mut self, bytes: Vec<u8>, meta: CaptureMeta) {
        self.push_op(bytes, meta, ChecksumOp::Recompute);
    }
    pub fn push_op(&mut self, bytes: Vec<u8>, meta: CaptureMeta, checksum: ChecksumOp) {
        self.items.push(SendItem {
            bytes,
            meta,
            checksum,
        });
    }
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
    pub fn len(&self) -> usize {
        self.items.len()
    }
}


#[cfg(test)]
mod tests {
    use super::RawAddr;

    #[test]
    fn backend_capture_tokens_are_distinct_and_default_is_empty() {
        assert_eq!(RawAddr::default(), RawAddr::None);
        assert_ne!(
            RawAddr::WinDivert([0; 80]),
            RawAddr::Nfqueue {
                queue_num: 0,
                packet_id: 0,
            }
        );
        assert_ne!(
            RawAddr::Nfqueue {
                queue_num: 1,
                packet_id: 42,
            },
            RawAddr::Nfqueue {
                queue_num: 2,
                packet_id: 42,
            }
        );
    }
}
