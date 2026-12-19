//! WinDivert implementation of the core `PacketSource` / `PacketSink` traits.

use std::sync::Arc;
use std::time::{Duration, Instant};

use bosphorus_core::{
    CaptureMeta, Captured, ChecksumWhich, CoreError, PacketSink, PacketSource, RawAddr, SendBatch,
};
use bosphorus_divert::{
    calc_checksums, Address, ChecksumFlags, DivertError, WinDivertHandle, ADDRESS_SIZE,
};

// `RawAddr`'s inner array must match the WinDivert address size exactly.
const _: () = assert!(ADDRESS_SIZE == 80);

const RECV_RETRY_MIN_DELAY: Duration = Duration::from_millis(1);
const RECV_RETRY_MAX_DELAY: Duration = Duration::from_millis(10);
const RECV_WARNING_INTERVAL: Duration = Duration::from_secs(1);

fn meta_from_addr(a: &Address) -> CaptureMeta {
    CaptureMeta {
        outbound: a.outbound(),
        ipv6: a.ipv6(),
        impostor: a.impostor(),
        loopback: a.loopback(),
        ip_checksum_valid: a.ip_checksum_valid(),
        tcp_checksum_valid: a.tcp_checksum_valid(),
        udp_checksum_valid: a.udp_checksum_valid(),
        raw: RawAddr::WinDivert(a.to_bytes()),
    }
}

fn addr_from_meta(m: &CaptureMeta) -> Result<Address, CoreError> {
    match m.raw {
        RawAddr::WinDivert(bytes) => Ok(Address::from_bytes(bytes)),
        RawAddr::None => Err(CoreError::Sink("missing WinDivert capture token".into())),
        RawAddr::Nfqueue { .. } => Err(CoreError::Sink(
            "NFQUEUE capture token passed to WinDivert backend".into(),
        )),
    }
}

pub struct WinDivertSource {
    pub h: Arc<WinDivertHandle>,
    recv_delay: Duration,
    last_recv_warning: Option<Instant>,
}

impl WinDivertSource {
    pub fn new(h: Arc<WinDivertHandle>) -> Self {
        Self {
            h,
            recv_delay: RECV_RETRY_MIN_DELAY,
            last_recv_warning: None,
        }
    }

    /// Back off briefly after a failed receive so a bad handle cannot make the
    /// capture loop spin at 100% CPU.
    fn backoff_recv(&mut self) {
        let delay = self.recv_delay;
        self.recv_delay = (delay * 2).min(RECV_RETRY_MAX_DELAY);
        std::thread::sleep(delay);
    }

    fn warn_transient_receive(&mut self, error: &DivertError) {
        let now = Instant::now();
        if self
            .last_recv_warning
            .is_none_or(|last| now.saturating_duration_since(last) >= RECV_WARNING_INTERVAL)
        {
            self.last_recv_warning = Some(now);
            if matches!(error, DivertError::RecvBufferTooSmall(_)) {
                tracing::warn!(
                    target: "bosphorus::divert",
                    error = %error,
                    "oversized packet cannot fit the receive buffer; dropping it and continuing"
                );
            } else {
                tracing::warn!(
                    target: "bosphorus::divert",
                    error = %error,
                    "transient WinDivert receive error; continuing (some packets may have been dropped)"
                );
            }
        }
    }
}

pub struct WinDivertSink {
    pub h: Arc<WinDivertHandle>,
}

impl PacketSource for WinDivertSource {
    fn recv<'b>(&mut self, buf: &'b mut [u8]) -> Result<Captured<'b>, CoreError> {
        loop {
            match self.h.recv_into(buf) {
                Ok((len, addr)) => {
                    self.recv_delay = RECV_RETRY_MIN_DELAY;
                    return Ok(Captured {
                        meta: meta_from_addr(&addr),
                        data: &mut buf[..len],
                    });
                }
                Err(DivertError::ShutDown) => return Err(CoreError::SourceShutdown),
                Err(error) if error.is_transient_recv() => {
                    self.warn_transient_receive(&error);
                    self.backoff_recv();
                }
                Err(e) => return Err(CoreError::Source(e.to_string())),
            }
        }
    }
    fn shutdown(&mut self) -> Result<(), CoreError> {
        self.h
            .shutdown_both()
            .map_err(|e| CoreError::Source(e.to_string()))
    }
}

impl PacketSink for WinDivertSink {
    fn drop_packet(&mut self, _meta: &CaptureMeta) -> Result<(), CoreError> {
        // WinDivert packets are dropped by not reinjecting them.
        Ok(())
    }

    fn inject(&mut self, packet: &[u8], meta: &CaptureMeta) -> Result<(), CoreError> {
        let addr = addr_from_meta(meta)?;
        self.h
            .send(packet, &addr)
            .map(|_| ())
            .map_err(|e| CoreError::Sink(e.to_string()))
    }
    fn inject_batch(&mut self, batch: &SendBatch) -> Result<(), CoreError> {
        for item in &batch.items {
            let addr = addr_from_meta(&item.meta)?;
            self.h
                .send(&item.bytes, &addr)
                .map_err(|e| CoreError::Sink(e.to_string()))?;
        }
        Ok(())
    }

    fn recalc_checksums(
        &mut self,
        packet: &mut [u8],
        meta: &mut CaptureMeta,
        which: ChecksumWhich,
    ) -> Result<(), CoreError> {
        let mut addr = addr_from_meta(meta)?;
        // Mark the checksums invalid so WinDivert recomputes them (GoodbyeDPI
        // does the same before `WinDivertHelperCalcChecksums`).
        addr.set_ip_checksum_valid(false);
        addr.set_tcp_checksum_valid(false);
        addr.set_udp_checksum_valid(false);

        let flags = match which {
            ChecksumWhich::IpAndL4 => ChecksumFlags::new(),
            ChecksumWhich::Ip => ChecksumFlags::new().set_no_tcp().set_no_udp(),
            ChecksumWhich::L4 => ChecksumFlags::new().set_no_ip(),
        };
        calc_checksums(packet, Some(&mut addr), flags)
            .map_err(|e| CoreError::Sink(e.to_string()))?;

        meta.raw = RawAddr::WinDivert(addr.to_bytes());
        meta.ip_checksum_valid = addr.ip_checksum_valid();
        meta.tcp_checksum_valid = addr.tcp_checksum_valid();
        meta.udp_checksum_valid = addr.udp_checksum_valid();
        Ok(())
    }
}
