//! Linux NFQUEUE packet source and original-packet verdict sink.
//!
//! The source and sink share one queue socket because packet IDs and verdicts
//! belong to the queue session. Generated batch packets use a separate marked
//! raw-socket sender so they cannot consume the original packet's verdict.

use std::collections::HashMap;
use std::io::ErrorKind;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use bosphorus_core::{
    CaptureMeta, Captured, ChecksumWhich, CoreError, PacketSink, PacketSource, RawAddr, SendBatch,
};
use nfq::{Message, Queue, Verdict};

const NF_INET_PRE_ROUTING: u8 = 0;
const NF_INET_LOCAL_IN: u8 = 1;
const NF_INET_FORWARD: u8 = 2;
const NF_INET_LOCAL_OUT: u8 = 3;
const NF_INET_POST_ROUTING: u8 = 4;

const ETH_P_IP: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86dd;
const RECEIVE_RETRY_MIN_DELAY: Duration = Duration::from_millis(1);
const RECEIVE_RETRY_MAX_DELAY: Duration = Duration::from_millis(10);
const RECEIVE_WARNING_INTERVAL: Duration = Duration::from_secs(1);

/// Configuration for one NFQUEUE session.
#[derive(Clone, Copy, Debug)]
pub struct NfQueueConfig {
    pub queue_num: u16,
    pub max_len: u32,
    /// Preserve connectivity when the kernel queue fills. nftables rules
    /// should additionally use the queue-bypass option.
    pub fail_open: bool,
    /// Mark assigned to generated raw packets. nftables must exclude this mark
    /// from NFQUEUE rules to prevent reinjection loops.
    pub fwmark: u32,
}

impl Default for NfQueueConfig {
    fn default() -> Self {
        Self {
            queue_num: 200,
            max_len: 1024,
            fail_open: true,
            fwmark: 0x4000_0000,
        }
    }
}

struct QueueSession {
    queue: Queue,
    queue_num: u16,
    fwmark: u32,
    pending: HashMap<(u16, u32), Message>,
    poisoned: bool,
    bound: bool,
    raw_sender: Option<crate::raw_send::RawPacketSender>,
}

/// A matched NFQUEUE source/sink pair sharing the same kernel queue socket.
pub struct NfQueuePair;

impl NfQueuePair {
    /// Open and bind one queue, returning its source and sink halves.
    ///
    /// The socket is nonblocking internally so shutdown can reliably interrupt
    /// the source's receive loop without closing a descriptor from another
    /// thread.
    pub fn open(config: NfQueueConfig) -> Result<(NfQueueSource, NfQueueSink), CoreError> {
        if config.max_len == 0 {
            return Err(CoreError::Config(
                "NFQUEUE max_len must be greater than zero".into(),
            ));
        }
        if config.fwmark == 0 {
            return Err(CoreError::Config(
                "NFQUEUE fwmark must be non-zero for raw-packet loop prevention".into(),
            ));
        }

        let mut queue =
            Queue::open().map_err(|e| CoreError::Source(format!("open NFQUEUE socket: {e}")))?;
        // Keep ACK-based queue configuration blocking. Switching to
        // nonblocking before bind/configure can race the kernel's Netlink ACK.
        queue
            .bind(config.queue_num)
            .map_err(|e| CoreError::Source(format!("bind NFQUEUE {}: {e}", config.queue_num)))?;

        let configure = queue
            .set_queue_max_len(config.queue_num, config.max_len)
            .and_then(|_| queue.set_fail_open(config.queue_num, config.fail_open))
            .and_then(|_| queue.set_recv_gso(config.queue_num, false))
            .and_then(|_| queue.set_recv_enobufs(true));

        if let Err(error) = configure {
            let _ = queue.unbind(config.queue_num);
            return Err(CoreError::Source(format!(
                "configure NFQUEUE {}: {error}",
                config.queue_num
            )));
        }

        // Only packet receive is nonblocking. Configuration methods above
        // rely on synchronous Netlink ACKs.
        queue.set_nonblocking(true);

        let shared = Arc::new(Mutex::new(QueueSession {
            queue,
            queue_num: config.queue_num,
            fwmark: config.fwmark,
            pending: HashMap::new(),
            poisoned: false,
            bound: true,
            raw_sender: None,
        }));
        let shutdown = Arc::new(AtomicBool::new(false));

        Ok((
            NfQueueSource {
                shared: Arc::clone(&shared),
                shutdown: Arc::clone(&shutdown),
                recv_delay: RECEIVE_RETRY_MIN_DELAY,
                last_recv_warning: None,
            },
            NfQueueSink { shared, shutdown },
        ))
    }
}

/// Blocking-at-the-trait-boundary packet source backed by a nonblocking queue.
pub struct NfQueueSource {
    shared: Arc<Mutex<QueueSession>>,
    shutdown: Arc<AtomicBool>,
    recv_delay: Duration,
    last_recv_warning: Option<Instant>,
}

/// Cloneable signal used by a process signal handler to wake the receive loop.
#[derive(Clone)]
pub struct NfQueueShutdown {
    shutdown: Arc<AtomicBool>,
}

impl NfQueueShutdown {
    /// Request shutdown. The owner must still call NfQueueSource::shutdown to
    /// drain pending packets and unbind the kernel queue cleanly.
    pub fn request(&self) {
        self.shutdown.store(true, Ordering::Release);
    }
}

impl NfQueueSource {
    pub fn shutdown_handle(&self) -> NfQueueShutdown {
        NfQueueShutdown {
            shutdown: Arc::clone(&self.shutdown),
        }
    }

    /// Back off briefly after an empty or failed receive so the loop neither
    /// spins nor waits a full 10 ms when packets are actively arriving.
    fn backoff_recv(&mut self) {
        let delay = self.recv_delay;
        self.recv_delay = (delay * 2).min(RECEIVE_RETRY_MAX_DELAY);
        thread::sleep(delay);
    }

    fn warn_transient_receive(&mut self, error: &std::io::Error) {
        let now = Instant::now();
        if self
            .last_recv_warning
            .is_none_or(|last| now.saturating_duration_since(last) >= RECEIVE_WARNING_INTERVAL)
        {
            self.last_recv_warning = Some(now);
            tracing::warn!(
                target: "bosphorus::nfqueue",
                error = %error,
                "transient NFQUEUE receive error; continuing (some packets may have been dropped or bypassed)"
            );
        }
    }
}

/// Kernel receive failures that report loss rather than an unusable socket.
fn is_transient_receive_error(error: &std::io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::ENOBUFS) | Some(libc::ENOMEM)
    )
}

impl PacketSource for NfQueueSource {
    fn recv<'b>(&mut self, buf: &'b mut [u8]) -> Result<Captured<'b>, CoreError> {
        loop {
            if self.shutdown.load(Ordering::Acquire) {
                return Err(CoreError::SourceShutdown);
            }

            let mut session = self
                .shared
                .lock()
                .map_err(|_| CoreError::Source("NFQUEUE session lock poisoned".into()))?;

            if session.poisoned {
                return Err(CoreError::Source(
                    "NFQUEUE session is poisoned after an ambiguous verdict failure".into(),
                ));
            }

            match session.queue.recv() {
                Ok(mut message) => {
                    self.recv_delay = RECEIVE_RETRY_MIN_DELAY;
                    let queue_num = message.get_queue_num();
                    let packet_id = message.get_packet_id();
                    let token = (queue_num, packet_id);

                    if queue_num != session.queue_num || session.pending.contains_key(&token) {
                        session.poisoned = true;
                        return Err(CoreError::Source(
                            "NFQUEUE returned an invalid or duplicate packet identity".into(),
                        ));
                    }

                    let meta = match capture_meta(queue_num, packet_id, &message) {
                        Some(meta) => meta,
                        None => {
                            // Rules should target only supported hooks and IP
                            // families. If a broader rule catches something
                            // else, pass it through unchanged rather than
                            // disrupting unrelated traffic.
                            message.set_verdict(Verdict::Accept);
                            if let Err(error) = session.queue.verdict(message) {
                                session.poisoned = true;
                                return Err(CoreError::Source(format!(
                                    "unsupported packet pass-through verdict is ambiguous: {error}"
                                )));
                            }
                            continue;
                        }
                    };

                    let payload_len = message.get_payload().len();
                    let original_len = message.get_original_len();
                    if original_len != payload_len || payload_len > buf.len() {
                        // NFQUEUE copy range is finite. Never feed a truncated
                        // packet to the engine or reinject a partial payload.
                        message.set_verdict(Verdict::Accept);
                        if let Err(error) = session.queue.verdict(message) {
                            session.poisoned = true;
                            return Err(CoreError::Source(format!(
                                "truncated packet pass-through verdict is ambiguous: {error}"
                            )));
                        }
                        continue;
                    }

                    let len = payload_len;
                    buf[..len].copy_from_slice(message.get_payload());
                    session.pending.insert(token, message);

                    return Ok(Captured {
                        data: &mut buf[..len],
                        meta,
                    });
                }
                Err(error) if error.kind() == ErrorKind::WouldBlock => {
                    drop(session);
                    self.backoff_recv();
                }
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error) if is_transient_receive_error(&error) => {
                    drop(session);
                    self.warn_transient_receive(&error);
                    self.backoff_recv();
                }
                Err(error) => {
                    // Receive errors are not verdict failures: no packet was
                    // handed to the engine and no verdict is ambiguous. Leave
                    // the session healthy so shutdown can still drain/unbind.
                    drop(session);
                    return Err(CoreError::Source(format!(
                        "NFQUEUE receive failed: {error}"
                    )));
                }
            }
        }
    }

    fn shutdown(&mut self) -> Result<(), CoreError> {
        self.shutdown.store(true, Ordering::Release);
        let mut session = self
            .shared
            .lock()
            .map_err(|_| CoreError::Source("NFQUEUE session lock poisoned".into()))?;

        if session.poisoned {
            return Err(CoreError::Source(
                "cannot cleanly shut down a poisoned NFQUEUE session".into(),
            ));
        }

        // Queue::recv may have already pulled several netlink messages into
        // its private buffer. Drain those too before unbinding, otherwise
        // packets not yet handed to the engine would have no explicit verdict.
        let mut drain_error = None;
        loop {
            match session.queue.recv() {
                Ok(mut message) => {
                    message.set_verdict(Verdict::Drop);
                    if let Err(error) = session.queue.verdict(message) {
                        session.poisoned = true;
                        return Err(CoreError::Source(format!(
                            "queued packet drop during shutdown is ambiguous: {error}"
                        )));
                    }
                }
                Err(error) if error.kind() == ErrorKind::WouldBlock => break,
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error) if is_transient_receive_error(&error) => continue,
                Err(error) => {
                    // Still release pending packets and unbind below; report
                    // the incomplete drain after cleanup.
                    drain_error = Some(CoreError::Source(format!(
                        "failed to drain NFQUEUE during shutdown: {error}"
                    )));
                    break;
                }
            }
        }

        let pending = std::mem::take(&mut session.pending);
        for (_, mut message) in pending {
            message.set_verdict(Verdict::Drop);
            if let Err(error) = session.queue.verdict(message) {
                session.poisoned = true;
                return Err(CoreError::Source(format!(
                    "pending packet drop during shutdown is ambiguous: {error}"
                )));
            }
        }

        if session.bound {
            let queue_num = session.queue_num;
            // unbind() waits for a Netlink ACK, so restore blocking receive
            // before issuing it.
            session.queue.set_nonblocking(false);
            if let Err(error) = session.queue.unbind(queue_num) {
                session.poisoned = true;
                return Err(CoreError::Source(format!(
                    "unbind NFQUEUE {}: {error}",
                    session.queue_num
                )));
            }
            session.bound = false;
        }

        match drain_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

/// Verdict sink for the original packet captured by NfQueueSource.
pub struct NfQueueSink {
    shared: Arc<Mutex<QueueSession>>,
    shutdown: Arc<AtomicBool>,
}

impl NfQueueSink {
    fn take_pending(session: &mut QueueSession, meta: &CaptureMeta) -> Result<Message, CoreError> {
        let (queue_num, packet_id) = match meta.raw {
            RawAddr::Nfqueue {
                queue_num,
                packet_id,
            } => (queue_num, packet_id),
            _ => {
                return Err(CoreError::Sink(
                    "capture token does not belong to NFQUEUE".into(),
                ))
            }
        };

        if queue_num != session.queue_num {
            return Err(CoreError::Sink(format!(
                "NFQUEUE token belongs to queue {queue_num}, active queue is {}",
                session.queue_num
            )));
        }

        session
            .pending
            .remove(&(queue_num, packet_id))
            .ok_or_else(|| {
                CoreError::Sink("NFQUEUE packet token is stale or already resolved".into())
            })
    }

    fn commit(session: &mut QueueSession, message: Message) -> Result<(), CoreError> {
        if let Err(error) = session.queue.verdict(message) {
            // The kernel may have committed the verdict despite the userspace
            // send error. Never retry this packet ID or issue a second verdict.
            session.poisoned = true;
            return Err(CoreError::Sink(format!(
                "NFQUEUE verdict outcome is ambiguous; session poisoned: {error}"
            )));
        }
        Ok(())
    }
}

impl PacketSink for NfQueueSink {
    fn inject(&mut self, packet: &[u8], meta: &CaptureMeta) -> Result<(), CoreError> {
        let mut session = self
            .shared
            .lock()
            .map_err(|_| CoreError::Sink("NFQUEUE session lock poisoned".into()))?;
        if session.poisoned || self.shutdown.load(Ordering::Acquire) {
            return Err(CoreError::Sink("NFQUEUE session is not active".into()));
        }

        let mut message = Self::take_pending(&mut session, meta)?;
        if message.get_payload() != packet {
            message.set_payload(packet.to_vec());
        }
        message.set_verdict(Verdict::Accept);
        Self::commit(&mut session, message)
    }

    fn drop_packet(&mut self, meta: &CaptureMeta) -> Result<(), CoreError> {
        let mut session = self
            .shared
            .lock()
            .map_err(|_| CoreError::Sink("NFQUEUE session lock poisoned".into()))?;
        if session.poisoned || self.shutdown.load(Ordering::Acquire) {
            return Err(CoreError::Sink("NFQUEUE session is not active".into()));
        }

        let mut message = Self::take_pending(&mut session, meta)?;
        message.set_verdict(Verdict::Drop);
        Self::commit(&mut session, message)
    }

    fn inject_batch(&mut self, batch: &SendBatch) -> Result<(), CoreError> {
        if batch.items.is_empty() {
            return Ok(());
        }
        let mut session = self
            .shared
            .lock()
            .map_err(|_| CoreError::Sink("NFQUEUE session lock poisoned".into()))?;
        if session.poisoned || self.shutdown.load(Ordering::Acquire) {
            return Err(CoreError::Sink("NFQUEUE session is not active".into()));
        }

        if session.raw_sender.is_none() {
            // Open lazily so pass-through-only sessions do not require
            // CAP_NET_RAW until a strategy actually emits generated packets.
            session.raw_sender = Some(crate::raw_send::RawPacketSender::new(session.fwmark));
        }
        let sender = session.raw_sender.as_mut().expect("sender initialized");
        for item in &batch.items {
            sender.send(&item.bytes, &item.meta)?;
        }
        Ok(())
    }

    fn recalc_checksums(
        &mut self,
        packet: &mut [u8],
        meta: &mut CaptureMeta,
        which: ChecksumWhich,
    ) -> Result<(), CoreError> {
        crate::checksum::recalculate(packet, meta, which)
    }
}

fn capture_meta(queue_num: u16, packet_id: u32, message: &Message) -> Option<CaptureMeta> {
    capture_meta_from_fields(
        queue_num,
        packet_id,
        message.get_hw_protocol(),
        message.get_hook(),
    )
}

fn capture_meta_from_fields(
    queue_num: u16,
    packet_id: u32,
    hw_protocol: u16,
    hook: u8,
) -> Option<CaptureMeta> {
    // Only hooks with unambiguous host-local direction are supported. FORWARD
    // and POSTROUTING can represent routed traffic and need interface-aware
    // policy before they can safely be classified.
    let outbound = match hook {
        NF_INET_PRE_ROUTING | NF_INET_LOCAL_IN => false,
        NF_INET_LOCAL_OUT => true,
        NF_INET_FORWARD | NF_INET_POST_ROUTING => return None,
        _ => return None,
    };
    let ipv6 = match hw_protocol {
        ETH_P_IP => false,
        ETH_P_IPV6 => true,
        _ => return None,
    };

    Some(CaptureMeta {
        outbound,
        ipv6,
        raw: RawAddr::Nfqueue {
            queue_num,
            packet_id,
        },
        ..CaptureMeta::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_uses_dedicated_queue_and_fail_open() {
        let config = NfQueueConfig::default();
        assert_eq!(config.queue_num, 200);
        assert_eq!(config.max_len, 1024);
        assert!(config.fail_open);
        assert_eq!(config.fwmark, 0x4000_0000);
    }

    #[test]
    fn capture_metadata_preserves_queue_scoped_identity() {
        let meta = capture_meta_from_fields(200, 0xfeed_beef, ETH_P_IPV6, NF_INET_LOCAL_OUT)
            .expect("known IPv6 egress packet");
        assert!(meta.outbound);
        assert!(meta.ipv6);
        assert_eq!(
            meta.raw,
            RawAddr::Nfqueue {
                queue_num: 200,
                packet_id: 0xfeed_beef,
            }
        );
    }

    #[test]
    fn known_ingress_hooks_are_not_marked_outbound() {
        for hook in [NF_INET_PRE_ROUTING, NF_INET_LOCAL_IN] {
            let meta = capture_meta_from_fields(200, 7, ETH_P_IP, hook)
                .expect("known IPv4 ingress packet");
            assert!(!meta.outbound);
            assert!(!meta.ipv6);
        }
        assert!(capture_meta_from_fields(200, 7, ETH_P_IP, NF_INET_FORWARD).is_none());
        assert!(capture_meta_from_fields(200, 7, ETH_P_IP, NF_INET_POST_ROUTING).is_none());
    }

    #[test]
    fn unknown_hooks_and_non_ip_protocols_are_rejected() {
        assert!(capture_meta_from_fields(200, 7, ETH_P_IP, 255).is_none());
        assert!(capture_meta_from_fields(200, 7, 0x0806, NF_INET_PRE_ROUTING).is_none());
    }

    #[test]
    fn overflow_and_memory_receive_errors_are_transient() {
        assert!(is_transient_receive_error(
            &std::io::Error::from_raw_os_error(libc::ENOBUFS)
        ));
        assert!(is_transient_receive_error(
            &std::io::Error::from_raw_os_error(libc::ENOMEM)
        ));
        assert!(!is_transient_receive_error(
            &std::io::Error::from_raw_os_error(libc::EINVAL)
        ));
    }
}
