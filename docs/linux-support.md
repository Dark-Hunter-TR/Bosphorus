# Linux support

## Status

The platform-independent core and the Linux network-discovery crate build and
run their tests on Linux. The Linux crate currently provides:

- IPv4 default-route and connected-subnet discovery.
- IPv6 default-route and connected-prefix discovery.
- Interface MTU and DNS discovery, including systemd-resolved upstream DNS.
- A polling route watcher that detects identity changes without depending on
  NetworkManager or systemd-networkd.

**The Linux packet engine is only partially implemented.** An initial NFQUEUE
source/sink now opens a queue, receives packets, tracks queue-scoped packet IDs,
and commits original-packet ACCEPT/DROP verdicts. It is not wired into a Linux
CLI or service. Raw batch reinjection and checksum repair deliberately return
explicit errors, so this is not yet a usable DPI-bypass runtime. A green Linux
crate build is not evidence of end-to-end interception.

## Backend design

The implementation decision and dependency evaluation are recorded in
[ADR: Linux NFQUEUE backend](adr-linux-nfqueue.md).

Linux packet interception is planned around Netfilter Queue (NFQUEUE),
configured through nftables. It must preserve the engine's packet semantics:

- Receive IPv4 and IPv6 packets with direction, hook, and interface metadata.
- Return exactly one explicit verdict for every queued packet, including
  packets the engine decides to discard.
- Accept an unchanged packet or replace the queued packet with the transformed
  original when the engine forwards it.
- Preserve ordered batch injection. NFQUEUE can replace only the queued packet
  itself; extra packets in a SendBatch need a separate reinjection path.
- Recompute IPv4 and TCP/UDP checksums after packet mutation, while respecting
  checksum and segmentation offload metadata.
- Avoid recapturing reinjected packets and prevent queue-loop deadlocks.
- Treat queue loss, shutdown, and netlink errors as explicit backend errors.
- Install and remove only Bosphorus-owned nftables rules. Never flush a user's
  existing ruleset.

### Core packet lifecycle

The core now requires every PacketSink implementation to provide
drop_packet; a silent default is no longer available. Engine::run_main catches
panics only while processing a packet, not while invoking the sink. This
prevents a panic after a backend has already committed a verdict from causing
the core to blindly issue a second verdict. If batch reinjection fails before
the original packet has been resolved, the core explicitly discards the
original before returning the error.

The initial Linux backend stores each received message until its matching
sink operation consumes it. If verdict transmission returns an error, it marks
the session poisoned and refuses retries because the kernel may already have
committed the packet ID. This behavior still needs failure-injection tests.

RawAddr is an opaque backend-owned enum. WinDivert carries its serialized
80-byte address, while NFQUEUE carries its queue number and packet ID as
separate typed fields. Backend implementations must reject tokens owned by a
different backend.

### Batch reinjection

SendBatch can contain multiple generated packets. The NFQUEUE verdict can
replace the original with one payload, not an arbitrary packet list. The Linux
backend therefore needs a separately tested reinjection mechanism for
additional outbound packets, with loop prevention, correct routing, and
IPv4/IPv6 checksum handling. It must not silently accept a batch while
dropping its generated items.

## Runtime requirements

The first intended runtime target is Linux x86_64 with a kernel providing
nfnetlink_queue and nf_tables. Running packet interception requires root or
the narrowly scoped capabilities and queue permissions required by the final
deployment model.

The installer must check for required kernel features and nftables userspace
tools before changing firewall state. It must also provide reliable rollback
if startup fails or the process exits unexpectedly.

## Remaining implementation work

1. Define and test a backend token with explicit packet identity, queue number,
   hook, address family, and ingress/egress interface metadata.
2. Harden and test the initial NFQUEUE source: bounded receive buffers, queue
   configuration, fail-open/fail-closed policy, and deterministic shutdown.
3. Validate the original-packet verdict path for ACCEPT, DROP, and replacement
   payloads under send errors and queue shutdown.
4. Implement separate reinjection for generated batch packets, including
   packet marks to prevent recapture.
5. Implement checksum repair and validate offload behavior for IPv4 and IPv6.
6. Add a Linux CLI entry point and a service lifecycle with idempotent nftables
   setup/teardown.
7. Add Arch Linux and Debian/Ubuntu packaging only after the Linux binary and
   service are real.
8. Add network-namespace integration tests covering packet capture,
   transformation, all verdict paths, batch reinjection, shutdown, checksum
   handling, loop prevention, and firewall rollback.
9. Publish Linux release artifacts only after those integration tests pass.

## Validation gate

Linux support must not be advertised as production-ready until tests prove
capture, transformation, exactly-once verdicts, multi-packet batch reinjection,
shutdown, checksum/offload correctness, loop prevention, and firewall rollback
in an isolated network namespace.


## Capture token boundary

The core now carries a typed backend token rather than treating every backend's
metadata as a WinDivert-sized byte array. `RawAddr::WinDivert` contains the
serialized Windows address; `RawAddr::Nfqueue` contains the queue number and
kernel packet ID. A backend must reject tokens from another backend. Synthetic
packets in a generated batch do not own the original NFQUEUE packet ID and must
be reinjected through a separate raw-packet path; they must never resolve the
original queued packet's verdict.
