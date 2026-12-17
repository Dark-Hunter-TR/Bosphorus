# Linux support

## Status

The core engine is platform-independent and can be tested on Linux. The current
CLI and packet-capture integration are Windows-specific; Linux runtime support
is not available yet.

This document tracks the Linux port without implying that a successful core
build means packet interception works.

## Backend design

Linux packet interception will use Netfilter Queue (NFQUEUE), configured through
nftables. The current core source/sink API is not yet sufficient for a correct
NFQUEUE implementation; the packet lifecycle contract must be extended first.

The implementation must preserve the engine's packet semantics:

- Receive IPv4 and IPv6 packets with direction metadata.
- Return an explicit verdict for every queued packet, including packets the
  engine decides to drop.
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

### Required core API work

The current PacketSink has no explicit drop operation. Engine::run_main
handles DropOriginal by simply not calling inject, which drops a WinDivert
packet but leaves an NFQUEUE packet without a verdict. The sink contract needs
an explicit operation to discard the captured packet, and the engine must call
it for both DropOriginal and ForwardBatchOnly.

The current RawAddr is also a fixed-size WinDivert address blob. Linux packet
IDs, queue identity, hook, and interface metadata should be represented by a
backend-neutral capture token rather than encoded into a pretend WinDivert
address.

Finally, SendBatch can contain multiple generated packets. The NFQUEUE verdict
can replace the original with one payload, not an arbitrary packet list. The
Linux backend therefore needs a separately tested reinjection mechanism for
additional outbound packets, with loop prevention and correct routing. It must
not silently accept a batch while dropping its generated items.

## Runtime requirements

The first supported target is Linux x86_64 with a kernel providing
nfnetlink_queue and nf_tables. Running the packet engine requires root
or the narrowly scoped capabilities and queue permissions required by the
chosen deployment model.

The installer must check for the required kernel features and nftables
userspace tools before changing firewall state. It must also provide a reliable
rollback path if startup fails or the process exits unexpectedly.

## Porting sequence

1. Keep the existing WinDivert implementation Windows-only.
2. Finalize the backend-neutral capture token and explicit packet-drop contract.
3. Add Linux network identity discovery using routing and interface data from
   the system, without collecting public IPs, MAC addresses, or hostnames.
4. Implement NFQUEUE verdict handling and the separate batch reinjection path.
5. Add a Linux service lifecycle and idempotent nftables setup/teardown.
6. Add integration tests in a network namespace with a disposable nftables
   ruleset, then enable Linux CLI builds and release artifacts.

## Validation gate

A Linux build is not considered packet-engine support until tests prove capture,
transformation, every verdict path, multi-packet batch reinjection, shutdown,
checksum/offload correctness, loop prevention, and firewall rollback in an
isolated network namespace.
