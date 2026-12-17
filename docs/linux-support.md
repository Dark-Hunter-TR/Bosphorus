# Linux support

## Status

The core engine is platform-independent and can be tested on Linux. The current
CLI and packet-capture integration are Windows-specific; Linux runtime support
is not available yet.

This document tracks the Linux port without implying that a successful core
build means packet interception works.

## Backend design

Linux packet interception will use Netfilter Queue (NFQUEUE), configured through
nftables. The backend must implement the existing
`bosphorus_core::PacketSource` and `PacketSink` contracts.

The implementation must preserve the engine's packet semantics:

- Receive IPv4 and IPv6 packets with direction metadata.
- Return each packet exactly once: accept unchanged packets or replace them
  with the transformed packet batch.
- Recompute IPv4 and TCP/UDP checksums after packet mutation.
- Avoid recapturing reinjected packets and prevent queue-loop deadlocks.
- Treat queue loss, shutdown, and netlink errors as explicit backend errors.
- Install and remove only Bosphorus-owned nftables rules. Never flush a user's
  existing ruleset.

## Runtime requirements

The first supported target is Linux x86_64 with a kernel providing
`nfnetlink_queue` and `nf_tables`. Running the packet engine requires root
or the narrowly scoped capabilities and queue permissions required by the
chosen deployment model.

The installer must check for the required kernel features and nftables
userspace tools before changing firewall state. It must also provide a reliable
rollback path if startup fails or the process exits unexpectedly.

## Porting sequence

1. Keep the existing WinDivert implementation Windows-only.
2. Add an NFQUEUE backend implementing the core source/sink traits.
3. Add Linux network identity discovery using routing and interface data from
   the system, without collecting public IPs, MAC addresses, or hostnames.
4. Add a Linux service lifecycle and idempotent nftables setup/teardown.
5. Add integration tests in a network namespace with a disposable nftables
   ruleset, then enable Linux CLI builds and release artifacts.

## Validation gate

A Linux build is not considered packet-engine support until tests prove capture,
transformation, reinjection, shutdown, checksum correctness, and firewall
rollback in an isolated network namespace.
