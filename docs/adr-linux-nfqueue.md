# ADR: Linux NFQUEUE backend

- Status: Implementation started
- Date: 2026-12-17
- Scope: Linux packet capture and verdict transport

## Context

Bosphorus is licensed under Apache-2.0. The Linux backend needs to receive
NFQUEUE packets, preserve queue-scoped packet IDs, return exactly one verdict
for each captured original, support replacement payloads, and keep generated
packet reinjection separate from the original verdict.

Zapret2 is the behavioral reference. Its NFQUEUE callback reads the packet ID,
mark, interface indexes, and payload, then uses an ACCEPT verdict with an
optional replacement payload or a DROP verdict. Generated desynchronization
packets use a separate raw-socket path and must not reuse the original queue
token.

## Dependency evaluation

### Rejected: `nfqueue` 0.9.1

The crate uses `libnetfilter_queue` and is GPL-2.0+. That license is not a
suitable default dependency for this Apache-2.0 project without a separate
licensing decision.

### Not selected: `nf-queue` 0.1.0

This is a small wrapper around system `libmnl`, published in 2025. The
reviewed API exposes Netlink message builders, but the reviewed `Socket`
wrapper does not expose an owning close/drop path. It also introduces a
system `libmnl` runtime/build dependency. It is not the preferred production
boundary without a local RAII wrapper or upstream correction.

### Preferred candidate: `nfq` 0.2.6

The crate communicates directly over Linux Netlink sockets, uses
`OwnedFd` for descriptor ownership, and is dual-licensed MIT/Apache-2.0.
Its API provides:

- `Queue::open`, `bind`, and `unbind`
- configurable packet copy range and queue length
- explicit fail-open and GSO receive flags
- packet ID, hook, mark, interface-index and checksum/GSO metadata
- mutable/replacement payload support
- ACCEPT and DROP verdicts

This dependency is pinned as a Linux-only dependency. The workspace MSRV was
raised from Rust 1.80 to 1.85 to satisfy its declared compiler requirement.
The initial source/sink wrapper is implemented, but its parser, error paths,
queue shutdown behavior, and exact-once semantics still require runtime tests.

## Backend design

1. One queue session owns one NFQUEUE socket and is shared by the source and
   sink. The source receives a message, copies its bytes into the engine's
   buffer, and stores the owned message in a pending map keyed by
   `(queue_num, packet_id)`.
2. The sink consumes the matching pending message exactly once. ACCEPT may
   carry a replacement payload; DROP resolves the original without forwarding.
3. A verdict send error is ambiguous. The session is poisoned and must not
   retry the same packet ID or issue a second verdict.
4. The original packet verdict path and generated-packet raw sender are
   separate. `inject_batch` never consumes or reuses an original NFQUEUE token.
   Generated packets use a separate raw IPv4/IPv6 socket marked with fwmark
   `0x40000000` by default.
5. Hook metadata determines direction. Unknown hooks are not guessed.
6. GSO and checksum-not-ready metadata must be retained. GSO support stays
   disabled until the engine and sender can safely handle coalesced packets.
7. Firewall rules must use an explicit loop-prevention mark and a documented
   queue-bypass/fail-open policy. Installation and removal must be transactional
   and restricted to Bosphorus-owned nftables objects.

## Milestones

- [x] Integrate and pin the selected crate; update Cargo.lock and workspace MSRV.
- [x] Implement initial queue session ownership, receive, pending-token tracking,
      and ACCEPT/DROP/replacement-payload verdicts.
- [ ] Validate exact-once behavior with unit, failure-injection, and namespace tests.
- [ ] Add parser/unit tests and an isolated network-namespace integration test.
- [x] Implement a separate marked raw packet sender for generated batch items.
- [x] Implement basic IPv4/IPv6 TCP/UDP checksum repair.
- [ ] Validate checksum/offload policy and fragment/extension-header edge cases.
- [ ] Add nftables lifecycle management with rollback and safe cleanup.
- [ ] Add Linux CLI/service wiring and distro packaging.

No Linux DPI bypass is considered functional until the complete path above is
validated with real traffic in a network namespace and on supported distros.
