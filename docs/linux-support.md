# Linux support

## Status

The platform-independent core and Linux crate are covered by a Linux CI workflow.
The Linux crate currently provides:

- IPv4 default-route and connected-subnet discovery.
- IPv6 default-route and connected-prefix discovery.
- Interface MTU and DNS discovery, including systemd-resolved upstream DNS.
- A polling route watcher that detects identity changes without depending on
  NetworkManager or systemd-networkd.

**The Linux packet engine is partially implemented.** It now has an initial
NFQUEUE source/sink with queue-scoped pending packet IDs and ACCEPT/DROP/
replacement-payload verdicts, a marked raw IPv4/IPv6 sender for generated
batches, and IPv4/IPv6 TCP/UDP checksum repair. The IPv6 sender supports
outbound TCP/UDP packets, including Hop-by-Hop / Routing / Destination Options
/ AH extension headers (the raw socket is opened with the first next-header
type and the kernel constructs the base IPv6 header). A first Linux CLI/runtime now exists in `bosphorus-linux-cli`. It binds the
NFQUEUE backend, runs the shared engine, periodically ticks discovery, watches
route changes, persists profiles under the XDG state directory, and handles
SIGINT/SIGTERM-style Ctrl-C shutdown. A systemd unit template and a dedicated
nftables ruleset are supplied. The ruleset is deliberately loaded separately
by the administrator; the service does not rewrite or flush an existing
firewall configuration.

The runtime and package definitions are still experimental: the end-to-end
packet path, firewall rollback, checksum/offload edge cases, and clean
installation/removal have not yet passed network-namespace integration tests.
Do not treat this as production-ready DPI-bypass software.

The same ratatui terminal UI is available on Linux with `bosphorus tui`
(keyboard, optional mouse, `--ascii`, and plain-text fallback). The systemd
unit runs `bosphorus run --service`, which publishes live snapshots and logs on
the root/administrator-only Unix socket `/run/bosphorus/bosphorus.sock`
(`RuntimeDirectory=bosphorus`, mode 0700, socket mode 0600). Interactive
`bosphorus run` publishes on `$XDG_RUNTIME_DIR/bosphorus.sock`; without socket
access the TUI still starts and reads the saved profile stores, with a notice.
The display-only ISP label lookup and all data sent to its providers are
documented in [ISP lookup and TUI data sources](isp-lookup.md). Linux runtime behavior of
these features is not exercised by the Windows build machine and must be
verified on a Linux host or CI run.

The bundled `nftables.nft` deliberately queues only the packets the engine
can act on: TCP SYN-ACK/RST/FIN, TLS handshake records, short inbound
alert/application-data records, and padded outbound QUIC attempts on the
configured TLS ports. Local/loopback traffic and packets carrying Bosphorus's
fwmark bypass NFQUEUE, so full-MSS downloads do not exhaust the queue.

## Installing packages

Linux release tags use the `linux-vX.Y.Z` form. Pre-release tags such as
`linux-v1.2.0-alpha.1` are automatically marked as GitHub pre-releases and do
not replace the latest stable release. The workflow publishes an x86_64
`.deb`, `.rpm`, Arch `.pkg.tar.zst`, and portable `.tar.gz`, together with
SHA-256 checksums. To test a branch without publishing any Release, run the
`Linux packages` workflow manually from the Actions tab; it uploads the same
package set as a 14-day workflow artifact instead.

- Arch, CachyOS, EndeavourOS: download the matching `.pkg.tar.zst` and install
  it with `sudo pacman -U ./bosphorus-*.pkg.tar.zst`.
- Debian, Ubuntu, Linux Mint: `sudo apt install ./bosphorus_*_amd64.deb`.
- Fedora and compatible RPM distributions: `sudo dnf install ./bosphorus-*.rpm`.
- Other distributions: extract the tarball and install the files under
  `usr/` into the matching system paths.

After installing, enable the service with
`sudo systemctl enable --now bosphorus`. The unit installs its dedicated
nftables table before starting the NFQUEUE runtime and removes only that
Bosphorus-owned table when the service stops. Check
`systemctl status bosphorus` and `journalctl -u bosphorus` for diagnostics.

The Arch package source is in `packaging/arch/PKGBUILD`; it is not yet
published to the AUR. Release artifacts are x86_64-only for now. Alpha
version suffixes are translated to package-manager-compatible version forms.

## Backend design

The implementation decision and dependency evaluation are recorded in
[ADR: Linux NFQUEUE backend](adr-linux-nfqueue.md). The Linux executable is
built from `crates/bosphorus-linux-cli`; distribution package sources live in
`packaging/`, and the release workflow is
`.github/workflows/linux-packages.yml`.

Linux packet interception is planned around Netfilter Queue (NFQUEUE),
configured through nftables. It must preserve the engine's packet semantics:

- Receive IPv4 and IPv6 packets with direction and hook metadata. The current
  backend accepts PRE_ROUTING/LOCAL_IN as ingress and LOCAL_OUT as egress;
  FORWARD and POSTROUTING are rejected until interface-aware direction handling
  is implemented.
- Return exactly one explicit verdict for every queued packet, including
  packets the engine decides to discard.
- Accept an unchanged packet or replace the queued packet with the transformed
  original when the engine forwards it.
- Preserve ordered batch injection. NFQUEUE can replace only the queued packet
  itself; generated packets are sent through separate marked raw sockets.
- Recompute IPv4 and TCP/UDP checksums after packet mutation. IPv6 has no IP
  header checksum. Fragmented packets and IPv6 jumbograms are rejected by the
  current checksum helper; GSO and partial-checksum offload remain disabled.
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
committed the packet ID. Shutdown drains messages already buffered by the
Netlink client and pending engine tokens before unbinding. These paths still
need failure-injection tests.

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
nfnetlink_queue and nf_tables. Running packet interception currently requires permission to bind the NFQUEUE
socket (normally CAP_NET_ADMIN) and lazily requires raw-socket permission
(normally CAP_NET_RAW) when a generated batch is emitted. The nftables rules
must use queue-bypass/fail-open policy and exclude the configured fwmark from
recapture.

The systemd unit uses a dedicated firewall helper to install and remove only
the `inet bosphorus` table. It refuses to replace an existing table unless it
has the Bosphorus ownership comment, and removes the table on service stop or
failed startup. Other nftables tables and rules are not flushed. The helper
and its rollback behavior still need network-namespace failure-injection tests.

## Remaining implementation work

1. Extend CaptureMeta with NFQUEUE hook and interface-index metadata.
2. Harden and test the initial NFQUEUE source: bounded receive buffers,
   truncation pass-through, queue configuration, fail-open policy, and shutdown.
3. Validate exactly-once verdict behavior under send errors and queue shutdown.
4. [x] Implement separate marked raw-socket reinjection for generated batches.
5. [x] Implement basic IPv4/IPv6 TCP/UDP checksum repair; validate offload
   behavior, fragments, and extension-header edge cases.
6. [x] Add a Linux CLI entry point, periodic engine maintenance, route watching,
   profile persistence, a systemd unit, and an ownership-checked nftables
   setup/teardown helper. Failure-injection validation remains open.
7. [x] Add packaging definitions/workflow for Arch, Debian, RPM-based systems,
   and a portable tarball. Release publication is gated on a `linux-v*` tag.
8. Add network-namespace integration tests covering packet capture,
   transformation, all verdict paths, batch reinjection, shutdown, checksum
   handling, loop prevention, and firewall rollback.
9. Validate package install/upgrade/removal and systemd behavior on real
   Arch, Debian/Ubuntu, and Fedora environments before calling support stable.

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
