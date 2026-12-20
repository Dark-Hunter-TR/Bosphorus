# Bosphorus

[![build](https://github.com/Dark-Hunter-TR/Bosphorus/actions/workflows/build.yml/badge.svg)](https://github.com/Dark-Hunter-TR/Bosphorus/actions/workflows/build.yml)

**A self-learning DPI (Deep Packet Inspection) bypass engine for Windows, with an experimental Linux runtime.**
Bosphorus watches your outbound HTTPS connections, automatically works out which
packet trick defeats the censor on *your* network for *each* site, locks that
trick in, and remembers it per network — with zero manual tuning.

**Languages:** **English** · [Türkçe](README.tr.md) · [Русский](README.ru.md)

> ⚠️ **Legal note.** Bosphorus is a network-research and censorship-circumvention
> tool. Use it only on networks and traffic you are authorised to test. You are
> responsible for complying with the laws and regulations that apply to you.

---

## Table of contents

- [What Bosphorus is](#what-bosphorus-is)
- [How it works, in short](#how-it-works-in-short)
- [How it works, in detail](#how-it-works-in-detail)
  - [The capture path](#the-capture-path)
  - [Connection tracking & verdicts](#connection-tracking--verdicts)
  - [The discovery lifecycle](#the-discovery-lifecycle)
  - [Per-network memory (NetKey)](#per-network-memory-netkey)
  - [ISP seed pool](#isp-seed-pool---isp-name-opt-in)
  - [QUIC and HTTP/3](#quic-and-http3)
  - [Live network switching](#live-network-switching)
- [The evasion toolbox](#the-evasion-toolbox)
- [The discovery grid](#the-discovery-grid)
- [Project layout](#project-layout)
- [Requirements](#requirements)
- [Building from source](#building-from-source)
- [Cutting a build](#cutting-a-build)
- [Linux installation](#linux-installation)
- [Command-line usage](#command-line-usage)
- [Running as a Windows Service](#running-as-a-windows-service)
- [Files, folders & logs](#files-folders--logs)
- [Safety & design decisions](#safety--design-decisions)
- [Limitations & out of scope](#limitations--out-of-scope)
- [Credits & attribution](#credits--attribution)
- [License](#license)

## What Bosphorus is

Many networks run a middlebox that inspects the plaintext **SNI** (server name)
in the TLS `ClientHello` and drops or resets connections to blocked hosts. Tools
such as **GoodbyeDPI** and **zapret** defeat this by splitting, reordering, or
shadowing that first packet so the middlebox never sees a clean SNI while the
real server still does — but they expect *you* to pick a strategy and hope it
matches your ISP's censor.

Bosphorus removes that step. It watches, learns, and remembers automatically —
see [how it works](#how-it-works-in-short) below.

It ships as a Rust workspace: a portable core engine, a thin WinDivert wrapper,
and a CLI that can also install itself as a Windows Service.

## How it works, in short

![The five-step flow: watch the first packet, detect whether the site is blocked, search about 166 packet tricks, lock in the one that wins twice in a row, and remember it per network](docs/diagrams/how-it-works-en.svg)

1. **Watch.** The very first packet of an HTTPS connection — the `ClientHello`,
   which carries the site's name in plain text — is let through untouched, and
   Bosphorus watches what comes back.
2. **Detect.** A normal reply means the site isn't blocked; nothing else
   happens. A reset, or silence, marks that site as blocked.
3. **Search.** For a blocked site, Bosphorus works through a list of about 166
   packet tricks — splitting the handshake, sending decoy packets, playing
   games with the packet's TTL — automatically. It never opens test
   connections of its own: it uses the retries your browser or app already
   makes.
4. **Lock in.** The first trick that proves itself twice in a row for that
   site is saved and reused for every later connection to it.
5. **Remember.** The learned tricks are written to a small file tied to the
   network you're on. Rejoin that Wi-Fi later and they're already in place —
   nothing re-learns from scratch.

The rest of this section goes into the mechanics; skip to
[the evasion toolbox](#the-evasion-toolbox) if you just want the list of
tricks.

## How it works, in detail

Every packet — inbound or outbound — passes through a main WinDivert capture handle and
three internal stages:

- **conntrack** turns raw packets for one connection into a verdict: did the
  handshake succeed, get reset, or time out?
- **discovery** uses that verdict to pick the next candidate strategy for this
  specific site from the grid, or to lock in one that already proved itself.
- **transforms** turns the chosen strategy into the actual batch of packets
  sent instead of (or alongside) the original one.

Whatever discovery learns is periodically written to a small JSON file, keyed
to the network you're currently on (see [NetKey](#per-network-memory-netkey)).

### The capture path

A main WinDivert handle at the `NETWORK` layer captures a deliberately
narrow slice of traffic (using filter fragments taken verbatim from GoodbyeDPI):

- **Outbound** TCP to a configured TLS port (443 and Cloudflare's HTTPS alt ports 2053, 2083, 2087, 2096, 8443 by default) when it carries a TLS
  ClientHello handshake record (`0x16`, version `0x03`, handshake type
  `0x01`). Pure ACKs, bulk TLS application data and plain HTTP are left out of
  the queue.
- **Inbound** from a configured TLS port that carries a verdict signal: the `SYN`+`ACK`
  (its TTL tells us the server's stack and hop count), a `RST`, a `FIN`, or the
  first byte of a TLS record conntrack reads (`0x16` handshake, `0x17` app
  data, `0x15` alert); large application-data segments are excluded.
- Loopback and private/link-local address ranges are excluded on both sides.

Everything else on the machine is untouched. Non-IP and non-TCP packets pass
straight through. The per-packet loop runs inside `catch_unwind`, so a single
malformed packet degrades to one log line rather than killing the process.

### Connection tracking & verdicts

Every captured packet updates a per-connection state machine. Once the
outcome is certain, the connection is classified:

| Verdict | Meaning |
|---|---|
| `Success` | The handshake got through **and held** — either real data flowed, or a short grace window passed with no teardown. |
| `DpiReset` | A `RST` came from the server after our `ClientHello`, before any `ServerHello` — the classic in-path reset. |
| `LateReset` | The `ServerHello` got through, then a reset tore the connection down inside the grace window — a "delayed reset" censor. Counted as a failure. |
| `Blackhole` | `ClientHello` sent, nothing came back at all. |
| `TlsError` | A setup failure that isn't a clean DPI reset. |
| `Inconclusive` | Nothing decisive happened before the connection aged out. |

`Success` is deliberately deferred by a short (~1 s) grace window, so a
censor that lets the `ServerHello` through and *then* resets the connection
is caught as `LateReset` instead of being banked as a success too early. Real
inbound data short-circuits that wait immediately.

### The discovery lifecycle

Discovery tracks state **per target** — a target being the lowercased site
name (SNI) from the `ClientHello`. A handshake with no readable site name
(already fragmented, or using Encrypted Client Hello) is never touched and
never becomes a target.

A target moves through four phases:

![The discovery state machine: Probe moves to Active on success or to Discover on a reset or blackhole; Discover promotes to Active after 2 wins in a row and Active falls back to Discover after 3 losses in a row; Discover moves to Exhausted once all candidates are tried, and a bigger grid revives it back to Discover](docs/diagrams/discovery-lifecycle-en.svg)

1. **Probe** — the first connection to a new site passes through unchanged, to
   see whether it's actually blocked. A success moves it to **Active** with no
   strategy needed. A `DpiReset` or `Blackhole` moves it to **Discover**.
2. **Discover** — the grid is swept one candidate at a time. Concurrent
   connections to the same site are handed *different*, untried candidates in
   parallel, so the sweep goes as fast as the app itself retries. Once *one*
   specific candidate produces two of its own successes in a row (a different
   candidate succeeding once in a parallel connection doesn't count toward
   this), it's promoted and the target moves to **Active**.
3. **Active** — the promoted strategy (or plain passthrough, for a site that
   was never blocked) is used for every connection. Three failures in a row
   demote it back to **Discover**, and the sweep restarts.
4. **Exhausted** — every candidate has been tried and none worked. If a later
   build ships a bigger grid, an exhausted target automatically revives into
   **Discover** to try only the new candidates — old attempts aren't repeated.

A few details that make the sweep practical:

- **Transient failures are forgiven once.** A `DpiReset` (a deliberate reset)
  rules a candidate out immediately, but a `Blackhole` — which can just be
  momentary packet loss — gets one more try before being ruled out.
- **Retransmit-aware.** Once a strategy has been sent for a connection, a
  later retransmit of the same `ClientHello` is forwarded untouched, so it's
  never desynced twice (which would just corrupt it further).
- **Bounded memory.** Idle, never-blocked targets are dropped after 24 hours,
  any target after 7 days, and a hard cap of 4096 tracked targets is enforced
  worst-value-first — so a service running for weeks doesn't grow one record
  per site ever contacted.

### Subdomain inheritance

Targets remain keyed by the exact lowercase SNI host (plus IP family), so every
subdomain keeps its own evidence. For a new subdomain, Bosphorus looks for the
nearest `Active` strict ancestor within the same registrable domain (Public
Suffix List boundary; same IPv4/IPv6 family) and offers that parent's promoted
strategy as a `ParentInherited` seed on first contact.

The subdomain's own handshake verdict verifies the inheritance: one real
success promotes the inherited strategy and records
`learned_via: inherited from <parent>`. A failure (reset, blackhole, TLS error)
logs `InheritanceFailed`, drops all seeds for that subdomain and runs an
independent grid sweep; the parent's state is untouched. A previously inherited
strategy that later demotes on the subdomain is never silently re-inherited.
If the parent later re-learns a different strategy, a working subdomain keeps
its old strategy active; the new parent strategy is tried as a non-destructive
verification trial on a later connection. Success promotes it; failure keeps
the old working strategy and does not silently overwrite it. Sibling hosts in
the same registered domain remain a separate, lower-priority seed tier
(`DomainSibling`).

### Per-network memory (NetKey)

Learned state is saved as one JSON file per network. The **NetKey** is a hash
of the gateway address, subnet, and DNS suffix — chosen so that a VPN or
virtual adapter that merely sorts first in your adapter list doesn't produce
the wrong key.

- Only targets worth re-learning are saved: a sweep in progress, a promoted
  strategy, or an exhausted target. Sites that were never blocked cost
  nothing to re-establish, so they aren't written at all.
- If the grid changes between builds (candidates added or reordered), stale
  entries degrade gracefully — Bosphorus keeps what it can (like a learned
  TTL) instead of trusting renumbered IDs.
- **A network's file is never deleted or merged with another's.** Roam
  between home, office, and a phone hotspot for months, and every network
  keeps exactly what it learned, untouched by the others.

### ISP seed pool (`--isp NAME`, opt-in)

NetKey memory is per *network*. `--isp NAME` adds an optional layer on top: it
pools the strategies that worked across every network you've tagged with the
same name, and offers them — cautiously — to a **new** network under that same
tag, before the untried grid.

- **Derived, never authoritative.** The pool file is rebuilt from your
  per-network profiles; deleting it just means a cold start, no learned state
  is actually lost.
- **The weakest seed tier.** Unlike a same-network hint, an ISP-pool candidate
  doesn't skip the initial probe, and needs the normal two-successes
  threshold to be promoted.
- **Corroboration required.** A strategy is only offered once it has proven
  itself on **at least two different networks** under that tag, with a
  healthy overall success rate.
- The tag is whatever you choose to call it — Bosphorus never infers your ISP
  itself. Getting it "wrong" only ever costs one wasted trial.

### QUIC and HTTP/3

Everything above works on TLS over TCP. A modern browser, though, will often
reach a site over **QUIC** instead — and a censor that blocks the site usually
blocks it there too. The browser then sits on a protocol Bosphorus cannot help
it with, and the site stays broken even though a working TCP strategy has
already been learned.

There is no equivalent trick to play on a QUIC handshake: the site name inside
it is encrypted, so there is nothing to split, shadow, or shift. What Bosphorus
does instead is **refuse the QUIC attempt**, which makes the browser fall back
to TCP — the path it *does* have an answer for.

Who that applies to is the whole point:

| `--quic` | What happens |
|---|---|
| `blocked` *(default)* | Only destinations where a censor was actually caught resetting a connection lose HTTP/3. Everything else keeps it. |
| `all` | Every HTTP/3 connection on the machine is refused — GoodbyeDPI's approach. No learning needed; costs QUIC everywhere (via a separate drop-only WinDivert handle). |
| `off` | QUIC is never touched. A blocked site may keep failing over HTTP/3. |

Under the default, a destination is marked only by a **real reset** (`DpiReset`
or `LateReset`) seen on the TCP side — silence isn't proof, since it is
indistinguishable from ordinary packet loss. Marks expire on their own after
about fifteen minutes, so a network that stops censoring gets HTTP/3 back
without anything being restarted, and they are kept per network and never
written to disk, because an address learned behind a CDN belongs to someone
else soon enough.

The unit here is an address, not a hostname, because a QUIC handshake carries
no readable name. A blocked host sharing a CDN address with allowed ones
therefore costs those hosts HTTP/3 too — they fall back to TCP and keep
working, just without QUIC's speed advantage.

### Live network switching

Roaming Wi-Fi, toggling a VPN, or renewing a DHCP lease all trigger a
recheck. After a short debounce, Bosphorus recomputes the NetKey; if it
changed, the old network's learned state is flushed to its own file, the new
network's file is loaded (if one exists), and stale connection state is
cleared — with no restart and no dropped traffic in between. What the old
network's censor was caught doing is dropped with it.

## The evasion toolbox

A **strategy** is a recipe applied to one `ClientHello`. It's built from these
pieces, mixed and matched by the discovery grid:

**Decoy packet** — an extra packet sent alongside the real one, accepted by
the middlebox but discarded by the real server:

| Method | What it does |
|---|---|
| `WrongSeq` | Decoy with its sequence number shifted into the past. |
| `WrongChecksum` | Decoy with a deliberately corrupted TCP checksum. |
| `TtlLimited` | Decoy with a low TTL, so it expires before reaching the real server. |
| `SeqPlusTtl` | `WrongSeq` combined with a low TTL. |
| `ChecksumPlusTtl` | `WrongChecksum` combined with a low TTL. |
| `OverlapDisorder` | No separate decoy: the real handshake is split and sent out of order, with the second half prefixed by junk bytes that only a "last received wins" server discards. Opt-in only. |

**Fragmentation** — split the TCP payload at one or more points: right at a
fixed byte offset, right after the TLS record header, right before the site
name, or in the middle of it. Splitting at more than one point produces more
than two pieces; the pieces can optionally be sent in reverse order.

**Decoy payload** — GoodbyeDPI's verbatim static `ClientHello`, or an
"aggressive" variant padded further to push a middlebox's reassembly buffer
past its limit.

**TTL policy for the decoy.** Bosphorus can use a value you fix by hand; a
rough auto-guess seeded from the real server's measured hop count; or, once a
DPI reset from a specific site has actually been observed, the *precisely
measured* distance to the device that sent it — read straight off that reset
packet's own TTL, the same way a server's hop count is read off its
`SYN`+`ACK`. That measurement replaces the rough guess automatically, with no
configuration, and only for the site it was measured against.

**TLS padding** — an RFC 7685 padding extension added to the `ClientHello`
before fragmenting, growing the record past whatever fixed buffer a DPI's
reassembly logic allocates.

**Send order and repeats** — decoy-then-real or real-then-decoy; optionally
send the decoy more than once.

**Server-stack awareness.** `OverlapDisorder` only works against a server that
keeps the *last* copy of overlapping data it receives. Bosphorus reads the
server's stack from its `SYN`+`ACK` TTL and never hands an overlap candidate
to a Windows-style, first-received-wins server.

## The discovery grid

The default grid is **166 strategies**, ordered so the moves that tend to work
most often are tried first:

| Family | Count | Built from |
|---|---|---|
| Single split + decoy | 142 | 7 split points × {forward, reversed} × 6 decoy kinds × {1, 2} repeats, de-duplicated. |
| Multi-part native split | 12 | 3 curated cut patterns × {forward, reversed} × {no decoy, wrong-sequence decoy}. |
| RFC 7685 padding | 6 | 3 split points × {wrong-sequence, wrong-checksum} decoy, 512-byte pad. |
| "Aggressive" decoy | 6 | Bigger padded decoy × 3 split points × {wrong-sequence, wrong-checksum}. |
| Overlap/disorder | +8 | Opt-in only (`--enable-overlap`) → 174 total. 4 split points × 2 overlap sizes. |

Run `bosphorus --engine --strategy list` to print the exact grid your build
ships with.

## Project layout

A Cargo workspace of five crates:

| Crate | Role |
|---|---|
| `bosphorus-core` | The shared engine: packet parsing, connection tracking, strategy generation, discovery, and per-network persistence. |
| `bosphorus-divert` | A thin, allocation-free safe wrapper around WinDivert 2.2 for Windows. |
| `bosphorus-cli` | The Windows `bosphorus.exe` binary, WinDivert backend, Windows Service host, and CLI. |
| `bosphorus-linux` | Linux network identity and route monitoring, NFQUEUE packet capture/verdicts, marked raw-packet sending, and checksum repair. |
| `bosphorus-linux-cli` | The Linux `bosphorus` runtime. Connects NFQUEUE to the shared engine, maintains profiles, watches route changes, and supports systemd. |

## Requirements

### Windows

- **Windows x64.**
- **Administrator rights** for commands that open the WinDivert driver
  (`--engine`, `--selftest`, `--passthru`, `--observe`, and
  `service install`). Diagnostic-only commands such as `--check-filters`,
  `--discovery-demo`, `--mem-bench`, and `service status` do not need
  elevation.
- **The WinDivert 2.2.2 driver must be able to load.** HVCI/Memory Integrity,
  Smart App Control, or a WDAC policy can block a driver they consider
  unsigned. The service installer checks that the driver loads before
  registering the service.
- **A protected install path.** `service install` copies `bosphorus.exe`,
  `WinDivert.dll`, and `WinDivert64.sys` to `%ProgramFiles%\Bosphorus`
  (an optional `--install-dir` must also be under Program Files) and verifies
  the destination ACL. Moving or modifying that folder later can break the
  service.
- **Rust stable** targeting `x86_64-pc-windows-msvc` to build from source.

### Linux (experimental)

- **Linux x86_64** with kernel support for Netfilter NFQUEUE (`nfnetlink_queue`)
  and nftables (`nf_tables`).
- **systemd, nftables, and the distribution package manager** for the packaged
  installation path.
- **Root or the required capabilities** to bind NFQUEUE and use raw sockets
  (`CAP_NET_ADMIN` and `CAP_NET_RAW`).
- Linux support is experimental and is not yet considered production-ready.
  See [Linux support notes](docs/linux-support.md) for current limitations.
## Building from source

> **No Windows machine handy?** Pushes to `main`, pull requests, and manual
> runs of the [build workflow](.github/workflows/build.yml) compile the Windows
> binary on a GitHub-hosted runner. Download the artifact from the run's
> **Summary** page. To build a specific version, see
> [cutting a build](#cutting-a-build).

1. **Get the WinDivert 2.2.2 binaries.** Download the official
   `WinDivert-2.2.2-A.zip` from the
   [WinDivert v2.2.2 release](https://github.com/basil00/WinDivert/releases/tag/v2.2.2)
   and unpack it so these files exist:

   ```
   assets/WinDivert-2.2.2-A/x64/WinDivert.dll
   assets/WinDivert-2.2.2-A/x64/WinDivert64.sys
   assets/WinDivert-2.2.2-A/x64/WinDivert.lib
   ```

   `assets/` is git-ignored. `.cargo/config.toml` points
   `WINDIVERT_PATH` at this directory relative to the workspace root.

2. **Build and test on Windows.**

   ```powershell
   cargo build --release
   cargo build --profile release-dist
   cargo test
   ```

### Build the Linux runtime

On Linux, no WinDivert files are required. Install the stable Rust toolchain,
then run:

```bash
cargo fmt --all --check
cargo test -p bosphorus-core -p bosphorus-linux -p bosphorus-linux-cli --features linux-runtime --locked
cargo clippy -p bosphorus-core -p bosphorus-linux -p bosphorus-linux-cli --features linux-runtime --all-targets --locked -- -D warnings
cargo build -p bosphorus-linux-cli --features linux-runtime --release --locked
```

The executable is created at `target/release/bosphorus`. The Linux runtime
requires nftables rules to send the relevant host traffic to its NFQUEUE; the
packaged systemd service manages its dedicated Bosphorus ruleset.
## Cutting a build

Versions are set per crate in the
[manual build workflow](.github/workflows/manual-build.yml). Select **Run
workflow**, fill in only the crates that changed, and leave the other fields
blank.

| Crate | What it is | Bump it when |
|---|---|---|
| `bosphorus-core` | Shared packet-processing and discovery engine. | Detection, discovery, or evasion behavior changes. |
| `bosphorus-divert` | Windows WinDivert backend. | The Windows capture/injection layer changes. |
| `bosphorus-cli` | Windows executable. Names the Windows release. | A user-visible Windows CLI or service change ships. |
| `bosphorus-linux` | Linux networking and NFQUEUE backend. | Linux packet capture, verdict, route, or reinjection behavior changes. |
| `bosphorus-linux-cli` | Linux runtime and CLI. | Linux runtime, service, or command behavior changes. |

The workflow has separate version inputs for `bosphorus-linux` and
`bosphorus-linux-cli`. Blank inputs keep the current crate version. In
`test` mode, it builds Windows and Linux artifacts without committing or
tagging. In `release` mode, it commits the version changes, tags the Windows
release using the `bosphorus-cli` version, and attaches both Windows and
Linux runtime artifacts to the GitHub Release.

Linux distribution packages are published separately by the
[Linux packages workflow](.github/workflows/linux-packages.yml) when a
`linux-vX.Y.Z` tag is pushed. The workflow produces x86_64 packages for
Arch-based, Debian-based, and RPM-based distributions, plus a portable
tarball. A manual run uploads test packages as a workflow artifact.

Versions only move forwards; the workflows reject a version lower than the
one already recorded in its crate manifest.

## Linux installation

**Experimental support**

Linux builds are currently experimental. They are available for x86_64 and
require a kernel with NFQUEUE and nftables support. Before installing,
temporarily stop other packet-interception tools that may install overlapping
firewall rules. Bosphorus manages only its own `inet bosphorus` nftables table;
it does not flush unrelated nftables tables or rules.

### Download a package

Open the [Bosphorus releases](https://github.com/Dark-Hunter-TR/Bosphorus/releases)
page and download the Linux package matching your distribution. To try the
latest branch build without a release, open the
[Linux packages workflow](.github/workflows/linux-packages.yml) and download
the artifact from a successful run.

### Install

**Arch Linux, CachyOS, and EndeavourOS**

```bash
sudo pacman -U ./bosphorus-*.pkg.tar.zst
```

**Debian, Ubuntu, and Linux Mint**

```bash
sudo apt install ./bosphorus_*_amd64.deb
```

**Fedora and compatible RPM distributions**

```bash
sudo dnf install ./bosphorus-*.rpm
```

### Start the service

The package installs the executable, systemd unit, nftables ruleset, and a
firewall helper. Enable the service:

```bash
sudo systemctl enable --now bosphorus
```

Check its status and logs:

```bash
systemctl status bosphorus
journalctl -u bosphorus -b
bosphorus --version
```

The service loads its dedicated nftables table before starting the runtime
and removes that table when it stops. It refuses to replace a table that does
not carry Bosphorus' ownership marker. Do not manually flush your firewall to
install or remove Bosphorus.

### Stop or uninstall

Stop and disable the service before removing the package:

```bash
sudo systemctl disable --now bosphorus
```

Then remove it with the package manager:

```bash
# Arch Linux, CachyOS, EndeavourOS
sudo pacman -Rns bosphorus

# Debian, Ubuntu, Linux Mint
sudo apt remove bosphorus

# Fedora
sudo dnf remove bosphorus
```

### Current limitations

The Linux packet path and packaging are still under validation. Network
namespace integration tests, firewall rollback tests, and checks for checksum
offload and other edge cases are not yet complete. Treat this as experimental
software, not a production-ready replacement for the Windows runtime. See
[docs/linux-support.md](docs/linux-support.md) for the detailed status.

## Command-line usage

```
bosphorus <command> [options]
```

**`tui [--ascii] [--plain] [--mask-public-ip] [--profile-dir DIR]`**
*No elevation needed to start.* Opens the modern terminal UI: detected ISPs
and network profiles, per-site strategy/learning/verification/status details,
profile file paths and a live log panel. Service live data requires elevation
for the service IPC connection; if elevation is declined or no service/engine
is running, the TUI still starts with the accessible profile stores and shows
what is unavailable. `--ascii` uses ASCII borders; `--plain` uses the
plain-text fallback (also selected for non-TTY output and `TERM=dumb`);
`--mask-public-ip` masks the detected public IP in the overview, log panel
and plain-text output. The TUI and the display-label lookup are documented in
[docs/isp-lookup.md](docs/isp-lookup.md).

**`--engine [--secs N] [--strategy S] [--enable-overlap] [--quic P] [--dns auto|off] [--isp-lookup auto|off] [--profile-dir DIR] [--isp NAME]`**
*Needs Administrator.* Runs the engine. With no `--strategy`, this is full
auto-discovery with per-network persistence and live network-switch
handling. With `--strategy`, it forces one fixed strategy instead (not tied
to any network, not saved). `--secs N` stops automatically after N seconds —
otherwise, stop it with `Ctrl+C`. `--profile-dir` overrides where profiles
are read and written. `--isp NAME` opts into the [ISP seed pool](#isp-seed-pool---isp-name-opt-in).
`--quic off|blocked|all` picks the [QUIC policy](#quic-and-http3) (default
`blocked`). `--isp-lookup off` disables the display-only ISP name lookup;
`--isp-lookup auto` re-enables it. The same setting can be set in
`settings.json` or `BOSPHORUS_ISP_LOOKUP=off`; see
[docs/isp-lookup.md](docs/isp-lookup.md) for what is sent.

**`--check-filters`**
*No elevation needed.* Builds the WinDivert filter strings and checks their
syntax.

**`--discovery-demo [--fresh]`**
*No elevation needed.* A no-driver demo proving the discovery loop runs and
that its progress survives across process restarts. `--fresh` wipes the demo
profile first.

**`--mem-bench [N]`**
*No elevation needed.* Drives the engine with `N` synthetic targets (default
2000) and prints its memory footprint.

**`--observe [--secs N]`**
*Needs Administrator.* Analysis only — sniffs all TCP and UDP traffic,
changes nothing, and prints a per-target summary table. Useful for seeing
what an app actually connects to.

**`--passthru [--secs N]`**
*Needs Administrator.* Captures every `:443` TCP packet, logs it, and
reinjects it unchanged — a smoke test proving capture and reinjection don't
break the internet.

**`--selftest`**
*Needs Administrator.* The WinDivert verification harness: checks new-flow
handling, `ClientHello` sizes, checksum handling, and that the driver loads.

**`--selftest-m7`**
*Needs Administrator.* Feasibility probes for the overlap/disorder technique.

**`service <install|uninstall|run|status>`**
*Elevation depends on the subcommand* — see
[Running as a Windows Service](#running-as-a-windows-service).

**Language.** This README is translated into several languages, but the
*program's own* messages — on the `--engine` path and the service commands —
currently ship in English and Turkish only: English by default, or Turkish
when your Windows UI language is Turkish. Override either way with
`--lang en|tr` or the `BOSPHORUS_LANG` environment variable. Developer log
output and the diagnostic subcommands always stay in English.

**Output compatibility.** Human-readable console text may change between
versions; scripts should rely only on exit codes, the `--version` line, and
the raw service-state token (`Running`, etc.) on the service status line.

**Windows PowerShell 5 encoding.** When piping Bosphorus output through
Windows PowerShell 5, set `[Console]::OutputEncoding` to UTF-8 first (for
example `[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new()`)
so Turkish characters are not decoded with the legacy console code page.

**Log verbosity.** Set the `RUST_LOG` environment variable, e.g.
`RUST_LOG=bosphorus::discovery=info,bosphorus::strategy=info`.
`bosphorus::mem=debug` turns on a periodic memory-footprint digest.

### `--strategy` grammar

```
--strategy list                       print the default grid, one per line
--strategy grid:<i>                    run grid entry number <i>
--strategy overlap:<seqovl>/<anchor>   forced overlap/disorder
--strategy <frag>[/<desync>]           build a strategy by hand
```

- `<frag>` is one split point, a comma-joined list for a multi-part split, or
  `none`. A split point is a byte offset, `sni`, `sni-mid`, or `tls`.
- `<desync>` is `wrongseq` (default), `wrongsum`, `ttl:<value>`, or `none`.
- Append `+pad:<n>` to any form to force `n` bytes of TLS padding.

Examples:

```powershell
bosphorus --engine --strategy sni                 # split right before the site name
bosphorus --engine --strategy tls,sni             # three-way split
bosphorus --engine --strategy 2/wrongsum          # split at byte 2, corrupted-checksum decoy
bosphorus --engine --strategy sni-mid/ttl:6       # split inside the site name, TTL-6 decoy
bosphorus --engine --strategy grid:0              # whatever the first grid entry is
```

## Running as a Windows Service

```powershell
# Install: creates and starts the "Bosphorus" service (LocalSystem,
# auto-start, restart-on-failure). Checks the driver loads first.
bosphorus service install [--lang en|tr] [--enable-overlap] [--quic P]
                          [--isp-lookup auto|off]
                          [--profile-dir <path>] [--install-dir <path>]
                          [--start auto|demand] [--force]

bosphorus service status                # no elevation needed
bosphorus service uninstall [--purge]   # --purge also deletes saved data
bosphorus service run                   # SCM entry point only, not for interactive use
```

- By default the installer copies `bosphorus.exe`, `WinDivert.dll`, and
  `WinDivert64.sys` to `%ProgramFiles%\Bosphorus` and registers the service
  from that protected copy. `--install-dir` is only accepted for another
  protected directory under Program Files; symlinks, junctions, reparse
  points, and writable ACLs are rejected.
- If the `Bosphorus` service already exists, an elevated `service install`
  stops it, resets the `WinDivert` driver registration so the driver is
  recreated from the protected `WinDivert64.sys`, preserves the existing
  service arguments and configuration, replaces the installed binaries, and
  restarts the service. An existing service running from a user-writable path
  is migrated to `%ProgramFiles%\Bosphorus` by the same path. On failure the
  previous binaries and service configuration are restored and the previous
  service is started again if it was running.
- If another process is using WinDivert and prevents the driver registration
  reset, the installer continues with a warning in the action report, and the
  post-install driver path check flags any driver path outside the protected
  install location.
- The installer prints a short block of PowerShell commands that confirm the
  service and driver actually came up — worth running once, since a
  boot-time driver block is otherwise silent.
- The service runs the same auto-discovery engine as `--engine` with no
  `--strategy`, with its own per-network profile store and log folder.
  Lifecycle events are also written to the Windows Application event log
  under the provider name `Bosphorus`.

### Developer upgrade loop

Keep the WinDivert files next to the build you want to install, then run the
new binary from an elevated PowerShell:

```powershell
cargo build --profile release-dist
.\target\release-dist\bosphorus.exe service install --lang en
.\target\release-dist\bosphorus.exe service status
```

If the service already runs from `%ProgramFiles%\Bosphorus`, `service install`
stops it, resets the driver registration, backs up and replaces the files in
the protected directory, preserves the stored service arguments, and starts
the new binary from the protected path. If startup fails, the previous files
and service configuration are restored automatically. The bypass is offline
from the initial stop until the restarted service reports `Running` (normally
a few seconds on a local disk). Do not overwrite `%ProgramFiles%\Bosphorus`
by hand while the service is running.

## Files, folders & logs

| Path | What it is |
|---|---|
| `assets/WinDivert-2.2.2-A/x64/` | The WinDivert files you supply at build time. |
| `%LOCALAPPDATA%\Bosphorus\profiles\*.json` | Learned profiles for an interactive `--engine` run, one file per network. |
| `%LOCALAPPDATA%\Bosphorus\profiles\isp-*.json` | Cached display-only ISP metadata (label, ASN, public IP, lookup status). |
| `%LOCALAPPDATA%\Bosphorus\profiles\provenance-*.meta` | Sidecar mirror of `learned_via` and verification timestamps so rollback to an older binary does not permanently lose them. |
| `%LOCALAPPDATA%\Bosphorus\settings.json` | User setting file; `{"isp_lookup": false}` disables the display-label lookup. |
| `%ProgramData%\Bosphorus\profiles\*.json` | The same, for the service (`SYSTEM` can't use `%LOCALAPPDATA%`). |
| `%ProgramData%\Bosphorus\profiles\provenance-*.meta` | The same sidecar metadata for the service store. |
| `%ProgramData%\Bosphorus\logs\` | Rotating service log files. |
| Event Viewer → Windows Logs → Application, provider `Bosphorus` | Service start/stop and driver-failure breadcrumbs. |

**Which store gets used?** `--profile-dir` always wins if you pass it.
Otherwise, an interactive `--engine` run shares the service's store when the
service is installed and already has a profile for your current network —
so the two never learn the same network twice — and falls back to its own
per-user store otherwise. Running the service and a long interactive session
against the same store at the same time is safe (writes are atomic) but they
can overwrite each other's incremental learning, since the profile is a
cache, not a permanent record.

Inspect a running instance from PowerShell:

```powershell
Get-Service Bosphorus
Get-WinEvent -ProviderName Bosphorus
Get-ChildItem "$env:ProgramData\Bosphorus\profiles\*.json" | Select Name, LastWriteTime
bosphorus tui
```

## Safety & design decisions

- **The internet must keep working.** The first connection to any new site is
  let through untouched. Non-IP and non-TCP traffic is never inspected. A
  `ClientHello` with no readable site name is never modified. `--passthru`
  exists as a standing proof that capture-and-reinject is transparent.
- **The riskiest technique is opt-in.** `OverlapDisorder` can jam a handshake
  against the wrong kind of server, so auto-discovery never tries it unless
  you pass `--enable-overlap` — and even then it's kept away from
  Windows-style servers.
- **Clean shutdown is load-bearing.** The service's stop handler, the final
  profile save, and driver cleanup all run during Rust's unwind path, which
  is why the release build keeps `panic = "unwind"` rather than `"abort"`.
  Each packet is also processed inside a panic guard, so one malformed
  packet degrades to a log line instead of taking the process down.
- **Third-party bytes are marked as such.** The WinDivert filter fragments
  and the static decoy `ClientHello` are copied byte-for-byte from
  GoodbyeDPI and kept that way deliberately.
- **Elevation verifies what it copies, and the service loads WinDivert by
  full path.** Before UAC, the launcher hashes the running `bosphorus.exe` and
  its sibling `WinDivert.dll` / `WinDivert64.sys`; the elevated child reads
  those exact bytes, re-checks the SHA-256 values, and only then writes the
  protected copies. The exe itself is trusted through the UAC prompt (its path
  and publisher), since a local attacker who can replace it can also replace
  the hashes. The elevated process loads `WinDivert.dll` only by full path
  from the verified protected copy, never through the default DLL search order.
- **Bounded memory for long-running use.** Idle targets are evicted, a hard
  cap limits how many are tracked at once, and a periodic digest lets you
  watch the footprint over a multi-day run.

## Limitations & out of scope

- **Windows and Linux runtimes** handle TLS-over-TCP on **any port**: the capture filter selects only TLS handshake/record bytes and connection signals, so TLS on custom ports is discovered too. Plain HTTP isn't handled. QUIC/HTTP-3 capture scopes use the configured TLS ports (443, 2053, 2083, 2087, 2096, and 8443 by default). IPv4 and IPv6 are both supported; IPv4/IPv6 fragments are not reassembled and pass through untouched.
- **The Linux runtime is experimental** and currently has a narrower, still-unvalidated packet path. See [Linux support notes](docs/linux-support.md).
- **QUIC/HTTP-3 is refused, not bypassed.** Bosphorus can push a blocked site
  back onto TCP (see [the QUIC policy](#quic-and-http3)), where it does have a
  strategy — but it has no evasion strategies for QUIC itself, because the name
  inside a QUIC handshake is encrypted and there is nothing to split or shadow.
- **DNS**: the Windows runtime (`--dns auto`, the default) compares UDP/53
  A/AAAA answers against trusted DoH sources (IP-literal endpoints with
  certificate validation), repairs poisoned/sinkhole answers, learns sinkhole
  IPs, and fails open if DoH is unreachable. `--dns off` leaves DNS alone.
  Custom DNS-server redirection and a trusted DoH provider for the Linux
  runtime are not wired up yet.
- **IP-layer fragmentation** was evaluated and deliberately shelved (too
  much blackhole risk, unverified on Windows).
- **Domain fronting** is out of scope — it needs cooperation from the client
  application that packet manipulation alone can't provide.
- **Encrypted Client Hello (ECH)** connections carry no readable site name,
  so there's nothing for discovery to key on; they're passed straight
  through.

## Credits & attribution

- **[GoodbyeDPI](https://github.com/ValdikSS/GoodbyeDPI)** by ValdikSS — the
  WinDivert filter fragments and the static decoy `ClientHello` are used
  verbatim; the decoy-packet techniques are modelled on it.
- **[zapret](https://github.com/bol-van/zapret)** by bol-van — the
  overlap/disorder technique and the auto-TTL heuristic shape.
- **[WinDivert](https://github.com/basil00/WinDivert)** by basil00 — the
  packet capture/injection driver, bundled separately under its own license.
- The `windivert-sys` crate for the FFI bindings.

## License

Licensed under **Apache-2.0** (see `LICENSE`; as declared in `Cargo.toml`).
WinDivert is distributed under its own terms — see
`assets/WinDivert-2.2.2-A/LICENSE`.
