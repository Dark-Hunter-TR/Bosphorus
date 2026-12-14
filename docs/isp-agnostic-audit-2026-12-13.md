# ISP-Agnostic Adaptive Engine — Phase 1 Audit and Phase 2 Proposal

- **Date:** 2026-12-13
- **Repository:** `C:\Users\darkhunter\Desktop\Projects\Bosphorus`
- **Baseline:** `main` at `7368fa8` (`refactor: simplify load_persisted logic by removing grid signature checks`)
- **Working tree:** no source modifications during Phase 1; this document is the only added artifact
- **Scope:** static audit, baseline test run, branch review. No live TurkNet evidence was available in this environment.

> **Evidence rule used in this document**
>
> - **VERIFIED** = directly observed in the current source, by a test run, or by a command in this environment.
> - **HYPOTHESIS** = plausible from the code, but not demonstrated on a real network.
> - **EXTERNAL** = public reporting/context, not verified here.
>
> No conclusion about the TurkNet root cause is claimed. The current environment is not identified as TurkNet and cannot be used as TurkNet evidence.

---

## Part I — Phase 1 Audit

## 1. Executive summary

Bosphorus is **not provider-locked** in the sense of branching on an ISP name, and it does **not require** an ISP label to run. The optional `--isp` pool is additive and off by default. That part of the design is sound.

The system is, however, **ISP-tuned in several places and weaker than its documentation claims**:

1. The default strategy order still contains a hand-curated block labelled “priority fast-hit candidates for Turkish & global ISPs” (`strategy/generator.rs:225-281`). It is ordering, not provider branching, but it is still a hardcoded prior.
2. Network identity is an **IPv4 LAN fingerprint only** (gateway + subnet + DNS suffix). It does not include IPv6, DNS servers, interface identity, gateway MAC, MTU, or public egress. An ISP switch behind the same `192.168.1.0/24` router is invisible to it.
3. On startup, a missing `NetKey` file adopts the **most recent other profile** (`profile/persist.rs:135-188`). That can import another network’s learned strategies.
4. DNS policy is effectively dead code. `DnsPolicy::Auto` is the default and its comments claim automatic public-DNS failover, but no DNS interception exists; the CLI has no `--dns` flag; `dns_upstream` is explicitly rejected. A caller that sets `dns: DnsPolicy::Custom` is silently ignored.
5. Only TLS-over-TCP ClientHello on a fixed port set is acted on. Plain HTTP/1.1 is not handled. HTTP/2 is only transitively covered by TLS. QUIC/HTTP/3 is refused in some cases but never bypassed. ECH/no-SNI ClientHellos pass through untouched.
6. The default QUIC policy can fail to force TCP fallback: QUIC is refused only for destinations where a TCP reset was already observed. A silently dropped QUIC path leaves no such evidence, so the browser may keep using HTTP/3 and never give the TCP strategy a chance.
7. After a strategy has been applied, a ClientHello **retransmission is passed through unmodified** (`engine.rs:370-377`). That retransmit can be reset by the DPI and is still attributed to the strategy, producing a false failure.
8. The actual default grid is **240 strategies**, not the 166 claimed in `README.md:302`. The longer sweep matters for time-to-recovery and for how long a silent block appears “stuck”.
9. The adaptive discovery state machine is real and outcome-based, but recovery is reactive: an `Active` target needs 3 consecutive failures to demote, and an `Exhausted` target resets all evidence after a 10-minute cooldown.
10. The `origin/feat/isp-agnostic-adaptive-engine` branch contains useful seeding work, but **does not compile** at `248e4cd` (`StrategyId` has no `Ord`; two `.cmp()` calls fail).

The most useful next step is not a TurkNet-only workaround. It is to make the engine’s **evidence, network identity, protocol scope, and diagnostics honest and measurable**, then run the validation protocol in §11 on TurkNet.

---

## 2. Baseline verification

### 2.1 Tests (main)

Command:

```text
cargo test --workspace --locked --quiet
```

Result: **295 tests passed, 0 failed**.

Breakdown observed: 51 + 9 + 230 + 4 + 0 + 1. The suites include core unit tests, integration tests, filter-compile tests, and CLI tests. All are simulated/unit/integration; none is a live ISP test.

### 2.2 Clippy (main)

Command:

```text
cargo clippy --workspace --all-targets --locked --quiet -- -D warnings
```

Result: **fails with 7 lints** on the installed toolchain (`rustc 1.100.1`):

| Location | Lint |
|---|---|
| `crates/bosphorus-core/src/conntrack/events.rs:54` | `unnecessary_map_or` |
| `crates/bosphorus-core/src/discovery/scheduler.rs:370` | `if_same_then_else` |
| `crates/bosphorus-core/src/discovery/mod.rs:379` | `type_complexity` |
| `crates/bosphorus-core/src/discovery/mod.rs:393` | `question_mark` |
| `crates/bosphorus-core/src/discovery/mod.rs:402` | `question_mark` |
| `crates/bosphorus-core/src/discovery/mod.rs:443` | `question_mark` |
| `crates/bosphorus-core/src/conntrack/table.rs:380` | `len_zero` (test) |

This is baseline hygiene, not a functional defect. It should be fixed before claiming a clean CI gate. The project pins `channel = "stable"`, so the lint set can move; a fixed CI toolchain or an explicit lint policy is advisable.

### 2.3 Actual grid size

Command:

```text
cargo run -q -p bosphorus-cli -- --engine --strategy list
```

Output: **`default grid — 240 strategies`** (240 entries after the header).

`README.md:302` says “166 strategies”, and the README diagram text says “about 166”. This is stale documentation and affects how users reason about discovery time.

### 2.4 Environment observation (not TurkNet evidence)

The current Windows host reported:

- Wi-Fi profile `Alis5 2`
- IPv4 connectivity: Internet
- IPv6 connectivity: NoTraffic
- Default IPv4 route: `192.168.1.1`
- Wi-Fi DNS: `127.0.0.1` (and `::1`)

This is useful only as an observation that the test host is behind a local resolver and has no active IPv6 path. It must **not** be presented as a TurkNet test result.

### 2.5 Branch build

`origin/feat/isp-agnostic-adaptive-engine` is 7 commits ahead of `main` and contains `main`. A clean worktree build of `248e4cd` failed:

```text
error[E0599]: `StrategyId` is not an iterator
  --> crates/bosphorus-core/src/discovery/mod.rs:590:31
  --> crates/bosphorus-core/src/discovery/mod.rs:638:31
warning: unused import: `StrategyQuality`
  --> crates/bosphorus-core/src/discovery/mod.rs:1088:46
```

`StrategyId` derives `Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize` but not `Ord`
(`crates/bosphorus-core/src/strategy/model.rs:11-12`). The branch’s `.then_with(|| a.0.cmp(&b.0))` therefore does not compile. It cannot be merged as-is.

---

## 3. Architecture map (current)

- `bosphorus-core` — platform-agnostic engine: packet parsing, conntrack, discovery, strategy model/grid, transforms, profile persistence.
- `bosphorus-divert` — WinDivert bindings, filter compilation, checksum helpers.
- `bosphorus-cli` — Windows-facing CLI, service, launcher, NetKey/NetWatch, selftests, diagnostics wiring.

Packet path (verified):

1. `Engine::process` parses one captured IP packet (`engine.rs:269-347`).
2. Non-TCP/non-UDP is forwarded unchanged.
3. UDP goes to `decide_quic` (`engine.rs:287-289`, `505-531`).
4. TCP is tracked in conntrack, which emits a `FlowOutcome` (`Success`, `DpiReset`, `LateReset`, `Blackhole`, `TlsError`, `Inconclusive`).
5. Only an **outbound TCP ClientHello** to a configured TLS port is acted on (`engine.rs:338-344`).
6. Discovery is keyed by readable SNI; no readable SNI means passthrough (`engine.rs:400-413`).
7. `apply_strategy` builds the batch; the engine drops or keeps the original according to `Disposition`.
8. Verdicts feed `Discovery::record_timed`, which updates per-strategy trials/successes/quality and the target phase (`discovery/scheduler.rs:325-487`).

Discovery phases: `Probe` → `Active` (not blocked) or `Discover` (blocked); `Discover` → `Active` after enough consecutive successes; `Active` → `Discover` after enough consecutive failures; `Discover` → `Exhausted` when the grid is spent; `Exhausted` can revive when the grid grows, or reset after a cooldown.

---

## 4. ISP-specific assumptions inventory

### 4.1 Verified assumptions

| ID | Location | What is assumed | Impact | Classification |
|---|---|---|---|---|
| A1 | `strategy/generator.rs:225-281` | A 16-entry priority list headed “Turkish & global ISPs”: split at offset 2 or SNI start, with TTL-fixed fakes 3/4/5/6 and a few seq/checksum variants. | First-contact ordering on a fresh network is a hand-tuned prior. Not provider branching, but still an ISP-informed assumption. It may be suboptimal on networks whose injector TTL or DPI behavior differs. | VERIFIED |
| A2 | `netkey.rs:36-41`, `62-110` | Network identity = IPv4 default gateway + IPv4 subnet CIDR + DNS suffix. Uses `GetAdaptersInfo` and `GetBestInterface(8.8.8.8)`. | Same LAN fingerprint across two ISPs is treated as one network. IPv6-only networks can become `nonet`. DNS-server changes, interface changes, MTU changes, and public egress changes are invisible. | VERIFIED |
| A3 | `profile/persist.rs:135-188` | If the exact `<net_key>.json` is missing on startup, adopt the most recently modified other profile and save it under the new key. | A different network’s learned targets/strategies can be imported. Rebind uses exact load (`engine.rs:727-730`), so this is startup-only, but it still violates strict per-network isolation. | VERIFIED |
| A4 | `profile/isp.rs`, `engine_cmd.rs:600-680`, `engine.rs:169-173` | `--isp NAME` is an optional free-form tag for a cross-network seed pool. | No ISP inference and no prerequisite; this is the correct shape. It is the weakest seed tier and is opt-in. | VERIFIED (positive) |
| A5 | `conntrack/events.rs:30-58` | DPI injector distance is guessed from a blocking packet’s TTL against common initial TTLs 64/128/255; ignored if <2 or >= server hop count. | If the injector spoofs a common TTL or the path is asymmetric, the `TtlLimited`/`AutoHeuristic` fake may die before the DPI or reach the real server. Fixed TTLs in A1 do not adapt. | VERIFIED mechanism; effect is hypothesis |
| A6 | `config.rs:31`, `DEFAULT_TLS_PORTS` | Only 443, 2053, 2083, 2087, 2096, 8443 are treated as TLS. | TLS on other ports (993, 465, 5223, custom services) is not mutated and may not be captured. The port set is service-specific, not ISP-specific. | VERIFIED |
| A7 | `config.rs:51-54`, `README.md:579` | DNS policy comments claim public-DNS failover; README says DNS redirection is not implemented. | Contradictory documentation. The actual engine has no DNS path. | VERIFIED |
| A8 | `discovery/mod.rs:477-494` | Registered domain = naive last-2/last-3 label heuristic with a small SLD list (`co`, `com`, `net`, `org`, `gov`, `edu`, `ac`). | Works for `com.tr`/`co.uk` examples; over-groups public suffixes such as `github.io`; rare registry layouts may mismatch. | VERIFIED |
| A9 | `engine.rs:404`, `discovery/mod.rs:220-241` | Discovery target key = lowercased SNI host only. No address family, port, or path. | IPv4 and IPv6 evidence for the same host share one phase/active strategy. A strategy that works only on one family can be promoted globally, then fail on the other. | VERIFIED |
| A10 | `config.rs:328-339`, `discovery/scheduler.rs:459-484` | `Active` demotes after 3 consecutive failures, regardless of whether the active state is a real strategy or passthrough (“not blocked”). | A formerly open site that becomes blocked gets two extra passthrough attempts before discovery starts. | VERIFIED |
| A11 | `discovery/scheduler.rs:12`, `134-145` | `Exhausted` resets `tried`, `scores`, and `in_flight` after a 10-minute cooldown. | The full grid is retried from scratch. This detects change but also retests known failures, and a 240-entry grid makes each reset expensive. | VERIFIED |

### 4.2 Documentation assumptions

- `config.rs:51-54` names “Türk Telekom, Vodafone, etc.” and claims `DnsPolicy::Auto` bypasses DNS hijacking. Neither the CLI nor the engine implements it.
- `generator.rs:3` says “ISP-specific constants.” The module is mostly a generic grid, but the priority list is explicitly ISP-labelled.
- `README.md` presents ~166 strategies; the actual default is 240.
- `README.md:61` says “about 166 packet tricks”; diagrams repeat the number.

These are documentation/ordering issues, not provider conditionals. They should be corrected so the system’s claims match its behavior.

### 4.3 Positive provider-independence findings

- No `if isp == ...` branch was found in the engine, discovery, generator, or filter paths.
- `--isp` is optional; without it, discovery uses only same-network evidence.
- The probe/sweep/promotion logic is driven by `FlowOutcome`, not by an ISP name.
- The filter strings are protocol-based, not provider-based.
- Persistence is per-network; the ISP pool is a separate opt-in file.
- `bosphorus-core` has no Windows/WinDivert dependency; platform code remains in the CLI/divert crates.

---

## 5. Protocol and platform capability matrix

Legend: **Implemented** = code path exists; **Unit-tested** = automated test exists; **Live-verified** = validated on a real network in this audit (none were); **Limit** = known gap.

| Capability | Implemented | Unit-tested | Live-verified | Limit / note |
|---|---|---|---|---|
| TCP flow parsing and conntrack | Yes (`packet/view.rs`, `conntrack/`) | Yes | No | No IP reassembly; fragments are not detected. |
| TLS 1.2/1.3 ClientHello | Yes (`packet/tls.rs`, `engine.rs:338-344`) | Yes | No | Detection requires first payload bytes `16 03 0x..` and `payload[5] == 0x01`; SNI must be readable from the captured segment(s). |
| TLS ServerHello / alert / app data verdicts | Yes (`conntrack/events.rs:97-170`) | Yes | No | TLS record content-type based; a server-side RST before ServerHello is classified as `DpiReset`. |
| HTTP/1.1 over TLS | Transitively, as TLS | No HTTP-specific tests | No | No HTTP parsing; only the ClientHello is modified. |
| HTTP/2 over TLS | Transitively, as TLS | No ALPN parsing | No | ALPN is not parsed; no frame-level behavior. |
| HTTP/1.1 plaintext | **No** | No | No | Filter may capture `GET`/`POST` for `max_payload` reasons, but the engine never classifies or mutates plain HTTP. |
| QUIC v1 / v2 parsing | Yes (`packet/quic.rs`) | Yes | No | Long-header classification only; no decryption, no SNI. |
| HTTP/3 / QUIC evasion | **No** | N/A | No | Only refusal/fallback to TCP. `QuicPolicy::All` has a greased-Initial filter gap (see V14). |
| IPv4 | Yes | Yes | No | No fragment-offset handling. |
| IPv6 | Yes (parser, builder, filter) | Parser/builder only; **no transform/engine IPv6 tests found** | No | NetKey is IPv4-only; per-family discovery state is absent. Code-supported, not end-to-end verified. |
| DNS (UDP/53) | **No** | No | No | `DnsPolicy` is not wired; `dns_upstream` is rejected by `filter::build`; no CLI `--dns`. |
| DoH / DoT | **No** as a DNS feature | No | No | TLS strategies may apply to a DoH/DoT endpoint as a normal TLS target, but Bosphorus does not manage encrypted DNS. |
| ECH / no readable SNI | **No** | No | No | ClientHello without readable SNI passes through and is not registered (`engine.rs:400-413`). |
| MTU / fragmentation | Partial | Transform tests only | No | `max_segment` defaults to 1200; no PMTU discovery; IP fragments are not reassembled or rejected. |
| Varied routers / dynamic WAN IP | Partial | NetKey unit tests | No | LAN fingerprint; WAN IP is not part of the key. |
| Interface changes | Partial | NetWatch code only | No | Route/address notifications exist; NetKey ignores IPv6 and interface identity. |
| Filtering changes | Partial | Scheduler tests | No | Reactive demotion after 3 failures; no route-change probation. |
| Interruptions / restarts | Yes | Persistence tests | No | Profile save/load is atomic; startup adoption risk (A3). |

### 5.1 Verified protocol-path findings

- **V1 — TLS-only mutation path.** The engine only acts on an outbound TCP packet whose destination port is in `effective_tls_ports`, and whose payload `looks_like_client_hello` (`engine.rs:338-344`). Everything else is forwarded.
- **V2 — No DNS path.** `filter::build` rejects `dns_upstream` (`filter/builder.rs:30-35`), but does not reject `dns: DnsPolicy::Custom`; `effective_dns_policy()` is never consulted outside `config.rs`. The CLI has no `--dns` in usage or parsing (`main.rs:50-98`).
- **V3 — No-SNI passthrough.** A fragmented/ECH ClientHello without readable SNI is not registered as an IP target and is not mutated (`engine.rs:400-413`). It may reuse a cached target for the same flow (`engine.rs:404`).
- **V4 — Retransmit passthrough.** Once `strategy_applied` is true, a ClientHello retransmit returns `ForwardOriginal` (`engine.rs:370-377`). The flow’s `trial` still points at the applied strategy, so a subsequent reset is attributed to that strategy.
- **V5 — QUIC refusal requires prior TCP evidence.** `note_if_censored` records only `DpiReset`/`LateReset` (`engine.rs:972-975`); `CensoredIps` has a 15-minute TTL and 2048-entry cap (`censored.rs:20-25`). A QUIC-only or silently dropped path never populates it.
- **V6 — Default QUIC policy is selective.** `QuicPolicy::Blocked` is default (`config.rs:200-217`); it captures QUIC long headers with `PayloadLength >= 1200` and `Payload[0] >= 0x80` (`filter/templates.rs:41`) and drops only `censored` destinations (`engine.rs:512-530`).
- **V7 — No ALPN/protocol classification.** `packet/tls.rs` parses SNI and padding only; no ALPN. HTTP/2 is not distinguishable in logs or discovery.
- **V8 — IP fragments are not detected.** IPv4 parsing ignores the fragment flags/offset (`packet/view.rs:51-74`); IPv6 parsing skips the fragment header (`packet/view.rs:104-111`) and treats the remainder as if complete. A fragmented ClientHello could be misclassified or mutated as a full record.
- **V9 — IPv6 transform path has no end-to-end test.** `PacketBuilder` supports v6 (`packet/builder.rs:15-90`) and filters include v6 (`filter/builder.rs:43-59`), but no engine/transform test constructs an IPv6 ClientHello and applies a strategy.
- **V10 — Target state is host-only.** `Discovery::assign` keys by SNI string (`engine.rs:404`, `discovery/mod.rs:220-241`). Address family and port are not part of the key.
- **V11 — `Active` passthrough recovery delay.** The same 3-failure threshold applies when `ts.active == None` (`scheduler.rs:459-484`), so a newly blocked site first fails as passthrough for three connections.
- **V12 — Exhausted reset.** A 10-minute cooldown clears `tried`/`scores`/`in_flight` and starts the sweep over (`scheduler.rs:12`, `134-145`).
- **V13 — Startup profile adoption.** Missing exact key on startup can adopt the newest other profile (`persist.rs:135-188`); a live rebind uses `load_exact` (`engine.rs:727-730`). This is a deliberate drift-recovery feature, but it is not network-scoped proof.
- **V14 — `QuicPolicy::All` greased-Initial gap.** The blanket drop filter requires `udp.Payload[0] >= 0xC0` (`filter/templates.rs:26`), while the selective capture path correctly accepts `>= 0x80` (`filter/templates.rs:41`). RFC 9287 permits a greased fixed bit (0x80-0xBF), so an `All` policy can miss those Initials. The parser itself is permissive (`packet/quic.rs:46-52`).
- **V15 — Grid/docs mismatch.** Actual default grid is 240; README/docs say 166.

---

## 6. TurkNet failure hypotheses (all unverified)

No packet capture, discovery log, profile, or `curl` result from a TurkNet line was provided. The following are **hypotheses with discriminating tests**, not findings. They are ordered by expected value for diagnosis.

| ID | Hypothesis | Why the code makes it plausible | Discriminating test | Generic fix direction (if confirmed) |
|---|---|---|---|---|
| H1 | DNS hijacking/poisoning is the visible failure, not TLS DPI. | `DnsPolicy` is dead code; no DNS interception; `--dns` does not exist. | Resolve the blocked host via the ISP resolver and via `1.1.1.1`/DoH; compare addresses/answers. Check `Resolve-DnsName`/`nslookup` and browser DoH setting. | Honest DNS diagnostics and/or opt-in DNS redirection; do not claim DNS bypass until implemented. |
| H2 | Browser stays on HTTP/3; QUIC is silently dropped, so TCP discovery never runs. | Selective QUIC block requires a prior TCP `DpiReset`/`LateReset` (`engine.rs:972-975`); a QUIC blackhole produces no such record. | Run with `--quic all` (or disable QUIC in the browser) and compare. Watch `bosphorus::quic` for no “refused” events. | Generalize the TCP-fallback set to “TCP target blocked/under discovery”, not only reset-proven IPs. |
| H3 | The censor silently drops ClientHellos (no RST), so discovery advances only on browser retries and looks stuck. | `FlowOutcome::Blackhole` after retransmits/timeout; `suspect_retries` forgives one Blackhole; each new candidate waits for a new connection. A 240-entry sweep is slow. | Capture with `pktmon`; check whether `DpiReset` or `Blackhole` dominates. Time one target from Probe to promotion. | Faster per-target probing / controlled active probes (privacy-reviewed), or a narrower first sweep. |
| H4 | The first mutated ClientHello is lost/ignored, the retransmit is passed through, and the resulting reset is blamed on the strategy. | `strategy_applied` forces retransmits to passthrough (`engine.rs:370-377`); the trial remains attributed. | Compare pcap before/after strategy: is the retransmit byte-identical to the original? Check debug log “retransmit after strategy already applied; passthrough”. | Re-apply the strategy to retransmits, or clear/mark the trial so the verdict is not attributed as a strategy failure. |
| H5 | Fake TTL is wrong for the path (injector farther/closer than 3–6 hops). | Priority list uses fixed TTL 3/4/5/6 (`generator.rs:234-267`); injector-hop discovery needs a blocking packet with a usable TTL (`events.rs:30-58`). | Try `--strategy` with explicit TTLs and inspect `injector_hops`/sweep results. Compare TTL-fixed vs `TtlLimited`/`AutoHeuristic`. | Prefer measured `Discovered` TTL; make TTL a first-class, evidence-ranked axis. |
| H6 | The DPI reassembles TCP, so simple splits do nothing; fake/overlap strategies may be required. | Public reporting on Turkish DPI commonly describes reassembly (EXTERNAL); Bosphorus’s split strategies assume segment-level parsing. Overlap is opt-in and off by default. | Manual `--strategy sni`, offset splits, then overlap/seq variants; compare with a local controlled endpoint. | Keep splits, but rank/measure reassembly-resistant candidates; do not require overlap blindly. |
| H7 | ClientHello has no readable SNI (ECH, fragmented first segment). | No-SNI passthrough (`engine.rs:400-413`); `find_sni` needs the SNI bytes in the captured payload (`tls.rs:45-99`). | Enable debug logs and look for “ClientHello without readable SNI”; capture the first outbound segment. | SNI-cache by flow/5-tuple; optional ClientHello reassembly; clear diagnostics. |
| H8 | Stale profile or NetKey collision reuses another network’s strategies. | NetKey is LAN-only; same `192.168.1.0/24` across ISPs collides; startup `adopt_latest` can import another profile. | Inspect `%LOCALAPPDATA%\Bosphorus\profiles` / NetKey log; delete profile and retest; compare gateway/subnet. | NetKey v2 + exact load + provisional adoption; route-change probation. |
| H9 | The IPv6 path is blocked differently, but state is host-only. | Target key has no family (`engine.rs:404`); NetKey is IPv4-only; no IPv6 transform tests. | `curl -4` vs `curl -6`; check IPv6 availability/route; separate profiles. | Per-family target state and NetKey IPv6; IPv6 end-to-end tests. |
| H10 | The block is below TLS or on a non-TLS port, so ClientHello tricks cannot help. | Engine only mutates TLS ClientHello on configured ports; plain HTTP and other ports are not handled. | `curl http://`, another port, different SNI to the same IP; compare. | Document protocol scope; add plain-HTTP support only if justified. |
| H11 | IP-level or CDN-level blocking, not SNI-based DPI. | A strategy only changes the TLS stream; it cannot change the destination IP. | `curl --resolve blocked.example:443:<allowed-IP>` with the blocked SNI, and the reverse; compare. | No evasion claim; report IP block as out of scope. |
| H12 | Server-side/geo blocking or an unavailable origin. | `DpiReset` also fires on an ordinary pre-ServerHello RST; the engine may treat a broken site as censored. | Test the same host from another network/VPS; check a control host on the same CDN. | Add origin-error classification and control targets; avoid false DPI attribution. |

### 6.1 What cannot be concluded

- The current code does **not** prove TurkNet uses any particular DPI behavior.
- The current environment (IPv4 Wi-Fi, no IPv6 traffic, local DNS `127.0.0.1`) is not TurkNet evidence.
- No public report is a substitute for a local capture. H6 is marked EXTERNAL for that reason.

---

## 7. Adaptive discovery assessment against the requirements

| Requirement | Current status | Evidence / gap |
|---|---|---|
| Uses measurable outcomes, not provider labels | **Yes** | `FlowOutcome` → `ScoredStrategy` → scheduler (`scheduler.rs:325-487`). |
| Tracks successes/failures per strategy | **Yes** | `ScoredStrategy` trials/successes/consecutive streak/quality (`profile/score.rs:78-127`). |
| Avoids retesting known failures | **Partial** | `tried`/`skip_ids`, DpiReset parks immediately, Blackhole forgiven once. But `Exhausted` clears everything after 10 min (`scheduler.rs:134-145`), so the full grid is retested. |
| Detects changes | **Partial** | NetKey rebind + active failure count + Exhausted cooldown + grid-growth revival. No route-change probation; no per-family change; same-LAN ISP switch invisible. |
| Maintains best-known strategy | **Yes** | `Active` strategy + per-network profile + optional ISP pool. |
| Recovers when active stops working | **Partial** | Demotes after 3 failures, re-sweeps. No immediate recovery for Active-passthrough; no background health check; first user connections fail. |
| No arbitrary priority-only selection | **Mostly** | Seeds are evidence-based; grid order is fixed and includes an ISP-labelled priority list. It is ordering, not a hard condition, but still a prior. |
| Same-network seeding | **Yes** | Domain sibling → house strategy (`discovery/mod.rs:510-...`); branch adds partial-evidence tier. |
| Cross-network ISP metadata is optional | **Yes** | `--isp` only; no prerequisite; weakest tier (`profile/isp.rs`). |
| Persistence / restart continuity | **Yes, with risk** | Atomic JSON, versioned; startup `adopt_latest` can import another network. |
| Provider-independent testing | **Partial** | Unit/integration tests only; no labeled simulated-vs-real harness; no live ISP evidence. |
| Structured observability | **Partial** | Tracing events exist; no stable event schema/JSON, no protocol/family/interface fields, no `--diagnose`. |

### 7.1 Discovery details that matter

- **Probe:** a fresh target gets one unmutated control ClientHello. A high-confidence same-network seed can skip it (`scheduler.rs:147-183`).
- **Promotion:** same-network seed → 1 success; normal grid / ISP pool → 2 consecutive successes (`profile/mod.rs:88-109`).
- **Failure:** `DpiReset`/`LateReset`/`TlsError` park a candidate immediately; `Blackhole` is forgiven `suspect_retries` (default 1) before parking (`scheduler.rs:428-441`).
- **Demotion:** `Active` after 3 consecutive failures (`config.rs:328-339`).
- **Exhausted:** 10-minute cooldown, then full reset (`scheduler.rs:12`, `134-145`).
- **Eviction:** idle/low-value targets bounded by `max_targets` 4096, `target_idle_evict` 24h, `target_max_idle` 7d (`config.rs:293-339`).
- **Quality:** `StrategyQuality` records retx-free vs slow successes and latency; `looks_fast()` exists but does **not** affect promotion (`profile/score.rs:52-55`).

---

## 8. Observability inventory and gaps

### 8.1 What exists (verified)

Tracing targets and examples:

- `bosphorus::discovery` — profile loaded, seed offered, probe skipped, discovery update, exhausted, revived, progress digest, eviction.
- `bosphorus::strategy` — strategy applied (`server` hash, strategy description, trial kind, parts), candidate build error, retransmit passthrough.
- `bosphorus::conntrack` — flow classified (`server` hash, `server_ip`, `client_port`, `outcome`, `via`).
- `bosphorus::quic` — refused QUIC attempt to a censored destination.
- `bosphorus::net` — network changed/rebound (`new_key`, restored count).
- `bosphorus::mem` — flow/target/profile-size digest.
- `bosphorus::discovery` — exhaustion warning.

Positive: hostnames in logs are FNV-hashed (`engine.rs:906-914`); profiles are local files; Event Log is used for service start/stop/network change/exhaustion/panic.

### 8.2 Gaps

| ID | Gap | Consequence |
|---|---|---|
| O1 | No stable structured event schema (only human `tracing` strings). | Hard to aggregate, test, or attach to bug reports; log text can change without a compatibility contract. |
| O2 | No protocol/ALPN field. | Cannot distinguish TLS 1.2/1.3, HTTP/1.1-over-TLS, HTTP/2; cannot prove what was actually exercised. |
| O3 | No address-family field. | IPv4 vs IPv6 failures are indistinguishable; per-family recovery impossible. |
| O4 | No interface/route/DNS/IPv6/MTU snapshot in logs or CLI. | `net_human` is stored but `#[allow(dead_code)]` (`engine.rs:91-93`); users cannot report their environment cleanly. |
| O5 | No per-attempt failure reason beyond `FlowOutcome`. | Build errors (`TlsError`), no-SNI, retransmit passthrough, and DPI reset are not separated in aggregates. |
| O6 | Parse errors are silently forwarded; build errors only `debug`. | A broken packet path is invisible at normal log levels. |
| O7 | `RunStats` has only packets/bytes/injected/dropped/batches. | No protocol/outcome/family/QUIC counters; no “why did it fail” summary. |
| O8 | No `--diagnose`/`--status` command. | Users must infer adapter/DNS/route/profile state manually; support burden and guesswork. |
| O9 | No simulated-vs-real marker in test/report output. | Easy to overclaim ISP compatibility. |
| O10 | Active strategy and phase are only visible through verbose logs/summary. | No concise “best known strategy + last failure + recovery event” report. |

---

## 9. Test and diagnostic gaps

| ID | Gap | Notes |
|---|---|---|
| T1 | No live ISP test in this environment. | All 295 tests are simulated/unit/integration. |
| T2 | No IPv6 end-to-end/transform test. | Parser/builder/filter code exists; strategy application on v6 is unverified. |
| T3 | No HTTP/2/ALPN test. | “Transitive TLS support” is not proven. |
| T4 | No end-to-end recovery scenario. | Scheduler unit tests cover demote/promote, but not “worked, then DPI changed, then recovered” through `Engine`. |
| T5 | No silent-drop / QUIC-stickiness scenario. | H2/H3 are not covered by tests. |
| T6 | No test for retransmit attribution. | H4 is not covered. |
| T7 | No test for startup `adopt_latest` cross-network isolation. | A3 risk is untested. |
| T8 | No fuzzing for packet/TLS/QUIC/filter parsers. | Malformed input is partly unit-tested but not fuzzed. |
| T9 | `--selftest` / `--selftest-m7` are manual, elevated, human-text harnesses. | Not CI-friendly; V3 checksum survival still needs pktmon. |
| T10 | Clippy `-D warnings` is red. | Baseline hygiene. |
| T11 | Branch tests cannot run because the branch does not compile. | Must be fixed before merge. |
| T12 | Grid-size documentation is stale. | Users cannot estimate sweep time. |

---

## 10. Branch evaluation: `origin/feat/isp-agnostic-adaptive-engine`

- **Base:** contains `main`; 7 commits (`20190e1`..`248e4cd`).
- **Diff:** 3 files, +158/−19:
  - `discovery/mod.rs` (+163/−?): deterministic network-wide seeding, aggregated house-strategy quality, `SessionEvidence` tier, ruled-out exclusion, tests.
  - `profile/mod.rs` (+12): `SeedTier::SessionEvidence`, promotion threshold behavior.
  - `strategy/generator.rs` (2 lines): renames the ISP comment to “protocol-generic”.
- **What it improves:**
  - Removes HashMap iteration-order nondeterminism from house-strategy seeding.
  - Aggregates successes/trials/quality across the whole network instead of taking one target’s quality.
  - Adds a cautious partial-evidence tier that cannot skip Probe and uses the normal promotion threshold.
  - Excludes candidates already ruled out on another target.
- **What it does not address:**
  - DNS, QUIC fallback, NetKey/IPv6/network identity, protocol scope, observability, active recovery, or the fixed priority list (only the comment changes).
- **Blocking defects:**
  - Does not compile (`StrategyId` has no `Ord` at `discovery/mod.rs:590,638`).
  - Unused `StrategyQuality` import at `discovery/mod.rs:1088`.
- **Recommendation:** do not merge as-is. Fix the comparator and lint, run the full suite, then use it as the evidence-model foundation in Phase 3. It is directionally correct and small.

---

# Part II — Phase 2 Architecture Proposal (no code changes)

## 11. Design principles

1. **Provider-neutral by construction.** No ISP name may influence a code path or a default requirement. A free-form `--isp` label may remain an optional, weakest-tier diagnostic/seed input.
2. **Evidence over priors.** Every selection must be explainable by measured trials/successes/failures/recency, not by an ISP guess. A fixed first-contact order is allowed only as a generic bootstrap prior, never as a compatibility claim.
3. **Per-network, per-family, per-protocol evidence.** A success on IPv4/TLS-1.3/HTTP-2 must not blindly promote a strategy for IPv6 or a different protocol/port.
4. **Reactive + bounded proactive recovery.** Revalidate after network changes and after failures; do not require a background traffic generator that leaks browsing behavior.
5. **Honest capability boundaries.** If DNS/HTTP/QUIC is not implemented, say so in config, CLI, logs, and docs; do not expose dead policy.
6. **Structured, privacy-preserving observability.** Stable events, hashed hostnames by default, opt-in plaintext diagnostics.
7. **Preserve the crate split and existing profile compatibility.** Core stays platform-agnostic; Windows APIs stay in the CLI; additive flags; profile migrations are explicit.

---

## 12. Work packages

### WP0 — Fix and land the existing adaptive-seeding branch

**Goal:** make the branch buildable and mergeable before building on it.

- Fix `StrategyId` ordering in the branch (use `.0.cmp(&.0)` or derive `PartialOrd/Ord` if the semantic is safe).
- Remove the unused import; run `cargo test --workspace` and `cargo clippy -- -D warnings`.
- Keep `SessionEvidence` cautious: never skip Probe; default promotion threshold; exclude ruled-out candidates.
- Add a regression test for deterministic ordering across HashMap iteration order.

**Files:** `discovery/mod.rs`, `profile/mod.rs`, `strategy/generator.rs`, tests.

**Acceptance:** branch tests pass; no behavior change for a fresh network with no evidence; seeding order deterministic.

---

### WP1 — Truthful capability and baseline hygiene

**Goal:** the product stops claiming features it does not have.

- Fix the 7 clippy lints; add `cargo fmt --check`.
- Correct the grid count in all READMEs/diagrams (240 default; document how `--enable-overlap` changes it).
- Make DNS honest:
  - Recommended: default `DnsPolicy::Off` and rename/remove the “automatic failover” claim; reject `Custom` with a clear “DNS interception not implemented” error, matching `dns_upstream`.
  - Do **not** add a fake `--dns` flag.
  - Add a diagnostic that reports OS DNS servers (no interception).
- Remove/rename ISP-labelled comments; keep a documented **generic bootstrap prior** only if it can be justified by protocol behavior, not provider names.
- Publish a protocol matrix in the README (the one in §5, corrected).

**Files:** `config.rs`, `filter/builder.rs`, `main.rs`, `README*.md`, `docs/`, generator comments, clippy sites.

**Compatibility:** DNS default change is behaviorally inert (there is no implementation); document it. No serialized profile change.

---

### WP2 — Evidence model and adaptive selection

**Goal:** make discovery’s choices measurable, explainable, and recoverable.

- Introduce a per-network `CandidateBelief` (or extend `TargetState` scores) with:
  - `trials`, `successes`, `failures`, `consecutive_success`, `last_success_at`, `last_failure_at`, `quality`, `families`.
  - Time decay and a retry window, so old failures do not blacklist forever.
- Selection order:
  1. Domain-sibling evidence (same registered domain, same family).
  2. House strategy (aggregated across the network, deterministic).
  3. Session/partial evidence (branch’s `SessionEvidence`, cautious).
  4. Optional ISP-pool evidence (weakest; requires `--isp`).
  5. Generic grid bootstrap.
- **Exclude ruled-out candidates** until a retry window expires or the network epoch changes.
- **Exhausted behavior:** keep negative evidence; use exponential backoff (e.g., 10 min → 1 h → 6 h → 24 h, with jitter); retry only candidates whose last failure is older than the backoff, plus any candidate that previously succeeded. Do not clear all scores unconditionally.
- **Active behavior:**
  - If `Active` is passthrough (site was not blocked), **one** blocking failure moves it to `Discover` immediately.
  - If `Active` has a strategy, keep a configurable failure threshold (default 3) but mark `last_failure_at`.
  - Clear `in_flight` and attribute verdicts to the exact `TrialRecord`; never attribute a passthrough retransmit to a strategy.
- **Promotion:** same-network seeds 1 success; partial/cross-network 2; require the success to be on the same family/protocol bucket as the trial. Quality (`looks_fast`) remains a tie-breaker, not a gate, until calibrated.

**Files:** `discovery/{mod.rs,scheduler.rs}`, `profile/{mod.rs,score.rs,persist.rs}`, `config.rs`, engine verdict plumbing.

**Acceptance:** deterministic ordering; no retest before backoff; a simulated “strategy stops working” scenario demotes and promotes a new one; a fresh network with no evidence walks the same grid.

---

### WP3 — Network identity v2 and change recovery

**Goal:** distinguish networks without an ISP label, and recover when the path changes.

- `NetKey v2` inputs (hashed, versioned):
  - IPv4: default gateway + subnet.
  - IPv6: default gateway/prefix (if present).
  - Egress interface identity (LUID/GUID) — distinguishes adapters on the same subnet.
  - DNS server set + DNS suffix (not just suffix).
  - Optional: gateway MAC / DHCP domain / MTU (if available without new dependencies).
  - Do **not** require a public-IP lookup by default; make it an explicit diagnostic option if ever added.
- `NetworkIdentity` struct in core (opaque hash + readable fields); CLI provider fills it.
- **Startup load:** exact key only by default. If the exact key is missing:
  - Recommended: import another profile only as **provisional seeds/evidence** (not `Active`, not `tried`), or require an explicit `--adopt-profile`.
  - Never silently restore another network’s `Active` strategy.
- **Change handling:**
  - Route/address/DNS change marks a `network_epoch`.
  - If key changes: flush old profile, rebind exact.
  - If key is unchanged but the epoch changed (e.g., ISP switch behind the same router): keep the profile but put every `Active` strategy on **probation**; the next real success clears it, a failure demotes faster (1 for passthrough, configurable for strategy).
  - This is the generic answer to “same LAN fingerprint, different ISP”.
- **IPv6-only:** derive a key without IPv4; `nonet` only when no identity at all.
- **Logging:** emit the readable identity fields at info on startup/rebind.

**Files:** `cli/netkey.rs`, `cli/netwatch.rs`, `core/config.rs`, `core/engine.rs`, `core/profile/persist.rs`, `cli/engine_cmd.rs`.

**Compatibility:** old `net_key` files remain readable; migration maps old key → exact load; no deletion of learned data. Profile schema additions use `#[serde(default)]`.

**Acceptance:** IPv6-only fixture produces a stable key; same-LAN/different-identity fixture triggers probation; exact-load does not import another network; old profiles still load.

---

### WP4 — Per-family / protocol-aware target state

**Goal:** stop merging incompatible evidence.

- Add `IpFamily` (`V4`, `V6`, `Unknown`) to flow/trial attribution.
- Recommended target identity: `(lowercased SNI, family)` with an `Unknown` legacy bucket. Port can be recorded in evidence and logs; only add it to the key if tests show port-specific DPI.
- `TargetState` keeps phase/active per family; the summary aggregates by host.
- Add TLS ALPN parsing (optional, no behavior change) to classify `h2`, `http/1.1`, `none`.
- Do not claim plain HTTP support; keep it out of the mutation path.
- Detect IP fragments and either pass through or reassemble explicitly; do not mutate a partial record.

**Files:** `packet/{view,tls,quic}.rs`, `conntrack/{events,flow}.rs`, `discovery/{mod,scheduler}.rs`, `profile/*`, `engine.rs`.

**Compatibility:** old host-only profiles load into the `Unknown` bucket; on first family-specific evidence, split or apply only with a cautious threshold.

**Acceptance:** IPv6 ClientHello scenario applies/promotes independently from IPv4; a v4 success does not promote a v6 trial; an ECH/no-SNI ClientHello is logged and passed through.

---

### WP5 — QUIC/TCP fallback that works without prior RST

**Goal:** ensure a blocked site gets a TCP chance even when QUIC is silently dropped.

- Rename/expand `CensoredIps` into a **TCP-fallback set** with `reason` and `expiry`:
  - `DpiReset` / `LateReset` (existing).
  - A target whose Probe moved to `Discover` (TCP is blocked; force TCP).
  - Optionally a target with repeated `Blackhole` after a control test (confidence-gated).
- Record the target’s server IPs (bounded, per target) when a TCP verdict is available; block QUIC Initials to those IPs under `QuicPolicy::Blocked`.
- Keep the 15-minute TTL/2048 cap, or tune conservatively; never persist IPs.
- Fix `QuicPolicy::All` to use the same `>= 0x80` long-header gate as selective capture, so greased Initials are dropped.
- Do not attempt QUIC decryption or HTTP/3 evasion; document that this is fallback, not bypass.

**Files:** `core/censored.rs` (or new `tcp_fallback.rs`), `engine.rs`, `filter/templates.rs`, `filter/builder.rs`, `discovery` mapping, tests.

**Acceptance:** a simulated silent-QUIC + blocked-TCP scenario causes a QUIC drop and a TCP fallback; a clean destination keeps QUIC; `All` drops greased Initials.

---

### WP6 — Structured observability and diagnostics

**Goal:** make failures explainable without leaking browsing data.

- Add a core `EngineEvent` enum (serde) and an `EventSink` trait:
  - `NetworkSnapshot { identity_hash, v4, v6, dns, mtu }`
  - `TargetPhase { key_hash, family, from, to, reason }`
  - `Trial { key_hash, family, strategy_id, strategy_desc, kind, seed_tier }`
  - `Verdict { key_hash, family, outcome, failure_reason, latency_ms, retx, injector_hops }`
  - `StrategyApplied { parts, disposition }`
  - `QuicFallback { dst, reason }`
  - `Recovery { demoted, promoted, exhausted, revived, backoff_s }`
  - `BuildError { strategy, error_kind }`
  - `NoSni { server_ip, port }`
  - `RetransmitPassthrough { key_hash, strategy_id }`
- CLI:
  - `--diagnostics <path|->` writes JSONL (NDJSON), one event per line, schema version.
  - `--diagnose` prints a one-shot environment snapshot: OS build, WinDivert version, filter compile status, adapters, IPv4/IPv6 availability, gateway, DNS servers, MTU, profile dir/NetKey hash, target phase counts, active/best strategies, last failure per target.
  - Service writes a bounded/rotated `events.jsonl` to the logs dir; Event Log keeps high-level events only.
- `RunStats` counters: packets by TCP/UDP, IPv4/IPv6, TLS/QUIC, outcomes, injected/dropped, build errors, no-SNI, retransmit passthrough, QUIC fallback.
- Privacy: hostnames hashed by default; plaintext only with an explicit `--diagnostics-plaintext` warning; no payload bytes; server IPs local-only or hashed depending on mode.
- Add a concise `--status`/summary output: per target (hashed), phase, active strategy, last outcome, last recovery.

**Files:** new `core/observability.rs` (or `diagnostics.rs`), `engine.rs`, `discovery/*`, `cli/engine_cmd.rs`, `cli/logging.rs`, `cli/service/*`, `README`.

**Acceptance:** schema snapshot test; `--diagnose` works without elevation; JSONL contains all fields; default output contains no plaintext SNI; service rotation bounded.

---

### WP7 — Provider-independent test framework and validation

**Goal:** distinguish simulated from real, and prove claims.

- Add a scenario harness in core tests:
  - `VirtualClock` (inject `now` into `Engine`/scheduler) for deterministic timeouts/backoff.
  - `SyntheticDpi` behaviors: RST-on-SNI, silent drop, delayed reset, QUIC drop, HTTP-layer block, IPv6-only, MTU 1280, loss/reorder, DNS poisoning (diagnostic only).
  - Assertions on phase transitions, seed order, no-retest, recovery, per-family isolation, and event schema.
- Add real-socket integration tests on loopback:
  - A local TLS server with controlled ClientHello/ServerHello; verify transforms produce valid packets and handshakes complete.
  - IPv4 and IPv6 loopback; TLS 1.2 and 1.3; ALPN h2/http1.1.
  - WinDivert end-to-end remains an elevated, `#[ignore]`/env-gated test (`BOSPHORUS_LIVE_TEST=1`), never a default CI dependency.
- Add fuzz targets for `PacketView`, `find_sni`, QUIC parser, filter builder, transforms.
- Test labels/reports:
  - Every test/report line says `simulated` or `real-network`.
  - A live-ISP run produces a diagnostics bundle (JSONL + pcap + env snapshot) and a filled protocol matrix.
- CI gates: `cargo test --workspace --locked`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo fmt --check`.

**Files:** `crates/bosphorus-core/tests/`, unit test modules, `crates/bosphorus-cli/tests/`, `selftest*`, docs.

**Acceptance:** all scenario tests pass; IPv6 and recovery covered; live tests are opt-in and labeled; no ISP name in test fixtures.

---

## 13. Affected-file map (summary)

| Area | Primary files |
|---|---|
| Capability/DNS truth | `core/config.rs`, `core/filter/builder.rs`, `cli/main.rs`, READMEs |
| Evidence/selection | `core/discovery/{mod,scheduler}.rs`, `core/profile/{mod,score,persist}.rs`, `core/config.rs` |
| Network identity | `cli/netkey.rs`, `cli/netwatch.rs`, `cli/engine_cmd.rs`, `core/engine.rs`, `core/profile/persist.rs` |
| Per-family/protocol | `core/packet/{view,tls,quic}.rs`, `core/conntrack/*`, `core/discovery/*`, `core/engine.rs` |
| QUIC fallback | `core/censored.rs` (or new `tcp_fallback.rs`), `core/filter/{builder,templates}.rs`, `core/engine.rs` |
| Observability | new `core/observability.rs`, `core/engine.rs`, `cli/engine_cmd.rs`, `cli/logging.rs`, service files |
| Tests | core unit/integration tests, `cli/selftest*`, `cli/tests/*`, new scenario harness |

No new third-party dependency is required for this plan: `serde`/`serde_json`, `tracing`, `parking_lot`, and the existing `windows` crate cover the work. The clock abstraction is a small internal trait.

---

## 14. Backward-compatibility plan

- **CLI:** all existing flags keep their meaning (`--engine`, `--strategy`, `--enable-overlap`, `--quic`, `--profile-dir`, `--isp`, `--secs`). New flags are additive.
- **Profiles:** keep `PROFILE_VERSION = 1` and add `#[serde(default)]` fields where possible. If a version bump is required, provide a v1→v2 loader; never delete old files. Preserve atomic writes.
- **NetKey:** version the key (e.g., `v2:` prefix). On first run, load the old exact key if present; otherwise offer provisional adoption rather than silently importing.
- **Seed tiers:** keep `DomainSibling`, `HouseStrategy`, `IspPool`; add `SessionEvidence`/`NetworkEvidence` with documented thresholds. `--isp` stays optional.
- **QUIC:** `Off`/`Blocked`/`All` keep their names; `Blocked` becomes more effective (blocks TCP-fallback IPs) but remains bounded and temporary. Document the semantic expansion.
- **DNS:** if `Auto` is changed to `Off`, document that no interception ever existed; do not remove the field silently. If a future redirect is implemented, make it opt-in and explicit.
- **No silent removal:** deprecated fields/flags return clear errors or warnings, not no-ops.

---

## 15. Acceptance criteria for Phase 3

1. `cargo test --workspace --locked` passes; `cargo clippy --workspace --all-targets -- -D warnings` passes; `cargo fmt --check` passes.
2. No ISP name or ISP conditional influences a code path; `--isp` remains optional and weakest-tier.
3. Fresh profile on a clean network: Probe → Discover → Active works without DNS, on IPv4 and IPv6 fixtures.
4. A simulated strategy that works and then stops working is demoted and re-learned within a bounded number of connections; known failures are not retested before backoff.
5. A route/identity change with the same LAN fingerprint puts active strategies on probation and triggers revalidation.
6. A silent-QUIC + blocked-TCP scenario forces TCP fallback.
7. `--diagnose` and `--diagnostics` expose the required fields; default output contains no plaintext SNI/payload.
8. The grid count, DNS status, and protocol matrix in docs match the code.
9. A real TurkNet validation bundle exists (diagnostics + pcap + env snapshot + filled matrix) before any compatibility claim.

---

## 16. TurkNet validation protocol (provider-independent, evidence-first)

This is the protocol to run **after** Phase 3, or now on the current build to gather baseline evidence. It is not a TurkNet-specific code path.

1. **Environment snapshot**
   - `--diagnose` (new) or manual: `Get-NetConnectionProfile`, routes, DNS servers, MTU, IPv4/IPv6, WinDivert version, Bosphorus version/config.
   - Record whether the browser uses DoH/ECH; record the test host and time.
2. **Control vs blocked target**
   - Pick a blocked host and a known-clean control host on the same network.
   - `curl -v` to both; capture `ClientHello` with `pktmon` or Wireshark.
3. **Layer isolation**
   - DNS: ISP resolver vs `1.1.1.1`/DoH; compare A/AAAA.
   - IP: `curl --resolve blocked:443:<allowed-ip>` and a clean SNI to the blocked IP; separate SNI block from IP block.
   - Family: `curl -4` vs `curl -6`.
   - Transport: `--quic off` vs `blocked` vs `all`; browser QUIC disabled.
4. **Discovery run**
   - `RUST_LOG=bosphorus::discovery=debug,bosphorus::strategy=debug,bosphorus::conntrack=info,bosphorus::quic=debug`
   - `--engine --secs 300` (or longer), reproduce the blocked host repeatedly, capture `events.jsonl` and pcap.
   - Identify: Probe outcome, first seed, each trial, verdict, promotion/demotion, exhaustion, NoSni, retransmit passthrough.
5. **Manual strategy matrix**
   - `--strategy sni`, offset splits, TTL variants, fake variants, overlap (explicit opt-in only).
   - Compare pcap: does the DPI reset on the split? Does the fake reach the server? Is the retransmit original?
6. **Profile/network check**
   - Record the NetKey and profile file; delete the profile and repeat once to separate stale state from live behavior.
7. **Report**
   - Fill the protocol matrix with `simulated`/`real` labels; include only redacted/consented hostnames.
   - Do not claim “works on TurkNet” until a repeatable run and a control target both pass.

**Most valuable first measurements:** H1 (DNS), H2 (QUIC), H3 (silent drop vs RST), H4 (retransmit), H5 (TTL). These distinguish the major failure classes before any code change.

---

## 17. Open decisions requiring approval

1. **DNS scope:** recommend making DNS explicitly diagnostic-only in Phase 3 (honest default, no interception), and treating DNS redirection as a separate future feature. Alternative: implement opt-in UDP/53 redirection now, with TCP/53/DoH explicitly out of scope. The former is lower risk and keeps the engine provider-neutral.
2. **Profile adoption:** recommend exact-key load by default and provisional adoption only (or an explicit `--adopt-profile`). Alternative: keep `adopt_latest` but mark adopted state as unverified and require a probe.
3. **Per-family target state:** recommend splitting by `(SNI, family)` now. Alternative: keep host-only and only add family to scored evidence (less state, weaker guarantees).
4. **Branch:** recommend fixing and merging the adaptive-seeding branch as WP0, rather than reimplementing it.
5. **QUIC fallback scope:** recommend expanding `Blocked` to “TCP target blocked/under discovery” IPs, bounded by TTL; alternative is to keep RST-only and accept H2.

No source changes will be made until Phase 3 is explicitly approved.

---

## Appendix A — Commands used in this audit

```text
git log -1 --format='%h %ad %s' --date=short
git diff --stat main...origin/feat/isp-agnostic-adaptive-engine
git worktree add --detach <temp> origin/feat/isp-agnostic-adaptive-engine
cargo test --workspace --locked --quiet
cargo clippy --workspace --all-targets --locked --quiet -- -D warnings
cargo run -q -p bosphorus-cli -- --engine --strategy list
Get-NetConnectionProfile
Get-NetRoute -DestinationPrefix 0.0.0.0/0
Get-DnsClientServerAddress
```

## Appendix B — Key source references

- `crates/bosphorus-core/src/engine.rs`
- `crates/bosphorus-core/src/discovery/{mod.rs,scheduler.rs,verdict.rs}`
- `crates/bosphorus-core/src/profile/{mod.rs,score.rs,persist.rs,isp.rs}`
- `crates/bosphorus-core/src/strategy/generator.rs`
- `crates/bosphorus-core/src/packet/{view.rs,tls.rs,quic.rs,builder.rs}`
- `crates/bosphorus-core/src/conntrack/{events.rs,flow.rs,table.rs}`
- `crates/bosphorus-core/src/filter/{builder.rs,templates.rs}`
- `crates/bosphorus-core/src/config.rs`
- `crates/bosphorus-core/src/censored.rs`
- `crates/bosphorus-cli/src/{netkey.rs,netwatch.rs,engine_cmd.rs,main.rs,selftest.rs,selftest_m7.rs}`
- `crates/bosphorus-cli/tests/filters.rs`
- `README.md`, `README.tr.md`, `README.ru.md`
