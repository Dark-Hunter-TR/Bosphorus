# Cross-platform latency harness

`scripts/measure-latency.py` writes `bosphorus-latency/v2` JSON. It uses
Python 3.10+ standard-library modules and a shared target file on Windows and
Linux. Windows bypass/profile checks are implemented. Linux adapter methods
are present but intentionally refuse measurement until those checks exist.

## Configure targets and bypass checks

Add ordinary HTTPS targets with unique IDs:

```json
{
  "id": "slow-site",
  "url": "https://site.example/",
  "method": "GET",
  "role": "measure"
}
```

Add a control target that is known to fail with bypass closed and respond with
bypass open. Set `bypass_check.control_target_id` to its ID and use
`"role": "control"`. A response with any HTTP status counts as reachable; a
DNS, TCP, TLS, or response-header failure counts as unreachable. The harness
does not infer why a target failed.

Set `bypass_check.known_dpi_process_names` to the executable names to reject,
for example `["other-tool.exe"]`. Use `[]` only to explicitly attest that no
other known DPI processes need checking; `null` means the list is not supplied
and blocks measurement. On Windows, set `handle_inspector` to an
already-installed Sysinternals Handle executable to verify that no WinDivert
handle exists. The utility must already be usable (including any first-run
license prompt); the harness does not install it or accept its license. Set
`handle_inspector` to `"YOK"` only when intentionally skipping handle
verification; that produces a warning instead of a failure, but the behavioral
control check must still pass.

Validate only the JSON structure, without network traffic:

```text
python scripts/measure-latency.py --validate-only
```

## Preflight and run conditions

Every measurement begins with a preflight. Windows requires an administrator
session, checks Bosphorus process presence/path, configured competing DPI
processes, WinDivert handles, profile state when requested, and the behavioral
control target. If a check fails or cannot be verified, it writes a
`preflight_failed` report and sends no measurement requests.

`--condition closed` requires no `bosphorus.exe` process and an unreachable
control target. `--condition A` or `--condition B` requires the selected
`--binary` to be the running Bosphorus executable and the control target to be
reachable. `--binary-commit` is recorded only when supplied; unknown provenance
must remain unset. The harness never stops services or changes service
configuration.

For A/B runs, profile files are not changed by the harness. It verifies the
Windows service profile directory `%ProgramData%\\Bosphorus\\profiles`:

* `--profile-state cold`: no `*.json` profile files are present.
* `--profile-state warm`: at least one `*.json` profile file is present.

Back up and restore profile files outside the harness. Each row records profile
state separately from connection mode. `connection_mode=cold` means a new
DNS/TCP/TLS connection; `connection_mode=warm` means a priming request followed
by reuse of the same HTTP/1.1 connection. A failed reuse is marked invalid, not
silently counted as warm.

Example closed run:

```text
python scripts/measure-latency.py --condition closed --rounds 2 --timeout 15 --output measure-out/closed.json
```

## Metrics and schema

The JSON records schema version, platform/backend, condition, repository commit,
selected binary path/SHA256/declared commit, profile state, preflight evidence,
targets, per-request samples, and summaries.

Per-sample timings include DNS, TCP connect, TLS handshake, TTFB, total request
time, and body inter-chunk gaps. A stall is an inter-chunk gap strictly greater
than `--stall-threshold-ms`; the default is 1000 ms, chosen to report a
user-noticeable pause rather than ordinary sub-second delivery jitter. The
threshold is configurable. Samples include stall-gap count and total duration,
timeout flag, error type/stage, HTTP status, response byte count, and a
SHA256 network fingerprint. Raw peer IP, TLS cipher, and TLS version are not
written.

Summaries use nearest-rank p50/p95/p99, sample counts, timeout ratio, and error
type counts for each target/profile-state/connection-mode group. A warning is
emitted when fewer than 100 values contribute to p99; the reported p99 is then
not a stable tail estimate.

Strategy attribution is currently unavailable. Profiles persist an active
strategy ID, but the inspected logs do not provide a trustworthy
per-request/measurement-time mapping. Samples therefore contain
`strategy: null` and an explicit unverified status; no strategy is inferred.
The run records start/end snapshots of active IDs found in all readable profile
files, keyed only by a hash of each profile filename. This is run-level context,
not per-request or current-network attribution.

Linux adapter interfaces exist, but Linux process, bypass, handle, and profile
checks are not implemented. Linux runs fail closed until a separate change
implements and verifies those checks.
