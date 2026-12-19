# ISP display-label lookup and TUI data sources

The terminal UI shows a friendly ISP name so a network profile is easier to
recognise. That label is display metadata only. It is never read by the
discovery engine, never used for strategy selection and never part of the
NetKey (`net_key` stays the existing network-fingerprint hash).

## What is sent, and where

The lookup runs in a background worker owned by the engine/service process,
with short timeouts. It never blocks packet processing or the UI. It uses
fixed provider IP literals so bootstrapping does not depend on the system
resolver:

1. `HTTPS GET https://1.1.1.1/cdn-cgi/trace` (fallback `https://1.0.0.1/cdn-cgi/trace`)
   The response contains the caller's public egress IP on the `ip=` line. This
   is a direct TLS connection to the provider IP literal (the same endpoint
   family already excluded from the Windows packet filter).
2. `DNS-over-HTTPS TXT` query for
   `<reversed-public-ip>.origin.asn.cymru.com` (IPv4) or
   `<reversed-nibbles>.origin6.asn.cymru.com` (IPv6), sent to
   `https://1.1.1.1/dns-query` (fallbacks `1.0.0.1/dns-query`,
   `8.8.8.8/resolve`). The answer gives the ASN.
3. `DNS-over-HTTPS TXT` query for `AS<asn>.asn.cymru.com` through the same
   DoH endpoints. The answer gives the registered AS name (for example an ISP
   or hosting network name), which becomes the display label.

Exactly these three requests leave the machine. They contain no profile data,
no visited hostnames, no account identifiers and no Bosphorus identifier. The
provider sees the public IP address of the connection and the queried ASN.
If all endpoints fail or time out, the UI shows a fallback label derived from
the local network fingerprint (adapter name/interface plus gateway, or a short
NetKey). The failed attempt is recorded in local metadata only.

The result is cached per network in `profiles/isp-<net_key>.json`. The worker
refreshes it only when the detected network identity (`net_key`) changes.
Lookup failure is retried on a later engine/service start, still off the
engine and UI threads.

## Disabling the lookup

The lookup can be disabled with any of:

- CLI flag: `--isp-lookup off` (on `--engine`, `service install` and Linux
  `run`); `--isp-lookup auto` re-enables it explicitly.
- Environment: `BOSPHORUS_ISP_LOOKUP=off` (also accepts `auto`/`on`).
- Setting file: `settings.json` next to the profile directory, for example
  `%LOCALAPPDATA%\Bosphorus\settings.json`,
  `%ProgramData%\Bosphorus\settings.json` for the Windows service,
  `$XDG_STATE_HOME/bosphorus/settings.json` (default
  `~/.local/state/bosphorus/settings.json`) for Linux user runs, or
  `/var/lib/bosphorus/settings.json` for the Linux systemd service:

  ```json
  { "isp_lookup": false }
  ```

Precedence is CLI flag, then environment, then `settings.json`, then enabled.
When disabled, the metadata records `lookup: "disabled"` and the UI always
shows the network fallback label instead of a cached provider name.

## TUI data sources

- Same process: the engine/service publishes an in-memory snapshot over IPC.
- Windows service: named pipe `\\.\pipe\bosphorus-v1`, protected with a DACL
  granting only `SYSTEM` and `Administrators` access. Interactive
  `--engine` uses `\\.\pipe\bosphorus-v1-user-<username>`.
- Linux service: Unix socket `/run/bosphorus/bosphorus.sock`, mode `0600`
  inside a `0700` runtime directory. Interactive `run` uses
  `$XDG_RUNTIME_DIR/bosphorus.sock` (or `/tmp/bosphorus-<user>.sock`).
- The protocol is line-delimited JSON with a 1 MiB message limit: `hello`,
  `snapshot` and `logs` requests.
- Without IPC access, the TUI scans both the user and service profile stores
  (skipping `dns-sinkholes-*.json`, `isp-*.json` and temp files) and shows the
  saved profiles with a clear notice about unavailable live data.
- Service-mode elevation is requested only for the service IPC connection
  (Windows UAC prompt from the TUI key `E`); the TUI starts immediately without
  elevation, reads the user-level store, and continues with the notice if
  elevation is declined. On Linux, run the TUI with root/sudo to read the
  service socket; otherwise it shows the same fallback notice.

The TUI uses ratatui/crossterm with keyboard navigation, optional mouse
support, `--ascii` / `BOSPHORUS_ASCII=1` for ASCII borders, and a plain-text
menu/fallback path (`--plain`, `BOSPHORUS_PLAIN=1`, non-TTY stdout or
`TERM=dumb`).

## Masking the public IP

`bosphorus tui --mask-public-ip` (also `BOSPHORUS_MASK_PUBLIC_IP=1` or
`"mask_public_ip": true` in the same `settings.json`) masks the detected
public IP in the ISP overview, the log panel and plain-text output, for example
`78.188.169.211` becomes `78.188.x.x` (IPv6 keeps only the first two groups).
Known public IP values are also replaced wherever they appear in log lines.
