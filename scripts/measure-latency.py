#!/usr/bin/env python3
"""Measure HTTPS latency with explicit bypass and profile-state preflights."""

from __future__ import annotations

import argparse
import csv
import hashlib
import http.client
import json
import math
import os
import platform
import shutil
import socket
import ssl
import statistics
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

SCHEMA_VERSION = "bosphorus-latency/v2"
METRICS = (
    "dns_ms",
    "connect_ms",
    "tls_ms",
    "ttfb_ms",
    "total_ms",
    "stall_gap_count",
    "stall_gap_total_ms",
)
CHUNK_SIZE = 16 * 1024
P99_MIN_SAMPLES = 100


class HarnessError(Exception):
    pass


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def git_commit(root: Path) -> str | None:
    try:
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=root, check=True,
            capture_output=True, text=True, timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return result.stdout.strip()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def load_config(path: Path) -> tuple[list[dict], dict]:
    try:
        config = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise HarnessError(f"cannot read config {path}: {exc}") from exc
    if not isinstance(config, dict) or not isinstance(config.get("targets"), list):
        raise HarnessError("config must be a JSON object with a 'targets' array")

    checks = config.get("bypass_check", {})
    if not isinstance(checks, dict):
        raise HarnessError("'bypass_check' must be an object")
    process_names = checks.get("known_dpi_process_names")
    if process_names is not None and (
        not isinstance(process_names, list) or not all(
        isinstance(name, str) and name.strip() for name in process_names
        )
    ):
        raise HarnessError("'known_dpi_process_names' must be null or an array of executable names")
    control_id = checks.get("control_target_id")
    if control_id is not None and not isinstance(control_id, str):
        raise HarnessError("'control_target_id' must be a target id or null")
    handle_tool = checks.get("handle_inspector")
    if handle_tool is not None and not isinstance(handle_tool, str):
        raise HarnessError("'handle_inspector' must be a path or null")

    targets: list[dict] = []
    seen: set[str] = set()
    for index, item in enumerate(config["targets"]):
        if not isinstance(item, dict):
            raise HarnessError(f"targets[{index}] must be an object")
        target_id = item.get("id")
        url = item.get("url")
        method = item.get("method", "GET")
        role = item.get("role", "measure")
        if not isinstance(target_id, str) or not target_id.strip():
            raise HarnessError(f"targets[{index}].id must be a non-empty string")
        if target_id in seen:
            raise HarnessError(f"duplicate target id: {target_id}")
        if not isinstance(url, str):
            raise HarnessError(f"targets[{index}].url must be a string")
        parsed = urlsplit(url)
        if parsed.scheme.lower() != "https" or not parsed.hostname:
            raise HarnessError(f"targets[{index}].url must be an absolute https:// URL")
        if not isinstance(method, str) or method.upper() not in ("GET", "HEAD"):
            raise HarnessError(f"targets[{index}].method must be GET or HEAD")
        if role not in ("measure", "control"):
            raise HarnessError(f"targets[{index}].role must be measure or control")
        seen.add(target_id)
        targets.append({
            "id": target_id,
            "url": url,
            "method": method.upper(),
            "role": role,
        })
    if not targets:
        raise HarnessError("target config contains no targets")
    if control_id is not None and control_id not in seen:
        raise HarnessError(f"control_target_id does not identify a configured target: {control_id}")
    if control_id is not None:
        control = next(target for target in targets if target["id"] == control_id)
        if control["role"] != "control":
            raise HarnessError("the bypass control target must have role 'control'")
    if not any(target["role"] == "measure" for target in targets):
        raise HarnessError("at least one target with role 'measure' is required")
    return targets, checks


def target_parts(url: str) -> tuple[str, int, str]:
    parsed = urlsplit(url)
    host = parsed.hostname
    if host is None:
        raise HarnessError(f"invalid target URL: {url}")
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    return host, parsed.port or 443, path


def fingerprint_hash(
    remote_ip: str | None,
    tls_version: str | None,
    cipher: tuple | None,
    http_version: int | None,
) -> str | None:
    if remote_ip is None:
        return None
    value = {
        "remote_ip": remote_ip,
        "tls_version": tls_version,
        "cipher": list(cipher) if cipher else None,
        "http_version": http_version,
    }
    canonical = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


class TimedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, port: int, timeout: float):
        context = ssl.create_default_context()
        context.set_alpn_protocols(["http/1.1"])
        super().__init__(host, port=port, timeout=timeout, context=context)
        self.connect_count = 0
        self.attempt: dict = {"dns_ms": None, "connect_ms": None, "tls_ms": None}
        self.connection_info: dict = {}
        self.failure_stage = "dns"

    def connect(self) -> None:
        self.attempt = {"dns_ms": None, "connect_ms": None, "tls_ms": None}
        self.failure_stage = "dns"
        started = time.perf_counter()
        addresses = socket.getaddrinfo(
            self.host, self.port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP,
        )
        self.attempt["dns_ms"] = (time.perf_counter() - started) * 1000
        errors: list[OSError] = []
        for family, socktype, proto, _canonname, sockaddr in addresses:
            raw = socket.socket(family, socktype, proto)
            raw.settimeout(self.timeout)
            candidate: ssl.SSLSocket | None = None
            try:
                self.failure_stage = "connect"
                started = time.perf_counter()
                raw.connect(sockaddr)
                self.attempt["connect_ms"] = (time.perf_counter() - started) * 1000
                self.failure_stage = "tls"
                started = time.perf_counter()
                candidate = self._context.wrap_socket(
                    raw, server_hostname=self.host, do_handshake_on_connect=False,
                )
                candidate.do_handshake()
                self.attempt["tls_ms"] = (time.perf_counter() - started) * 1000
                self.failure_stage = "request"
                self.sock = candidate
                peer = candidate.getpeername()
                self.connection_info = {
                    "remote_ip": str(peer[0]),
                    "tls_version": candidate.version(),
                    "cipher": candidate.cipher(),
                }
                self.connect_count += 1
                return
            except OSError as exc:
                errors.append(exc)
                if candidate is not None:
                    candidate.close()
                else:
                    raw.close()
        if errors:
            raise errors[-1]
        raise OSError(f"no addresses found for {self.host}")


def error_stage_name(exc: BaseException, stage: str) -> str:
    if isinstance(exc, socket.gaierror):
        return "dns"
    if isinstance(exc, ssl.SSLError):
        return "tls"
    return stage


def stall_summary(gaps_ms: list[float], threshold_ms: float) -> tuple[int, float]:
    stalls = [gap for gap in gaps_ms if gap > threshold_ms]
    return len(stalls), sum(stalls)


def request_once(
    conn: TimedHTTPSConnection,
    target: dict,
    timeout: float,
    stall_threshold_ms: float,
    requested_mode: str | None = None,
) -> dict:
    before_connects = conn.connect_count
    started = time.perf_counter()
    stage = "request"
    status: int | None = None
    ttfb_ms: float | None = None
    body_bytes = 0
    chunk_times: list[dict] = []
    body_gaps: list[float] = []
    try:
        host, _port, path = target_parts(target["url"])
        conn.request(target["method"], path, headers={
            "User-Agent": "Bosphorus-Latency-Harness/2.0",
            "Accept": "*/*",
            "Accept-Encoding": "identity",
            "Connection": "keep-alive",
        })
        stage = "ttfb"
        response = conn.getresponse()
        status = response.status
        headers_received = time.perf_counter()
        ttfb_ms = (headers_received - started) * 1000
        stage = "body"
        previous_chunk_at: float | None = None
        while True:
            chunk = response.read1(CHUNK_SIZE)
            received_at = time.perf_counter()
            if not chunk:
                break
            body_bytes += len(chunk)
            gap_ms = (
                (received_at - previous_chunk_at) * 1000
                if previous_chunk_at is not None else None
            )
            if gap_ms is not None:
                body_gaps.append(gap_ms)
            chunk_times.append({
                "chunk": len(chunk_times) + 1,
                "received_at_ms": round((received_at - started) * 1000, 3),
                "bytes": len(chunk),
                "gap_ms": round(gap_ms, 3) if gap_ms is not None else None,
            })
            previous_chunk_at = received_at
        finished = time.perf_counter()
        stall_count, stall_total_ms = stall_summary(body_gaps, stall_threshold_ms)
        did_connect = conn.connect_count > before_connects
        attempt = conn.attempt if did_connect else {}
        cipher = conn.connection_info.get("cipher")
        return {
            "target_id": target["id"],
            "url": target["url"],
            "connection_mode": requested_mode or ("cold" if did_connect else "warm"),
            "http_status": status,
            "metrics": {
                "dns_ms": attempt.get("dns_ms"),
                "connect_ms": attempt.get("connect_ms"),
                "tls_ms": attempt.get("tls_ms"),
                "ttfb_ms": ttfb_ms,
                "total_ms": (finished - started) * 1000,
                "stall_gap_count": stall_count,
                "stall_gap_total_ms": stall_total_ms,
            },
            "stall_threshold_ms": stall_threshold_ms,
            "chunk_times": chunk_times,
            "bytes_received": body_bytes,
            "connection_reused": not did_connect,
            "network_fingerprint_sha256": fingerprint_hash(
                conn.connection_info.get("remote_ip"),
                conn.connection_info.get("tls_version"),
                cipher,
                response.version,
            ),
            "timeout": False,
            "error_type": None,
            "error_stage": None,
            "sample_valid": True,
        }
    except (OSError, ssl.SSLError, http.client.HTTPException, TimeoutError, ValueError) as exc:
        did_connect = conn.connect_count > before_connects
        stall_count, stall_total_ms = stall_summary(body_gaps, stall_threshold_ms)
        metrics = {
            "dns_ms": conn.attempt.get("dns_ms"),
            "connect_ms": conn.attempt.get("connect_ms"),
            "tls_ms": conn.attempt.get("tls_ms"),
            "ttfb_ms": ttfb_ms,
            "total_ms": (time.perf_counter() - started) * 1000,
            "stall_gap_count": stall_count,
            "stall_gap_total_ms": stall_total_ms,
        }
        return {
            "target_id": target["id"],
            "url": target["url"],
            "connection_mode": "cold" if did_connect or before_connects == 0 else "warm",
            "http_status": status,
            "metrics": metrics,
            "stall_threshold_ms": stall_threshold_ms,
            "chunk_times": chunk_times,
            "bytes_received": body_bytes if status is not None else None,
            "connection_reused": not did_connect if did_connect or before_connects else None,
            "network_fingerprint_sha256": None,
            "timeout": isinstance(exc, (TimeoutError, socket.timeout)),
            "error_type": type(exc).__name__,
            "error_stage": error_stage_name(
                exc,
                conn.failure_stage
                if conn.connect_count == before_connects
                and conn.failure_stage in ("dns", "connect", "tls")
                else stage,
            ),
            "sample_valid": True,
        }


def probe_control(target: dict, timeout: float, stall_threshold_ms: float) -> dict:
    host, port, _path = target_parts(target["url"])
    connection = TimedHTTPSConnection(host, port, timeout)
    try:
        sample = request_once(connection, target, timeout, stall_threshold_ms)
    finally:
        connection.close()
    return {
        "target_id": target["id"],
        "reachable": sample["http_status"] is not None,
        "http_status": sample["http_status"],
        "error_type": sample["error_type"],
        "error_stage": sample["error_stage"],
    }


class WindowsBackend:
    name = "windows"

    @staticmethod
    def is_admin() -> bool:
        try:
            import ctypes

            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except (AttributeError, OSError):
            return False

    @staticmethod
    def process_names() -> set[str]:
        try:
            result = subprocess.run(
                ["tasklist", "/FO", "CSV", "/NH"],
                check=True, capture_output=True, text=True, encoding="mbcs",
                errors="replace", timeout=15,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise HarnessError(f"cannot enumerate processes: {exc}") from exc
        return {
            row[0].casefold()
            for row in csv.reader(result.stdout.splitlines())
            if row
        }

    @staticmethod
    def process_paths() -> list[str]:
        command = (
            "Get-CimInstance Win32_Process -Filter \"Name='bosphorus.exe'\" "
            "| ForEach-Object { $_.ExecutablePath }"
        )
        try:
            result = subprocess.run(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
                check=True, capture_output=True, text=True, encoding="utf-8",
                errors="replace", timeout=15,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise HarnessError(f"cannot inspect Bosphorus executable path: {exc}") from exc
        return [line.strip() for line in result.stdout.splitlines() if line.strip()]

    @staticmethod
    def profile_dir() -> Path:
        program_data = os.environ.get("PROGRAMDATA")
        if not program_data:
            raise HarnessError("PROGRAMDATA is unavailable; profile path is unverified")
        return Path(program_data) / "Bosphorus" / "profiles"

    def verify_bypass(
        self,
        condition: str,
        checks: dict,
        binary_path: Path | None,
        profile_state: str,
    ) -> tuple[dict, list[str]]:
        report: dict = {"backend": self.name, "checks": {}, "warnings": []}
        failures: list[str] = []
        report["checks"]["administrator"] = {
            "status": "pass" if self.is_admin() else "fail",
        }
        if not self.is_admin():
            failures.append("Windows administrator session required")

        try:
            names = self.process_names()
        except HarnessError as exc:
            report["checks"]["processes"] = {"status": "unverified", "reason": str(exc)}
            failures.append(str(exc))
            names = set()

        if condition == "closed":
            present = "bosphorus.exe" in names
            report["checks"]["bosphorus_process"] = {
                "status": "fail" if present else "pass",
                "present": present,
            }
            if present:
                failures.append("bosphorus.exe process is running")
        else:
            try:
                paths = self.process_paths()
            except HarnessError as exc:
                paths = []
                report["checks"]["bosphorus_process"] = {
                    "status": "unverified", "reason": str(exc),
                }
                failures.append(str(exc))
            if binary_path is not None and paths:
                expected = os.path.normcase(os.path.abspath(binary_path))
                actual = [os.path.normcase(os.path.abspath(path)) for path in paths]
                matching = actual == [expected]
                report["checks"]["bosphorus_process"] = {
                    "status": "pass" if matching else "fail",
                    "paths": paths,
                    "expected_path": str(binary_path.resolve()),
                }
                if not matching:
                    failures.append("running Bosphorus process does not match the selected binary")
            elif "bosphorus_process" not in report["checks"]:
                report["checks"]["bosphorus_process"] = {
                    "status": "fail", "reason": "selected Bosphorus process is not running",
                }
                failures.append("selected Bosphorus process is not running")

        configured_names_raw = checks.get("known_dpi_process_names")
        if configured_names_raw is None:
            report["checks"]["known_dpi_processes"] = {
                "status": "unverified",
                "reason": "known DPI process list not configured",
            }
            failures.append("known DPI process list is not configured")
        elif not configured_names_raw:
            report["checks"]["known_dpi_processes"] = {
                "status": "pass",
                "configured": [],
                "declared_none": True,
            }
        else:
            configured_names = [name.casefold() for name in configured_names_raw]
            present = sorted(set(configured_names).intersection(names))
            report["checks"]["known_dpi_processes"] = {
                "status": "fail" if present else "pass",
                "configured": configured_names,
                "present": present,
            }
            if present:
                failures.append("known DPI process(es) running: " + ", ".join(present))

        handle_tool = checks.get("handle_inspector")
        if isinstance(handle_tool, str) and handle_tool.strip().casefold() == "yok":
            report["checks"]["windivert_handles"] = {
                "status": "warning",
                "reason": "Handle check explicitly skipped; behavioral control remains required",
            }
            report["warnings"].append(
                "WinDivert handle absence was not verified because handle_inspector is YOK"
            )
        else:
            if not handle_tool:
                handle_tool = shutil.which("handle.exe") or shutil.which("handle64.exe")
            if not handle_tool:
                report["checks"]["windivert_handles"] = {
                    "status": "unverified",
                    "reason": "Sysinternals Handle executable is unavailable or not configured",
                }
                failures.append("WinDivert handle absence cannot be verified")
            else:
                tool_path = str(Path(handle_tool).expanduser())
                try:
                    result = subprocess.run(
                        [tool_path, "-nobanner", "WinDivert"],
                        capture_output=True, text=True, encoding="utf-8",
                        errors="replace", timeout=15,
                    )
                    output = result.stdout + result.stderr
                    lower = output.casefold()
                    if result.returncode != 0:
                        status = "unverified"
                        reason = f"Handle exited with status {result.returncode}"
                    elif "\\device\\windivert" in lower or "windivert64.sys" in lower:
                        status = "fail"
                        reason = "WinDivert handle found"
                    elif "no matching handles found" in lower:
                        status = "pass"
                        reason = None
                    else:
                        status = "unverified"
                        reason = "Handle output did not confirm a match or no-match result"
                except (OSError, subprocess.SubprocessError) as exc:
                    status = "unverified"
                    reason = f"cannot inspect WinDivert handles: {exc}"
                report["checks"]["windivert_handles"] = {
                    "status": status, "reason": reason,
                }
                if status != "pass":
                    failures.append(reason or "WinDivert handle found")

        profile_report, profile_error = verify_profile_state(self, profile_state)
        report["checks"]["profiles"] = profile_report
        if profile_error:
            failures.append(profile_error)
        return report, failures


class LinuxBackend:
    name = "linux"

    def profile_dir(self) -> Path:
        raise HarnessError("Linux profile-path adapter is not implemented in this version")

    def verify_bypass(
        self,
        condition: str,
        checks: dict,
        binary_path: Path | None,
        profile_state: str,
    ) -> tuple[dict, list[str]]:
        return {
            "backend": self.name,
            "checks": {
                "status": {
                    "status": "unverified",
                    "reason": "Linux bypass/profile adapter is an interface only",
                }
            },
        }, ["Linux bypass/profile adapter is not implemented"]


def snapshot_active_strategies(backend) -> dict:
    scope = "all local profile files; run-level only, not attributed to requests"
    try:
        directory = backend.profile_dir()
    except HarnessError as exc:
        return {"status": "unverified", "scope": scope, "reason": str(exc)}
    if not directory.is_dir():
        return {
            "status": "verified",
            "scope": scope,
            "profile_directory": str(directory),
            "profile_count": 0,
            "profiles": [],
            "active_strategy_ids": [],
        }

    try:
        profile_paths = sorted(directory.glob("*.json"))
    except OSError as exc:
        return {
            "status": "unverified",
            "scope": scope,
            "profile_directory": str(directory),
            "reason": f"cannot enumerate profile directory: {type(exc).__name__}",
        }

    profiles: list[dict] = []
    active_ids: set[int] = set()
    errors = 0
    for path in profile_paths:
        profile_id = hashlib.sha256(path.stem.encode("utf-8")).hexdigest()
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            targets = data.get("targets") if isinstance(data, dict) else None
            if not isinstance(targets, list):
                raise ValueError("profile targets field is missing")
            ids: list[int] = []
            for target in targets:
                if not isinstance(target, dict):
                    raise ValueError("profile target entry is not an object")
                strategy_id = target.get("active")
                if strategy_id is None:
                    continue
                if isinstance(strategy_id, bool) or not isinstance(strategy_id, int):
                    raise ValueError("active StrategyId is not an integer")
                ids.append(strategy_id)
            profiles.append({
                "profile_id_sha256": profile_id,
                "active_strategy_ids": sorted(set(ids)),
            })
            active_ids.update(ids)
        except (OSError, UnicodeError, json.JSONDecodeError, ValueError):
            errors += 1
            profiles.append({
                "profile_id_sha256": profile_id,
                "status": "unverified",
            })
    return {
        "status": "unverified" if errors else "verified",
        "scope": scope,
        "profile_directory": str(directory),
        "profile_count": len(profiles),
        "profiles": profiles,
        "active_strategy_ids": sorted(active_ids),
        "unreadable_profile_count": errors,
    }


def select_backend():
    system = platform.system()
    if system == "Windows":
        return WindowsBackend()
    if system == "Linux":
        return LinuxBackend()
    raise HarnessError(f"unsupported platform backend: {system}")


def verify_profile_state(backend, state: str) -> tuple[dict, str | None]:
    if state == "not_applicable":
        return {"status": "not_applicable", "profile_state": state}, None
    try:
        directory = backend.profile_dir()
    except HarnessError as exc:
        return {"status": "unverified", "profile_state": state, "reason": str(exc)}, str(exc)
    files = sorted(directory.glob("*.json")) if directory.is_dir() else []
    count = len(files)
    valid = count == 0 if state == "cold" else count > 0
    reason = None if valid else (
        f"profile state {state} does not match {count} JSON profile file(s) in {directory}"
    )
    return {
        "status": "pass" if valid else "fail",
        "profile_state": state,
        "directory": str(directory),
        "json_profile_count": count,
    }, reason


def percentile(values: list[float], fraction: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    return ordered[max(0, math.ceil(fraction * len(ordered)) - 1)]


def summarize(samples: list[dict], targets: list[dict], profile_state: str) -> list[dict]:
    summaries: list[dict] = []
    for target in targets:
        for connection_mode in ("cold", "warm"):
            group = [
                row for row in samples
                if row["target_id"] == target["id"]
                and row["connection_mode"] == connection_mode
            ]
            errors: dict[str, int] = {}
            for row in group:
                if row["error_type"]:
                    errors[row["error_type"]] = errors.get(row["error_type"], 0) + 1
            metrics: dict = {}
            warnings: list[str] = []
            for metric in METRICS:
                values = [
                    float(row["metrics"][metric])
                    for row in group
                    if row.get("sample_valid", True)
                    and row["metrics"].get(metric) is not None
                ]
                p99 = percentile(values, 0.99)
                if len(values) < P99_MIN_SAMPLES:
                    warnings.append(
                        f"{metric}: p99 based on {len(values)} sample(s); "
                        f"{P99_MIN_SAMPLES} recommended"
                    )
                metrics[metric] = {
                    "n": len(values),
                    "p50": percentile(values, 0.50),
                    "p95": percentile(values, 0.95),
                    "p99": p99,
                }
            count = len(group)
            timeouts = sum(row["timeout"] for row in group)
            summaries.append({
                "target_id": target["id"],
                "profile_state": profile_state,
                "connection_mode": connection_mode,
                "sample_count": count,
                "success_count": sum(
                    row["http_status"] is not None and row.get("sample_valid", True)
                    for row in group
                ),
                "failure_count": sum(
                    row["error_type"] is not None or not row.get("sample_valid", True)
                    for row in group
                ),
                "warm_reuse_count": sum(
                    row["connection_reused"] is True for row in group
                ),
                "timeout_count": timeouts,
                "timeout_ratio": timeouts / count if count else None,
                "error_type_counts": errors,
                "metrics": metrics,
                "warnings": warnings,
                "strategy": None,
                "strategy_status": "unverified: no per-request strategy source",
            })
    return summaries


def run_preflight(
    backend,
    condition: str,
    checks: dict,
    targets: list[dict],
    binary_path: Path | None,
    profile_state: str,
    timeout: float,
    stall_threshold_ms: float,
) -> tuple[dict, list[str]]:
    report, failures = backend.verify_bypass(
        condition, checks, binary_path, profile_state,
    )
    control_id = checks.get("control_target_id")
    control = next(
        (target for target in targets if target["id"] == control_id),
        None,
    )
    if control is None:
        report["checks"]["behavioral_control"] = {
            "status": "unverified",
            "reason": "no configured control_target_id/URL",
        }
        failures.append("blocked-control URL is not configured")
    elif not failures:
        try:
            probe = probe_control(control, timeout, stall_threshold_ms)
            expected_reachable = condition in ("A", "B")
            matches = probe["reachable"] == expected_reachable
            report["checks"]["behavioral_control"] = {
                "status": "pass" if matches else "fail",
                "expected_reachable": expected_reachable,
                **probe,
            }
            if not matches:
                expected = "reachable" if expected_reachable else "unreachable"
                failures.append(f"control target was not {expected}")
        except (OSError, ssl.SSLError, http.client.HTTPException, TimeoutError, HarnessError) as exc:
            report["checks"]["behavioral_control"] = {
                "status": "unverified", "reason": f"{type(exc).__name__}: {exc}",
            }
            failures.append("behavioral control probe failed unexpectedly")
    else:
        report["checks"]["behavioral_control"] = {
            "status": "not_run",
            "reason": "other bypass preflight checks failed",
        }
    return report, failures


def write_result(path: Path, result: dict) -> None:
    path = path.resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(
        json.dumps(result, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    os.replace(temporary, path)


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=Path(__file__).with_name("targets.json"))
    parser.add_argument("--output", type=Path)
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--timeout", type=float, default=15.0)
    parser.add_argument(
        "--stall-threshold-ms", type=float, default=1000.0,
        help="body inter-chunk gap threshold; default 1000 ms",
    )
    parser.add_argument("--condition", choices=("closed", "A", "B"), default="closed")
    parser.add_argument(
        "--binary", type=Path,
        help="selected A/B executable; required for A/B conditions",
    )
    parser.add_argument("--binary-commit", help="commit embedded/verified for the selected binary")
    parser.add_argument(
        "--profile-state", choices=("cold", "warm", "not_applicable"),
        default="not_applicable",
    )
    parser.add_argument("--validate-only", action="store_true")
    args = parser.parse_args()

    if args.rounds < 1:
        parser.error("--rounds must be at least 1")
    if args.timeout <= 0 or args.stall_threshold_ms <= 0:
        parser.error("--timeout and --stall-threshold-ms must be positive")
    if args.condition in ("A", "B") and args.binary is None:
        parser.error("--binary is required for condition A or B")
    if args.condition in ("A", "B") and args.profile_state == "not_applicable":
        parser.error("A/B measurements require --profile-state cold or warm")

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    output = args.output or (root / "measure-out" / f"latency-{stamp}.json")
    base = {
        "schema_version": SCHEMA_VERSION,
        "run_id": stamp,
        "started_at_utc": now_utc(),
        "completed_at_utc": None,
        "platform": platform.platform(),
        "backend": platform.system().lower(),
        "condition": args.condition,
        "repository_commit": git_commit(root),
        "binary": {
            "path": str(args.binary.resolve()) if args.binary else None,
            "sha256": None,
            "commit": args.binary_commit,
        },
        "profile_state": args.profile_state,
        "connection_modes": ["cold", "warm"],
        "connection_mode_definition": {
            "cold": "fresh DNS/TCP/TLS connection for each request",
            "warm": "discarded priming request followed by HTTP/1.1 connection reuse",
        },
        "profile_state_definition": {
            "cold": "profile JSON files absent from the verified platform profile directory",
            "warm": "at least one profile JSON file present in the verified platform profile directory",
            "not_applicable": "profile state was not checked for this run",
        },
        "measurement_method": "HTTPS/1.1; nearest-rank percentiles; streamed body chunks",
        "stall_threshold_ms": args.stall_threshold_ms,
        "p99_min_recommended_samples": P99_MIN_SAMPLES,
        "bypass_preflight": None,
        "profile_strategy_snapshot": {
            "scope": "run-start/end; all local profile files, not per-request attribution",
            "start": None,
            "end": None,
        },
        "targets": [],
        "samples": [],
        "summaries": [],
        "warnings": [],
    }
    if args.binary:
        try:
            base["binary"]["sha256"] = sha256_file(args.binary)
        except OSError as exc:
            base["warnings"].append(f"binary SHA256 unavailable: {exc}")

    try:
        targets, checks = load_config(args.config.resolve())
    except HarnessError as exc:
        base["status"] = "config_error"
        base["warnings"].append(str(exc))
        base["completed_at_utc"] = now_utc()
        write_result(output, base)
        print(f"Config error; no measurement started: {exc}")
        print(f"Report: {output.resolve()}")
        return 2
    base["targets"] = targets

    if args.validate_only:
        print(json.dumps({
            "valid": True,
            "schema_version": SCHEMA_VERSION,
            "target_count": len(targets),
            "control_target_configured": checks.get("control_target_id") is not None,
            "known_dpi_process_names_configured":
                checks.get("known_dpi_process_names") is not None,
        }, indent=2))
        return 0

    try:
        backend = select_backend()
        strategy_start = snapshot_active_strategies(backend)
        base["profile_strategy_snapshot"]["start"] = strategy_start
        if strategy_start["status"] != "verified":
            base["warnings"].append("run-start active StrategyId snapshot is unverified")
        binary_path = args.binary.resolve() if args.binary else None
        preflight, failures = run_preflight(
            backend, args.condition, checks, targets, binary_path,
            args.profile_state, args.timeout, args.stall_threshold_ms,
        )
    except HarnessError as exc:
        backend = None
        base["profile_strategy_snapshot"]["start"] = {
            "status": "unverified",
            "reason": str(exc),
        }
        preflight = {"backend": base["backend"], "checks": {
            "platform": {"status": "unverified", "reason": str(exc)},
        }}
        failures = [str(exc)]
    base["bypass_preflight"] = preflight
    base["warnings"].extend(preflight.get("warnings", []))
    if args.condition in ("A", "B"):
        binary_ok = base["binary"]["sha256"] is not None
        commit_ok = args.condition != "B" or bool(args.binary_commit)
        preflight["checks"]["binary_identity"] = {
            "status": "pass" if binary_ok and commit_ok else "unverified",
            "sha256": base["binary"]["sha256"],
            "commit": args.binary_commit,
        }
        if not binary_ok:
            failures.append("selected binary SHA256 cannot be verified")
        if not commit_ok:
            failures.append("condition B binary commit is not supplied")
    if failures:
        if backend is not None:
            base["profile_strategy_snapshot"]["end"] = snapshot_active_strategies(backend)
        base["status"] = "preflight_failed"
        base["warnings"].extend(failures)
        base["completed_at_utc"] = now_utc()
        write_result(output, base)
        print("Preflight failed; no measurement started: " + "; ".join(failures))
        print(f"Report: {output.resolve()}")
        return 3

    measure_targets = [target for target in targets if target["role"] == "measure"]
    started = time.perf_counter()
    for target_index, target in enumerate(measure_targets, 1):
        print(
            f"[{target_index}/{len(measure_targets)}] {target['id']} "
            f"({args.rounds} connection-cold + {args.rounds} connection-warm)",
            flush=True,
        )
        host, port, _path = target_parts(target["url"])
        for sample_number in range(1, args.rounds + 1):
            conn = TimedHTTPSConnection(host, port, args.timeout)
            sample = request_once(conn, target, args.timeout, args.stall_threshold_ms)
            sample.update({
                "sample": sample_number,
                "profile_state": args.profile_state,
                "strategy": None,
                "strategy_status": "unverified: no per-request strategy source",
            })
            base["samples"].append(sample)
            conn.close()

        warm_conn = TimedHTTPSConnection(host, port, args.timeout)
        prime = request_once(warm_conn, target, args.timeout, args.stall_threshold_ms)
        if prime["http_status"] is None:
            for sample_number in range(1, args.rounds + 1):
                base["samples"].append({
                    "target_id": target["id"],
                    "url": target["url"],
                    "connection_mode": "warm",
                    "http_status": None,
                    "metrics": {metric: None for metric in METRICS},
                    "stall_threshold_ms": args.stall_threshold_ms,
                    "chunk_times": [],
                    "bytes_received": None,
                    "connection_reused": None,
                    "network_fingerprint_sha256": None,
                    "timeout": prime["timeout"],
                    "error_type": prime["error_type"] or "WarmupFailed",
                    "error_stage": "warmup",
                    "sample": sample_number,
                    "profile_state": args.profile_state,
                    "strategy": None,
                    "strategy_status": "unverified: no per-request strategy source",
                })
        else:
            for sample_number in range(1, args.rounds + 1):
                sample = request_once(
                    warm_conn, target, args.timeout, args.stall_threshold_ms,
                    requested_mode="warm",
                )
                if not sample["connection_reused"]:
                    sample["sample_valid"] = False
                    sample["error_type"] = "WarmConnectionNotReused"
                    sample["error_stage"] = "reuse"
                sample.update({
                    "sample": sample_number,
                    "profile_state": args.profile_state,
                    "strategy": None,
                    "strategy_status": "unverified: no per-request strategy source",
                })
                base["samples"].append(sample)
        warm_conn.close()

    base["duration_seconds"] = round(time.perf_counter() - started, 3)
    base["profile_strategy_snapshot"]["end"] = snapshot_active_strategies(backend)
    if base["profile_strategy_snapshot"]["end"]["status"] != "verified":
        base["warnings"].append("run-end active StrategyId snapshot is unverified")
    base["summaries"] = summarize(base["samples"], measure_targets, args.profile_state)
    base["status"] = "completed"
    if args.rounds < P99_MIN_SAMPLES:
        base["warnings"].append(
            f"p99 has fewer than {P99_MIN_SAMPLES} samples per target/mode"
        )
    base["completed_at_utc"] = now_utc()
    write_result(output, base)
    print(f"Saved {len(base['samples'])} samples to {output.resolve()}")
    return 0 if all(row["error_type"] is None for row in base["samples"]) else 2


if __name__ == "__main__":
    sys.exit(main())
