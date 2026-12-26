"""Bounded, read-only journald & Docker container stderr error ingestion (`Phase 3 WS 3.1`)."""

from __future__ import annotations

import os
import re
import subprocess
import time
from datetime import datetime, timezone as tz
from typing import Any, Callable, Optional

from utils.auth_journal_reader import (
    OP_JOURNALCTL_PATH,
    SAFE_ENV,
    _is_permission_error,
    _tail_overlap_delta,
)
from utils.logger import get_logger

logger = get_logger("utils.workload_log_reader")

OP_DOCKER_READONLY_PATH = "/opt/logxal/logxal-agent/sudoers-ops/op_docker_readonly.sh"

MAX_UNITS_PER_TICK = 8
MAX_CONTAINERS_PER_TICK = 8
SUBPROCESS_TIMEOUT_SECONDS = 3.0
MAX_STDOUT_BYTES = 32 * 1024
DISABLED_TARGET_COOLDOWN_TICKS = 10
CONSECUTIVE_FAILURES_TO_DISABLE = 2

_VALID_UNIT_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.@-]{0,63}$")
_VALID_CONTAINER_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$")


def _truncate_utf8_tail(raw_text: str, max_bytes: int = MAX_STDOUT_BYTES) -> str:
    if not raw_text:
        return ""
    encoded = raw_text.encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return raw_text
    return encoded[-max_bytes:].decode("utf-8", errors="replace")


class WorkloadLogReader:
    """
    Periodic bounded reader for modern workloads (`journald`-only systemd units and
    Docker containers) that never write to `/var/log/*.log`.

    - Preserves `F-04` Docker isolation: never touches `/var/run/docker.sock` directly;
      all container log reads pass through `op_docker_readonly.sh logs --since ... --tail ...`.
    - For `journald`, tries unprivileged `journalctl` first (works cleanly with zero sudo
      when `logxal` is in `systemd-journal`) and falls back to `op_journalctl.sh` only on
      permission error.
    - Deduplicates lines across ticks using `_tail_overlap_delta()`, primes on first tick,
      skips units/containers already watched via flat files in `logs.py`, and feeds
      deltas directly through the shared Phase-1 `LogErrorPipeline`.
    """

    def __init__(
        self,
        *,
        pipeline: Any,
        watched_files_getter: Optional[Callable[[], set[str]]] = None,
        service_identities_getter: Optional[Callable[[], list[dict[str, Any]]]] = None,
        docker_wrapper_path: str = OP_DOCKER_READONLY_PATH,
        journalctl_wrapper_path: str = OP_JOURNALCTL_PATH,
        timeout_s: float = SUBPROCESS_TIMEOUT_SECONDS,
        max_units: int = MAX_UNITS_PER_TICK,
        max_containers: int = MAX_CONTAINERS_PER_TICK,
        disable_ticks: int = DISABLED_TARGET_COOLDOWN_TICKS,
    ) -> None:
        self._pipeline = pipeline
        self._watched_files_getter = watched_files_getter or (lambda: set())
        self._service_identities_getter = service_identities_getter or (lambda: [])
        self._docker_wrapper_path = docker_wrapper_path
        self._journalctl_wrapper_path = journalctl_wrapper_path
        self._timeout_s = float(timeout_s)
        self._max_units = max(1, int(max_units))
        self._max_containers = max(1, int(max_containers))
        self._disable_ticks = max(1, int(disable_ticks))

        self._prev_lines: dict[str, list[str]] = {}
        self._primed_targets: set[str] = set()
        self._docker_last_since_ts: dict[str, int] = {}
        self._failure_counts: dict[str, int] = {}
        self._disabled_until_tick: dict[str, int] = {}
        self._tick_counter = 0

    def _run_cmd(self, cmd: list[str]) -> tuple[bool, str, str]:
        try:
            res = subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                timeout=self._timeout_s,
                stdin=subprocess.DEVNULL,
                shell=False,
                env=SAFE_ENV,
            )
        except FileNotFoundError:
            return False, "", "binary_not_found"
        except subprocess.TimeoutExpired:
            return False, "", "subprocess_timeout"
        except OSError as exc:
            return False, "", str(exc)

        combined = _truncate_utf8_tail(res.stdout or "", MAX_STDOUT_BYTES)
        if res.returncode != 0:
            return False, combined, (combined.strip() or f"exit_{res.returncode}")
        return True, combined, combined

    def _query_journald_unit(self, unit: str) -> tuple[bool, list[str], str]:
        # AGT-C2: Query priority `info` (not `err`) so systemd stdout/stderr crashes (Python/Node/Go)
        # are captured before sieve.py filtering.
        direct_cmd = ["journalctl", "--no-pager", "-n", "100", "-p", "info", "--since=-2m", "-u", unit]
        ok, stdout_text, err = self._run_cmd(direct_cmd)
        if not ok and _is_permission_error(err):
            wrapper = self._journalctl_wrapper_path
            if wrapper and os.path.isfile(wrapper):
                wrapper_cmd = (
                    ["sudo", "-n", wrapper, unit, "100", "info"]
                    if os.geteuid() != 0
                    else [wrapper, unit, "100", "info"]
                )
                ok, stdout_text, err = self._run_cmd(wrapper_cmd)

        if not ok:
            return False, [], err

        lines = [
            ln
            for ln in _truncate_utf8_tail(stdout_text, MAX_STDOUT_BYTES).splitlines()
            if ln.strip() and not ln.startswith("-- No entries --")
        ]
        return True, lines, ""

    def _query_docker_container(self, container: str, now_unix: int) -> tuple[bool, list[str], str]:
        wrapper = self._docker_wrapper_path
        if not wrapper or not os.path.isfile(wrapper):
            return False, [], "docker_wrapper_missing"
        since_ts = self._docker_last_since_ts.get(container)
        if since_ts is None:
            since_ts = max(1, int(now_unix) - 120)
        base_args = [wrapper, "logs", "--since", str(int(since_ts)), "--tail", "100", container]
        cmd = ["sudo", "-n", *base_args] if os.geteuid() != 0 else base_args
        ok, stdout_text, combined = self._run_cmd(cmd)
        if not ok:
            return False, [], combined

        lines = [
            ln
            for ln in _truncate_utf8_tail(combined or stdout_text, MAX_STDOUT_BYTES).splitlines()
            if ln.strip()
        ]
        return True, lines, ""

    def _discover_targets(self) -> tuple[list[str], list[str]]:
        watched = {os.path.normpath(p) for p in (self._watched_files_getter() or set()) if isinstance(p, str)}
        identities = self._service_identities_getter() or []
        units_primary: list[str] = []
        units_secondary: list[str] = []
        containers: list[str] = []

        for ident in identities:
            if not isinstance(ident, dict):
                continue
            mgr = str(ident.get("manager_type") or "").strip().lower()
            svc_type = str(ident.get("service_type") or "").strip().lower()
            meta = ident.get("metadata") if isinstance(ident.get("metadata"), dict) else {}
            raw_paths_val = ident.get("log_paths")
            if raw_paths_val is not None and not isinstance(raw_paths_val, (list, tuple)):
                continue
            raw_paths = raw_paths_val or []
            has_watched_flat_file = False
            for lp in raw_paths:
                if not isinstance(lp, str):
                    continue
                norm_lp = os.path.normpath(lp.strip())
                if norm_lp in watched or (
                    lp.strip().endswith("/") and any(w.startswith(norm_lp + os.sep) for w in watched)
                ):
                    has_watched_flat_file = True
                    break

            if mgr == "docker" or svc_type == "docker_compose_service":
                if has_watched_flat_file:
                    continue
                cname = str(
                    meta.get("container_name")
                    or ident.get("display_name")
                    or ident.get("service_name")
                    or ""
                ).strip()
                if cname.startswith(("docker_container:", "docker:")):
                    cname = cname.split(":", 1)[1].strip()
                if cname and _VALID_CONTAINER_RE.match(cname) and cname not in containers:
                    containers.append(cname)
                continue

            if mgr in ("systemd", ""):
                if has_watched_flat_file:
                    continue
                uname = str(meta.get("unit") or ident.get("service_name") or "").strip()
                if uname and _VALID_UNIT_RE.match(uname):
                    if mgr == "systemd" and uname not in units_primary:
                        units_primary.append(uname)
                    elif mgr == "" and uname not in units_primary and uname not in units_secondary:
                        units_secondary.append(uname)

        units = (units_primary + units_secondary)[: self._max_units]
        return units, containers[: self._max_containers]

    def _is_target_disabled(self, target_key: str) -> bool:
        disabled_until = self._disabled_until_tick.get(target_key)
        if disabled_until is None:
            return False
        if self._tick_counter >= disabled_until:
            del self._disabled_until_tick[target_key]
            self._failure_counts.pop(target_key, None)
            return False
        return True

    def _record_target_failure(self, target_key: str, err: str) -> None:
        cnt = self._failure_counts.get(target_key, 0) + 1
        self._failure_counts[target_key] = cnt
        if cnt >= CONSECUTIVE_FAILURES_TO_DISABLE:
            self._disabled_until_tick[target_key] = self._tick_counter + self._disable_ticks
            logger.info(
                "workload_target_temporarily_disabled",
                target=target_key,
                ticks=self._disable_ticks,
                reason=err[:160],
            )

    def _record_target_success(self, target_key: str) -> None:
        self._failure_counts.pop(target_key, None)
        self._disabled_until_tick.pop(target_key, None)

    def poll_once(
        self,
        *,
        prime_only: bool = False,
        now_ts: Optional[float] = None,
        now_unix: Optional[int] = None,
    ) -> dict[str, int]:
        """Poll up to 8 systemd units and 8 Docker containers for new error lines."""
        self._tick_counter += 1
        units, containers = self._discover_targets()
        mono_now = time.monotonic() if now_ts is None else now_ts
        unix_now = int(time.time()) if now_unix is None else int(now_unix)
        emitted_count = 0

        for unit in units:
            tkey = f"journald://{unit}"
            if self._is_target_disabled(tkey):
                continue
            ok, lines, err = self._query_journald_unit(unit)
            if not ok:
                self._record_target_failure(tkey, err)
                continue
            self._record_target_success(tkey)
            prev = self._prev_lines.get(tkey, [])
            delta = _tail_overlap_delta(prev, lines)
            self._prev_lines[tkey] = lines
            is_primed = tkey in self._primed_targets
            self._primed_targets.add(tkey)
            if prime_only or not is_primed or not delta:
                continue
            events = self._pipeline.process_text(
                tkey,
                "\n".join(delta),
                detected_at=datetime.now(tz.utc),
                now_ts=mono_now,
                process_name_override=unit,
            )
            emitted_count += len(events)

        for container in containers:
            tkey = f"docker://{container}"
            if self._is_target_disabled(tkey):
                continue
            c_unix_now = int(time.time()) if now_unix is None else int(now_unix)
            ok, lines, err = self._query_docker_container(container, c_unix_now)
            if not ok:
                self._record_target_failure(tkey, err)
                continue
            self._record_target_success(tkey)
            prev = self._prev_lines.get(tkey, [])
            delta = _tail_overlap_delta(prev, lines)
            self._prev_lines[tkey] = lines
            self._docker_last_since_ts[container] = c_unix_now
            is_primed = tkey in self._primed_targets
            self._primed_targets.add(tkey)
            if prime_only or not is_primed or not delta:
                continue
            events = self._pipeline.process_text(
                tkey,
                "\n".join(delta),
                detected_at=datetime.now(tz.utc),
                now_ts=mono_now,
                process_name_override=f"docker:{container}",
            )
            emitted_count += len(events)

        # AGT-M9: Prune caches for removed/ephemeral containers & units
        active_tkeys = {f"journald://{u}" for u in units} | {f"docker://{c}" for c in containers}
        for stale_key in list(self._prev_lines.keys()):
            if stale_key not in active_tkeys:
                self._prev_lines.pop(stale_key, None)
        for stale_key in list(self._failure_counts.keys()):
            if stale_key not in active_tkeys:
                self._failure_counts.pop(stale_key, None)
        for stale_key in list(self._disabled_until_tick.keys()):
            if stale_key not in active_tkeys:
                self._disabled_until_tick.pop(stale_key, None)
                self._primed_targets.discard(stale_key)
        active_cnames = set(containers)
        for stale_c in list(self._docker_last_since_ts.keys()):
            if stale_c not in active_cnames:
                self._docker_last_since_ts.pop(stale_c, None)

        return {
            "units_polled": len(units),
            "containers_polled": len(containers),
            "events_emitted": emitted_count,
        }
