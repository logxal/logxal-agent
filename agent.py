"""
logxal Agent — Main Entry Point

Starts all 6 concurrent async loops using asyncio.gather():
1. Heartbeat loop (120s)
2. Metrics + anomaly detection loop (60s)
3. Incident reporter loop (queue consumer)
4. Log monitoring loop (continuous via watchdog)
5. Command channel loop (WebSocket with HTTP fallback)

Also handles:
- Config sync from backend on startup
- Graceful shutdown on SIGTERM/SIGINT
- Log watcher lifecycle management
"""

from __future__ import annotations

import asyncio
import json
import os
import signal
import sys
import time
from pathlib import Path
from typing import Any

# Ensure the agent directory is in the Python path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


def _dispatch_cli_subcommand() -> None:
    """Handle `logxal-agent` CLI subcommands (`PROD-03`) when run as __main__."""
    if len(sys.argv) <= 1:
        return
    subcmd = sys.argv[1].strip()
    if subcmd in ("--version", "version"):
        try:
            ver_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "VERSION.txt")
            if os.path.isfile(ver_path):
                with open(ver_path, "r", encoding="utf-8") as f:
                    print(f"logxal-agent v{f.read().strip()}")
            else:
                print("logxal-agent v1.0.0")
        except Exception:
            print("logxal-agent (version unknown)")
        sys.exit(0)
    if subcmd in ("-h", "--help", "help"):
        print("Usage: logxal-agent [--version | version | status | uninstall]")
        sys.exit(0)
    if subcmd == "uninstall":
        uninstall_candidates = [
            os.path.join(os.path.dirname(os.path.abspath(__file__)), "uninstall.sh"),
            "/opt/logxal/logxal-agent/uninstall.sh",
            "/opt/logxal/uninstall.sh",
        ]
        uninstall_script = next((p for p in uninstall_candidates if os.path.isfile(p)), None)
        if not uninstall_script:
            print("ERROR: uninstall.sh not found.", file=sys.stderr)
            sys.exit(1)
        if hasattr(os, "geteuid") and os.geteuid() != 0:
            print("ERROR: Please run as root: sudo logxal-agent uninstall", file=sys.stderr)
            sys.exit(1)
        os.execv("/bin/bash", ["bash", uninstall_script, *sys.argv[2:]])  # nosec B606  # noqa: S606
    if subcmd == "status":
        os.execv("/bin/systemctl", ["systemctl", "status", "logxal-agent", "--no-pager", *sys.argv[2:]])  # nosec B606  # noqa: S606
    print(
        f"Unknown argument '{subcmd}'. Usage: logxal-agent [--version | version | status | uninstall]",
        file=sys.stderr,
    )
    sys.exit(2)


if __name__ == "__main__":
    _dispatch_cli_subcommand()

# Deferred imports so CLI subcommands (--version, --help, status, uninstall) exit
# without loading config.env or instantiating AgentConfig() at import time.
from config import config  # noqa: E402
from utils.logger import setup_logging, get_logger  # noqa: E402
from utils.auth import create_http_client  # noqa: E402
from utils.dedup import DedupTracker  # noqa: E402
from utils.spool import command_journal  # noqa: E402
from utils.systemd_notify import (  # noqa: E402
    get_watchdog_interval_seconds,
    latch_and_scrub_notify_env,
    notify_ready,
    notify_stopping,
    notify_watchdog,
)
from reporters.heartbeat import heartbeat_loop, send_hello  # noqa: E402
from reporters.metrics import metrics_loop  # noqa: E402
from reporters.incidents import incident_loop  # noqa: E402
from collectors.logs import LogErrorPipeline, start_log_watcher, verify_transient_recovered  # noqa: E402
from collectors.security_runtime import get_recent_http_traffic_stats, security_runtime_loop  # noqa: E402
from executor.safe_log_reader import expand_log_paths  # noqa: E402
from utils.drain_miner import DrainTemplateMiner  # noqa: E402
from utils.workload_log_reader import WorkloadLogReader  # noqa: E402
from utils.config_cache import (  # noqa: E402
    CONFIG_CACHE_PATH,  # noqa: F401
    DEV_CONFIG_CACHE_PATH,  # noqa: F401
    LEGACY_CONFIG_CACHE_PATH,  # noqa: F401
    get_cache_path,
    load_config_cache,
    save_config_cache,
)
from utils.ws_client import command_channel_loop  # noqa: E402


logger = get_logger("agent")

# Config cache paths re-exported from config.py for backward compatibility


async def sync_config(client, config_obj) -> None:
    """
    Fetch configuration from backend /agent/config.
    Updates thresholds, monitored processes, ports, log files, whitelist.
    Caches to disk for offline fallback.

    NOTE: Pause/resume is handled exclusively by the command channel
    to avoid race conditions between two sources of server_status.
    """
    try:
        resp = await client.get("/agent/config")

        if resp.status_code == 200:
            backend_config = resp.json()
            config_obj.update_from_backend(backend_config)

            cached_ok = await asyncio.to_thread(
                save_config_cache, backend_config, cache_path=get_cache_path()
            )
            if cached_ok:
                logger.debug("config_cached", path=get_cache_path())

            logger.info("config_synced_from_backend")
        else:
            logger.warning("config_sync_failed", status=resp.status_code)
            _load_cached_config(config_obj)

    except Exception as e:
        logger.warning("config_sync_error", error=str(e))
        _load_cached_config(config_obj)


def _load_cached_config(config_obj) -> None:
    """Load config from disk cache (offline fallback)."""
    load_config_cache(config_obj)


async def service_rescan_loop(client, config_obj) -> None:
    """
    Periodically re-detect services and report them to the backend.

    Interval is driven by `config_obj.rescan_interval_hours` which is
    synced from the backend (configurable per server from the dashboard).
    Default: 6 hours. Range: 1-24 hours.

    On each cycle:
      1. Runs the full service detection scan (detect_services)
      2. Builds the default monitoring config
      3. Posts results to /agent/detected-services
         → backend upserts ServerBusyPort rows and updates ServerConfig
    """
    import random
    from collectors.service_detector import detect_services, get_default_monitoring_config

    logger.info(
        "service_rescan_loop_started",
        interval_hours=config_obj.rescan_interval_hours,
    )

    while True:
        # Wait for the configured interval (convert hours → seconds)
        # Add small jitter to spread load if many agents share a backend
        interval_secs = config_obj.rescan_interval_hours * 3600
        jitter = random.uniform(0, 300)  # noqa: S311  # nosec B311 (non-crypto rescan jitter)
        await asyncio.sleep(interval_secs + jitter)

        try:
            logger.info("service_rescan_starting")
            detected = await asyncio.to_thread(detect_services)
            monitoring = get_default_monitoring_config(detected)
            detected["_monitoring_config"] = monitoring

            resp = await client.post(
                "/agent/detected-services",
                json={"services": detected, "monitoring_config": monitoring},
            )
            if resp.status_code == 200:
                logger.info(
                    "service_rescan_completed",
                    services_reported=len(detected),
                    next_in_hours=config_obj.rescan_interval_hours,
                )
            else:
                logger.warning(
                    "service_rescan_backend_error",
                    status=resp.status_code,
                    body=resp.text[:200],
                )
        except Exception as exc:
            logger.error("service_rescan_failed", error=str(exc))


async def log_monitor_loop(
    config_obj,
    incident_queue: asyncio.Queue,
    run_event: asyncio.Event,
) -> None:
    """
    Consume log events from the watchdog queue and forward to incident queue.
    The log watcher (watchdog Observer) runs in a background thread and
    pushes events to log_event_queue. This loop bridges them to the
    main incident_queue.

    Periodically checks for config changes (new log files) and restarts
    the watcher if the monitored file set has changed.
    """
    log_event_queue: asyncio.Queue = asyncio.Queue(maxsize=1000)
    loop = asyncio.get_running_loop()
    observer = None
    current_log_files: set[str] = set()
    current_identities_fp: str = ""

    # Config check interval: re-evaluate monitored files every 5 minutes
    CONFIG_CHECK_INTERVAL = 300
    warned_unreadable_paths: set[str] = set()
    drain_snapshot_path = "/var/lib/logxal/drain_templates.json"
    drain_miner = DrainTemplateMiner()
    if os.path.isdir("/var/lib/logxal"):
        drain_miner.load_snapshot(drain_snapshot_path)

    def _identities_fingerprint() -> str:
        import hashlib

        identities = getattr(config_obj, "service_identities", []) or []
        try:
            raw = json.dumps(identities, sort_keys=True, default=str)
        except Exception:
            raw = repr(identities)
        return hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()

    def _build_log_file_list() -> list[str]:
        """Combine default, identity-derived, and user-watched existing readable log files."""
        raw_candidates: list[str] = []
        for raw_default in getattr(config_obj, "monitored_log_files", []) or []:
            if not isinstance(raw_default, str) or "\x00" in raw_default:
                continue
            cleaned = raw_default.strip()
            if cleaned and cleaned not in raw_candidates:
                raw_candidates.append(cleaned)

        for identity in getattr(config_obj, "service_identities", []) or []:
            if not isinstance(identity, dict):
                continue
            raw_lps = identity.get("log_paths")
            if not isinstance(raw_lps, (list, tuple)):
                continue
            for raw_lp in raw_lps:
                if not isinstance(raw_lp, str) or "\x00" in raw_lp:
                    continue
                cleaned = raw_lp.strip()
                if cleaned and cleaned not in raw_candidates:
                    raw_candidates.append(cleaned)

        all_log_files: list[str] = []
        skip_access = bool(getattr(config_obj, "security_runtime_enabled", True))
        for cand in expand_log_paths(raw_candidates):
            if skip_access and cand.lower().endswith("access.log"):
                continue
            try:
                if Path(cand).is_file() and os.access(cand, os.R_OK) and cand not in all_log_files:
                    all_log_files.append(cand)
            except (OSError, ValueError):
                continue

        extra_candidates: list[str] = []
        for raw_extra in getattr(config_obj, "watched_log_paths", []) or []:
            if not isinstance(raw_extra, str) or "\x00" in raw_extra:
                continue
            extra_path = raw_extra.strip()
            if extra_path:
                extra_candidates.append(extra_path)

        for extra_path in expand_log_paths(extra_candidates):
            if extra_path in all_log_files or (skip_access and extra_path.lower().endswith("access.log")):
                continue
            try:
                is_file = Path(extra_path).is_file()
                exists = is_file and os.access(extra_path, os.R_OK)
            except (OSError, ValueError) as exc:
                if extra_path not in warned_unreadable_paths:
                    warned_unreadable_paths.add(extra_path)
                    logger.warning(
                        "watchdog_path_invalid",
                        path=extra_path,
                        error=str(exc),
                    )
                continue
            if exists:
                warned_unreadable_paths.discard(extra_path)
                all_log_files.append(extra_path)
            else:
                if extra_path not in warned_unreadable_paths:
                    warned_unreadable_paths.add(extra_path)
                    logger.warning(
                        "watchdog_path_not_found",
                        message=f"[WATCHDOG] Configured path invalid or unreadable, skipping: {extra_path}",
                        path=extra_path,
                    )
        return all_log_files

    def _build_process_name_resolver():
        identities = getattr(config_obj, "service_identities", []) or []
        exact: dict[str, str] = {}
        prefix: list[tuple[str, str]] = []

        for identity in identities:
            if not isinstance(identity, dict):
                continue

            manager_type = str(identity.get("manager_type") or "").lower()
            service_type = identity.get("service_type")
            raw_meta = identity.get("metadata")
            meta = raw_meta if isinstance(raw_meta, dict) else {}
            service_name = identity.get("service_name")
            if service_type == "docker_compose_service":
                display_name = meta.get("container_name") or service_name or identity.get("display_name")
            else:
                display_name = identity.get("display_name") or service_name

            if manager_type == "docker":
                proc_name = f"docker:{display_name}" if display_name else "docker"
            elif manager_type == "pm2":
                proc_name = f"pm2:{display_name}" if display_name else "pm2"
            else:
                proc_name = str(service_name or display_name or "")

            if not proc_name:
                continue

            raw_log_paths = identity.get("log_paths")
            if not isinstance(raw_log_paths, (list, tuple)):
                continue
            for raw_path in raw_log_paths:
                if not isinstance(raw_path, str) or "\x00" in raw_path:
                    continue
                cleaned_path = raw_path.strip()
                if not cleaned_path:
                    continue
                is_dir_hint = cleaned_path.endswith("/") or cleaned_path.endswith("\\")
                norm = os.path.normpath(cleaned_path)
                if is_dir_hint:
                    prefix.append((norm, proc_name))
                else:
                    exact[norm] = proc_name

        def resolve_process_name(filepath: str) -> str | None:
            if not isinstance(filepath, str) or "\x00" in filepath or not filepath.strip():
                return None
            fp = os.path.normpath(filepath)
            hit = exact.get(fp)
            if hit:
                return hit

            for pfx, name in prefix:
                if fp.startswith(pfx + os.sep):
                    return name

            lower = fp.lower()
            if "/var/log/nginx/" in lower:
                return "nginx"
            if "/var/log/postgresql/" in lower or "/var/log/postgresql" in lower:
                return "postgres"
            if "/var/log/redis/" in lower or "/var/log/redis" in lower:
                return "redis"
            if "/var/log/mysql/" in lower or "/var/log/mysql" in lower:
                return "mysql"
            if lower.endswith("/var/log/auth.log") or lower.endswith("/var/log/secure"):
                return "sshd"
            if lower.endswith("/var/log/syslog") or lower.endswith("/var/log/messages"):
                return "system"

            return None

        return resolve_process_name

    async def _stop_observer_async(obs) -> None:
        if obs:
            def _stop_and_join():
                obs.stop()
                obs.join(timeout=5)
            await asyncio.to_thread(_stop_and_join)

    shared_pipeline = LogErrorPipeline(
        drain_miner=drain_miner,
        http_traffic_stats_getter=get_recent_http_traffic_stats,
        resolve_process_name=_build_process_name_resolver(),
    )

    def _enqueue_from_pipeline(ev: dict) -> None:
        try:
            if hasattr(log_event_queue, "put_nowait"):
                loop.call_soon_threadsafe(log_event_queue.put_nowait, ev)
        except RuntimeError:
            pass

    shared_pipeline.enqueue_fn = _enqueue_from_pipeline
    workload_reader = WorkloadLogReader(
        pipeline=shared_pipeline,
        watched_files_getter=lambda: set(current_log_files),
        service_identities_getter=lambda: list(getattr(config_obj, "service_identities", []) or []),
    )
    WORKLOAD_POLL_INTERVAL_SECONDS = 50.0
    last_workload_poll = 0.0
    workload_primed = False

    observer: Any = None

    async def _start_observer(log_files: list[str]) -> Any:
        nonlocal observer, current_log_files, current_identities_fp
        if observer:
            try:
                await _stop_observer_async(observer)
                logger.info("log_watcher_restarted", reason="config_changed")
            except Exception as stop_exc:
                logger.warning("log_watcher_stop_error", error=str(stop_exc))
            finally:
                observer = None

        current_log_files = set(log_files)
        current_identities_fp = _identities_fingerprint()
        shared_pipeline.resolve_process_name = _build_process_name_resolver()
        try:
            observer = start_log_watcher(
                log_files,
                log_event_queue,
                loop,
                resolve_process_name=shared_pipeline.resolve_process_name,
                trusted_ips_getter=lambda: getattr(config_obj, "security_trusted_ips", []),
                security_runtime_enabled_getter=lambda: bool(
                    getattr(config_obj, "security_runtime_enabled", True)
                ),
                http_traffic_stats_getter=get_recent_http_traffic_stats,
                drain_miner=drain_miner,
                pipeline=shared_pipeline,
            )
        except (OSError, ValueError, RuntimeError) as start_exc:
            logger.error("log_watcher_start_failed", error=str(start_exc))
            observer = None
        if observer is None:
            current_log_files = set()
            current_identities_fp = ""
        return observer

    # Initial start + prime workload reader once even when zero flat log files exist
    all_log_files = _build_log_file_list()
    observer = await _start_observer(all_log_files)
    try:
        await asyncio.to_thread(workload_reader.poll_once, prime_only=True)
        workload_primed = True
        last_workload_poll = time.monotonic()
    except Exception as wl_exc:
        logger.debug("workload_reader_initial_prime_failed", error=str(wl_exc))

    if observer is None:
        wl_units, wl_containers = workload_reader._discover_targets()
        if not wl_units and not wl_containers:
            logger.info("log_monitor_disabled", reason="no_log_files_found")
            while True:
                await asyncio.sleep(CONFIG_CHECK_INTERVAL)
                all_log_files = _build_log_file_list()
                if all_log_files:
                    observer = await _start_observer(all_log_files)
                    if observer:
                        break
                wl_units, wl_containers = workload_reader._discover_targets()
                if wl_units or wl_containers:
                    break
        else:
            logger.info("log_watcher_flat_files_empty_workload_polling_active")

    last_config_check = time.monotonic()
    pending_verify_tasks: set[asyncio.Task] = set()
    _verify_wait_seconds = 6.0

    async def _verify_and_forward_transient(ev: dict) -> None:
        target = ev.pop("_verify_transient", None)
        try:
            await asyncio.sleep(_verify_wait_seconds)
            if not run_event.is_set():
                return
            recovered = False
            if isinstance(target, dict):
                try:
                    recovered = await asyncio.to_thread(verify_transient_recovered, target)
                except Exception:
                    recovered = False
            if recovered:
                from utils.noise_shield import record_noise_shield_event

                record_noise_shield_event("verified_recovered_transient", 1)
                snap = dict(ev.get("metrics_snapshot") or {}) if isinstance(ev.get("metrics_snapshot"), dict) else {}
                snap["already_recovered"] = True
                ev["metrics_snapshot"] = snap
                ev["severity"] = "info"
            try:
                incident_queue.put_nowait(ev)
            except asyncio.QueueFull:
                logger.warning("incident_queue_full", action="dropping_log_event")
        except asyncio.CancelledError:
            raise

    try:
        while True:
            try:
                # Wait for log events with a timeout to allow cancellation + config checks
                event = await asyncio.wait_for(log_event_queue.get(), timeout=5.0)
                if not run_event.is_set():
                    continue  # Drop event if paused
                if isinstance(event, dict) and event.get("_verify_transient") and len(pending_verify_tasks) < 16:
                    task = asyncio.create_task(_verify_and_forward_transient(event))
                    pending_verify_tasks.add(task)
                    task.add_done_callback(pending_verify_tasks.discard)
                else:
                    if isinstance(event, dict):
                        event.pop("_verify_transient", None)
                    try:
                        incident_queue.put_nowait(event)
                    except asyncio.QueueFull:
                        logger.warning("incident_queue_full", action="dropping_log_event")
            except asyncio.TimeoutError:
                pass

            # Poll bounded journald & Docker container stderr streams every ~50s
            now = time.monotonic()
            if run_event.is_set() and (now - last_workload_poll) >= WORKLOAD_POLL_INTERVAL_SECONDS:
                last_workload_poll = now
                try:
                    await asyncio.to_thread(
                        workload_reader.poll_once,
                        prime_only=not workload_primed,
                    )
                    workload_primed = True
                except Exception as wl_poll_exc:
                    logger.debug("workload_reader_poll_failed", error=str(wl_poll_exc))

            # Periodically check if monitored log files or service identities changed
            if (now - last_config_check) >= CONFIG_CHECK_INTERVAL:
                last_config_check = now
                if os.path.isdir("/var/lib/logxal") and os.access("/var/lib/logxal", os.W_OK):
                    drain_miner.save_snapshot(drain_snapshot_path, force=False)
                new_log_files = set(_build_log_file_list())
                new_identities_fp = _identities_fingerprint()
                if new_log_files != current_log_files or new_identities_fp != current_identities_fp:
                    logger.info(
                        "log_config_changed",
                        added=list(new_log_files - current_log_files),
                        removed=list(current_log_files - new_log_files),
                        identities_changed=(new_identities_fp != current_identities_fp),
                    )
                    observer = await _start_observer(list(new_log_files))
    finally:
        if os.path.isdir("/var/lib/logxal") and os.access("/var/lib/logxal", os.W_OK):
            drain_miner.save_snapshot(drain_snapshot_path, force=True)
        for _vt in list(pending_verify_tasks):
            _vt.cancel()
        if pending_verify_tasks:
            await asyncio.gather(*pending_verify_tasks, return_exceptions=True)
        if observer:
            await _stop_observer_async(observer)
            logger.info("log_watcher_stopped")


async def memory_maintenance_loop(interval_seconds: int = 900) -> None:
    """
    Periodically compact Python heap and request glibc to release unused memory arenas
    back to the OS kernel via malloc_trim. Runs every 15 minutes (900 seconds).
    """
    import gc
    import ctypes

    has_malloc_trim = False
    malloc_trim_func = None
    if os.name == "posix":
        try:
            libc = ctypes.CDLL("libc.so.6")
            if hasattr(libc, "malloc_trim"):
                malloc_trim_func = libc.malloc_trim
                has_malloc_trim = True
        except (OSError, AttributeError):
            pass

    logger.info("memory_maintenance_loop_started", interval=interval_seconds, has_malloc_trim=has_malloc_trim)

    while True:
        await asyncio.sleep(interval_seconds)
        try:
            gc.collect()
            if has_malloc_trim and malloc_trim_func:
                trimmed = malloc_trim_func(0)
                logger.debug("malloc_trim_executed", result=trimmed)
        except Exception as exc:
            logger.debug("memory_maintenance_error", error=str(exc))


class _GracefulShutdown(Exception):
    """Internal sentinel used to terminate the TaskGroup cleanly on SIGTERM/SIGINT."""


async def watchdog_loop() -> None:
    """Send non-blocking systemd WATCHDOG=1 pings over $NOTIFY_SOCKET (AG-07 / AG-12)."""
    interval = get_watchdog_interval_seconds(default_seconds=20.0)
    logger.info("watchdog_loop_started", interval_seconds=interval)
    while True:
        notify_watchdog()
        await asyncio.sleep(interval)


async def _run_supervised_workers(
    worker_factories: list[tuple[str, Any]],
    shutdown_event: asyncio.Event,
) -> int:
    """Supervise core worker coroutines with fail-fast propagation (AG-12).

    Returns 0 on clean shutdown via `shutdown_event`, or 1 if any core worker raises
    an unhandled exception or exits unexpectedly so systemd restarts the daemon cleanly.
    """
    fatal_failure = False

    async def _run_named_worker(name: str, coro) -> None:
        await coro
        if not shutdown_event.is_set():
            raise RuntimeError(f"Core agent worker '{name}' exited unexpectedly")

    async def _await_shutdown() -> None:
        await shutdown_event.wait()
        raise _GracefulShutdown()

    try:
        async with asyncio.TaskGroup() as tg:
            for name, coro in worker_factories:
                tg.create_task(_run_named_worker(name, coro), name=name)
            tg.create_task(_await_shutdown(), name="shutdown")
    except* _GracefulShutdown:
        pass
    except* Exception as eg:
        fatal_failure = True
        for exc in eg.exceptions:
            logger.error("core_worker_fatal_exception", error=str(exc), exc_type=type(exc).__name__)

    return 1 if fatal_failure else 0


async def main() -> int:
    """
    Main agent entry point.
    Starts all concurrent loops under fail-fast TaskGroup supervision and handles graceful shutdown.
    """
    latch_and_scrub_notify_env()
    # Setup logging
    setup_logging(debug=os.getenv("LOGXAL_DEBUG", "").lower() == "true")

    logger.info(
        "agent_starting",
        server_id=config.server_id,
        server_name=config.server_name,
        version=config.agent_version,
        api_url=config.api_url,
    )

    # Record monotonic boot time (immune to NTP wall-clock jumps)
    boot_time = time.monotonic()

    # Create shared HTTP client
    client = create_http_client(config)

    # Create shared dedup tracker
    tracker = DedupTracker()

    # Create shared incident queue (maxsize 500 for buffering during pause)
    incident_queue: asyncio.Queue = asyncio.Queue(maxsize=500)

    # Reconcile any interrupted in-flight commands off the event loop (AG-07)
    reconciled_orphans = await command_journal.areconcile_interrupted_on_startup()
    if reconciled_orphans:
        logger.warning("command_journal_orphans_marked_unknown", count=reconciled_orphans)

    # Create run event for pause/resume
    run_event = asyncio.Event()
    run_event.set()

    # Authenticated startup handshake (transitions pending -> online & syncs config)
    hello_ok = await send_hello(client, config)
    if not hello_ok:
        await sync_config(client, config)

    logger.info(
        "agent_configured",
        processes=len(config.monitored_processes),
        ports=config.monitored_ports,
        log_files=len(config.monitored_log_files),
        whitelist=len(config.command_whitelist),
    )

    # Setup graceful shutdown & clean control-plane revocation exit
    shutdown_event = asyncio.Event()
    revoked_event = asyncio.Event()

    def _signal_handler():
        logger.info("shutdown_signal_received")
        shutdown_event.set()

    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, _signal_handler)
        except NotImplementedError:
            pass

    worker_factories = [
        ("heartbeat", heartbeat_loop(client, config, boot_time, interval=120)),
        ("metrics", metrics_loop(client, config, tracker, incident_queue, run_event, interval=60)),
        ("incidents", incident_loop(client, config, incident_queue, run_event)),
        ("log_monitor", log_monitor_loop(config, incident_queue, run_event)),
        ("security_runtime", security_runtime_loop(config, incident_queue, run_event, dedup_tracker=tracker)),
        (
            "commands",
            command_channel_loop(
                client,
                config,
                run_event,
                shutdown_event=shutdown_event,
                revoked_event=revoked_event,
            ),
        ),
        ("service_rescan", service_rescan_loop(client, config)),
        ("memory_maintenance", memory_maintenance_loop(interval_seconds=900)),
        ("watchdog", watchdog_loop()),
    ]

    # Notify systemd natively via $NOTIFY_SOCKET without spawning a subprocess (AG-07 / AG-12)
    notify_ready("Agent Running")
    logger.info("agent_running", loops=len(worker_factories))

    exit_code = 0
    try:
        exit_code = await _run_supervised_workers(worker_factories, shutdown_event)
        if exit_code == 0 and revoked_event.is_set():
            exit_code = 78
    except asyncio.CancelledError:
        exit_code = 78 if revoked_event.is_set() else 0
    finally:
        logger.info("agent_shutting_down", exit_code=exit_code)
        notify_stopping("Agent Stopping")
        await client.aclose()
        logger.info("agent_stopped", exit_code=exit_code)

    return exit_code


if __name__ == "__main__":
    try:
        sys.exit(asyncio.run(main()))
    except KeyboardInterrupt:
        pass
