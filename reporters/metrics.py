"""
logxal Agent — Metrics Reporter

Collects system metrics every 60 seconds and sends them to the backend.
Also runs anomaly detection against configured thresholds.
"""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING

import httpx

from collectors.system import collect_metrics, get_cpu_count
from collectors.processes import check_processes, check_docker_containers, check_pm2_apps
from collectors.ports import check_ports
from collectors.stack_health import SLOW_PROBE_INCIDENT_TYPES, check_stack_health, probe_stack_health
from utils.dedup import DedupTracker
from utils.logger import get_logger
from utils.noise_shield import consume_noise_shield_delta, restore_noise_shield_delta

if TYPE_CHECKING:
    from config import AgentConfig

logger = get_logger("reporters.metrics")

METRICS_BATCH_SIZE = 3
MAX_METRICS_BUFFER = 5
STACK_HEALTH_SLOW_PROBE_EVERY_N_TICKS = 5  # ~5 minutes at default 60s metrics interval
STACK_HEALTH_BUDGET_SECONDS = 25.0
_DEFAULT_CHECK_STACK_HEALTH = check_stack_health
_DEFAULT_CHECK_DOCKER_CONTAINERS = check_docker_containers
_DEFAULT_CHECK_PM2_APPS = check_pm2_apps


async def send_metrics(
    client: httpx.AsyncClient,
    config: "AgentConfig",
    metrics: dict | list[dict],
    *,
    resolved_dedup_keys: list[str] | None = None,
    noise_shield_counts: dict[str, int] | None = None,
) -> bool:
    """Send one or more metrics snapshots to the backend."""
    try:
        if isinstance(metrics, list):
            payload: dict = {
                "server_id": config.server_id,
                "samples": metrics,
            }
        else:
            payload = {
                "server_id": config.server_id,
                **metrics,
            }
        if resolved_dedup_keys:
            payload["resolved_dedup_keys"] = resolved_dedup_keys[:64]
        if noise_shield_counts:
            payload["noise_shield_counts"] = noise_shield_counts

        resp = await client.post("/agent/metrics", json=payload)

        if resp.status_code == 200:
            logger.debug(
                "metrics_sent",
                samples=len(metrics) if isinstance(metrics, list) else 1,
            )
            return True
        elif resp.status_code == 401:
            logger.error("metrics_auth_failed", status=401)
        else:
            logger.warning(
                "metrics_send_failed",
                status=resp.status_code,
                body=resp.text[:200],
            )

    except httpx.ConnectError:
        logger.warning("metrics_send_failed", reason="connection_refused")
    except httpx.TimeoutException:
        logger.warning("metrics_send_failed", reason="timeout")
    except Exception as e:
        logger.error("metrics_error", error=str(e))
    return False


def evaluate_thresholds(
    metrics: dict,
    config: "AgentConfig",
    tracker: DedupTracker,
) -> list[dict]:
    """
    Evaluate collected metrics against configured thresholds.
    Uses the DedupTracker for 3-check confirmation and cooldown.

    Returns a list of confirmed incident dicts ready for reporting.
    """
    incidents: list[dict] = []

    # --- CPU ---
    cpu = metrics.get("cpu_pct", 0)
    if cpu > config.cpu_crit:
        tracker.record_check("cpu_high")
        if tracker.should_report("cpu_high", "critical"):
            incidents.append({
                "type": "cpu_high",
                "severity": "critical",
                "description": f"CPU usage critically high at {cpu}% (threshold: {config.cpu_crit}%)",
                "metrics_snapshot": metrics,
            })
            tracker.mark_reported("cpu_high", "critical")
    elif cpu > config.cpu_warn:
        tracker.record_check("cpu_high")
        if tracker.should_report("cpu_high", "warning"):
            incidents.append({
                "type": "cpu_high",
                "severity": "warning",
                "description": f"CPU usage elevated at {cpu}% (threshold: {config.cpu_warn}%)",
                "metrics_snapshot": metrics,
            })
            tracker.mark_reported("cpu_high", "warning")
    else:
        tracker.reset_check("cpu_high")

    # --- RAM ---
    ram = metrics.get("ram_pct", 0)
    if ram > config.ram_crit:
        tracker.record_check("ram_high")
        if tracker.should_report("ram_high", "critical"):
            incidents.append({
                "type": "ram_high",
                "severity": "critical",
                "description": f"RAM usage critically high at {ram}% (threshold: {config.ram_crit}%)",
                "metrics_snapshot": metrics,
            })
            tracker.mark_reported("ram_high", "critical")
    elif ram > config.ram_warn:
        tracker.record_check("ram_high")
        if tracker.should_report("ram_high", "warning"):
            incidents.append({
                "type": "ram_high",
                "severity": "warning",
                "description": f"RAM usage elevated at {ram}% (threshold: {config.ram_warn}%)",
                "metrics_snapshot": metrics,
            })
            tracker.mark_reported("ram_high", "warning")
    else:
        tracker.reset_check("ram_high")

    # --- Disk (each partition) ---
    for disk in metrics.get("disk", []):
        mount = disk["mountpoint"]
        pct = disk["pct"]
        metric_key = f"disk_high:{mount}"

        # AGT-M1: Immediate CRITICAL alert on kernel superblock read-only remounts
        ro_key = f"filesystem_readonly:{mount}"
        if disk.get("read_only"):
            if not tracker.is_on_cooldown(ro_key, "critical"):
                incidents.append({
                    "type": "disk_high",
                    "severity": "critical",
                    "description": f"Filesystem remounted read-only on {mount} (I/O or metadata corruption)",
                    "metrics_snapshot": metrics,
                })
                tracker.mark_reported(ro_key, "critical")

        # Inode exhaustion (disk space GB looks healthy while disk writes fail with ENOSPC)
        raw_inodes = metrics.get("inodes_by_mount")
        inodes_map = raw_inodes if isinstance(raw_inodes, dict) else {}
        inode_pct = float(disk.get("inode_pct") or inodes_map.get(mount) or 0.0)
        inode_key = f"disk_inodes:{mount}"
        if inode_pct > 95.0:
            tracker.record_check(inode_key)
            if tracker.should_report(inode_key, "critical"):
                incidents.append({
                    "type": "disk_high",
                    "severity": "critical",
                    "description": f"Inode usage critically high on {mount}: {inode_pct}%",
                    "metrics_snapshot": metrics,
                })
                tracker.mark_reported(inode_key, "critical")
        elif inode_pct > 85.0:
            tracker.record_check(inode_key)
            if tracker.should_report(inode_key, "warning"):
                incidents.append({
                    "type": "disk_high",
                    "severity": "warning",
                    "description": f"Inode usage elevated on {mount}: {inode_pct}%",
                    "metrics_snapshot": metrics,
                })
                tracker.mark_reported(inode_key, "warning")
        else:
            tracker.reset_check(inode_key)

        if pct > config.disk_crit:
            tracker.record_check(metric_key)
            if tracker.should_report(metric_key, "critical"):
                incidents.append({
                    "type": "disk_high",
                    "severity": "critical",
                    "description": (
                        f"Disk usage critically high on {mount}: {pct}% "
                        f"({disk['free_gb']}GB free, threshold: {config.disk_crit}%)"
                    ),
                    "metrics_snapshot": metrics,
                })
                tracker.mark_reported(metric_key, "critical")
        elif pct > config.disk_warn:
            tracker.record_check(metric_key)
            if tracker.should_report(metric_key, "warning"):
                incidents.append({
                    "type": "disk_high",
                    "severity": "warning",
                    "description": (
                        f"Disk usage elevated on {mount}: {pct}% "
                        f"({disk['free_gb']}GB free, threshold: {config.disk_warn}%)"
                    ),
                    "metrics_snapshot": metrics,
                })
                tracker.mark_reported(metric_key, "warning")
        else:
            tracker.reset_check(metric_key)

    # --- Load Average ---
    cpu_count = get_cpu_count()
    load_1 = metrics.get("load_avg_1", 0)

    if load_1 > (4 * cpu_count):
        tracker.record_check("load_high")
        if tracker.should_report("load_high", "critical"):
            incidents.append({
                "type": "cpu_high",
                "severity": "critical",
                "description": (
                    f"Load average critically high: {load_1} "
                    f"(threshold: {4 * cpu_count}× for {cpu_count} CPUs)"
                ),
                "metrics_snapshot": metrics,
            })
            tracker.mark_reported("load_high", "critical")
    elif load_1 > (2 * cpu_count):
        tracker.record_check("load_high")
        if tracker.should_report("load_high", "warning"):
            incidents.append({
                "type": "cpu_high",
                "severity": "warning",
                "description": (
                    f"Load average elevated: {load_1} "
                    f"(threshold: {2 * cpu_count}× for {cpu_count} CPUs)"
                ),
                "metrics_snapshot": metrics,
            })
            tracker.mark_reported("load_high", "warning")
    else:
        tracker.reset_check("load_high")

    # --- Swap (require genuine RAM pressure >75% or extreme swap >95% to avoid cold-swap false alarms) ---
    swap = metrics.get("swap_pct", 0)
    ram_pct = float(metrics.get("ram_pct", 0) or 0.0)
    if (swap > config.swap_crit and ram_pct > 75.0) or swap > 95.0:
        tracker.record_check("swap_high")
        if tracker.should_report("swap_high", "critical"):
            incidents.append({
                "type": "ram_high",
                "severity": "critical",
                "description": f"Swap usage critically high at {swap}% (RAM: {ram_pct}%, threshold: {config.swap_crit}%)",
                "metrics_snapshot": metrics,
            })
            tracker.mark_reported("swap_high", "critical")
    elif swap > config.swap_warn and ram_pct > 65.0:
        tracker.record_check("swap_high")
        if tracker.should_report("swap_high", "warning"):
            incidents.append({
                "type": "ram_high",
                "severity": "warning",
                "description": f"Swap usage elevated at {swap}% (RAM: {ram_pct}%, threshold: {config.swap_warn}%)",
                "metrics_snapshot": metrics,
            })
            tracker.mark_reported("swap_high", "warning")
    else:
        tracker.reset_check("swap_high")

    return incidents


_DEFAULT_SEND_METRICS = send_metrics


async def _send_metrics_compat(
    client: httpx.AsyncClient,
    config: "AgentConfig",
    payload: dict | list[dict],
    resolved_keys: list[str],
) -> bool:
    """Preserve exact 3/4-arg signature for test doubles while attaching recovery & noise-shield deltas."""
    noise_delta = consume_noise_shield_delta() if send_metrics is _DEFAULT_SEND_METRICS else {}
    kwargs: dict = {}
    if resolved_keys:
        kwargs["resolved_dedup_keys"] = list(resolved_keys)
    if noise_delta:
        kwargs["noise_shield_counts"] = noise_delta

    if kwargs and send_metrics is _DEFAULT_SEND_METRICS:
        try:
            ok = await send_metrics(client, config, payload, **kwargs)
        except TypeError:
            kwargs.pop("noise_shield_counts", None)
            ok = await send_metrics(client, config, payload, **kwargs) if kwargs else await send_metrics(client, config, payload)
        if not ok and noise_delta:
            restore_noise_shield_delta(noise_delta)
        return ok
    ok = await send_metrics(client, config, payload)
    if not ok and noise_delta:
        restore_noise_shield_delta(noise_delta)
    return ok


async def metrics_loop(
    client: httpx.AsyncClient,
    config: "AgentConfig",
    tracker: DedupTracker,
    incident_queue: asyncio.Queue,
    run_event: asyncio.Event,
    interval: int = 60,
) -> None:
    """
    Continuous metrics collection + anomaly detection loop.
    Runs every `interval` seconds.
    """
    logger.info("metrics_loop_started", interval=interval)
    buffered_metrics: list[dict] = []
    pending_resolved_keys: list[str] = []
    previously_unhealthy_keys: set[str] = set()
    prev_oom_kills: int | None = None
    tick = 0

    def _collect_recovered_keys(candidate_healthy_keys: list[str], *, sync_all: bool) -> None:
        for k in candidate_healthy_keys:
            if k in previously_unhealthy_keys or sync_all:
                previously_unhealthy_keys.discard(k)
                if k not in pending_resolved_keys:
                    pending_resolved_keys.append(k)

    while True:
        try:
            # Wait if paused
            await run_event.wait()
            tick += 1

            # Collect metrics (non-blocking delta sampling)
            metrics = await asyncio.to_thread(collect_metrics)
            buffered_metrics.append(metrics)
            if len(buffered_metrics) > MAX_METRICS_BUFFER:
                buffered_metrics = buffered_metrics[-MAX_METRICS_BUFFER:]

            # Kernel OOM kill counter delta detection (works on rsyslog-free Ubuntu 24.04 / Debian 12)
            cur_oom = metrics.get("oom_kills_total")
            if isinstance(cur_oom, int):
                if prev_oom_kills is not None and cur_oom > prev_oom_kills:
                    oom_delta = cur_oom - prev_oom_kills
                    if not tracker.is_on_cooldown("kernel_oom_kill", "critical"):
                        try:
                            incident_queue.put_nowait({
                                "type": "oom",
                                "severity": "critical",
                                "description": f"Linux kernel OOM killer terminated {oom_delta} process(es) (total oom_kill={cur_oom})",
                                "metrics_snapshot": metrics,
                            })
                            tracker.mark_reported("kernel_oom_kill", "critical")
                        except asyncio.QueueFull:
                            pass
                prev_oom_kills = cur_oom

            # Cooperative 3-Tier Load Shedding check (avoid shedding probes on normal 1-2 vCPU spikes)
            cpu_count = get_cpu_count()
            load_1 = float(metrics.get("load_avg_1", 0.0))
            ram_pct = float(metrics.get("ram_pct", 0.0))
            normalized_load = load_1 / max(1, cpu_count)
            is_under_pressure = normalized_load > 3.0 or ram_pct > 96.0

            if is_under_pressure:
                logger.warning(
                    "host_resource_pressure_detected",
                    load_1=load_1,
                    ram_pct=ram_pct,
                    action="shedding_tier3_and_throttling_tier2",
                )

            # Tier 1: Core Threshold Anomaly Detection (Always runs)
            threshold_incidents = evaluate_thresholds(metrics, config, tracker)
            for _tinc in threshold_incidents:
                previously_unhealthy_keys.add(f"{_tinc['type']}:general")
            if not tracker._consecutive.get("cpu_high") and not tracker._consecutive.get("load_high"):
                _collect_recovered_keys(["cpu_high:general"], sync_all=False)
            if not tracker._consecutive.get("ram_high") and not tracker._consecutive.get("swap_high"):
                _collect_recovered_keys(["ram_high:general"], sync_all=False)
            if metrics.get("disk") and not any(
                k.startswith("disk_high:") and v > 0 for k, v in tracker._consecutive.items()
            ):
                _collect_recovered_keys(["disk_high:general"], sync_all=False)

            sync_healthy_baseline = tick == 1 or (tick - 1) % STACK_HEALTH_SLOW_PROBE_EVERY_N_TICKS == 0

            # Check storm detection
            for inc in threshold_incidents:
                if not tracker.check_storm(inc["type"]):
                    try:
                        incident_queue.put_nowait(inc)
                    except asyncio.QueueFull:
                        logger.warning("incident_queue_full", action="dropping_threshold_event", type=inc["type"])
                else:
                    logger.warning("incident_suppressed_storm", type=inc["type"])

            # Tier 2: Check processes (/proc iteration is lightweight)
            derived_monitored: list[str] = []
            for identity in getattr(config, "service_identities", []) or []:
                if not isinstance(identity, dict):
                    continue
                manager = identity.get("manager_type")
                service_type = identity.get("service_type")
                raw_meta = identity.get("metadata")
                meta = raw_meta if isinstance(raw_meta, dict) else {}
                if service_type == "docker_compose_service":
                    name = meta.get("container_name") or identity.get("service_name") or identity.get("display_name")
                else:
                    name = identity.get("display_name") or identity.get("service_name")
                if manager == "docker" and name:
                    derived_monitored.append(f"docker:{name}")
                if manager == "pm2" and name:
                    derived_monitored.append(f"pm2:{name}")

            effective_monitored_processes = list(dict.fromkeys(
                list(config.monitored_processes or []) + derived_monitored
            ))

            process_incidents = await asyncio.to_thread(
                check_processes, effective_monitored_processes
            )
            # Build set of down process names for reset logic
            down_process_names = {inc["process_name"] for inc in process_incidents}
            for proc_name in effective_monitored_processes:
                metric_key = f"process:{proc_name}"
                if proc_name not in down_process_names:
                    tracker.reset_check(metric_key)
            _collect_recovered_keys(
                [
                    f"process_down:{proc_name}"
                    for proc_name in effective_monitored_processes
                    if not proc_name.startswith("docker:")
                    and not proc_name.startswith("pm2:")
                    and proc_name not in down_process_names
                ],
                sync_all=sync_healthy_baseline,
            )

            for inc in process_incidents:
                previously_unhealthy_keys.add(f"process_down:{inc['process_name']}")
                metric_key = f"process:{inc['process_name']}"
                tracker.record_check(metric_key)
                if tracker.should_report(metric_key, inc["severity"]):
                    inc["metrics_snapshot"] = metrics
                    if not tracker.check_storm(inc["type"]):
                        try:
                            incident_queue.put_nowait(inc)
                        except asyncio.QueueFull:
                            logger.warning("incident_queue_full", action="dropping_process_event", process=inc["process_name"])
                            continue
                        tracker.mark_reported(metric_key, inc["severity"])

            # Conditional checks: Under pressure, keep lightweight docker container checks on every 2nd tick
            # so OOM-killed containers during memory storms are still detected.
            docker_incidents: list[dict] = []
            if not is_under_pressure or (tick % 2 == 0):
                docker_incidents = await asyncio.to_thread(check_docker_containers, effective_monitored_processes)
                down_docker_names = {inc["process_name"] for inc in docker_incidents}
                # Reset dedup for docker containers that recovered
                for key in list(tracker._consecutive.keys()):
                    if key.startswith("docker:") and key not in down_docker_names:
                        tracker.reset_check(key)
                if check_docker_containers is _DEFAULT_CHECK_DOCKER_CONTAINERS:
                    from collectors.processes import docker_health_query_succeeded
                    docker_query_ok = docker_health_query_succeeded()
                else:
                    docker_query_ok = not any(
                        inc.get("type") == "monitoring_permission_denied" for inc in docker_incidents
                    )
                healthy_docker_keys: list[str] = []
                if docker_query_ok:
                    healthy_docker_keys.append("monitoring_permission_denied:docker")
                    for proc_name in effective_monitored_processes:
                        if proc_name.startswith("docker:") and proc_name not in down_docker_names:
                            healthy_docker_keys.extend([
                                f"process_down:{proc_name}",
                                f"docker_unhealthy:{proc_name}",
                                f"docker_restart_loop:{proc_name}",
                            ])
                _collect_recovered_keys(healthy_docker_keys, sync_all=sync_healthy_baseline)

                for inc in docker_incidents:
                    previously_unhealthy_keys.add(f"{inc['type']}:{inc['process_name']}")
                    metric_key = inc["process_name"]
                    is_perm_denied = inc.get("type") == "monitoring_permission_denied"
                    if is_perm_denied:
                        should_emit = True
                    else:
                        tracker.record_check(metric_key)
                        should_emit = tracker.should_report(metric_key, inc["severity"])
                    if should_emit:
                        inc["metrics_snapshot"] = metrics
                        if not tracker.check_storm(inc["type"]):
                            try:
                                incident_queue.put_nowait(inc)
                            except asyncio.QueueFull:
                                logger.warning("incident_queue_full", action="dropping_docker_event", container=inc["process_name"])
                                continue
                            if not is_perm_denied:
                                tracker.mark_reported(metric_key, inc["severity"])

            # Check PM2 apps
            pm2_incidents: list[dict] = []
            if not is_under_pressure:
                pm2_incidents = await asyncio.to_thread(check_pm2_apps, effective_monitored_processes)
                down_pm2_names = {inc["process_name"] for inc in pm2_incidents}
                for key in list(tracker._consecutive.keys()):
                    if key.startswith("pm2:") and key not in down_pm2_names:
                        tracker.reset_check(key)
                if check_pm2_apps is _DEFAULT_CHECK_PM2_APPS:
                    from collectors.processes import pm2_health_query_succeeded
                    pm2_query_ok = pm2_health_query_succeeded()
                else:
                    pm2_query_ok = True
                if pm2_query_ok:
                    _collect_recovered_keys(
                        [
                            f"process_down:{proc_name}"
                            for proc_name in effective_monitored_processes
                            if proc_name.startswith("pm2:") and proc_name not in down_pm2_names
                        ],
                        sync_all=sync_healthy_baseline,
                    )

                for inc in pm2_incidents:
                    previously_unhealthy_keys.add(f"process_down:{inc['process_name']}")
                    metric_key = inc["process_name"]
                    tracker.record_check(metric_key)
                    if tracker.should_report(metric_key, inc["severity"]):
                        inc["metrics_snapshot"] = metrics
                        if not tracker.check_storm(inc["type"]):
                            try:
                                incident_queue.put_nowait(inc)
                            except asyncio.QueueFull:
                                logger.warning("incident_queue_full", action="dropping_pm2_event", app=inc["process_name"])
                                continue
                            tracker.mark_reported(metric_key, inc["severity"])

            # Check ports (every metrics cycle)
            derived_ports: list[int] = []
            for identity in getattr(config, "service_identities", []) or []:
                if not isinstance(identity, dict):
                    continue
                if identity.get("service_type") == "docker_compose_service":
                    # Bridge-network Compose containers listen internally rather than on 127.0.0.1
                    continue
                raw_ports = identity.get("ports")
                ports = raw_ports if isinstance(raw_ports, (list, tuple)) else []
                for p in ports:
                    try:
                        derived_ports.append(int(p))
                    except (TypeError, ValueError):
                        continue

            effective_ports = sorted(set(list(config.monitored_ports or []) + derived_ports))

            port_incidents = await asyncio.to_thread(
                check_ports, effective_ports
            )
            # Build set of down ports for reset logic
            down_ports = {inc["port"] for inc in port_incidents}
            for port in effective_ports:
                metric_key = f"port:{port}"
                if port not in down_ports:
                    tracker.reset_check(metric_key)
            _collect_recovered_keys(
                [f"port_down:{port}" for port in effective_ports if port not in down_ports],
                sync_all=sync_healthy_baseline,
            )

            for inc in port_incidents:
                previously_unhealthy_keys.add(f"port_down:{inc['port']}")
                metric_key = f"port:{inc['port']}"
                tracker.record_check(metric_key)
                if tracker.should_report(metric_key, inc["severity"]):
                    inc["metrics_snapshot"] = metrics
                    if not tracker.check_storm(inc["type"]):
                        try:
                            incident_queue.put_nowait(inc)
                        except asyncio.QueueFull:
                            logger.warning("incident_queue_full", action="dropping_port_event", port=inc["port"])
                            continue
                        tracker.mark_reported(metric_key, inc["severity"])

            # LOGXAL-068: Flush buffered metrics BEFORE blocking Tier-3 stack health probes
            # so slow pg_isready / HTTP health timeouts cannot stall the 60s metrics flush cadence.
            should_flush_pre = len(buffered_metrics) >= METRICS_BATCH_SIZE or bool(
                threshold_incidents
                or process_incidents
                or docker_incidents
                or pm2_incidents
                or port_incidents
                or pending_resolved_keys
            )
            if should_flush_pre and buffered_metrics:
                batch_payload = buffered_metrics if len(buffered_metrics) > 1 else buffered_metrics[0]
                resolved_chunk = pending_resolved_keys[:64]
                if await _send_metrics_compat(client, config, batch_payload, resolved_chunk):
                    buffered_metrics.clear()
                    del pending_resolved_keys[:len(resolved_chunk)]

            # Tier 3: Stack Health Probes (Shed completely under system load; bounded deadline budget)
            stack_incidents: list[dict] = []
            healthy_stack_keys: list[str] = []
            if not is_under_pressure:
                run_slow_stack_probes = (
                    tick == 1 or (tick - 1) % STACK_HEALTH_SLOW_PROBE_EVERY_N_TICKS == 0
                )
                stack_probe_timed_out = False

                def _run_tier3_stack_probe(
                    run_slow: bool = run_slow_stack_probes,
                ) -> tuple[list[dict], list[str]]:
                    if check_stack_health is _DEFAULT_CHECK_STACK_HEALTH:
                        return probe_stack_health(config, include_slow_probes=run_slow)
                    return check_stack_health(config, include_slow_probes=run_slow), []

                try:
                    stack_incidents, healthy_stack_keys = await asyncio.wait_for(
                        asyncio.to_thread(_run_tier3_stack_probe),
                        timeout=STACK_HEALTH_BUDGET_SECONDS,
                    )
                except asyncio.TimeoutError:
                    logger.warning("stack_health_probe_budget_exceeded", timeout_seconds=STACK_HEALTH_BUDGET_SECONDS)
                    stack_incidents = []
                    healthy_stack_keys = []
                    stack_probe_timed_out = True

                _collect_recovered_keys(healthy_stack_keys, sync_all=True)

                if not stack_probe_timed_out:
                    down_stack_keys = set()
                    for inc in stack_incidents:
                        if inc.get("type") == "monitoring_permission_denied":
                            continue
                        key_part = inc.get("process_name") or inc.get("port") or "global"
                        down_stack_keys.add(f"health:{inc['type']}:{key_part}")

                    for key in list(tracker._consecutive.keys()):
                        if not key.startswith("health:") or key in down_stack_keys:
                            continue
                        if not run_slow_stack_probes:
                            # key format is "health:{incident_type}:{key_part}"
                            parts = key.split(":", 2)
                            inc_type = parts[1] if len(parts) >= 2 else ""
                            if inc_type in SLOW_PROBE_INCIDENT_TYPES:
                                continue
                        tracker.reset_check(key)

                _DETERMINISTIC_SLOW_INCIDENTS = frozenset({
                    "nginx_bad_config",
                    "apache_bad_config",
                    "ufw_inactive",
                    "tls_cert_expiring",
                    "docker_daemon_unavailable",
                })
                for inc in stack_incidents:
                    stack_basis = inc.get("process_name") or inc.get("port") or "general"
                    previously_unhealthy_keys.add(f"{inc['type']}:{stack_basis}")
                    is_self_throttled_advisory = inc.get("type") == "monitoring_permission_denied"
                    is_deterministic_slow = inc.get("type") in _DETERMINISTIC_SLOW_INCIDENTS
                    key_part = inc.get("process_name") or inc.get("port") or "global"
                    metric_key = f"health:{inc['type']}:{key_part}"
                    if is_self_throttled_advisory:
                        should_emit = True
                    elif is_deterministic_slow:
                        tracker.record_check(metric_key)
                        should_emit = not tracker.is_on_cooldown(metric_key, inc["severity"])
                    else:
                        tracker.record_check(metric_key)
                        should_emit = tracker.should_report(metric_key, inc["severity"])
                    if should_emit:
                        snapshot = dict(metrics)
                        signals = inc.get("health_signals")
                        if isinstance(signals, dict):
                            snapshot["health_signals"] = signals
                        inc["metrics_snapshot"] = snapshot
                        if not tracker.check_storm(inc["type"]):
                            try:
                                incident_queue.put_nowait(inc)
                            except asyncio.QueueFull:
                                logger.warning("incident_queue_full", action="dropping_stack_health_event", type=inc.get("type"))
                                continue
                            if not is_self_throttled_advisory:
                                tracker.mark_reported(metric_key, inc["severity"])

            if (stack_incidents or pending_resolved_keys) and (buffered_metrics or pending_resolved_keys):
                batch_payload = (
                    (buffered_metrics if len(buffered_metrics) > 1 else buffered_metrics[0])
                    if buffered_metrics
                    else metrics
                )
                resolved_chunk = pending_resolved_keys[:64]
                if await _send_metrics_compat(client, config, batch_payload, resolved_chunk):
                    buffered_metrics.clear()
                    del pending_resolved_keys[:len(resolved_chunk)]

            if len(previously_unhealthy_keys) > 500:
                previously_unhealthy_keys = set(list(previously_unhealthy_keys)[-250:])

        except Exception as e:
            logger.error("metrics_loop_error", error=str(e))

        await asyncio.sleep(interval)
