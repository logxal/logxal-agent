"""
logxal Agent — Incident Reporter

Consumes incidents from the queue and reports them to the backend
via POST /agent/incident. Handles both threshold-based and log-based incidents.
"""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone
from typing import TYPE_CHECKING

import httpx

from utils.logger import get_logger
from utils.restart_grace import build_host_context_snapshot
from utils.spool import spool

if TYPE_CHECKING:
    from config import AgentConfig

logger = get_logger("reporters.incidents")


_NON_RETRYABLE_STATUS_CODES = frozenset({400, 403, 404, 405, 409, 413, 422})
_last_retry_after_seconds: float = 0.0


def _parse_retry_after(header_val: str | None) -> float:
    if not header_val:
        return 0.0
    try:
        return max(1.0, min(float(header_val.strip()), 60.0))
    except (TypeError, ValueError):
        return 0.0


async def _post_incident(
    client: httpx.AsyncClient,
    config: "AgentConfig",
    incident: dict,
) -> str:
    """Send a single incident and classify outcome as 'sent', 'drop', or 'retry'."""
    global _last_retry_after_seconds
    _last_retry_after_seconds = 0.0
    try:
        occurred_at = incident.get("timestamp") or datetime.now(timezone.utc).isoformat()
        raw_snap = incident.get("metrics_snapshot")
        if isinstance(raw_snap, dict):
            cleaned_snap = {k: v for k, v in raw_snap.items() if not str(k).startswith("_")}
        else:
            cleaned_snap = {}
        if "host_context" not in cleaned_snap:
            try:
                host_ctx = await asyncio.to_thread(build_host_context_snapshot)
                candidate = {**cleaned_snap, "host_context": host_ctx}
                if len(candidate) <= 64 and len(json.dumps(candidate, default=str)) <= 30_000:
                    cleaned_snap = candidate
            except Exception:
                pass
        payload = {
            "server_id": config.server_id,
            "type": incident.get("type", "unknown"),
            "severity": incident.get("severity", "warning"),
            "description": incident.get("description", ""),
            "metrics_snapshot": (cleaned_snap or None),
            "log_context": incident.get("log_context"),
            "process_name": incident.get("process_name"),
            "port": incident.get("port"),
            "timestamp": occurred_at,
            "tta_detected_at": incident.get("tta_detected_at"),
        }

        resp = await client.post("/agent/incident", json=payload)

        if resp.status_code == 200:
            logger.info(
                "incident_reported",
                type=payload["type"],
                severity=payload["severity"],
            )
            return "sent"
        if resp.status_code in _NON_RETRYABLE_STATUS_CODES:
            logger.warning(
                "incident_rejected_non_retryable",
                status=resp.status_code,
                type=payload["type"],
                body=resp.text[:200],
            )
            return "drop"
        if resp.status_code == 401:
            logger.error("incident_auth_failed", status=401)
        elif resp.status_code == 429:
            retry_after = _parse_retry_after(resp.headers.get("Retry-After") if hasattr(resp, "headers") else None)
            _last_retry_after_seconds = retry_after or 10.0
            logger.warning("incident_rate_limited", status=429, retry_after_s=_last_retry_after_seconds)
        else:
            logger.warning(
                "incident_report_failed",
                status=resp.status_code,
                body=resp.text[:200],
            )

    except httpx.ConnectError:
        logger.warning("incident_report_failed", reason="connection_refused")
    except httpx.TimeoutException:
        logger.warning("incident_report_failed", reason="timeout")
    except Exception as e:
        logger.error("incident_report_error", error=str(e))

    return "retry"


async def report_incident(
    client: httpx.AsyncClient,
    config: "AgentConfig",
    incident: dict,
) -> bool:
    """
    Send a single incident to the backend.

    Args:
        client: shared httpx async client
        config: agent configuration
        incident: incident dict with type, severity, description, etc.

    Returns:
        True if successfully reported, False otherwise.
    """
    return (await _post_incident(client, config, incident)) == "sent"


async def _spool_count() -> int:
    if hasattr(spool, "acount"):
        return await spool.acount()
    return await asyncio.to_thread(spool.count)


async def _spool_pop_batch(limit: int = 5) -> list[tuple[int, dict]]:
    if hasattr(spool, "apop_batch"):
        return await spool.apop_batch(limit=limit)
    return await asyncio.to_thread(spool.pop_batch, limit)


async def _spool_delete_batch(ids: list[int]) -> None:
    if hasattr(spool, "adelete_batch"):
        await spool.adelete_batch(ids)
    else:
        await asyncio.to_thread(spool.delete_batch, ids)


async def _spool_enqueue(incident: dict) -> bool:
    if hasattr(spool, "aenqueue"):
        return await spool.aenqueue(incident)
    return await asyncio.to_thread(spool.enqueue, incident)


async def _drain_spool_batch(
    client: httpx.AsyncClient,
    config: "AgentConfig",
    *,
    idle: bool = False,
) -> None:
    """Drain up to 5 spooled incidents, purging delivered rows and permanent 400/422 poison pills."""
    if await _spool_count() <= 0:
        return
    spool_items = await _spool_pop_batch(limit=5)
    handled_ids: list[int] = []
    sent_count = 0
    dropped_count = 0
    for row_id, spooled_inc in spool_items:
        outcome = await _post_incident(client, config, spooled_inc)
        if outcome == "sent":
            handled_ids.append(row_id)
            sent_count += 1
        elif outcome == "drop":
            logger.warning(
                "spooled_incident_dropped_non_retryable",
                row_id=row_id,
                type=spooled_inc.get("type"),
                severity=spooled_inc.get("severity"),
            )
            handled_ids.append(row_id)
            dropped_count += 1
        else:
            if hasattr(spool, "arecord_retry_failure"):
                await spool.arecord_retry_failure(row_id)
            elif hasattr(spool, "record_retry_failure"):
                await asyncio.to_thread(spool.record_retry_failure, row_id)
            if _last_retry_after_seconds > 0:
                await asyncio.sleep(_last_retry_after_seconds)
            break  # Backend still unreachable
        await asyncio.sleep(0.2)
    if handled_ids:
        await _spool_delete_batch(handled_ids)
        logger.info(
            "spool_drained_batch_on_idle" if idle else "spool_drained_batch",
            count=len(handled_ids),
            sent=sent_count,
            dropped=dropped_count,
        )


async def incident_loop(
    client: httpx.AsyncClient,
    config: "AgentConfig",
    incident_queue: asyncio.Queue,
    run_event: asyncio.Event,
) -> None:
    """
    Continuous incident consumer loop.
    Reads incidents from the in-memory queue and reports them to the backend.
    If the backend is down or unreachable, incidents are automatically diverted
    to the bounded on-disk SQLite spool (/var/log/logxal/spool.db).
    When backend connectivity is healthy, backlogged incidents from the spool are
    drained in rate-limited batches.
    """
    logger.info("incident_loop_started")

    while True:
        try:
            # Wait if paused, UNLESS there are still incidents queued or spooled
            if not run_event.is_set() and incident_queue.empty() and await _spool_count() == 0:
                await run_event.wait()

            incident: dict | None = None
            try:
                # Wait for an in-memory incident with a 30s timeout to allow background spool draining
                incident = await asyncio.wait_for(incident_queue.get(), timeout=30.0)
            except asyncio.TimeoutError:
                # No new in-memory incidents; attempt to drain offline spool if items exist
                await _drain_spool_batch(client, config, idle=True)
                continue

            # Stamp original occurrence timestamp before sending/spooling
            if not isinstance(incident, dict):
                incident_queue.task_done()
                continue
            if not incident.get("timestamp"):
                incident["timestamp"] = datetime.now(timezone.utc).isoformat()

            # Report in-memory incident
            outcome = await _post_incident(client, config, incident)

            if outcome == "sent":
                # Drain backlogged incidents from offline spool
                await _drain_spool_batch(client, config, idle=False)
            elif outcome == "drop":
                logger.warning(
                    "incident_dropped_non_retryable",
                    type=incident.get("type"),
                    severity=incident.get("severity"),
                )
            else:
                # Backend failed — divert to offline SQLite spool instead of permanently dropping
                enqueued = await _spool_enqueue(incident)
                if enqueued:
                    logger.warning(
                        "incident_diverted_to_offline_spool",
                        type=incident.get("type"),
                        severity=incident.get("severity"),
                    )
                else:
                    logger.error("incident_spool_full_dropped", type=incident.get("type"))
                # Honor Retry-After on 429 or back off briefly during backend downtime
                backoff_s = _last_retry_after_seconds if _last_retry_after_seconds > 0 else 2.0
                await asyncio.sleep(backoff_s)

            incident_queue.task_done()

        except asyncio.CancelledError:
            logger.info("incident_loop_cancelled")
            raise
        except Exception as e:
            logger.error("incident_loop_error", error=str(e))
            await asyncio.sleep(1)
