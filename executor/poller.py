"""
logxal Agent — Command Poller

Polls /agent/commands/pending every 10 seconds for approved commands.
Validates each command against the whitelist, executes safe ones,
and reports results back to the backend.
"""

from __future__ import annotations

import asyncio
import errno
import json
import os
import stat
import subprocess
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Awaitable, Callable, Optional

import httpx
from executor.whitelist import (
    CONTAINMENT_ACTION_TYPES,
    is_command_whitelisted,
    validate_containment_action,
)
from executor.runner import (
    CommandResult,
    _redact_command_for_log,
    execute_command,
    execute_command_streaming,
    execute_containment_action,
)
from utils.logger import get_logger
from utils.redactor import scrub_secrets
from utils.runtime_policy import LOCAL_POLICY_VERSION, is_remote_actions_disabled
from utils.spool import command_journal
from utils.systemd_notify import notify_status

if TYPE_CHECKING:
    from config import AgentConfig

logger = get_logger("executor.poller")
CLAIM_RENEW_INTERVAL_SECONDS = 30
_UNINSTALL_WRAPPER_PATH = "/var/log/logxal/logxal-uninstall-wrapper.sh"
_UNINSTALL_CLEANUP_HELPER = "/opt/logxal/logxal-agent/sudoers-ops/op_uninstall_cleanup.sh"


def _write_and_spawn_uninstall_wrapper(
    wrapper_path: str = _UNINSTALL_WRAPPER_PATH,
    pid: int | None = None,
) -> bool:
    """Create the self-destruct uninstall wrapper with O_NOFOLLOW + 0o700 mode and spawn it."""
    target_pid = pid if pid is not None else os.getpid()
    notify_status("Agent Uninstalled (Config Wiped)")
    # AG-12: Use root-owned sudoers helper to wipe root-owned /etc/logxal/config.env
    wrapper_content = (
        "#!/bin/sh\n"
        "sleep 3\n"
        f"sudo -n {_UNINSTALL_CLEANUP_HELPER} 2>/dev/null || rm -f /etc/logxal/config.env\n"
        f"kill -TERM {target_pid}\n"
        f"rm -f {wrapper_path}\n"
    )
    if os.path.islink(wrapper_path):
        logger.error("uninstall_wrapper_symlink_denied", wrapper_path=wrapper_path)
        return False
    old_umask = os.umask(0o077)
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(wrapper_path, flags, 0o700)
        with os.fdopen(fd, "w", encoding="utf-8") as wf:
            wf.write(wrapper_content)
        os.chmod(wrapper_path, stat.S_IRWXU)
        subprocess.Popen(
            ["/bin/sh", wrapper_path],
            start_new_session=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            shell=False,
        )
        return True
    except OSError as e:
        if getattr(e, "errno", None) == errno.ELOOP:
            logger.error("uninstall_wrapper_symlink_denied", wrapper_path=wrapper_path)
        else:
            logger.error("uninstall_wrapper_failed", error=str(e))
        return False
    except Exception as e:
        logger.error("uninstall_wrapper_failed", error=str(e))
        return False
    finally:
        os.umask(old_umask)


async def poll_commands(
    client: httpx.AsyncClient,
    config: "AgentConfig",
) -> tuple[list[dict], str]:
    """
    Poll the backend for pending commands.

    Returns:
        Tuple of (commands list, server status string).
    """
    try:
        resp = await client.get("/agent/commands/pending")

        if resp.status_code == 200:
            data = resp.json()
            commands = data.get("commands", [])
            server_status = data.get("server_status", "online")
            if commands:
                logger.info("commands_received", count=len(commands))
            return commands, server_status
        elif resp.status_code == 401:
            logger.error("command_poll_auth_failed", status=401)
        elif resp.status_code == 204:
            # No pending commands — normal
            pass
        else:
            logger.debug("command_poll_response", status=resp.status_code)

    except httpx.ConnectError:
        logger.debug("command_poll_failed", reason="connection_refused")
    except httpx.TimeoutException:
        logger.debug("command_poll_failed", reason="timeout")
    except Exception as e:
        logger.error("command_poll_error", error=str(e))

    return [], "unknown"


async def _spool_enqueue_pending_result(
    command_id: str,
    approval_token: str,
    payload: dict,
    lease_token: str | None = None,
    claim_nonce: str | None = None,
) -> None:
    if hasattr(command_journal, "aenqueue_pending_result"):
        await command_journal.aenqueue_pending_result(
            command_id, approval_token, payload, lease_token, claim_nonce
        )
    elif hasattr(command_journal, "enqueue_pending_result"):
        await asyncio.to_thread(
            command_journal.enqueue_pending_result,
            command_id,
            approval_token,
            payload,
            lease_token,
            claim_nonce,
        )


async def _spool_pop_pending_results(limit: int = 20) -> list[dict]:
    if hasattr(command_journal, "apop_pending_results"):
        return await command_journal.apop_pending_results(limit)
    if hasattr(command_journal, "pop_pending_results"):
        return await asyncio.to_thread(command_journal.pop_pending_results, limit)
    return []


async def _spool_delete_pending_result(command_id: str) -> None:
    if hasattr(command_journal, "adelete_pending_result"):
        await command_journal.adelete_pending_result(command_id)
    elif hasattr(command_journal, "delete_pending_result"):
        await asyncio.to_thread(command_journal.delete_pending_result, command_id)


async def _journal_is_active(command_id: str) -> bool:
    if hasattr(command_journal, "ais_active"):
        return await command_journal.ais_active(command_id)
    if hasattr(command_journal, "is_active"):
        return await asyncio.to_thread(command_journal.is_active, command_id)
    return False


async def drain_pending_results(client: httpx.AsyncClient, limit: int = 20) -> int:
    """Drain transiently failed command results persisted in SQLite."""
    if not hasattr(client, "post"):
        return 0
    rows = await _spool_pop_pending_results(limit)
    if not rows:
        return 0
    drained = 0
    for row in rows:
        cmd_id = str(row.get("command_id") or "")
        payload = row.get("payload")
        if not cmd_id or not isinstance(payload, dict):
            if cmd_id:
                await _spool_delete_pending_result(cmd_id)
            continue
        try:
            resp = await client.post("/agent/command/result", json=payload)
            if resp.status_code == 200:
                await _spool_delete_pending_result(cmd_id)
                drained += 1
                logger.info("pending_result_drained", command_id=cmd_id)
            elif resp.status_code in (400, 404, 409, 422) or (
                resp.status_code < 500 and resp.status_code != 429
            ):
                await _spool_delete_pending_result(cmd_id)
                logger.warning(
                    "pending_result_dropped_permanent",
                    command_id=cmd_id,
                    status=resp.status_code,
                )
            else:
                logger.warning(
                    "pending_result_drain_deferred",
                    command_id=cmd_id,
                    status=resp.status_code,
                )
                break
        except Exception as exc:
            logger.warning("pending_result_drain_error", command_id=cmd_id, error=str(exc))
            break
    return drained


async def report_result(
    client: httpx.AsyncClient,
    command_id: str,
    approval_token: str,
    result: "CommandResult",
    lease_token: str | None = None,
    claim_nonce: str | None = None,
) -> bool:
    """Report command execution result back to backend; spool transiently undelivered results."""
    payload = {
        "command_id": command_id,
        "approval_token": approval_token,
        "lease_token": lease_token,
        "claim_nonce": claim_nonce,
        "exit_code": result.exit_code,
        "stdout": scrub_secrets(result.stdout or ""),
        "stderr": scrub_secrets(result.stderr or ""),
        "executed_at": result.executed_at,
        "execution_duration_ms": result.execution_duration_ms,
    }
    backoffs = (0.5, 1.5, 4.0)
    transient_failure = False
    for attempt in range(len(backoffs) + 1):
        try:
            resp = await client.post("/agent/command/result", json=payload)
            if resp.status_code == 200:
                logger.info(
                    "result_reported",
                    command_id=command_id,
                    exit_code=result.exit_code,
                )
                return True
            if resp.status_code in (400, 404, 409, 422) or (
                resp.status_code < 500 and resp.status_code != 429
            ):
                logger.warning(
                    "result_report_failed",
                    command_id=command_id,
                    status=resp.status_code,
                )
                return False
            transient_failure = True
            logger.warning(
                "result_report_retry",
                command_id=command_id,
                status=resp.status_code,
                attempt=attempt + 1,
            )
        except Exception as e:
            transient_failure = True
            if attempt >= len(backoffs):
                logger.error(
                    "result_report_error",
                    command_id=command_id,
                    error=str(e),
                )
                break
            logger.warning(
                "result_report_error_retry",
                command_id=command_id,
                attempt=attempt + 1,
                error=str(e),
            )
        if attempt < len(backoffs):
            await asyncio.sleep(backoffs[attempt])

    if transient_failure:
        await _spool_enqueue_pending_result(
            command_id,
            approval_token,
            payload,
            lease_token=lease_token,
            claim_nonce=claim_nonce,
        )
    return False


async def _journal_try_begin(command_id: str, claim_nonce: str | None = None) -> tuple[bool, Optional[dict]]:
    if hasattr(command_journal, "atry_begin"):
        return await command_journal.atry_begin(command_id, claim_nonce)
    return await asyncio.to_thread(command_journal.try_begin, command_id, claim_nonce)


async def _journal_mark_completed(command_id: str, result_dict: Optional[dict] = None) -> None:
    if hasattr(command_journal, "amark_completed"):
        await command_journal.amark_completed(command_id, result_dict)
    else:
        await asyncio.to_thread(command_journal.mark_completed, command_id, result_dict)


async def _complete_and_report(
    client: httpx.AsyncClient,
    command_id: str,
    approval_token: str,
    result: "CommandResult",
    lease_token: str | None = None,
    claim_nonce: str | None = None,
) -> None:
    """Persist completion in local SQLite journal before reporting scrubbed result."""
    await _journal_mark_completed(
        command_id,
        {
            "exit_code": result.exit_code,
            "stdout": scrub_secrets(result.stdout or ""),
            "stderr": scrub_secrets(result.stderr or ""),
            "executed_at": result.executed_at,
            "execution_duration_ms": result.execution_duration_ms,
            "success": result.success,
        },
    )
    await report_result(client, command_id, approval_token, result, lease_token, claim_nonce=claim_nonce)


async def report_rejection(
    client: httpx.AsyncClient,
    command_id: str,
    approval_token: str,
    reason: str,
    lease_token: str | None = None,
    claim_nonce: str | None = None,
) -> bool:
    """Report a command rejection to backend, spooling on transient failures."""
    payload = {
        "command_id": command_id,
        "approval_token": approval_token,
        "lease_token": lease_token,
        "claim_nonce": claim_nonce,
        "exit_code": -1,
        "stdout": "",
        "stderr": scrub_secrets(f"SECURITY REJECTION: {reason}"),
        "executed_at": "",
        "execution_duration_ms": 0,
    }
    backoffs = (0.5, 1.5, 4.0)
    transient_failure = False
    for attempt in range(len(backoffs) + 1):
        try:
            resp = await client.post("/agent/command/result", json=payload)
            if resp.status_code == 200:
                logger.warning(
                    "command_rejected",
                    command_id=command_id,
                    reason=reason,
                    reported=True,
                )
                return True
            if resp.status_code in (400, 401, 403, 404, 409, 422) or (
                resp.status_code < 500 and resp.status_code != 429
            ):
                logger.warning(
                    "command_rejected",
                    command_id=command_id,
                    reason=reason,
                    reported=False,
                    status=resp.status_code,
                )
                return False
            transient_failure = True
            logger.warning(
                "rejection_report_retry",
                command_id=command_id,
                status=resp.status_code,
                attempt=attempt + 1,
            )
        except Exception as e:
            transient_failure = True
            if attempt >= len(backoffs):
                logger.error(
                    "rejection_report_error",
                    command_id=command_id,
                    error=str(e),
                )
                break
            logger.warning(
                "rejection_report_retry_exception",
                command_id=command_id,
                attempt=attempt + 1,
                error=str(e),
            )
        if attempt < len(backoffs):
            await asyncio.sleep(backoffs[attempt])

    if transient_failure:
        await _spool_enqueue_pending_result(
            command_id,
            approval_token,
            payload,
            lease_token=lease_token,
            claim_nonce=claim_nonce,
        )
    return False


async def renew_command_lease(
    client: httpx.AsyncClient,
    command_id: str,
    approval_token: str,
    lease_token: str,
) -> bool:
    try:
        resp = await client.post(
            "/agent/command/lease",
            json={
                "command_id": command_id,
                "approval_token": approval_token,
                "lease_token": lease_token,
            },
            timeout=5.0,
        )
        return resp.status_code == 200 and resp.json().get("status") == "renewed"
    except Exception as e:
        logger.warning("command_lease_renew_failed", command_id=command_id, error=str(e))
        return False


async def _command_lease_loop(
    client: httpx.AsyncClient,
    command_id: str,
    approval_token: str,
    lease_token: str,
    stop_event: asyncio.Event,
    cancel_event: Optional[asyncio.Event] = None,
) -> None:
    consecutive_failures = 0
    while not stop_event.is_set():
        try:
            await asyncio.wait_for(
                stop_event.wait(),
                timeout=CLAIM_RENEW_INTERVAL_SECONDS,
            )
            break
        except asyncio.TimeoutError:
            renewed = False
            for retry_idx in range(3):
                if stop_event.is_set():
                    return
                renewed = await renew_command_lease(
                    client,
                    command_id,
                    approval_token,
                    lease_token,
                )
                if renewed:
                    break
                if retry_idx < 2:
                    try:
                        await asyncio.wait_for(stop_event.wait(), timeout=1.0)
                        return
                    except asyncio.TimeoutError:
                        pass
            if renewed:
                consecutive_failures = 0
            else:
                consecutive_failures += 1
                logger.warning(
                    "command_lease_renew_missed",
                    command_id=command_id,
                    consecutive_failures=consecutive_failures,
                )
                if consecutive_failures >= 2:
                    logger.warning("command_lease_lost", command_id=command_id)
                    if cancel_event is not None:
                        cancel_event.set()
                    break


async def report_log_chunk_http(
    client: httpx.AsyncClient,
    command_id: str,
    chunk: str,
    seq: int,
) -> None:
    """HTTP fallback for streaming incremental build/command log chunks."""
    try:
        await client.post(
            f"/agent/command/{command_id}/log",
            json={"chunk": chunk, "seq": seq, "stream": "stdout"},
        )
    except Exception as exc:
        logger.debug("http_log_chunk_failed", command_id=command_id, seq=seq, error=str(exc))


_ALLOWED_DEPLOY_JOB_ACTIONS = frozenset({
    "bootstrap_proxy",
    "stop_app",
    "destroy_app",
    "runtime_logs",
    "restart_app",
    "probe_or_retry_ssl",
    "build_and_cutover",
    "rollback_cached_image",
    "update_route",
    "deploy_template",
})


async def _fetch_command_secrets(
    client: httpx.AsyncClient,
    command_id: str,
    approval_token: str,
    lease_token: str | None,
    claim_nonce: str | None,
) -> tuple[bool, dict | None]:
    """Retrieve one-time command secrets only AFTER local command/path validation succeeds."""
    try:
        sec_resp = await client.post(f"/agent/command/{command_id}/secrets")
        if sec_resp.status_code != 200:
            raise RuntimeError(f"Secret retrieval HTTP {sec_resp.status_code}")
        sec_payload = sec_resp.json().get("secrets")
        if not isinstance(sec_payload, dict):
            raise RuntimeError("Malformed secret payload")
        return True, sec_payload
    except Exception as sec_exc:
        now = datetime.now(timezone.utc).isoformat()
        await _complete_and_report(
            client,
            command_id,
            approval_token,
            CommandResult(
                exit_code=1,
                stdout="",
                stderr=f"Failed to retrieve one-time command secrets: {sec_exc}",
                executed_at=now,
                execution_duration_ms=0,
                success=False,
                error="secret_fetch_failed",
            ),
            lease_token,
            claim_nonce=claim_nonce,
        )
        return False, None


async def process_command(
    client: httpx.AsyncClient,
    config: "AgentConfig",
    command: dict,
    *,
    log_sender: Optional[Callable[[str, str, int], Awaitable[None]]] = None,
    cancel_event: Optional[asyncio.Event] = None,
    run_event: Optional[asyncio.Event] = None,
    shutdown_event: Optional[asyncio.Event] = None,
    revoked_event: Optional[asyncio.Event] = None,
) -> None:
    """
    Process a single pending command:
    1. Enforce pause / kill-switch / policy_version / static allowlist invariants
    2. Claim and persist durable command_id in SQLite journal before spawning
    3. Execute safely (`shell=False`) and report scrubbed result
    """
    command_id = str(command.get("command_id", "unknown"))
    command_text = str(command.get("command_text", ""))
    approval_token = str(command.get("approval_token", ""))
    lease_token: str | None = None
    claim_nonce: str | None = None
    timeout_seconds: int | None = None
    stream_logs: bool = False

    if run_event is not None and not run_event.is_set() and command_text != "logxal-uninstall":
        logger.info("command_skipped_agent_paused", command_id=command_id)
        return

    logger.info(
        "processing_command",
        command_id=command_id,
        command=_redact_command_for_log(command_text),
    )

    try:
        claim_resp = await client.post(
            "/agent/command/claim",
            json={
                "command_id": command_id,
                "approval_token": approval_token,
                "supports_leases": True,
            },
        )
        claim_data = claim_resp.json() if claim_resp.status_code == 200 else {}
        if claim_resp.status_code != 200 or claim_data.get("status") != "claimed":
            logger.info("command_not_claimed", command_id=command_id)
            return
        lease_token = claim_data.get("lease_token")
        claim_nonce = claim_data.get("claim_nonce")
    except Exception as e:
        logger.error("command_claim_failed", command_id=command_id, error=str(e))
        return

    lease_stop = asyncio.Event()
    effective_cancel = cancel_event if cancel_event is not None else asyncio.Event()
    lease_task: asyncio.Task | None = None
    if lease_token:
        import inspect as _inspect

        _lease_kwargs: dict[str, Any] = {}
        try:
            if "cancel_event" in _inspect.signature(_command_lease_loop).parameters:
                _lease_kwargs["cancel_event"] = effective_cancel
        except (TypeError, ValueError):
            pass
        lease_task = asyncio.create_task(
            _command_lease_loop(
                client,
                command_id,
                approval_token,
                lease_token,
                lease_stop,
                **_lease_kwargs,
            )
        )

    try:
        # Enforce pause / remote-actions kill switch & policy version before local side effects
        if command_text != "logxal-uninstall":
            if run_event is not None and not run_event.is_set():
                await report_rejection(
                    client, command_id, approval_token, "Agent is paused", lease_token, claim_nonce=claim_nonce
                )
                return
            disabled, ks_reason = is_remote_actions_disabled(config)
            if disabled:
                await report_rejection(
                    client, command_id, approval_token, ks_reason, lease_token, claim_nonce=claim_nonce
                )
                return
            req_policy = command.get("policy_version")
            if req_policy is not None and str(req_policy) != LOCAL_POLICY_VERSION:
                await report_rejection(
                    client,
                    command_id,
                    approval_token,
                    f"Unsupported policy_version '{req_policy}' (expected '{LOCAL_POLICY_VERSION}')",
                    lease_token,
                    claim_nonce=claim_nonce,
                )
                return

        if command_text != "logxal-uninstall":
            started, cached_res = await _journal_try_begin(command_id, claim_nonce)
            if not started:
                if isinstance(cached_res, dict):
                    logger.warning("command_duplicate_replaying_cached_result", command_id=command_id)
                    cached_obj = CommandResult(
                        exit_code=int(cached_res.get("exit_code", 0)),
                        stdout=str(cached_res.get("stdout", "")),
                        stderr=str(cached_res.get("stderr", "")),
                        executed_at=str(cached_res.get("executed_at") or datetime.now(timezone.utc).isoformat()),
                        execution_duration_ms=int(cached_res.get("execution_duration_ms", 0)),
                        success=bool(cached_res.get("success", False)),
                    )
                    await report_result(client, command_id, approval_token, cached_obj, lease_token, claim_nonce=claim_nonce)
                elif await _journal_is_active(command_id):
                    logger.info("command_duplicate_in_flight_skipped", command_id=command_id)
                else:
                    logger.warning("command_interrupted_unknown_outcome_reported", command_id=command_id)
                    unknown_obj = CommandResult(
                        exit_code=-1,
                        stdout="",
                        stderr="Command was interrupted before completion; outcome unknown.",
                        executed_at=datetime.now(timezone.utc).isoformat(),
                        execution_duration_ms=0,
                        success=False,
                        error="interrupted_during_agent_restart",
                    )
                    await _complete_and_report(
                        client, command_id, approval_token, unknown_obj, lease_token, claim_nonce=claim_nonce
                    )
                return
        if command_text == "logxal-uninstall":
            logger.info("initiating_self_uninstall")
            now = datetime.now(timezone.utc).isoformat()
            result = CommandResult(
                exit_code=0,
                stdout="Uninstall initiated locally.",
                stderr="",
                executed_at=now,
                execution_duration_ms=0,
                success=True
            )
            await report_result(client, command_id, approval_token, result, lease_token)

            # Notify backend that this agent is being uninstalled
            try:
                resp = await client.post("/agent/uninstall")
                logger.info("uninstall_notified_backend", status=resp.status_code)
            except Exception as e:
                logger.warning("uninstall_backend_notify_failed", error=str(e))

            # Invoke cleanup wrapper directly before signaling shutdown so systemd's
            # KillMode=control-group does not kill a sleeping child shell on exit 78.
            _cleanup_script = "/opt/logxal/logxal-agent/sudoers-ops/op_uninstall_cleanup.sh"
            _cleanup_ran = False
            if os.path.isfile(_cleanup_script) and os.name == "posix":
                try:
                    proc = await asyncio.to_thread(
                        subprocess.run,
                        ["sudo", "-n", _cleanup_script],
                        shell=False,
                        capture_output=True,
                        timeout=30,
                    )
                    _cleanup_ran = proc.returncode == 0
                    if not _cleanup_ran:
                        logger.warning(
                            "uninstall_cleanup_direct_failed",
                            returncode=proc.returncode,
                            stderr=(proc.stderr or b"")[:200].decode("utf-8", errors="replace"),
                        )
                except Exception as cleanup_exc:
                    logger.warning("uninstall_cleanup_direct_exception", error=str(cleanup_exc))
            if not _cleanup_ran:
                _write_and_spawn_uninstall_wrapper()
            if revoked_event is not None:
                revoked_event.set()
            if shutdown_event is not None:
                shutdown_event.set()
            return

        if command_text == "logxal-rescan":
            logger.info("initiating_service_rescan")
            from collectors.service_detector import detect_services, get_default_monitoring_config
            
            try:
                detected = await asyncio.to_thread(detect_services)
                detected["_monitoring_config"] = get_default_monitoring_config(detected)
                
                now = datetime.now(timezone.utc).isoformat()
                result = CommandResult(
                    exit_code=0,
                    stdout=json.dumps(detected),
                    stderr="",
                    executed_at=now,
                    execution_duration_ms=0,
                    success=True
                )
                await _complete_and_report(
                    client, command_id, approval_token, result, lease_token, claim_nonce=claim_nonce
                )
            except Exception as e:
                logger.error("rescan_failed", error=str(e))
                now = datetime.now(timezone.utc).isoformat()
                result = CommandResult(
                    exit_code=1,
                    stdout="",
                    stderr=str(e),
                    executed_at=now,
                    execution_duration_ms=0,
                    success=False
                )
                await _complete_and_report(
                    client, command_id, approval_token, result, lease_token, claim_nonce=claim_nonce
                )
            return

        # Check for JSON-formatted commands
        secret_ctx: dict | None = None
        pending_secret_ref = False
        if command_text.startswith("{") and '"type"' in command_text:
            try:
                cmd_data = json.loads(command_text)
                cmd_type = cmd_data.get("type")
                has_secret_ref = bool(cmd_data.get("secret_ref"))

                if cmd_type == "write_file":
                    target_path = cmd_data.get("path")
                    logger.info("executing_write_file", path=target_path)
                    from executor.runner import execute_write_file, validate_write_file_path

                    # AG-40: Validate write path confinement BEFORE consuming one-time secret_ref
                    ok_wf_path, wf_path_err = validate_write_file_path(target_path)
                    if not ok_wf_path:
                        now = datetime.now(timezone.utc).isoformat()
                        await _complete_and_report(
                            client,
                            command_id,
                            approval_token,
                            CommandResult(
                                exit_code=1,
                                stdout="",
                                stderr=wf_path_err,
                                executed_at=now,
                                execution_duration_ms=0,
                                success=False,
                            ),
                            lease_token,
                            claim_nonce=claim_nonce,
                        )
                        return

                    if has_secret_ref:
                        ok_sec, secret_ctx = await _fetch_command_secrets(
                            client, command_id, approval_token, lease_token, claim_nonce
                        )
                        if not ok_sec:
                            return

                    file_content = (
                        secret_ctx.get("write_file_content", cmd_data.get("content", ""))
                        if secret_ctx
                        else cmd_data.get("content", "")
                    )
                    result_dict = await asyncio.to_thread(
                        execute_write_file,
                        target_path,
                        file_content,
                    )

                    now = datetime.now(timezone.utc).isoformat()
                    if result_dict.get("success"):
                        result = CommandResult(
                            exit_code=0, stdout="File written successfully", stderr="",
                            executed_at=now, execution_duration_ms=0, success=True
                        )
                    else:
                        result = CommandResult(
                            exit_code=1, stdout="", stderr=result_dict.get("error", "Unknown error"),
                            executed_at=now, execution_duration_ms=0, success=False
                        )

                    await _complete_and_report(
                        client, command_id, approval_token, result, lease_token, claim_nonce=claim_nonce
                    )
                    return
                elif cmd_type == "deploy_job":
                    logger.info("executing_deploy_job", action=cmd_data.get("action"), app=cmd_data.get("app_name"))
                    from executor.deploy_runner import (
                        APPS_ROOT,
                        execute_deploy_job,
                        validate_app_name,
                        validate_app_root,
                    )

                    # AG-40: Validate deploy action, app_name, and app_root BEFORE popping secret_ref
                    dj_action = str(cmd_data.get("action") or "").strip()
                    try:
                        if dj_action not in _ALLOWED_DEPLOY_JOB_ACTIONS:
                            raise ValueError(f"Unknown deploy_job action: {dj_action!r}")
                        if dj_action != "bootstrap_proxy":
                            dj_app = validate_app_name(str(cmd_data.get("app_name") or ""))
                            validate_app_root(str(cmd_data.get("app_root") or f"{APPS_ROOT}/{dj_app}"))
                    except ValueError as dj_exc:
                        now = datetime.now(timezone.utc).isoformat()
                        await _complete_and_report(
                            client,
                            command_id,
                            approval_token,
                            CommandResult(
                                exit_code=1,
                                stdout="",
                                stderr=f"Invalid deploy_job parameters: {dj_exc}",
                                executed_at=now,
                                execution_duration_ms=0,
                                success=False,
                            ),
                            lease_token,
                            claim_nonce=claim_nonce,
                        )
                        return

                    if has_secret_ref:
                        ok_sec, secret_ctx = await _fetch_command_secrets(
                            client, command_id, approval_token, lease_token, claim_nonce
                        )
                        if not ok_sec:
                            return

                    if secret_ctx and "env_file_content" in secret_ctx:
                        cmd_data["env_file_content"] = secret_ctx["env_file_content"]

                    seq_counter = 0

                    async def _job_log(text: str) -> None:
                        nonlocal seq_counter
                        if log_sender is not None:
                            await log_sender(command_id, text, seq_counter)
                        else:
                            await report_log_chunk_http(client, command_id, text, seq_counter)
                        seq_counter += 1

                    result = await execute_deploy_job(cmd_data, on_log=_job_log, cancel_event=effective_cancel)
                    await _complete_and_report(
                        client, command_id, approval_token, result, lease_token, claim_nonce=claim_nonce
                    )
                    return
                elif cmd_type == "command":
                    # Reassign command_text to the inner command string; fetch secrets ONLY after whitelist pass
                    command_text = cmd_data.get("command", "")
                    timeout_seconds = cmd_data.get("timeout_seconds")
                    stream_logs = bool(cmd_data.get("stream_logs", False))
                    pending_secret_ref = has_secret_ref
            except json.JSONDecodeError:
                pass

        raw_action_type = str(command.get("action_type") or "").strip()
        if raw_action_type in CONTAINMENT_ACTION_TYPES:
            raw_args = command.get("action_args_json")
            if isinstance(raw_args, str):
                try:
                    raw_args = json.loads(raw_args)
                except Exception:
                    raw_args = None
            ok_contain, clean_args, contain_reason = validate_containment_action(
                raw_action_type,
                raw_args,
                trusted_ips=getattr(config, "security_trusted_ips", None),
            )
            if not ok_contain:
                await _journal_mark_completed(
                    command_id,
                    {"exit_code": -1, "stdout": "", "stderr": f"SECURITY REJECTION: {contain_reason}", "success": False},
                )
                await report_rejection(
                    client, command_id, approval_token, contain_reason, lease_token, claim_nonce=claim_nonce
                )
                return

            result = await asyncio.to_thread(
                execute_containment_action,
                raw_action_type,
                clean_args,
                timeout_seconds,
                trusted_ips=getattr(config, "security_trusted_ips", None),
            )
            await _complete_and_report(
                client,
                command_id,
                approval_token,
                result,
                lease_token,
                claim_nonce=claim_nonce,
            )
            return

        # Validate against immutable local allowlist (remote paths only hint allowed log targets)
        effective_wl = list(
            dict.fromkeys(
                list(config.command_whitelist or [])
                + [
                    f"tail -n 50 {p}"
                    for p in list(config.watched_log_paths or []) + list(config.monitored_log_files or [])
                    if isinstance(p, str)
                ]
            )
        )
        is_allowed, rejection_reason = is_command_whitelisted(
            command_text, effective_wl
        )

        if not is_allowed:
            await _journal_mark_completed(
                command_id,
                {"exit_code": -1, "stdout": "", "stderr": f"SECURITY REJECTION: {rejection_reason}", "success": False},
            )
            await report_rejection(
                client, command_id, approval_token, rejection_reason, lease_token, claim_nonce=claim_nonce
            )
            return

        if pending_secret_ref:
            ok_sec, secret_ctx = await _fetch_command_secrets(
                client, command_id, approval_token, lease_token, claim_nonce
            )
            if not ok_sec:
                return

        watched_paths = list(config.watched_log_paths or []) + list(config.monitored_log_files or [])
        if stream_logs or lease_token or cancel_event is not None:
            async def _on_chunk(chunk_text: str, seq: int) -> None:
                scrubbed_chunk = scrub_secrets(chunk_text)
                if log_sender is not None:
                    await log_sender(command_id, scrubbed_chunk, seq)
                else:
                    await report_log_chunk_http(client, command_id, scrubbed_chunk, seq)

            result = await execute_command_streaming(
                command_text,
                timeout_seconds=timeout_seconds,
                on_chunk=_on_chunk if stream_logs else None,
                cancel_event=effective_cancel,
                merge_stderr=bool(stream_logs),
                secret_ctx=secret_ctx,
                watched_paths=watched_paths,
            )
        else:
            # Execute short non-streaming command in a thread
            result = await asyncio.to_thread(
                execute_command, command_text, timeout_seconds, secret_ctx, watched_paths
            )

        await _complete_and_report(client, command_id, approval_token, result, lease_token, claim_nonce=claim_nonce)
    finally:
        lease_stop.set()
        if lease_task:
            try:
                await asyncio.wait_for(lease_task, timeout=2.0)
            except asyncio.TimeoutError:
                lease_task.cancel()
                try:
                    await lease_task
                except (asyncio.CancelledError, Exception):
                    pass


async def command_poll_loop(
    client: httpx.AsyncClient,
    config: "AgentConfig",
    run_event: asyncio.Event,
    interval: int = 10,
    shutdown_event: Optional[asyncio.Event] = None,
    revoked_event: Optional[asyncio.Event] = None,
) -> None:
    """
    Continuous command polling loop.
    Polls every `interval` seconds for pending commands.
    """
    logger.info("command_poll_loop_started", interval=interval)

    while not (
        (revoked_event is not None and revoked_event.is_set())
        or (shutdown_event is not None and shutdown_event.is_set())
    ):
        try:
            try:
                await drain_pending_results(client)
            except Exception:
                pass
            commands, server_status = await poll_commands(client, config)

            if server_status == "paused":
                if run_event.is_set():
                    run_event.clear()
                    notify_status("Agent Paused by Dashboard")
                    logger.info("agent_paused_via_poll")
            elif server_status == "online":
                if not run_event.is_set():
                    run_event.set()
                    notify_status("Agent Running")
                    logger.info("agent_resumed_via_poll")

            for cmd in commands:
                await process_command(
                    client,
                    config,
                    cmd,
                    run_event=run_event,
                    shutdown_event=shutdown_event,
                    revoked_event=revoked_event,
                )
                if (revoked_event is not None and revoked_event.is_set()) or (
                    shutdown_event is not None and shutdown_event.is_set()
                ):
                    break

        except asyncio.CancelledError:
            logger.info("command_poll_loop_cancelled")
            raise
        except Exception as e:
            logger.error("command_poll_loop_error", error=str(e))

        await asyncio.sleep(interval)
