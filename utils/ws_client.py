"""
WebSocket command channel with HTTP polling fallback and non-blocking async command dispatch.
"""

from __future__ import annotations

import asyncio
import inspect
import json
import os
import random
from pathlib import Path  # noqa: F401
from typing import TYPE_CHECKING, Any, Optional
from urllib.parse import urlparse

import websockets

from executor.poller import drain_pending_results, poll_commands, process_command, report_log_chunk_http
from executor.safe_log_reader import read_safe_log_tail, search_safe_log
from utils.auth import get_auth_headers
from utils.diag_inspectors import (
    DIAG_OP_TIMEOUT_SECONDS,
    bound_diag_payload,
    inspect_journal,
    inspect_network,
    inspect_persistence,
    inspect_processes,
)
from utils.config_cache import (
    CONFIG_CACHE_PATH,  # noqa: F401
    DEV_CONFIG_CACHE_PATH,  # noqa: F401
    LEGACY_CONFIG_CACHE_PATH,  # noqa: F401
    get_cache_path as _config_get_cache_path,
    save_config_cache,
)
from utils.logger import get_logger
from utils.runtime_policy import is_remote_actions_disabled
from utils.systemd_notify import notify_status, notify_stopping

if TYPE_CHECKING:
    import httpx
    from config import AgentConfig

logger = get_logger("utils.ws_client")


def _get_cache_path() -> str:
    return _config_get_cache_path()


def _cache_config(config_payload: dict) -> None:
    if save_config_cache(config_payload, cache_path=_get_cache_path()):
        logger.debug("config_cached_via_ws", path=_get_cache_path())


def _clamp_lines(raw_val: Any, default: int = 50, *, max_lines: int = 2000) -> int:
    try:
        val = int(raw_val) if raw_val is not None else default
    except (TypeError, ValueError):
        return default
    return max(1, min(val, max_lines))


def _build_ws_url(api_url: str) -> str:
    parsed = urlparse(api_url)
    scheme = "wss" if parsed.scheme == "https" else "ws"
    return f"{scheme}://{parsed.netloc}/agent/ws"


def _connect_kwargs(config: "AgentConfig") -> dict:
    # LOGXAL-067: Sign WebSocket upgrade handshake with timestamped HMAC headers
    headers = get_auth_headers(config, method="GET", path="/agent/ws")
    params = inspect.signature(websockets.connect).parameters
    if "additional_headers" in params:
        return {"additional_headers": headers}
    return {"extra_headers": headers}


def _notify_systemd_status_sync(status_text: str) -> None:
    try:
        notify_status(status_text)
    except Exception:
        pass


def _notify_systemd_status(status_text: str) -> None:
    try:
        notify_status(status_text)
    except Exception:
        pass


def _apply_server_status(run_event: asyncio.Event, server_status: str) -> None:
    if server_status == "paused" and run_event.is_set():
        run_event.clear()
        _notify_systemd_status("Agent Paused by Dashboard")
        logger.info("agent_paused_via_ws")
    elif server_status == "online" and not run_event.is_set():
        run_event.set()
        _notify_systemd_status("Agent Running")
        logger.info("agent_resumed_via_ws")


def _is_build_command(command: dict) -> bool:
    raw = str(command.get("command_text") or "")
    stripped = raw.strip()
    if stripped.startswith("{") and '"deploy_job"' in raw:
        try:
            payload = json.loads(stripped)
            if isinstance(payload, dict) and payload.get("type") == "deploy_job":
                return str(payload.get("action") or "") in ("build_and_cutover", "deploy_template")
        except Exception:
            pass
    if '"stream_logs": true' in raw:
        return True
    lower = raw.lower()
    if "docker compose" in lower and " build" in lower:
        return True
    if ("git clone" in lower or ("git " in lower and " pull" in lower)) and "/opt/logxal-apps/" in lower:
        return True
    return False


def _is_fast_diagnostic_command(command: dict) -> bool:
    """Return True for bounded read-only log tail/diagnostic commands that bypass heavy cmd slots."""
    action_type = str(command.get("action_type") or "").strip().lower()
    if action_type == "tail_log":
        return True
    raw = str(command.get("command_text") or "").strip()
    return raw.startswith("tail -n ")


async def _call_process_command(
    client: "httpx.AsyncClient",
    config: "AgentConfig",
    command: dict,
    *,
    log_sender=None,
    cancel_event=None,
    run_event=None,
    shutdown_event=None,
    revoked_event=None,
) -> None:
    """Invoke `process_command`, passing only optional kwargs accepted by the callee."""
    kwargs: dict[str, Any] = {}
    try:
        params = inspect.signature(process_command).parameters
        has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
        if log_sender is not None and (has_varkw or "log_sender" in params):
            kwargs["log_sender"] = log_sender
        if cancel_event is not None and (has_varkw or "cancel_event" in params):
            kwargs["cancel_event"] = cancel_event
        if run_event is not None and (has_varkw or "run_event" in params):
            kwargs["run_event"] = run_event
        if shutdown_event is not None and (has_varkw or "shutdown_event" in params):
            kwargs["shutdown_event"] = shutdown_event
        if revoked_event is not None and (has_varkw or "revoked_event" in params):
            kwargs["revoked_event"] = revoked_event
    except (TypeError, ValueError):
        pass
    await process_command(client, config, command, **kwargs)


class AsyncCommandDispatcher:
    """Non-blocking command dispatcher decoupled from the WebSocket receive loop.

    - Bounded concurrency via asyncio.Semaphore(max_concurrent_commands)
    - Dedicated build_semaphore(1) to avoid concurrent Docker build memory storms
    - Dedicated diag_semaphore(2) fast lane so log tail diagnostics stay responsive
    - Tracks active_tasks & cancel_events keyed by command_id for immediate SIGTERM cancel
    - Streams build log chunks over live WebSocket with HTTP fallback
    """

    def __init__(
        self,
        max_concurrent_commands: int = 2,
        max_concurrent_builds: int = 1,
        max_concurrent_diagnostics: int = 2,
        run_event: Optional[asyncio.Event] = None,
        shutdown_event: Optional[asyncio.Event] = None,
        revoked_event: Optional[asyncio.Event] = None,
    ) -> None:
        self._cmd_sem = asyncio.Semaphore(max(1, max_concurrent_commands))
        self._build_sem = asyncio.Semaphore(max(1, max_concurrent_builds))
        self._diag_sem = asyncio.Semaphore(max(1, max_concurrent_diagnostics))
        self._diag_inflight = 0
        self._max_diag_queue = 4
        self._run_event = run_event
        self._shutdown_event = shutdown_event
        self._revoked_event = revoked_event
        self.active_tasks: dict[str, asyncio.Task] = {}
        self.cancel_events: dict[str, asyncio.Event] = {}
        self._diag_tasks: set[asyncio.Task] = set()
        self._websocket: Any = None
        self._ws_send_lock = asyncio.Lock()

    def attach_websocket(self, websocket: Any) -> None:
        self._websocket = websocket

    def detach_websocket(self, websocket: Any) -> None:
        if self._websocket is websocket:
            self._websocket = None

    async def send_log_chunk(
        self,
        client: "httpx.AsyncClient",
        command_id: str,
        chunk: str,
        seq: int,
    ) -> None:
        ws = self._websocket
        if ws is not None:
            try:
                async with self._ws_send_lock:
                    await asyncio.wait_for(
                        ws.send(
                            json.dumps(
                                {
                                    "type": "command_log_chunk",
                                    "command_id": command_id,
                                    "seq": seq,
                                    "chunk": chunk,
                                }
                            )
                        ),
                        timeout=10.0,
                    )
                return
            except Exception as exc:
                logger.debug(
                    "ws_log_chunk_fallback_http",
                    command_id=command_id,
                    seq=seq,
                    error=str(exc),
                )
        await report_log_chunk_http(client, command_id, chunk, seq)

    def dispatch(
        self,
        client: "httpx.AsyncClient",
        config: "AgentConfig",
        command: dict,
    ) -> Optional[asyncio.Task]:
        command_id = str(command.get("command_id") or "")
        if not command_id:
            return None
        command_text = str(command.get("command_text") or "").strip()
        if self._run_event is not None and not self._run_event.is_set() and command_text != "logxal-uninstall":
            logger.info("dispatch_skipped_agent_paused", command_id=command_id)
            return None

        existing = self.active_tasks.get(command_id)
        if existing is not None and not existing.done():
            logger.debug("command_already_dispatched", command_id=command_id)
            return existing

        cancel_event = asyncio.Event()
        self.cancel_events[command_id] = cancel_event
        is_build = _is_build_command(command)
        is_diag = not is_build and _is_fast_diagnostic_command(command)

        async def _runner() -> None:
            async def _log_sender(cid: str, chunk: str, seq: int) -> None:
                await self.send_log_chunk(client, cid, chunk, seq)

            try:
                if is_build:
                    async with self._build_sem:
                        async with self._cmd_sem:
                            await _call_process_command(
                                client,
                                config,
                                command,
                                log_sender=_log_sender,
                                cancel_event=cancel_event,
                                run_event=self._run_event,
                                shutdown_event=self._shutdown_event,
                                revoked_event=self._revoked_event,
                            )
                elif is_diag:
                    async with self._diag_sem:
                        await _call_process_command(
                            client,
                            config,
                            command,
                            log_sender=_log_sender,
                            cancel_event=cancel_event,
                            run_event=self._run_event,
                            shutdown_event=self._shutdown_event,
                            revoked_event=self._revoked_event,
                        )
                else:
                    async with self._cmd_sem:
                        await _call_process_command(
                            client,
                            config,
                            command,
                            log_sender=_log_sender,
                            cancel_event=cancel_event,
                            run_event=self._run_event,
                            shutdown_event=self._shutdown_event,
                            revoked_event=self._revoked_event,
                        )
            except asyncio.CancelledError:
                cancel_event.set()
                raise
            except Exception as exc:
                logger.error("dispatched_command_error", command_id=command_id, error=str(exc))
            finally:
                self.active_tasks.pop(command_id, None)
                self.cancel_events.pop(command_id, None)

        task = asyncio.create_task(_runner(), name=f"cmd:{command_id}")
        self.active_tasks[command_id] = task
        return task

    def cancel_command(self, command_id: str) -> bool:
        ev = self.cancel_events.get(command_id)
        if ev is not None:
            ev.set()
            logger.info("command_cancel_signaled", command_id=command_id)
            return True
        return False

    async def shutdown(self) -> None:
        for ev in list(self.cancel_events.values()):
            ev.set()
        tasks = list(self.active_tasks.values()) + list(self._diag_tasks)
        for task in tasks:
            if not task.done():
                task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        self._diag_tasks.clear()


async def _safe_ws_send(
    websocket: Any,
    dispatcher: Optional[AsyncCommandDispatcher],
    payload: dict[str, Any],
) -> None:
    """Serialize outgoing WebSocket JSON frames through dispatcher._ws_send_lock when attached."""
    encoded = json.dumps(payload)
    if dispatcher is not None:
        async with dispatcher._ws_send_lock:
            await asyncio.wait_for(websocket.send(encoded), timeout=10.0)
    else:
        await asyncio.wait_for(websocket.send(encoded), timeout=10.0)


async def _handle_message(
    websocket,
    message: dict,
    client: "httpx.AsyncClient",
    config: "AgentConfig",
    run_event: asyncio.Event,
    dispatcher: Optional[AsyncCommandDispatcher] = None,
    revoked_event: Optional[asyncio.Event] = None,
    shutdown_event: Optional[asyncio.Event] = None,
) -> None:
    msg_type = message.get("type")

    if msg_type == "bootstrap":
        backend_config = message.get("config")
        if isinstance(backend_config, dict):
            config.update_from_backend(backend_config)
            await asyncio.to_thread(_cache_config, backend_config)
        _apply_server_status(run_event, message.get("server_status") or message.get("status") or "online")
        for command in message.get("commands", []):
            if dispatcher is not None:
                dispatcher.dispatch(client, config, command)
            else:
                await _call_process_command(
                    client,
                    config,
                    command,
                    run_event=run_event,
                    shutdown_event=shutdown_event,
                    revoked_event=revoked_event,
                )
        return

    if msg_type == "config":
        backend_config = message.get("config")
        if isinstance(backend_config, dict):
            config.update_from_backend(backend_config)
            await asyncio.to_thread(_cache_config, backend_config)
            logger.info("config_updated_via_ws")
        _apply_server_status(run_event, message.get("server_status") or message.get("status") or "online")
        return

    if msg_type == "server_status":
        _apply_server_status(run_event, message.get("server_status") or message.get("status") or "online")
        return

    if msg_type == "disconnect_revoked":
        reason = str(message.get("reason", "revoked"))
        logger.warning("agent_ws_disconnect_revoked", reason=reason)
        if revoked_event is not None:
            revoked_event.set()
        run_event.clear()
        if shutdown_event is not None:
            notify_stopping(f"Server token revoked ({reason})")
            shutdown_event.set()
        logger.info("agent_revoked_clean_shutdown", reason=reason, exit_code=78)
        await websocket.close()
        return

    if msg_type in ("command", "command_ready"):
        command = message.get("command")
        if isinstance(command, dict):
            if dispatcher is not None:
                dispatcher.dispatch(client, config, command)
            else:
                await _call_process_command(
                    client,
                    config,
                    command,
                    run_event=run_event,
                    shutdown_event=shutdown_event,
                    revoked_event=revoked_event,
                )
        return

    if msg_type == "diag_rpc":
        req_id = str(message.get("request_id") or "")
        op = str(message.get("op") or "")
        if not req_id:
            return
        if not run_event.is_set():
            await _safe_ws_send(
                websocket,
                dispatcher,
                {
                    "type": "diag_rpc_result",
                    "request_id": req_id,
                    "ok": False,
                    "error_code": "AGENT_PAUSED",
                    "error": "Agent is paused",
                },
            )
            return
        ks_disabled, ks_reason = is_remote_actions_disabled(config)
        if ks_disabled:
            await _safe_ws_send(
                websocket,
                dispatcher,
                {
                    "type": "diag_rpc_result",
                    "request_id": req_id,
                    "ok": False,
                    "error_code": "REMOTE_ACTIONS_DISABLED",
                    "error": ks_reason or "Remote actions disabled via kill switch",
                },
            )
            return
        supported_diag_ops = (
            "tail_log",
            "search_log",
            "health_probe",
            "inspect_processes",
            "inspect_network",
            "inspect_persistence",
            "inspect_journal",
        )
        if op not in supported_diag_ops:
            await _safe_ws_send(
                websocket,
                dispatcher,
                {
                    "type": "diag_rpc_result",
                    "request_id": req_id,
                    "ok": False,
                    "error_code": "UNSUPPORTED_OP",
                    "error": f"Unsupported diag_rpc op: {op}",
                },
            )
            return

        async def _execute_diag() -> dict:
            if op == "inspect_processes":
                op_args = message.get("args") if isinstance(message.get("args"), dict) else message
                res = await asyncio.wait_for(
                    asyncio.to_thread(inspect_processes, op_args),
                    timeout=DIAG_OP_TIMEOUT_SECONDS,
                )
                return bound_diag_payload({"type": "diag_rpc_result", "request_id": req_id, **res})
            if op == "inspect_network":
                op_args = message.get("args") if isinstance(message.get("args"), dict) else message
                res = await asyncio.wait_for(
                    asyncio.to_thread(inspect_network, op_args),
                    timeout=DIAG_OP_TIMEOUT_SECONDS,
                )
                return bound_diag_payload({"type": "diag_rpc_result", "request_id": req_id, **res})
            if op == "inspect_persistence":
                op_args = message.get("args") if isinstance(message.get("args"), dict) else message
                res = await asyncio.wait_for(
                    asyncio.to_thread(inspect_persistence, op_args),
                    timeout=DIAG_OP_TIMEOUT_SECONDS,
                )
                return bound_diag_payload({"type": "diag_rpc_result", "request_id": req_id, **res})
            if op == "inspect_journal":
                op_args = message.get("args") if isinstance(message.get("args"), dict) else message
                res = await asyncio.wait_for(
                    inspect_journal(op_args),
                    timeout=DIAG_OP_TIMEOUT_SECONDS,
                )
                return bound_diag_payload({"type": "diag_rpc_result", "request_id": req_id, **res})
            if op == "tail_log":
                path = str(message.get("path") or "")
                lines = _clamp_lines(message.get("lines"), default=50)
                require_watched = bool(message.get("require_watched", False))
                ok, content, err = await asyncio.wait_for(
                    asyncio.to_thread(
                        read_safe_log_tail,
                        path,
                        lines=lines,
                        watched_paths=getattr(config, "watched_log_paths", []),
                        require_watched_membership=require_watched,
                    ),
                    timeout=DIAG_OP_TIMEOUT_SECONDS,
                )
                return bound_diag_payload({"type": "diag_rpc_result", "request_id": req_id, "ok": ok, "content": content, "error": err})
            if op == "search_log":
                path = str(message.get("path") or "")
                lines = _clamp_lines(message.get("lines"), default=100)
                query = str(message.get("query") or "")
                severity = message.get("severity")
                require_watched = bool(message.get("require_watched", False))
                ok, content, err = await asyncio.wait_for(
                    asyncio.to_thread(
                        search_safe_log,
                        path,
                        query=query,
                        severity=str(severity) if severity else None,
                        lines=lines,
                        watched_paths=getattr(config, "watched_log_paths", []),
                        require_watched_membership=require_watched,
                    ),
                    timeout=DIAG_OP_TIMEOUT_SECONDS,
                )
                return bound_diag_payload({"type": "diag_rpc_result", "request_id": req_id, "ok": ok, "content": content, "error": err})
            # op == "health_probe" (strictly read-only systemctl is-active / docker inspect)
            import re as _re
            import subprocess as _sp
            probe_type = str(message.get("probe_type") or "")
            target = str(message.get("target") or "").strip()
            if probe_type == "service_status" and _re.match(r"^[a-zA-Z0-9][a-zA-Z0-9_.@-]{0,63}$", target):
                try:
                    proc = await asyncio.to_thread(
                        _sp.run, ["systemctl", "is-active", target], capture_output=True, text=True, timeout=3.0, shell=False
                    )
                except _sp.TimeoutExpired as exc:
                    raise asyncio.TimeoutError from exc
                except FileNotFoundError:
                    return {
                        "type": "diag_rpc_result",
                        "request_id": req_id,
                        "ok": False,
                        "error_code": "NOT_AVAILABLE",
                        "error": "systemctl binary is not available on this host",
                    }
                state = (proc.stdout or proc.stderr or "").strip()
                return {
                    "type": "diag_rpc_result",
                    "request_id": req_id,
                    "ok": True,
                    "data": {"probe_type": probe_type, "target": target, "healthy": proc.returncode == 0 and state == "active", "state": state},
                }
            if probe_type == "container_status" and _re.match(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$", target):
                fmt = "{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}"
                docker_cmd = ["docker", "inspect", "--format", fmt, target]
                if os.geteuid() != 0:
                    readonly_wrapper = "/opt/logxal/logxal-agent/sudoers-ops/op_docker_readonly.sh"
                    if os.path.isfile(readonly_wrapper):
                        docker_cmd = ["sudo", "-n", readonly_wrapper, "inspect", "-f", fmt, target]
                try:
                    proc = await asyncio.to_thread(
                        _sp.run, docker_cmd, capture_output=True, text=True, timeout=3.0, shell=False
                    )
                except _sp.TimeoutExpired as exc:
                    raise asyncio.TimeoutError from exc
                except FileNotFoundError:
                    return {
                        "type": "diag_rpc_result",
                        "request_id": req_id,
                        "ok": False,
                        "error_code": "NOT_AVAILABLE",
                        "error": "docker binary is not available on this host",
                    }
                if proc.returncode != 0:
                    err_line = ((proc.stderr or proc.stdout or "").strip().splitlines() or ["docker inspect failed"])[0][:240]
                    return {
                        "type": "diag_rpc_result",
                        "request_id": req_id,
                        "ok": False,
                        "error_code": "PROBE_FAILED",
                        "error": err_line,
                    }
                raw_state = (proc.stdout or "").strip().lower()
                if "|" in raw_state:
                    status_part, health_part = raw_state.split("|", 1)
                    status_part = status_part.strip()
                    health_part = health_part.strip()
                else:
                    status_part, health_part = raw_state, "none"
                healthy = status_part == "running" and health_part in ("healthy", "none")
                state = f"{status_part} ({health_part})" if health_part not in ("none", "") else status_part
                return {
                    "type": "diag_rpc_result",
                    "request_id": req_id,
                    "ok": True,
                    "data": {"probe_type": probe_type, "target": target, "healthy": healthy, "state": state},
                }
            return {"type": "diag_rpc_result", "request_id": req_id, "ok": False, "error_code": "INVALID_PROBE", "error": "Invalid health probe parameters"}

        if dispatcher is not None:
            if dispatcher._diag_inflight >= dispatcher._max_diag_queue:
                await _safe_ws_send(
                    websocket,
                    dispatcher,
                    {
                        "type": "diag_rpc_result",
                        "request_id": req_id,
                        "ok": False,
                        "error_code": "AGENT_BUSY",
                        "error": "Diagnostic RPC queue is full; retry shortly.",
                    },
                )
                return
            dispatcher._diag_inflight += 1

            async def _bg_diag() -> None:
                try:
                    async with dispatcher._diag_sem:
                        reply = await _execute_diag()
                    await _safe_ws_send(websocket, dispatcher, reply)
                except asyncio.TimeoutError:
                    try:
                        await _safe_ws_send(
                            websocket,
                            dispatcher,
                            {
                                "type": "diag_rpc_result",
                                "request_id": req_id,
                                "ok": False,
                                "error_code": "TIMEOUT",
                                "error": f"Diagnostic RPC '{op}' timed out",
                            },
                        )
                    except Exception:
                        pass
                except Exception as exc:
                    logger.warning("diag_rpc_bg_failed", op=op, error=str(exc))
                    try:
                        await _safe_ws_send(
                            websocket,
                            dispatcher,
                            {
                                "type": "diag_rpc_result",
                                "request_id": req_id,
                                "ok": False,
                                "error": f"Diagnostic RPC '{op}' failed",
                            },
                        )
                    except Exception:
                        pass
                finally:
                    dispatcher._diag_inflight = max(0, dispatcher._diag_inflight - 1)

            task = asyncio.create_task(_bg_diag())
            dispatcher._diag_tasks.add(task)
            task.add_done_callback(dispatcher._diag_tasks.discard)
        else:
            try:
                reply = await _execute_diag()
                await _safe_ws_send(websocket, dispatcher, reply)
            except asyncio.TimeoutError:
                await _safe_ws_send(
                    websocket,
                    dispatcher,
                    {
                        "type": "diag_rpc_result",
                        "request_id": req_id,
                        "ok": False,
                        "error_code": "TIMEOUT",
                        "error": f"Diagnostic RPC '{op}' timed out",
                    },
                )
            except Exception as exc:
                logger.warning("diag_rpc_sync_failed", op=op, error=str(exc))
                await _safe_ws_send(
                    websocket,
                    dispatcher,
                    {
                        "type": "diag_rpc_result",
                        "request_id": req_id,
                        "ok": False,
                        "error": f"Diagnostic RPC '{op}' failed",
                    },
                )
        return

    if msg_type == "cancel_command":
        command_id = str(message.get("command_id") or "")
        if command_id and dispatcher is not None:
            dispatcher.cancel_command(command_id)
        return

    if msg_type == "pong":
        return

    if msg_type == "ping":
        await _safe_ws_send(websocket, dispatcher, {"type": "pong"})


async def _poll_fallback(
    client: "httpx.AsyncClient",
    config: "AgentConfig",
    run_event: asyncio.Event,
    duration_seconds: float,
    interval_seconds: int = 30,
    dispatcher: Optional[AsyncCommandDispatcher] = None,
    shutdown_event: Optional[asyncio.Event] = None,
    revoked_event: Optional[asyncio.Event] = None,
) -> None:
    deadline = asyncio.get_running_loop().time() + duration_seconds
    while asyncio.get_running_loop().time() < deadline:
        if (shutdown_event is not None and shutdown_event.is_set()) or (
            revoked_event is not None and revoked_event.is_set()
        ):
            break
        try:
            await drain_pending_results(client)
        except Exception:
            pass
        commands, server_status = await poll_commands(client, config)
        _apply_server_status(run_event, server_status)
        for command in commands:
            if dispatcher is not None:
                dispatcher.dispatch(client, config, command)
            else:
                await _call_process_command(
                    client,
                    config,
                    command,
                    run_event=run_event,
                    shutdown_event=shutdown_event,
                    revoked_event=revoked_event,
                )
        remaining = deadline - asyncio.get_running_loop().time()
        if (
            remaining <= 0
            or (shutdown_event is not None and shutdown_event.is_set())
            or (revoked_event is not None and revoked_event.is_set())
        ):
            break
        sleep_for = min(interval_seconds, remaining)
        if shutdown_event is not None:
            try:
                await asyncio.wait_for(shutdown_event.wait(), timeout=sleep_for)
                break
            except asyncio.TimeoutError:
                pass
        else:
            await asyncio.sleep(sleep_for)


async def command_channel_loop(
    client: "httpx.AsyncClient",
    config: "AgentConfig",
    run_event: asyncio.Event,
    shutdown_event: Optional[asyncio.Event] = None,
    revoked_event: Optional[asyncio.Event] = None,
) -> None:
    ws_url = _build_ws_url(config.api_url)
    backoff = 5
    revoked_event = revoked_event or asyncio.Event()
    dispatcher = AsyncCommandDispatcher(
        max_concurrent_commands=2,
        max_concurrent_builds=1,
        max_concurrent_diagnostics=2,
        run_event=run_event,
        shutdown_event=shutdown_event,
        revoked_event=revoked_event,
    )

    logger.info("command_channel_started", ws_url=ws_url)

    def _should_stop() -> bool:
        return revoked_event.is_set() or (shutdown_event is not None and shutdown_event.is_set())

    try:
        while not _should_stop():
            try:
                async with websockets.connect(
                    ws_url,
                    **_connect_kwargs(config),
                    open_timeout=10,
                    ping_interval=25,
                    ping_timeout=30,
                    close_timeout=10,
                    max_size=4 * 1024 * 1024,
                ) as websocket:
                    dispatcher.attach_websocket(websocket)
                    try:
                        logger.info("agent_ws_connected")
                        backoff = 5
                        await _safe_ws_send(websocket, dispatcher, {"type": "hello"})
                        try:
                            await drain_pending_results(client)
                        except Exception:
                            pass

                        while not _should_stop():
                            raw_message = await websocket.recv()
                            try:
                                payload = json.loads(raw_message)
                            except (TypeError, json.JSONDecodeError) as exc:
                                logger.warning("agent_ws_malformed_frame", error=str(exc))
                                continue
                            if not isinstance(payload, dict):
                                logger.warning("agent_ws_non_object_frame", frame_type=type(payload).__name__)
                                continue
                            await _handle_message(
                                websocket,
                                payload,
                                client,
                                config,
                                run_event,
                                dispatcher=dispatcher,
                                revoked_event=revoked_event,
                                shutdown_event=shutdown_event,
                            )
                            if _should_stop():
                                break
                    finally:
                        dispatcher.detach_websocket(websocket)

                if _should_stop():
                    if revoked_event.is_set():
                        logger.warning("command_channel_halted_revoked")
                    break

            except asyncio.CancelledError:
                logger.info("command_channel_cancelled")
                raise
            except Exception as exc:
                if _should_stop():
                    if revoked_event.is_set():
                        logger.warning("command_channel_halted_revoked")
                    break
                jitter = random.uniform(0.5, 3.0)  # noqa: S311  # nosec B311 (non-crypto reconnect jitter)
                wait_duration = backoff + jitter
                logger.warning(
                    "agent_ws_disconnected",
                    error=str(exc),
                    fallback_poll_interval=30,
                    reconnect_in_seconds=round(wait_duration, 1),
                )
                await _poll_fallback(
                    client,
                    config,
                    run_event,
                    duration_seconds=wait_duration,
                    dispatcher=dispatcher,
                    shutdown_event=shutdown_event,
                    revoked_event=revoked_event,
                )
                backoff = min(backoff * 1.5, 60)
    finally:
        await dispatcher.shutdown()
