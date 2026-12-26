"""Targeted regression tests for logxal-agent reliability, OOM bounds, and clock safety."""

from __future__ import annotations

import asyncio
import errno
import os
import sys
from unittest.mock import MagicMock, patch

import pytest


def test_config_sanitizes_malformed_lists_and_agent_log_list_survives():
    with patch.dict(os.environ, {"LOGXAL_SERVER_ID": "srv-1", "LOGXAL_SERVER_TOKEN": "tok-1"}, clear=False):
        from config import AgentConfig

        cfg = AgentConfig(server_id="srv-1", server_token="tok-1")

    cfg.update_from_backend(
        {
            "monitored_processes": [None, 123, "", "   ", "nginx\x00bad", " nginx "],
            "monitored_log_files": [None, 42, "", "/var/log/a\x00b", " /var/log/syslog "],
            "watched_log_paths": [None, 99, "", "/var/log/x\x00y", " /var/log/app.log "],
            "service_identities": ["bad", 123, None, {"service_name": "nginx", "manager_type": "systemd"}],
        }
    )

    assert cfg.monitored_processes == ["nginx"]
    assert cfg.monitored_log_files == ["/var/log/syslog"]
    assert cfg.watched_log_paths == ["/var/log/app.log"]
    assert cfg.service_identities == [{"service_name": "nginx", "manager_type": "systemd"}]


def test_start_log_watcher_handles_enospc_in_schedule_and_total_failure(tmp_path):
    from collectors import logs as logs_mod

    log_file = tmp_path / "app.log"
    log_file.write_text("started\n", encoding="utf-8")

    loop = asyncio.new_event_loop()
    try:
        q = asyncio.Queue()

        # Case 1: Observer.schedule raises ENOSPC -> falls back cleanly to PollingObserver
        sched_fail_obs = MagicMock()
        sched_fail_obs.schedule.side_effect = OSError(errno.ENOSPC, "inotify watch limit reached")
        fake_polling = MagicMock()

        with patch.object(logs_mod, "Observer", return_value=sched_fail_obs), \
             patch("watchdog.observers.polling.PollingObserver", return_value=fake_polling):
            obs = logs_mod.start_log_watcher([str(log_file)], q, loop)
        assert obs is fake_polling
        fake_polling.start.assert_called_once()

        # Case 2: Both Observer.schedule and PollingObserver.schedule raise OSError -> returns None cleanly
        both_fail_polling = MagicMock()
        both_fail_polling.schedule.side_effect = OSError(errno.EACCES, "cannot watch dir")
        with patch.object(logs_mod, "Observer", return_value=sched_fail_obs), \
             patch("watchdog.observers.polling.PollingObserver", return_value=both_fail_polling):
            obs_none = logs_mod.start_log_watcher([str(log_file)], q, loop)
        assert obs_none is None
    finally:
        loop.close()


@pytest.mark.asyncio
async def test_agent_log_monitor_loop_guards_malformed_paths_and_observer_error(tmp_path, monkeypatch):
    import agent as agent_mod

    bad_path_holder = [None, "/tmp/bad\x00path", str(tmp_path / "missing.log")]

    class _Cfg:
        monitored_log_files = [None, "/tmp/bad\x00default"]
        watched_log_paths = bad_path_holder
        service_identities = ["not-a-dict"]
        security_trusted_ips = []

    valid_log = tmp_path / "live.log"
    valid_log.write_text("ok\n", encoding="utf-8")

    monkeypatch.setattr(
        agent_mod,
        "start_log_watcher",
        MagicMock(side_effect=OSError(errno.ENOSPC, "watch exhausted")),
    )

    sleep_calls = 0

    async def fake_sleep(_sec):
        nonlocal sleep_calls
        sleep_calls += 1
        if sleep_calls == 1:
            bad_path_holder.append(str(valid_log))
            return None
        raise asyncio.CancelledError

    monkeypatch.setattr(agent_mod.asyncio, "sleep", fake_sleep)

    q = asyncio.Queue()
    run_event = asyncio.Event()
    run_event.set()

    with pytest.raises(asyncio.CancelledError):
        await agent_mod.log_monitor_loop(_Cfg(), q, run_event)

    assert sleep_calls == 2


def test_runner_execute_command_bounds_large_output_and_scrubs_errors(monkeypatch, tmp_path):
    from executor import runner

    # Real subprocess emitting >220 KiB of stdout and stderr must drain completely without OOM or truncation hang
    big_cmd = (
        f"{sys.executable} -c "
        "\"import sys; sys.stdout.write('A'*240000); sys.stderr.write('E'*240000)\""
    )
    monkeypatch.setattr(runner, "is_heavy_workload", lambda _a: False)
    res_big = runner.execute_command(big_cmd, timeout_seconds=10)
    assert res_big.success is True
    assert res_big.exit_code == 0
    assert len(res_big.stdout) == 10000
    assert len(res_big.stderr) == 10000
    assert res_big.stdout == "A" * 10000

    # Exception error path in execute_command scrubs secret tokens/URLs
    monkeypatch.setattr(
        runner.subprocess,
        "Popen",
        MagicMock(side_effect=RuntimeError("boom postgres://admin:supersecret@db.internal/app Bearer sk_live_secret123")),
    )
    res_err = runner.execute_command("df -h")
    assert res_err.success is False
    assert "supersecret" not in res_err.stderr
    assert "sk_live_secret123" not in res_err.stderr


@pytest.mark.asyncio
async def test_runner_execute_command_streaming_scrubs_exception_tail_and_error(monkeypatch):
    from executor import runner

    secret_line = b"Bearer topsecret_jwt_value_12345\n"

    class _BoomStdout:
        def __init__(self):
            self._sent = False

        async def read(self, _n: int) -> bytes:
            if not self._sent:
                self._sent = True
                return secret_line
            raise RuntimeError("stream fail postgres://user:hunter2@host/db")

    class _Proc:
        pid = 55555
        returncode = None
        stdout = _BoomStdout()
        stderr = None

        def terminate(self):
            self.returncode = -15

        def kill(self):
            self.returncode = -9

        async def wait(self):
            return -1

    monkeypatch.setattr(runner, "is_heavy_workload", lambda _a: False)
    monkeypatch.setattr(runner.asyncio, "create_subprocess_exec", lambda *a, **kw: asyncio.sleep(0, result=_Proc()))

    res = await runner.execute_command_streaming("df -h", timeout_seconds=5)
    assert res.success is False
    assert res.error == "execution_error"
    assert "topsecret_jwt_value_12345" not in res.stdout
    assert "hunter2" not in res.stderr


def test_logs_cooldown_and_ssh_window_use_monotonic_clock(tmp_path, monkeypatch):
    from collectors import logs as logs_mod

    log_file = tmp_path / "auth.log"
    log_file.write_text("", encoding="utf-8")

    loop = asyncio.new_event_loop()
    try:
        q = asyncio.Queue()
        handler = logs_mod.LogFileHandler([str(log_file)], q, loop)

        mono_clock = {"now": 12.0}
        monkeypatch.setattr(logs_mod.time, "monotonic", lambda: mono_clock["now"])
        monkeypatch.setattr(
            logs_mod.time,
            "time",
            lambda: (_ for _ in ()).throw(AssertionError("LogFileHandler must not use wall-clock time.time()")),
        )

        # Emits 5 SSH brute-force failures cleanly at low monotonic uptime (12.0s)
        enqueued: list[dict] = []
        monkeypatch.setattr(handler, "_enqueue_incident", enqueued.append)

        burst = "\n".join(
            f"Dec 18 12:00:0{i} host sshd[10{i}]: Failed password for invalid user admin from 198.51.100.44 port 510{i} ssh2"
            for i in range(5)
        ) + "\n"
        log_file.write_text(burst, encoding="utf-8")
        handler._process_file(str(log_file))

        sec_events = [e for e in enqueued if e.get("is_security")]
        assert len(sec_events) == 1
        assert "198.51.100.44" in sec_events[0]["description"]
    finally:
        loop.close()


def test_service_identities_nested_malformed_fields_are_sanitized_and_safe():
    with patch.dict(os.environ, {"LOGXAL_SERVER_ID": "srv-1", "LOGXAL_SERVER_TOKEN": "tok-1"}, clear=False):
        from config import AgentConfig

        cfg = AgentConfig(server_id="srv-1", server_token="tok-1")

    cfg.update_from_backend(
        {
            "service_identities": [
                {
                    "service_name": "nginx",
                    "manager_type": "systemd",
                    "log_paths": 123,
                    "ports": 443,
                },
                {
                    "service_name": "api",
                    "manager_type": "systemd",
                    "log_paths": [None, "/var/log/a\x00b", " /var/log/api.log "],
                    "ports": [8080, "bad", True, 90000],
                },
            ]
        }
    )

    assert cfg.service_identities[0]["log_paths"] == []
    assert cfg.service_identities[0]["ports"] == []
    assert cfg.service_identities[1]["log_paths"] == ["/var/log/api.log"]
    assert cfg.service_identities[1]["ports"] == [8080]


@pytest.mark.asyncio
async def test_agent_log_monitor_loop_handles_non_list_log_paths_without_crashing(monkeypatch):
    import agent as agent_mod

    class _Cfg:
        monitored_log_files = []
        watched_log_paths = []
        service_identities = [
            {"service_name": "nginx", "manager_type": "systemd", "log_paths": 123},
            {"service_name": "caddy", "manager_type": "systemd", "log_paths": "/var/log/caddy/"},
        ]
        security_trusted_ips = []

    monkeypatch.setattr(agent_mod, "start_log_watcher", MagicMock(return_value=None))
    monkeypatch.setattr(agent_mod.asyncio, "sleep", MagicMock(side_effect=asyncio.CancelledError))

    q = asyncio.Queue()
    run_event = asyncio.Event()
    run_event.set()

    with pytest.raises(asyncio.CancelledError):
        await agent_mod.log_monitor_loop(_Cfg(), q, run_event)


def test_docker_permission_denied_cooldown_uses_monotonic_and_handles_sudo_denial(monkeypatch):
    from collectors import processes as proc_mod

    monkeypatch.setattr(proc_mod.shutil, "which", lambda _cmd: "/usr/bin/docker")
    monkeypatch.setattr(proc_mod, "_DOCKER_PERMISSION_DENIED_LAST", None)
    mono = {"now": 10.0}
    monkeypatch.setattr(proc_mod.time, "monotonic", lambda: mono["now"])
    monkeypatch.setattr(
        proc_mod.time,
        "time",
        lambda: (_ for _ in ()).throw(AssertionError("check_docker_containers must use monotonic clock")),
    )
    monkeypatch.setattr(
        proc_mod.subprocess,
        "run",
        lambda *_a, **_k: MagicMock(returncode=1, stdout="", stderr="sudo: a password is required"),
    )

    first = proc_mod.check_docker_containers(["docker:web"])
    assert len(first) == 1
    assert first[0]["type"] == "monitoring_permission_denied"

    mono["now"] = 20.0
    second = proc_mod.check_docker_containers(["docker:web"])
    assert second == []


@pytest.mark.asyncio
async def test_ws_health_probe_subprocess_timeout_and_direct_exception_resilience(monkeypatch):
    import json
    import subprocess as _sp
    from types import SimpleNamespace
    from utils import diag_inspectors, ws_client

    class _Sock:
        def __init__(self):
            self.sent: list[str] = []

        async def send(self, msg: str):
            self.sent.append(msg)

    run_event = asyncio.Event()
    run_event.set()
    cfg = SimpleNamespace(remote_actions_disabled=False, watched_log_paths=[])

    # 1. health_probe subprocess.TimeoutExpired emits explicit error_code=TIMEOUT
    monkeypatch.setattr(
        _sp,
        "run",
        lambda *_a, **_k: (_ for _ in ()).throw(_sp.TimeoutExpired(cmd="systemctl", timeout=3.0)),
    )
    ws1 = _Sock()
    await ws_client._handle_message(
        ws1,
        {"type": "diag_rpc", "request_id": "hp-1", "op": "health_probe", "probe_type": "service_status", "target": "nginx"},
        client=object(),
        config=cfg,
        run_event=run_event,
        dispatcher=None,
    )
    reply1 = json.loads(ws1.sent[0])
    assert reply1["ok"] is False
    assert reply1["error_code"] == "TIMEOUT"

    # 2. Dispatcher-None branch catches unexpected exceptions without dropping WS
    monkeypatch.setattr(diag_inspectors, "inspect_processes", lambda _a: (_ for _ in ()).throw(RuntimeError("proc boom")))
    monkeypatch.setattr(ws_client, "inspect_processes", lambda _a: (_ for _ in ()).throw(RuntimeError("proc boom")))
    ws2 = _Sock()
    await ws_client._handle_message(
        ws2,
        {"type": "diag_rpc", "request_id": "hp-2", "op": "inspect_processes"},
        client=object(),
        config=cfg,
        run_event=run_event,
        dispatcher=None,
    )
    reply2 = json.loads(ws2.sent[0])
    assert reply2["ok"] is False
    assert "failed" in reply2["error"].lower()


@pytest.mark.asyncio
async def test_diag_inspectors_external_ip_spaces_and_journal_sudo_timeout(monkeypatch):
    from utils import diag_inspectors

    assert diag_inspectors._is_external_ip(" [::ffff:100.64.0.1] ") is False
    assert diag_inspectors._is_external_ip(" [::ffff:127.0.0.1] ") is False
    assert diag_inspectors._is_external_ip(" 185.220.101.4 ") is True

    class _DeniedProc:
        returncode = 1

        async def communicate(self):
            return b"", b"No journal files were opened due to insufficient permissions"

    class _HangingSudoProc:
        returncode = None

        async def communicate(self):
            await asyncio.sleep(5.0)
            return b"", b""

        def kill(self):
            self.returncode = -9

        async def wait(self):
            return -9

    call_idx = {"n": 0}

    async def fake_exec(*_args, **_kwargs):
        call_idx["n"] += 1
        return _DeniedProc() if call_idx["n"] == 1 else _HangingSudoProc()

    monkeypatch.setattr(diag_inspectors, "DIAG_OP_TIMEOUT_SECONDS", 0.01)
    monkeypatch.setattr(diag_inspectors.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(diag_inspectors.os.path, "isfile", lambda p: p == diag_inspectors.SUDOERS_OP_JOURNALCTL_PATH)
    monkeypatch.setattr(diag_inspectors.asyncio, "create_subprocess_exec", fake_exec)

    res = await diag_inspectors.inspect_journal({"unit": "nginx.service", "lines": 20})
    assert res["ok"] is False
    assert res["error_code"] == "TIMEOUT"
