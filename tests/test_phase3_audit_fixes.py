"""Phase 3 audit regression tests for logxal-agent (AG-06, AG-07, AG-12, AG-13)."""

from __future__ import annotations

import asyncio
import os
import socket
import subprocess
import threading
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from executor import deploy_runner, runner, whitelist
from utils import spool, systemd_notify


AGENT_ROOT = Path(__file__).resolve().parent.parent
REPO_ROOT = AGENT_ROOT.parent


# ---------------------------------------------------------------------------
# AG-13: Uniform TMPDIR in SAFE_ENV
# ---------------------------------------------------------------------------


def test_ag13_safe_env_uses_uniform_logxal_tmpdir():
    assert runner.SAFE_ENV.get("TMPDIR") == "/var/lib/logxal/tmp"


# ---------------------------------------------------------------------------
# AG-06: Scoped cgroup isolation fail-closed + explicit --unit / --stop-unit
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "args,expected",
    [
        (["docker", "compose", "build"], True),
        (["docker", "pull", "nginx:latest"], True),
        (["git", "clone", "https://example.com/repo.git"], True),
        (["railpack", "build"], True),
        (["python3", "-m", "executor.backup", "--job", "1"], True),
        (["sudo", "/opt/logxal/logxal-agent/sudoers-ops/op_docker_deploy.sh", "up"], True),
        (["sudo", "/opt/logxal/logxal-agent/sudoers-ops/op_backup_ops.sh", "run"], True),
        (["uptime"], False),
        (["df", "-h"], False),
    ],
)
def test_ag06_heavy_workload_classification(args, expected):
    assert runner.is_heavy_workload(args) is expected


def test_ag06_execute_command_fails_closed_when_isolation_unavailable(monkeypatch):
    monkeypatch.setattr(runner, "map_to_sudoers_wrapper", lambda args: args)

    def _raise_unavail(*args, **kwargs):
        raise runner.IsolationUnavailableError("no cgroup scope")

    monkeypatch.setattr(runner, "build_isolated_command", _raise_unavail)

    result = runner.execute_command("docker compose up -d")
    assert result.success is False
    assert result.exit_code == -1
    assert result.error == "isolation_unavailable"


@pytest.mark.asyncio
async def test_ag06_execute_command_streaming_fails_closed_when_isolation_unavailable(monkeypatch):
    monkeypatch.setattr(runner, "map_to_sudoers_wrapper", lambda args: args)

    def _raise_unavail(*args, **kwargs):
        raise runner.IsolationUnavailableError("no cgroup scope")

    monkeypatch.setattr(runner, "build_isolated_command", _raise_unavail)

    result = await runner.execute_command_streaming("docker build .")
    assert result.success is False
    assert result.exit_code == -1
    assert result.error == "isolation_unavailable"


def test_ag06_scoped_unit_name_extraction_and_timeout_cleanup(monkeypatch):
    cmd = [
        "sudo",
        "/opt/logxal/logxal-agent/sudoers-ops/op_scoped_exec.sh",
        "--unit=logxal-job-a1b2c3d4e5f6.scope",
        "docker",
        "build",
        ".",
    ]
    assert runner.extract_scoped_unit_name(cmd) == "logxal-job-a1b2c3d4e5f6.scope"

    stopped_units: list[str] = []
    monkeypatch.setattr(runner, "map_to_sudoers_wrapper", lambda args: args)
    monkeypatch.setattr(
        runner,
        "build_isolated_command",
        lambda args, env, is_heavy=None, require_isolation=False, unit_name=None: (
            [
                "sudo",
                "/opt/logxal/logxal-agent/sudoers-ops/op_scoped_exec.sh",
                f"--unit={unit_name}",
            ]
            + args,
            env,
        ),
    )
    monkeypatch.setattr(
        runner,
        "stop_scoped_unit_sync",
        lambda unit_name: stopped_units.append(unit_name) or True,
    )

    def _fake_popen_timeout(*args, **kwargs):
        import io

        class _TimeoutProc:
            pid = 999998
            returncode = None
            stdout = io.BytesIO(b"")
            stderr = io.BytesIO(b"")

            def kill(self):
                self.returncode = -9

            def wait(self, timeout=None):
                if self.returncode is None:
                    raise subprocess.TimeoutExpired(cmd=args[0], timeout=timeout or 1)
                return self.returncode

        return _TimeoutProc()

    monkeypatch.setattr(runner.subprocess, "Popen", _fake_popen_timeout)

    result = runner.execute_command("docker build .", timeout_seconds=1)
    assert result.success is False
    assert result.error == "timeout"
    assert len(stopped_units) == 1
    assert stopped_units[0].startswith("logxal-job-")
    assert stopped_units[0].endswith(".scope")


def test_ag06_whitelist_validates_scoped_exec_unit_and_stop_unit():
    wl = ["sudo /opt/logxal/logxal-agent/sudoers-ops/"]
    ok_git, _ = whitelist.is_command_whitelisted(
        "sudo /opt/logxal/logxal-agent/sudoers-ops/op_scoped_exec.sh --unit=logxal-job-abcdef012345.scope git clone https://github.com/example/repo /opt/logxal-apps/demo",
        wl,
    )
    assert ok_git is True

    ok_docker_deploy, _ = whitelist.is_command_whitelisted(
        "sudo /opt/logxal/logxal-agent/sudoers-ops/op_docker_deploy.sh --unit=logxal-job-abcdef012345.service docker compose -f /opt/logxal-apps/demo/docker-compose.yml ps",
        wl,
    )
    assert ok_docker_deploy is True

    bad_scoped_docker, _ = whitelist.is_command_whitelisted(
        "sudo /opt/logxal/logxal-agent/sudoers-ops/op_scoped_exec.sh --unit=logxal-job-abcdef012345.scope docker compose -f /opt/logxal-apps/demo/docker-compose.yml ps",
        wl,
    )
    assert bad_scoped_docker is False

    ok, _ = whitelist.is_command_whitelisted(
        "sudo /opt/logxal/logxal-agent/sudoers-ops/op_scoped_exec.sh --stop-unit logxal-job-abcdef012345.scope",
        wl,
    )
    assert ok is True

    ok_svc, _ = whitelist.is_command_whitelisted(
        "sudo /opt/logxal/logxal-agent/sudoers-ops/op_scoped_exec.sh --stop-unit logxal-job-abcdef012345.service",
        wl,
    )
    assert ok_svc is True

    bad_unit, _ = whitelist.is_command_whitelisted(
        "sudo /opt/logxal/logxal-agent/sudoers-ops/op_scoped_exec.sh --stop-unit sshd.service",
        wl,
    )
    assert bad_unit is False

    bad_extra, _ = whitelist.is_command_whitelisted(
        "sudo /opt/logxal/logxal-agent/sudoers-ops/op_scoped_exec.sh --stop-unit logxal-job-abcdef012345.scope extra",
        wl,
    )
    assert bad_extra is False


# ---------------------------------------------------------------------------
# AG-07: Non-blocking systemd_notify, async SQLite spool worker, async probe
# ---------------------------------------------------------------------------


def test_ag07_systemd_notify_sends_nonblocking_datagram(monkeypatch):
    sent: list[tuple[bytes, str | bytes]] = []
    blocking_flags: list[bool] = []

    class _FakeSock:
        def setblocking(self, flag: bool):
            blocking_flags.append(flag)

        def sendto(self, data: bytes, addr):
            sent.append((data, addr))
            return len(data)

        def close(self):
            return None

    monkeypatch.setattr(systemd_notify.socket, "socket", lambda family, stype: _FakeSock())
    monkeypatch.setenv("NOTIFY_SOCKET", "/run/systemd/notify")

    assert systemd_notify.notify_ready("Agent ready") is True
    assert systemd_notify.notify_watchdog() is True

    monkeypatch.setenv("NOTIFY_SOCKET", "@abstract/notify")
    assert systemd_notify.notify_status("Running") is True

    assert blocking_flags == [False, False, False]
    assert sent[0][1] == "/run/systemd/notify"
    assert b"READY=1" in sent[0][0] and b"STATUS=Agent ready" in sent[0][0]
    assert sent[1] == (b"WATCHDOG=1", "/run/systemd/notify")
    assert sent[2] == (b"STATUS=Running", b"\x00abstract/notify")

    monkeypatch.delenv("NOTIFY_SOCKET", raising=False)
    assert systemd_notify.notify_watchdog() is False


@pytest.mark.asyncio
async def test_ag07_sqlite_spool_and_idempotency_reuse_connection_and_offload_to_worker(tmp_path):
    spool_db = tmp_path / "spool.db"
    inc_spool = spool.IncidentSpool(db_path=str(spool_db))
    main_tid = threading.get_ident()

    try:
        assert await inc_spool.aenqueue({"type": "cpu_high", "severity": "warning"}) is True
        assert await inc_spool.acount() == 1
        conn_id_1 = id(inc_spool._conn)

        batch = await inc_spool.apop_batch(limit=5)
        assert len(batch) == 1
        assert batch[0][1]["type"] == "cpu_high"
        assert id(inc_spool._conn) == conn_id_1

        await inc_spool.adelete_batch([batch[0][0]])
        assert await inc_spool.acount() == 0

        # Confirm offload actually runs on the dedicated SQLite worker thread
        worker_tid = await spool._run_on_sqlite_worker(threading.get_ident)
        assert worker_tid != main_tid
    finally:
        inc_spool.close()

    idem_db = tmp_path / "idem.db"
    idem = spool.CommandExecutionJournal(db_path=str(idem_db))
    try:
        should_run, cached = await idem.atry_begin("cmd-1")
        assert should_run is True
        assert cached is None

        await idem.amark_completed("cmd-1", {"success": True, "exit_code": 0})
        should_run2, cached2 = await idem.atry_begin("cmd-1")
        assert should_run2 is False
        assert cached2["exit_code"] == 0
    finally:
        idem.close()


@pytest.mark.asyncio
async def test_ag07_deploy_runner_async_cgroup_escape_offloads_probe(monkeypatch):
    monkeypatch.setattr(
        deploy_runner,
        "_resolve_docker_deploy_prefix_async",
        AsyncMock(return_value=["sudo", "/opt/logxal/logxal-agent/sudoers-ops/op_docker_deploy.sh"]),
    )
    monkeypatch.setattr(
        deploy_runner,
        "_resolve_deploy_scoped_prefix_async",
        AsyncMock(return_value=["sudo", "/opt/logxal/logxal-agent/sudoers-ops/op_scoped_exec.sh"]),
    )
    wrapped_docker = await deploy_runner._wrap_for_cgroup_escape_async(["docker", "compose", "ps"])
    assert wrapped_docker == ["sudo", "/opt/logxal/logxal-agent/sudoers-ops/op_docker_deploy.sh", "compose", "ps"]

    wrapped_git = await deploy_runner._wrap_for_cgroup_escape_async(["git", "clone", "https://example.com/a.git", "/opt/logxal-apps/a"])
    assert wrapped_git[:2] == ["sudo", "/opt/logxal/logxal-agent/sudoers-ops/op_scoped_exec.sh"]
    assert wrapped_git[2:] == ["git", "clone", "https://example.com/a.git", "/opt/logxal-apps/a"]

    # When op_docker_deploy.sh is absent, docker must never fall back to op_scoped_exec.sh (P2-4)
    monkeypatch.setattr(
        deploy_runner,
        "_resolve_docker_deploy_prefix_async",
        AsyncMock(return_value=[]),
    )
    unwrapped = await deploy_runner._wrap_for_cgroup_escape_async(["docker", "compose", "ps"])
    assert unwrapped == ["docker", "compose", "ps"]


# ---------------------------------------------------------------------------
# AG-12: Type=notify + WatchdogSec=60s + zero-arg op_uninstall_cleanup.sh
# ---------------------------------------------------------------------------


def test_ag12_systemd_unit_files_declare_notify_and_watchdog():
    unit_paths = [AGENT_ROOT / "logxal-agent.service"]
    deploy_unit = REPO_ROOT / "deploy" / "systemd" / "logxal-agent.service"
    if deploy_unit.is_file():
        unit_paths.append(deploy_unit)
    for unit_path in unit_paths:
        text = unit_path.read_text(encoding="utf-8")
        assert "Type=notify" in text, f"{unit_path} missing Type=notify"
        assert "NotifyAccess=main" in text, f"{unit_path} missing NotifyAccess=main"
        assert "WatchdogSec=60s" in text, f"{unit_path} missing WatchdogSec=60s"


def test_ag12_uninstall_cleanup_script_and_whitelist():
    script = AGENT_ROOT / "sudoers-ops" / "op_uninstall_cleanup.sh"
    assert script.exists()
    assert os.access(script, os.X_OK)

    wl = ["sudo /opt/logxal/logxal-agent/sudoers-ops/"]
    # Zero-arg allowed
    ok, _ = whitelist.is_command_whitelisted(
        "sudo /opt/logxal/logxal-agent/sudoers-ops/op_uninstall_cleanup.sh",
        wl,
    )
    assert ok is True

    # Any argument rejected
    bad, _ = whitelist.is_command_whitelisted(
        "sudo /opt/logxal/logxal-agent/sudoers-ops/op_uninstall_cleanup.sh /etc/passwd",
        wl,
    )
    assert bad is False

    # Running script with an argument exits non-zero without touching files
    res = subprocess.run(
        ["bash", str(script), "unexpected-arg"],
        capture_output=True,
        text=True,
        shell=False,
        timeout=5,
    )
    assert res.returncode != 0


def test_ag12_latch_and_scrub_notify_env_prevents_child_inheritance(monkeypatch):
    sent: list[tuple[bytes, str | bytes]] = []

    class _FakeSock:
        def setblocking(self, _flag: bool):
            return None

        def sendto(self, data: bytes, addr):
            sent.append((data, addr))
            return len(data)

        def close(self):
            return None

    systemd_notify.reset_notify_env_cache_for_tests()
    try:
        monkeypatch.setattr(systemd_notify.socket, "socket", lambda family, stype: _FakeSock())
        monkeypatch.setenv("NOTIFY_SOCKET", "/run/systemd/notify")
        monkeypatch.setenv("WATCHDOG_USEC", "40000000")
        monkeypatch.setenv("WATCHDOG_PID", "12345")

        systemd_notify.latch_and_scrub_notify_env()

        # Scrubbed from os.environ so subprocesses never inherit NOTIFY_SOCKET/WATCHDOG_*
        assert "NOTIFY_SOCKET" not in os.environ
        assert "WATCHDOG_USEC" not in os.environ
        assert "WATCHDOG_PID" not in os.environ

        # Agent in-process notifications and watchdog cadence continue working
        assert systemd_notify.get_watchdog_interval_seconds() == 20.0
        assert systemd_notify.notify_ready("Up") is True
        assert systemd_notify.notify_watchdog() is True
        assert len(sent) == 2
        assert sent[0] == (b"READY=1\nSTATUS=Up", "/run/systemd/notify")
    finally:
        systemd_notify.reset_notify_env_cache_for_tests()


def test_docker_helper_timeout_cooldown_recovers_before_300s(monkeypatch):
    from utils import docker_helper

    docker_helper.reset_docker_helper_cache()
    now = [1000.0]
    calls: list[list[str]] = []

    def fake_run(argv, **_kwargs):
        calls.append(list(argv))
        if len(calls) <= 2:
            raise subprocess.TimeoutExpired(argv, 8)
        return SimpleNamespace(returncode=0, stdout="Docker version 27.0", stderr="")

    monkeypatch.setattr(docker_helper.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(docker_helper.os.path, "isfile", lambda p: p == docker_helper._READONLY_WRAPPER)
    monkeypatch.setattr(docker_helper.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(docker_helper.subprocess, "run", fake_run)

    # First two probes time out -> enters short backoff (45s, not 300s)
    assert docker_helper.resolve_docker_readonly_command(["ps"]) == ["docker", "ps"]
    assert docker_helper.resolve_docker_readonly_command(["ps"]) == ["docker", "ps"]
    # Cached fallback within cooldown does not spam --version
    assert docker_helper.resolve_docker_readonly_command(["ps"]) == ["docker", "ps"]
    assert len(calls) == 2

    # After 46s, cooldown expires and wrapper recovers cleanly
    now[0] += docker_helper._TIMEOUT_BACKOFF_SECONDS + 1.0
    assert docker_helper.resolve_docker_readonly_command(["ps"]) == [
        "sudo",
        "-n",
        docker_helper._READONLY_WRAPPER,
        "ps",
    ]
    assert len(calls) == 3
