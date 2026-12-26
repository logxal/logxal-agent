"""Regression tests for harden.sh / audit.sh / runner.py 600s timeout root causes."""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

AGENT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(AGENT_DIR))

from executor import runner, whitelist  # noqa: E402


def test_harden_sh_systemd_run_and_swap_anti_hang_invariants():
    src = (AGENT_DIR / "harden.sh").read_text(encoding="utf-8")

    # Step 0: Type=oneshot must use TimeoutStartSec= (NOT RuntimeMaxSec=), StandardInput=null, KillMode=control-group
    assert "--property=TimeoutStartSec=480s" in src
    assert "--property=TimeoutStopSec=30s" in src
    assert "--property=KillMode=control-group" in src
    assert "--property=StandardInput=null" in src
    assert "--property=RuntimeMaxSec=" not in src

    # Step 3: swapfile must avoid page-cache thrashing, avoid double-dd, support Btrfs NOCOW, and bound dd/fallocate/swapon
    assert "oflag=direct" in src
    assert "conv=fdatasync" in src
    assert "chattr +C /swapfile" in src
    assert "USED_DD=true" in src
    assert "USED_DD" in src
    assert "_run_timed 30 fallocate" in src
    assert "_run_timed 30 mkswap" in src
    assert "_run_timed 30 swapon" in src

    # Package managers must never hang on dpkg locks or conffile prompts
    assert "DPkg::Lock::Timeout=30" in src
    assert "--force-confdef" in src
    assert "--force-confold" in src

    # Post-hardening re-audit must be time-bounded
    assert '_run_timed 45 bash "$AUDIT_SCRIPT" --security-only --json' in src


def test_harden_sh_rejects_invalid_unit_names():
    harden_sh = AGENT_DIR / "harden.sh"
    for bad_unit in ("sshd.service", "../etc/passwd", "logxal-job-abc.scope", "logxal-job-XYZ.service"):
        proc = subprocess.run(
            ["bash", str(harden_sh), f"--unit={bad_unit}", "--create-swap"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        assert proc.returncode != 0, f"harden.sh accepted invalid --unit={bad_unit}"
        assert "Invalid hardening unit name" in proc.stderr

    # External whitelist MUST still reject --unit= from backend/API callers (only runner.py injects it post-whitelist)
    ok, _ = whitelist.is_command_whitelisted(
        "sudo /opt/logxal/logxal-agent/harden.sh --unit=logxal-job-abcdef123456.service --create-swap",
        [],
    )
    assert ok is False


def test_audit_sh_bounds_blocking_commands_and_captures_apt_check_stderr():
    src = (AGENT_DIR / "audit.sh").read_text(encoding="utf-8")

    assert "_run_timed 10 journalctl --no-pager -n 5000" in src
    assert "_run_timed 15 /usr/lib/update-notifier/apt-check 2>&1" in src
    assert "SSHD_T_OUT=$(_run_timed 10 sshd -T -C user=root" in src
    assert src.count("sshd -T -C user=root") == 1
    assert "_run_timed 15 dnf -q -C check-update --security" in src

    # Executing audit.sh --security-only --json locally completes quickly and outputs valid JSON
    proc = subprocess.run(
        ["bash", str(AGENT_DIR / "audit.sh"), "--security-only", "--json"],
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc.returncode == 0, proc.stderr
    parsed = json.loads(proc.stdout)
    assert "security_score" in parsed
    assert "system_info" in parsed


def test_sudoers_swap_and_ufw_wrappers_use_timeout_start_and_null_stdin():
    op_swap = (AGENT_DIR / "sudoers-ops" / "op_swapfile.sh").read_text(encoding="utf-8")
    op_ufw = (AGENT_DIR / "sudoers-ops" / "op_ufw.sh").read_text(encoding="utf-8")

    for content in (op_swap, op_ufw):
        assert "--property=StandardInput=null" in content
        assert "--property=TimeoutStartSec=" in content
        assert "--property=TimeoutStopSec=15s" in content
        assert "--property=KillMode=control-group" in content

    assert "oflag=direct" in op_swap
    assert "chattr +C /swapfile" in op_swap
    assert "USED_DD" in op_swap
    assert "exec _run_timed" not in op_swap


def test_runner_attaches_harden_unit_and_passes_devnull_stdin(monkeypatch):
    # On systemd hosts with op_scoped_exec.sh present, harden.sh receives a traceable unit name
    monkeypatch.setattr(runner.os.path, "exists", lambda p: p == "/run/systemd/system")
    monkeypatch.setattr(runner, "_resolve_scoped_exec_wrapper", lambda: str(AGENT_DIR / "sudoers-ops" / "op_scoped_exec.sh"))

    tagged = runner._attach_harden_unit(
        ["sudo", "/opt/logxal/logxal-agent/harden.sh", "--ssh-port", "22", "--create-swap"]
    )
    assert tagged[0] == "sudo"
    assert tagged[1] == "/opt/logxal/logxal-agent/harden.sh"
    assert tagged[2].startswith("--unit=logxal-job-")
    assert tagged[2].endswith(".service")
    assert tagged[3:] == ["--ssh-port", "22", "--create-swap"]
    assert runner.extract_scoped_unit_name(tagged) == tagged[2].split("=", 1)[1]

    # Non-harden commands are untouched
    untouched = runner._attach_harden_unit(["df", "-h"])
    assert untouched == ["df", "-h"]


def test_runner_sync_execute_passes_stdin_devnull_and_stops_harden_unit_on_timeout(monkeypatch):
    monkeypatch.setattr(runner, "can_use_systemd_run", lambda: False)
    monkeypatch.setattr(runner.os.path, "exists", lambda p: p == "/run/systemd/system")
    monkeypatch.setattr(runner, "_resolve_scoped_exec_wrapper", lambda: str(AGENT_DIR / "sudoers-ops" / "op_scoped_exec.sh"))

    captured_kwargs = {}
    stopped_units: list[str] = []

    def fake_popen(cmd, **kwargs):
        import io

        captured_kwargs["cmd"] = cmd
        captured_kwargs["stdin"] = kwargs.get("stdin")

        class _TimeoutProc:
            pid = 999999
            returncode = None
            stdout = io.BytesIO(b"")
            stderr = io.BytesIO(b"")

            def kill(self):
                self.returncode = -9

            def wait(self, timeout=None):
                if self.returncode is None:
                    raise subprocess.TimeoutExpired(cmd=cmd, timeout=timeout or 5)
                return self.returncode

        return _TimeoutProc()

    monkeypatch.setattr(runner.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(runner, "stop_scoped_unit_sync", lambda unit: stopped_units.append(unit) or True)

    res = runner.execute_command(
        "sudo /opt/logxal/logxal-agent/harden.sh --ssh-port 22 --create-swap",
        timeout_seconds=5,
    )
    assert res.error == "timeout"
    assert captured_kwargs["stdin"] is subprocess.DEVNULL
    assert len(stopped_units) == 1
    assert stopped_units[0].startswith("logxal-job-")
    assert stopped_units[0].endswith(".service")


@pytest.mark.asyncio
async def test_runner_streaming_passes_stdin_devnull_and_stops_harden_unit_on_timeout(monkeypatch):
    monkeypatch.setattr(runner, "can_use_systemd_run", lambda: False)
    monkeypatch.setattr(runner.os.path, "exists", lambda p: p == "/run/systemd/system")
    monkeypatch.setattr(runner, "_resolve_scoped_exec_wrapper", lambda: str(AGENT_DIR / "sudoers-ops" / "op_scoped_exec.sh"))

    captured = {}
    stopped_units: list[str] = []

    class _HangingStdout:
        async def read(self, n: int) -> bytes:
            await asyncio.sleep(10)
            return b""

    class _FakeProc:
        def __init__(self):
            self.pid = 999999
            self.returncode = None
            self.stdout = _HangingStdout()
            self.stderr = None

        def terminate(self):
            self.returncode = -15

        def kill(self):
            self.returncode = -9

        async def wait(self):
            self.returncode = self.returncode if self.returncode is not None else -15
            return self.returncode

    async def fake_create_subprocess_exec(*args, **kwargs):
        captured["args"] = list(args)
        captured["stdin"] = kwargs.get("stdin")
        return _FakeProc()

    async def fake_stop_async(unit):
        stopped_units.append(unit)
        return True

    monkeypatch.setattr(runner.asyncio, "create_subprocess_exec", fake_create_subprocess_exec)
    monkeypatch.setattr(runner, "stop_scoped_unit_async", fake_stop_async)

    res = await runner.execute_command_streaming(
        "sudo /opt/logxal/logxal-agent/harden.sh --ssh-port 22 --create-swap",
        timeout_seconds=1,
        flush_interval_seconds=0.1,
    )
    assert res.error == "timeout"
    assert captured["stdin"] is asyncio.subprocess.DEVNULL
    assert len(stopped_units) >= 1
    assert stopped_units[0].startswith("logxal-job-")
    assert stopped_units[0].endswith(".service")
