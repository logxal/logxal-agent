"""Phase 3 tests for agent active containment wrappers, validators, and structured dispatch."""

from __future__ import annotations

import asyncio
import os
import subprocess
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from collectors import security_runtime
from executor import poller, runner, whitelist


SUDOERS_DIR = Path(__file__).resolve().parent.parent / "sudoers-ops"


def _stub_bin_env(tmp_path: Path) -> tuple[dict[str, str], Path]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    log_file = tmp_path / "ufw_calls.log"
    stub_ufw = bin_dir / "ufw"
    stub_ufw.write_text(
        f'#!/usr/bin/env bash\necho "UFW:$*" >> "{log_file}"\nexit 0\n',
        encoding="utf-8",
    )
    stub_ufw.chmod(0o755)
    env = os.environ.copy()
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    return env, log_file


def test_containment_wrappers_bash_syntax_valid():
    for name in ("op_ufw.sh", "op_contain_proc.sh"):
        res = subprocess.run(
            ["bash", "-n", str(SUDOERS_DIR / name)],
            capture_output=True,
            text=True,
        )
        assert res.returncode == 0, f"bash -n failed for {name}: {res.stderr}"


@pytest.mark.parametrize(
    "bad_ip",
    [
        "127.0.0.1",
        "::1",
        "10.0.0.1",
        "172.16.0.5",
        "192.168.1.10",
        "169.254.169.254",
        "fe80::1",
        "0.0.0.0",
        "224.0.0.1",
        "100.64.0.1",
        "198.18.0.1",
        "45.33.32.0/24",
        "not-an-ip",
        "-o",
    ],
)
def test_op_ufw_rejects_non_public_cidr_and_malformed_ips(tmp_path: Path, bad_ip: str):
    env, log_file = _stub_bin_env(tmp_path)
    script = SUDOERS_DIR / "op_ufw.sh"
    for action in ("deny-ip", "unblock-ip"):
        res = subprocess.run(
            ["bash", str(script), action, bad_ip],
            env=env,
            capture_output=True,
            text=True,
        )
        assert res.returncode != 0, f"Expected op_ufw.sh {action} {bad_ip} to fail"
    assert not log_file.exists()


@pytest.mark.parametrize("good_ip", ["45.33.32.156", "185.220.101.4", "2001:4860:4860::8888"])
def test_op_ufw_accepts_single_public_ip_and_executes_without_shell_eval(tmp_path: Path, good_ip: str):
    env, log_file = _stub_bin_env(tmp_path)
    env["LOGXAL_TEST_UFW_BIN"] = str(tmp_path / "bin" / "ufw")
    script = SUDOERS_DIR / "op_ufw.sh"

    deny_res = subprocess.run(
        ["bash", "-x", str(script), "deny-ip", good_ip],
        env=env,
        capture_output=True,
        text=True,
    )
    unblock_res = subprocess.run(
        ["bash", "-x", str(script), "unblock-ip", good_ip],
        env=env,
        capture_output=True,
        text=True,
    )

    assert deny_res.returncode == 0, deny_res.stderr
    assert unblock_res.returncode == 0, unblock_res.stderr
    calls = log_file.read_text(encoding="utf-8")
    assert f"UFW:insert 1 deny from {good_ip} to any comment logxal-contain" in calls
    assert f"UFW:--force delete deny from {good_ip} to any" in calls
    assert "Error: Invalid" not in deny_res.stderr and "Non-public" not in deny_res.stderr
    assert "Error: Invalid" not in unblock_res.stderr and "Non-public" not in unblock_res.stderr


def test_op_ufw_reports_clear_error_when_binary_absent():
    if Path("/usr/sbin/ufw").exists() or Path("/sbin/ufw").exists():
        pytest.skip("Host has native ufw installed")
    script = SUDOERS_DIR / "op_ufw.sh"
    res = subprocess.run(
        ["bash", str(script), "deny-ip", "8.8.8.8"],
        capture_output=True,
        text=True,
    )
    assert res.returncode != 0
    assert "ufw binary not installed on this host" in res.stderr


@pytest.mark.parametrize(
    "args",
    [
        ["freeze-pid", "1", "systemd"],
        ["freeze-pid", "99", "xmrig"],
        ["terminate-pid", "1200", "sshd"],
        ["freeze-pid", "1200", "logxal-agent"],
        ["terminate-pid", "1200", "postgres"],
        ["resume-pid", "abc", "python3"],
        ["freeze-pid", "1200", "../evil"],
        ["freeze-pid", "9999999", "nonexistent_proc_comm"],
    ],
)
def test_op_contain_proc_rejects_low_pids_protected_daemons_and_missing_proc(args: list[str]):
    script = SUDOERS_DIR / "op_contain_proc.sh"
    res = subprocess.run(
        ["bash", str(script), *args],
        capture_output=True,
        text=True,
    )
    assert res.returncode != 0


def test_op_contain_proc_rejects_mismatched_comm_when_proc_exists():
    script = SUDOERS_DIR / "op_contain_proc.sh"
    res = subprocess.run(
        ["bash", str(script), "freeze-pid", str(os.getpid()), "totally_wrong_comm"],
        capture_output=True,
        text=True,
    )
    assert res.returncode != 0


def test_op_contain_proc_optional_starttime_validation_and_3arg_compat():
    script = SUDOERS_DIR / "op_contain_proc.sh"

    # Reject wrong arity (2 args or 5 args) while documenting optional 4th arg
    res_short = subprocess.run(["bash", str(script), "freeze-pid", "1200"], capture_output=True, text=True)
    res_long = subprocess.run(
        ["bash", str(script), "freeze-pid", "1200", "xmrig", "12345", "extra"],
        capture_output=True,
        text=True,
    )
    assert res_short.returncode != 0 and "expected_starttime" in res_short.stderr
    assert res_long.returncode != 0 and "expected_starttime" in res_long.stderr

    # Reject non-numeric expected_starttime before /proc inspection
    res_bad_start = subprocess.run(
        ["bash", str(script), "freeze-pid", "1200", "xmrig", "not-a-number"],
        capture_output=True,
        text=True,
    )
    assert res_bad_start.returncode != 0
    assert "Invalid expected_starttime format" in res_bad_start.stderr

    # 3-arg and 4-arg numeric behavior when /proc exists (Linux) vs absent (macOS)
    if Path("/proc").is_dir():
        target = subprocess.Popen(["sleep", "30"])
        try:
            if target.pid >= 100:
                proc_stat = Path(f"/proc/{target.pid}/stat")
                proc_comm = Path(f"/proc/{target.pid}/comm")
                live_comm = proc_comm.read_text(encoding="utf-8").strip()
                raw_stat = proc_stat.read_text(encoding="utf-8").strip()
                after_comm = raw_stat.rsplit(") ", 1)[1].split()
                live_starttime = after_comm[19]

                # 4-arg mismatched starttime must abort cleanly
                res_mismatch = subprocess.run(
                    ["bash", str(script), "resume-pid", str(target.pid), live_comm, "999999999999"],
                    capture_output=True,
                    text=True,
                )
                assert res_mismatch.returncode != 0
                assert "starttime mismatch" in res_mismatch.stderr.lower()

                # 4-arg matching starttime permits harmless SIGCONT to sibling child
                res_match = subprocess.run(
                    ["bash", str(script), "resume-pid", str(target.pid), live_comm, live_starttime],
                    capture_output=True,
                    text=True,
                )
                assert res_match.returncode == 0, res_match.stderr

                # 3-arg backward-compatible call (omitting expected_starttime) also succeeds
                res_3arg = subprocess.run(
                    ["bash", str(script), "resume-pid", str(target.pid), live_comm],
                    capture_output=True,
                    text=True,
                )
                assert res_3arg.returncode == 0, res_3arg.stderr
        finally:
            target.terminate()
            try:
                target.wait(timeout=5)
            except subprocess.TimeoutExpired:
                target.kill()
                target.wait(timeout=5)
    else:
        res_valid_shape = subprocess.run(
            ["bash", str(script), "freeze-pid", "9999999", "xmrig", "123456"],
            capture_output=True,
            text=True,
        )
        assert res_valid_shape.returncode != 0
        assert "Invalid expected_starttime" not in res_valid_shape.stderr


def test_validate_containment_action_rejects_trusted_ips_and_invalid_targets():
    ok_trusted, _, reason_trusted = whitelist.validate_containment_action(
        "contain_block_ip",
        {"ip": "45.33.32.156", "ttl_minutes": 60},
        trusted_ips=["45.33.32.0/24"],
    )
    assert not ok_trusted
    assert "security_trusted_ips" in reason_trusted

    # Unblock remains allowed even if trusted_ips was later edited so operators can still lift accidental blocks
    ok_unblock, clean_unblock, _ = whitelist.validate_containment_action(
        "contain_unblock_ip",
        {"ip": "45.33.32.156"},
        trusted_ips=["45.33.32.0/24"],
    )
    assert ok_unblock
    assert clean_unblock == {"ip": "45.33.32.156"}

    for bad_ttl in (4, 1441, True, "60"):
        ok_ttl, _, _ = whitelist.validate_containment_action(
            "contain_block_ip",
            {"ip": "8.8.8.8", "ttl_minutes": bad_ttl},
        )
        assert not ok_ttl

    for daemon in ("sshd", "SSHD", "systemd", "init", "logxal-agent", "postgres", "nginx", "sudo", "dbus-daemon", "systemd-journald"):
        ok_proc, _, _ = whitelist.validate_containment_action(
            "contain_terminate_process",
            {"pid": 1400, "expected_comm": daemon},
        )
        assert not ok_proc

    # CGNAT (RFC 6598) & benchmarking ranges must be rejected too
    assert not whitelist.validate_containment_action("contain_block_ip", {"ip": "100.64.0.1", "ttl_minutes": 60})[0]
    assert not whitelist.validate_containment_action("contain_block_ip", {"ip": "198.18.0.1", "ttl_minutes": 60})[0]

    # Shell-placeholder command text and raw containment wrapper strings must never bypass structured dispatch
    ok_shell, _ = whitelist.is_command_whitelisted("logxal-contain contain_block_ip 8.8.8.8", [])
    assert not ok_shell
    ok_raw_ufw, _ = whitelist.is_command_whitelisted("sudo /opt/logxal/logxal-agent/sudoers-ops/op_ufw.sh deny-ip 8.8.8.8", [])
    assert not ok_raw_ufw
    ok_raw_proc, _ = whitelist.is_command_whitelisted("sudo /opt/logxal/logxal-agent/sudoers-ops/op_contain_proc.sh freeze-pid 2000 xmrig", [])
    assert not ok_raw_proc
    assert whitelist.is_command_whitelisted("sudo /opt/logxal/logxal-agent/sudoers-ops/op_ufw.sh allow-port 443 tcp", [])[0]


def test_op_contain_proc_rejects_self_and_ppid():
    script = SUDOERS_DIR / "op_contain_proc.sh"
    res_self = subprocess.run(
        ["bash", "-c", f'"{script}" freeze-pid "$$" bash'],
        capture_output=True,
        text=True,
    )
    assert res_self.returncode != 0
    assert "parent process" in res_self.stderr.lower() or "wrapper" in res_self.stderr.lower() or "does not exist" in res_self.stderr.lower()


def test_execute_containment_action_builds_safe_argv_and_enforces_kill_switch(monkeypatch):
    monkeypatch.setattr("utils.runtime_policy.is_remote_actions_disabled", lambda: (True, "kill switch active"))
    res_ks = runner.execute_containment_action("contain_block_ip", {"ip": "8.8.8.8", "ttl_minutes": 60})
    assert res_ks.success is False
    assert res_ks.error == "remote_actions_disabled"

    monkeypatch.setattr("utils.runtime_policy.is_remote_actions_disabled", lambda: (False, ""))
    captured: dict = {}

    def fake_run(argv, **kwargs):
        captured["argv"] = argv
        captured["kwargs"] = kwargs
        return SimpleNamespace(returncode=0, stdout="blocked\n", stderr="")

    monkeypatch.setattr(runner.subprocess, "run", fake_run)
    res_ok = runner.execute_containment_action("contain_freeze_process", {"pid": 2450, "expected_comm": "xmrig"})
    assert res_ok.success is True
    assert captured["kwargs"]["shell"] is False
    assert captured["argv"][-3:] == ["freeze-pid", "2450", "xmrig"]
    assert captured["argv"][-4].endswith("op_contain_proc.sh")


@pytest.mark.asyncio
async def test_poller_dispatches_all_containment_actions_and_rejects_trusted_ip(monkeypatch):
    monkeypatch.setattr("utils.runtime_policy.is_remote_actions_disabled", lambda: (False, ""))
    monkeypatch.setattr("utils.runtime_policy.LOCAL_POLICY_VERSION", "v1")
    complete_mock = AsyncMock()
    reject_mock = AsyncMock()
    monkeypatch.setattr(poller, "_complete_and_report", complete_mock)
    monkeypatch.setattr(poller, "report_rejection", reject_mock)

    dispatched: list[tuple[str, dict]] = []

    def fake_execute(action_type, args, timeout_seconds=None, *, trusted_ips=None):
        dispatched.append((action_type, args))
        return runner.CommandResult(
            exit_code=0,
            stdout=f"executed {action_type}",
            stderr="",
            executed_at="2026-12-18T00:00:00+00:00",
            execution_duration_ms=5,
            success=True,
        )

    monkeypatch.setattr(poller, "execute_containment_action", fake_execute)
    cfg = SimpleNamespace(
        paused=False,
        command_whitelist=[],
        watched_log_paths=[],
        monitored_log_files=[],
        security_trusted_ips=["45.33.32.156"],
    )
    client = MagicMock()
    client.post = AsyncMock(
        return_value=SimpleNamespace(
            status_code=200,
            json=lambda: {"status": "claimed", "lease_token": "lease-1", "claim_nonce": "nonce-1"},
        )
    )

    # Trusted IP must be rejected locally without executing wrapper
    await poller.process_command(
        client,
        cfg,
        {
            "command_id": "101",
            "approval_token": "tok-101",
            "command_text": "logxal-contain contain_block_ip 45.33.32.156",
            "action_type": "contain_block_ip",
            "action_args_json": {"ip": "45.33.32.156", "ttl_minutes": 60},
            "status": "approved",
        },
    )
    assert reject_mock.await_count == 1
    assert dispatched == []

    # All 5 containment actions dispatch cleanly when valid
    payloads = [
        ("contain_block_ip", {"ip": "185.220.101.4", "ttl_minutes": 60}),
        ("contain_unblock_ip", {"ip": "185.220.101.4"}),
        ("contain_freeze_process", {"pid": 3100, "expected_comm": "kdevtmpfsi"}),
        ("contain_resume_process", {"pid": 3100, "expected_comm": "kdevtmpfsi"}),
        ("contain_terminate_process", {"pid": 3100, "expected_comm": "kdevtmpfsi"}),
    ]
    for idx, (act, act_args) in enumerate(payloads, start=201):
        await poller.process_command(
            client,
            cfg,
            {
                "command_id": str(idx),
                "approval_token": f"tok-{idx}",
                "command_text": f"logxal-contain {act}",
                "action_type": act,
                "action_args_json": act_args,
                "status": "approved",
            },
        )
    assert [item[0] for item in dispatched] == [p[0] for p in payloads]
    assert complete_mock.await_count == 5


@pytest.mark.asyncio
async def test_security_runtime_loop_runs_tick_in_thread_without_blocking_event_loop(monkeypatch):
    progress_ticks = 0

    class SlowMonitor:
        def __init__(self, config_obj=None, dedup_tracker=None):
            pass

        def run_tick(self, *, is_paused: bool = False):
            time.sleep(0.15)
            return [{"type": "reverse_shell", "severity": "critical"}]

    monkeypatch.setattr(security_runtime, "SecurityRuntimeMonitor", SlowMonitor)
    queue: asyncio.Queue = asyncio.Queue(maxsize=10)
    run_event = asyncio.Event()
    run_event.set()

    async def ticker():
        nonlocal progress_ticks
        while progress_ticks < 4:
            await asyncio.sleep(0.02)
            progress_ticks += 1

    loop_task = asyncio.create_task(
        security_runtime.security_runtime_loop(
            SimpleNamespace(),
            queue,
            run_event,
            interval=10.0,
        )
    )
    ticker_task = asyncio.create_task(ticker())
    try:
        item = await asyncio.wait_for(queue.get(), timeout=2.0)
        assert item["type"] == "reverse_shell"
        await asyncio.wait_for(ticker_task, timeout=1.0)
        assert progress_ticks >= 4
    finally:
        loop_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await loop_task


def test_cohosted_control_plane_guards_in_wrappers_and_uninstall():
    contain_src = (SUDOERS_DIR / "op_contain_proc.sh").read_text(encoding="utf-8")
    assert "/opt/logxal/logxal-backend/" in contain_src
    assert "/opt/logxal/logxal-frontend/" in contain_src

    restart_src = (SUDOERS_DIR / "op_systemctl_restart.sh").read_text(encoding="utf-8")
    assert 'if [[ "$LOWER_BASE" == "logxal-agent"' in restart_src
    assert "systemd-run --no-block" in restart_src

    uninstall_src = (SUDOERS_DIR.parent / "uninstall.sh").read_text(encoding="utf-8")
    assert 'SHARED_HOST' in uninstall_src
    assert "/var/lib/logxal/token.env" in uninstall_src
    assert "/etc/logxal/service_allowlist.json" in uninstall_src
    assert "/etc/logxal/release-public.key" in uninstall_src

    for script_name in ("op_contain_proc.sh", "op_systemctl_restart.sh"):
        res = subprocess.run(["bash", "-n", str(SUDOERS_DIR / script_name)], capture_output=True, text=True)
        assert res.returncode == 0, res.stderr
    res_uninst = subprocess.run(["bash", "-n", str(SUDOERS_DIR.parent / "uninstall.sh")], capture_output=True, text=True)
    assert res_uninst.returncode == 0, res_uninst.stderr
