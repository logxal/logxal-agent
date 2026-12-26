import os
import pytest

from executor import runner


def test_build_isolated_command_fallback_when_systemd_run_unavailable(monkeypatch):
    monkeypatch.setattr(runner, "can_use_systemd_run", lambda: False)

    args = ["echo", "hello"]
    env = {"PATH": "/bin"}

    wrapped_args, wrapped_env = runner.build_isolated_command(args, env)
    assert wrapped_args == args
    assert wrapped_env == env


def test_build_isolated_command_when_systemd_run_available(monkeypatch):
    monkeypatch.setattr(runner, "can_use_systemd_run", lambda: True)
    monkeypatch.setattr(runner, "_SYSTEMD_RUN_PATH", "/usr/bin/systemd-run")
    monkeypatch.setattr(os, "geteuid", lambda: 1000)

    args = ["nginx", "-t"]
    env = {"PATH": "/usr/sbin:/usr/bin", "LANG": "C.UTF-8"}

    wrapped_args, wrapped_env = runner.build_isolated_command(args, env)

    assert wrapped_args[0] == "sudo"
    assert wrapped_args[1] == "-n"
    assert wrapped_args[2] == "/usr/bin/systemd-run"
    assert "--scope" in wrapped_args
    assert "--property=MemoryMax=384M" in wrapped_args
    assert "--property=MemoryHigh=256M" in wrapped_args
    assert "--property=CPUQuota=80%" in wrapped_args
    assert "--" in wrapped_args
    # Original args at the end
    assert wrapped_args[-2:] == ["nginx", "-t"]


def test_execute_command_runs_successfully():
    # Simple safe command execution test
    res = runner.execute_command("echo test_output")
    assert res.success is True
    assert res.exit_code == 0
    assert "test_output" in res.stdout
