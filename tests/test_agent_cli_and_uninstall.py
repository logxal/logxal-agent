"""Tests for logxal-agent CLI subcommands (`PROD-03`)."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path


AGENT_DIR = Path(__file__).resolve().parents[1]
AGENT_PY = AGENT_DIR / "agent.py"


def test_agent_cli_version_and_help():
    res_ver = subprocess.run(
        [sys.executable, str(AGENT_PY), "--version"],
        shell=False,
        capture_output=True,
        text=True,
    )
    assert res_ver.returncode == 0
    assert "logxal-agent v" in res_ver.stdout

    res_help = subprocess.run(
        [sys.executable, str(AGENT_PY), "--help"],
        shell=False,
        capture_output=True,
        text=True,
    )
    assert res_help.returncode == 0
    assert "uninstall" in res_help.stdout


def test_agent_cli_unknown_subcommand_exits_2():
    res = subprocess.run(
        [sys.executable, str(AGENT_PY), "bogus-arg"],
        shell=False,
        capture_output=True,
        text=True,
    )
    assert res.returncode == 2
    assert "Unknown argument" in res.stderr


def test_agent_cli_uninstall_requires_root_when_non_root():
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return
    res = subprocess.run(
        [sys.executable, str(AGENT_PY), "uninstall"],
        shell=False,
        capture_output=True,
        text=True,
    )
    assert res.returncode == 1
    assert "sudo logxal-agent uninstall" in res.stderr
