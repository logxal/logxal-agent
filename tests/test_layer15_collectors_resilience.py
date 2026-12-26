"""Collector resilience tests for Assignment 15 (logxal-agent):
- collectors.system._is_containerized_pid type hints resolve via typing.get_type_hints()
- collect_metrics skips OSError / PermissionError partitions and guards net_io_counters() is None
- check_pm2_apps passes shell=False and handles malformed pm2 jlist outputs safely
"""

from __future__ import annotations

import errno
import json
import os
from types import SimpleNamespace
from typing import Optional
import typing
from unittest.mock import MagicMock

from collectors import processes as proc_col
from collectors import system as sys_col


def test_is_containerized_pid_type_hints_resolve():
    hints = typing.get_type_hints(sys_col._is_containerized_pid)
    assert hints["pid"] == Optional[int]
    assert hints["return"] is bool


def test_collect_metrics_skips_oserror_mounts_and_guards_none_net_io(monkeypatch):
    partitions = [
        SimpleNamespace(mountpoint="/"),
        SimpleNamespace(mountpoint="/mnt/stale-fuse"),
        SimpleNamespace(mountpoint="/snap/restricted"),
    ]

    def _fake_disk_usage(mountpoint: str):
        if mountpoint == "/mnt/stale-fuse":
            raise OSError(errno.ENODEV, "No such device")
        if mountpoint == "/snap/restricted":
            raise PermissionError("Permission denied")
        return SimpleNamespace(percent=41.5, free=25 * (1024 ** 3))

    monkeypatch.setattr(sys_col.psutil, "cpu_percent", lambda interval=None: 18.0)
    monkeypatch.setattr(sys_col.psutil, "virtual_memory", lambda: SimpleNamespace(percent=55.0))
    monkeypatch.setattr(sys_col.psutil, "swap_memory", lambda: SimpleNamespace(percent=0.0))
    monkeypatch.setattr(sys_col.psutil, "disk_partitions", lambda all=False: partitions)
    monkeypatch.setattr(sys_col.psutil, "disk_usage", _fake_disk_usage)
    monkeypatch.setattr(sys_col.os, "getloadavg", lambda: (0.25, 0.3, 0.2))
    monkeypatch.setattr(sys_col.psutil, "net_io_counters", lambda: None)
    monkeypatch.setattr(sys_col, "_read_superblock_ro_map", lambda: None)

    metrics = sys_col.collect_metrics()

    assert metrics["disk"] == [{"mountpoint": "/", "pct": 41.5, "free_gb": 25.0}]
    assert metrics["net_in_bytes"] == 0
    assert metrics["net_out_bytes"] == 0


def test_check_pm2_apps_malformed_entries_and_shell_false(monkeypatch):
    monkeypatch.setattr(proc_col.shutil, "which", lambda cmd: "/usr/bin/pm2" if cmd == "pm2" else None)
    home_sock = os.path.join(os.environ.get("PM2_HOME") or os.path.join(os.environ.get("HOME", ""), ".pm2"), "rpc.sock")
    monkeypatch.setattr(proc_col, "_pm2_rpc_socket_exists", lambda p: p == home_sock)

    recorded_kwargs: list[dict] = []

    def _fake_run_malformed_list(argv, **kwargs):
        recorded_kwargs.append({"argv": argv, **kwargs})
        payload = [
            {"name": "api", "pm2_env": {"status": "online"}},
            {"name": "worker", "pm2_env": None},
            {"pm2_env": {"status": "online"}},
            None,
            "unexpected-string-entry",
        ]
        return SimpleNamespace(returncode=0, stdout=json.dumps(payload), stderr="")

    monkeypatch.setattr(proc_col.subprocess, "run", _fake_run_malformed_list)
    incidents = proc_col.check_pm2_apps(["pm2:api", "pm2:worker"])

    assert len(recorded_kwargs) == 1
    assert recorded_kwargs[0]["argv"] == ["pm2", "jlist"]
    assert recorded_kwargs[0]["shell"] is False

    assert len(incidents) == 1
    assert incidents[0]["type"] == "process_down"
    assert incidents[0]["process_name"] == "pm2:worker"


def test_check_pm2_apps_non_list_json_returns_empty(monkeypatch):
    monkeypatch.setattr(proc_col.shutil, "which", lambda cmd: "/usr/bin/pm2" if cmd == "pm2" else None)
    home_sock = os.path.join(os.environ.get("PM2_HOME") or os.path.join(os.environ.get("HOME", ""), ".pm2"), "rpc.sock")
    monkeypatch.setattr(proc_col, "_pm2_rpc_socket_exists", lambda p: p == home_sock)

    for bad_payload in ({"error": "daemon initializing"}, "not-a-list", 42, None):
        mock_run = MagicMock(return_value=SimpleNamespace(returncode=0, stdout=json.dumps(bad_payload), stderr=""))
        monkeypatch.setattr(proc_col.subprocess, "run", mock_run)
        incidents = proc_col.check_pm2_apps(["pm2:api", "pm2:worker"])
        assert incidents == []
        assert mock_run.call_args.kwargs["shell"] is False
