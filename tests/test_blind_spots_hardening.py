"""Regression tests for blind-spot hardening across collectors, spool, and metrics."""

from __future__ import annotations

import asyncio
import errno
import os
import sqlite3
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from collectors import logs as logs_mod
from collectors import ports as ports_mod
from collectors import processes as proc_mod
from collectors import sieve as sieve_mod
from collectors import stack_health as health_mod
from collectors import system as sys_mod
from utils.spool import CommandExecutionJournal, IncidentSpool


def test_system_disk_filters_snap_squashfs_and_readonly_mounts():
    fake_parts = [
        SimpleNamespace(mountpoint="/", device="/dev/vda1", fstype="ext4", opts="rw,relatime"),
        SimpleNamespace(mountpoint="/snap/core22/1380", device="/dev/loop0", fstype="squashfs", opts="ro,nodev"),
        SimpleNamespace(mountpoint="/run/user/1000", device="tmpfs", fstype="tmpfs", opts="rw"),
        SimpleNamespace(mountpoint="/var/lib/docker/overlay2/abc/merged", device="overlay", fstype="overlay", opts="rw"),
        SimpleNamespace(mountpoint="/mnt/ro_iso", device="/dev/sr0", fstype="iso9660", opts="ro"),
        SimpleNamespace(mountpoint="/mnt/empty", device="/dev/vdb1", fstype="ext4", opts="rw"),
    ]

    def fake_disk_usage(mp: str):
        if mp == "/mnt/empty":
            return SimpleNamespace(total=0, used=0, free=0, percent=0.0)
        return SimpleNamespace(total=100 * 1024**3, used=50 * 1024**3, free=50 * 1024**3, percent=50.0)

    with patch.object(sys_mod.psutil, "cpu_percent", return_value=10.0), \
         patch.object(sys_mod.psutil, "virtual_memory", return_value=SimpleNamespace(percent=40.0, used=4 * 1024**3, total=10 * 1024**3)), \
         patch.object(sys_mod.psutil, "swap_memory", return_value=SimpleNamespace(percent=0.0)), \
         patch.object(sys_mod.psutil, "disk_partitions", return_value=fake_parts), \
         patch.object(sys_mod.psutil, "disk_usage", side_effect=fake_disk_usage), \
         patch.object(sys_mod.psutil, "net_io_counters", return_value=SimpleNamespace(bytes_sent=100, bytes_recv=200)), \
         patch.object(sys_mod.psutil, "boot_time", return_value=1000.0), \
         patch.object(sys_mod, "_read_superblock_ro_map", return_value=None):
        metrics = sys_mod.collect_metrics()

    mounts = [d["mountpoint"] for d in metrics["disk"]]
    assert mounts == ["/"]


def test_processes_interpreted_no_self_masking_and_aliases():
    agent_only = [
        SimpleNamespace(info={"pid": os.getpid(), "name": "python3", "cmdline": ["python3", "main.py"]}),
        SimpleNamespace(info={"pid": 99999, "name": "python3", "cmdline": ["python3", "/opt/logxal/logxal-agent/main.py"]}),
    ]
    with patch.object(proc_mod.psutil, "process_iter", return_value=agent_only):
        incidents = proc_mod.check_processes(["uvicorn"])
    assert len(incidents) == 1
    assert incidents[0]["process_name"] == "uvicorn"

    with_uvicorn = agent_only + [
        SimpleNamespace(info={"pid": 4242, "name": "python3", "cmdline": ["python3", "-m", "uvicorn", "app.main:app"]}),
        SimpleNamespace(info={"pid": 4243, "name": "php-fpm8.4", "cmdline": ["php-fpm: master process"]}),
    ]
    with patch.object(proc_mod.psutil, "process_iter", return_value=with_uvicorn):
        incidents_up = proc_mod.check_processes(["uvicorn", "php-fpm"])
    assert incidents_up == []


def test_pm2_forwards_pm2_home_and_home():
    captured_env = {}

    def fake_run(cmd, **kwargs):
        captured_env.update(kwargs.get("env") or {})
        return SimpleNamespace(returncode=0, stdout="[]", stderr="")

    with patch.dict(os.environ, {"PM2_HOME": "/home/deploy/.pm2", "HOME": "/home/deploy"}, clear=False), \
         patch.object(proc_mod.shutil, "which", return_value="/usr/bin/pm2"), \
         patch.object(proc_mod, "_pm2_rpc_socket_exists", side_effect=lambda p: p == "/home/deploy/.pm2/rpc.sock"), \
         patch.object(proc_mod.subprocess, "run", side_effect=fake_run):
        proc_mod.check_pm2_apps(["pm2:api"])

    assert captured_env.get("PM2_HOME") == "/home/deploy/.pm2"
    assert captured_env.get("HOME") == "/home/deploy"


def test_ports_ipv6_loopback_fallback():
    assert ports_mod.check_port.__defaults__ == (2.0,)
    assert ports_mod.check_ports.__defaults__ == ("127.0.0.1", 2.0)

    calls = []

    class FakeConn:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def fake_create_connection(addr, timeout=2.0):
        calls.append(addr)
        if addr[0] == "127.0.0.1":
            raise ConnectionRefusedError("ipv4 refused")
        return FakeConn()

    with patch.object(ports_mod.socket, "create_connection", side_effect=fake_create_connection):
        res = ports_mod.check_port("127.0.0.1", 3000)
    assert res == {"port": 3000, "status": "open"}
    assert calls == [("127.0.0.1", 3000), ("::1", 3000)]


def test_ports_ssh_loopback_uses_passive_proc_listen_before_connect(tmp_path):
    proc_tcp = tmp_path / "tcp"
    proc_tcp.write_text(
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        "   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 00000000 100 0 0 10 0\n",
        encoding="utf-8",
    )
    proc_tcp6 = tmp_path / "tcp6"
    proc_tcp6.write_text("  sl  local_address rem_address   st\n", encoding="utf-8")

    with patch.object(ports_mod, "_PROC_NET_TCP_PATHS", (str(proc_tcp), str(proc_tcp6))), \
         patch.object(ports_mod.socket, "create_connection", side_effect=AssertionError("should not connect on open loopback SSH")):
        res = ports_mod.check_port("127.0.0.1", 22)
    assert res == {"port": 22, "status": "open"}

    proc_tcp.write_text(
        "  sl  local_address rem_address   st tx_queue rx_queue\n",
        encoding="utf-8",
    )
    with patch.object(ports_mod, "_PROC_NET_TCP_PATHS", (str(proc_tcp), str(proc_tcp6))), \
         patch.object(ports_mod.socket, "create_connection", side_effect=ConnectionRefusedError("closed")):
        res_closed = ports_mod.check_port("127.0.0.1", 22)
    assert res_closed == {"port": 22, "status": "closed"}


def test_sieve_detects_cgroup_oom_systemd_failure_and_ops_errors():
    now = datetime.now(timezone.utc)

    res_oom = sieve_mod.run_sieve("kernel: oom-kill:constraint=CONSTRAINT_MEMCG,task=node", "/var/log/kern.log", now)
    assert res_oom.has_signal is True
    assert res_oom.detected_severity == "critical"

    res_systemd = sieve_mod.run_sieve(
        "systemd[1]: api.service: Main process exited, code=exited, status=1/FAILURE",
        "/var/log/syslog",
        now,
    )
    assert res_systemd.has_signal is True

    res_redis = sieve_mod.run_sieve(
        "MISCONF Redis is configured to save RDB snapshots, but it is currently not able to persist on disk.",
        "/var/log/redis/redis-server.log",
        now,
    )
    assert res_redis.has_signal is True


def test_stack_health_redis_auth_http_404_and_sshd_fallback():
    fake_sock = MagicMock()
    fake_sock.recv.return_value = b"-NOAUTH Authentication required.\r\n"
    with patch.object(health_mod.socket, "socket", return_value=fake_sock):
        ok, msg = health_mod._redis_ping("127.0.0.1", 6379, 1.5)
    assert ok is True
    assert msg == "pong_auth_required"

    # HTTP probe should continue past 404 on /health and catch 503 on /
    statuses = iter([404, 404, 404, 503])

    class FakeResp:
        def __init__(self, code):
            self.status = code

        def read(self, _amt=None):
            return b""

    class FakeConn:
        def __init__(self, *args, **kwargs):
            pass

        def request(self, *args, **kwargs):
            pass

        def getresponse(self):
            return FakeResp(next(statuses))

        def close(self):
            pass

    with patch("http.client.HTTPConnection", FakeConn):
        ok_http, meta = health_mod._http_probe_any_ok(8000, ["/health", "/api/health", "/status", "/"])
    assert ok_http is False
    assert meta["path"] == "/"
    assert meta["status_code"] == 503

    # sshd fallback when `ssh` unit is inactive but `sshd` unit is active (RHEL/Rocky)
    cfg = SimpleNamespace(monitored_processes=["sshd"], monitored_ports=[], service_identities=[])

    def fake_systemctl(unit, timeout_s=3):
        if unit == "ssh":
            return False, "inactive"
        if unit == "sshd":
            return True, "active"
        return None, "missing"

    with patch.object(health_mod, "_systemctl_is_active", side_effect=fake_systemctl):
        incidents = health_mod.check_stack_health(cfg)
    assert incidents == []


def test_spool_wal_checkpoint_and_journal_disk_full_fallback(tmp_path):
    db_path = str(tmp_path / "spool.db")
    sp = IncidentSpool(db_path=db_path)
    assert sp.enqueue({"type": "cpu_high", "severity": "warning"}) is True
    batch = sp.pop_batch(10)
    assert len(batch) == 1
    sp.delete_batch([batch[0][0]])
    assert sp.count() == 0

    journal = CommandExecutionJournal(db_path=db_path)
    with patch.object(journal, "_get_conn", side_effect=sqlite3.OperationalError("database or disk is full")):
        allowed, cached = journal.try_begin("cmd-disk-cleanup-1")
        assert allowed is True
        assert cached is None

        # Duplicate delivery while still running must be blocked via in-memory fallback
        allowed_dup, _ = journal.try_begin("cmd-disk-cleanup-1")
        assert allowed_dup is False

        journal.mark_completed("cmd-disk-cleanup-1", {"exit_code": 0, "success": True})
        allowed_after, cached_after = journal.try_begin("cmd-disk-cleanup-1")
        assert allowed_after is False
        assert cached_after == {"exit_code": 0, "success": True}


def test_logs_sudo_useradd_ipv6_zone_and_polling_fallback(tmp_path):
    assert logs_mod.SECURITY_PATTERNS["user_creation"].search(
        "Dec 12 10:00:00 host sudo: deploy : TTY=pts/0 ; USER=root ; COMMAND=/usr/sbin/useradd backdoor"
    )
    assert logs_mod._extract_ip_from_auth_line(
        "sshd[123]: Failed password for root from fe80::1%eth0 port 5555 ssh2"
    ) == "fe80::1"

    log_file = tmp_path / "app.log"
    log_file.write_text("hello\n", encoding="utf-8")

    loop = asyncio.new_event_loop()
    try:
        q = asyncio.Queue()
        failing_obs = MagicMock()
        failing_obs.start.side_effect = OSError(errno.ENOSPC, "inotify watch limit reached")

        fake_polling = MagicMock()
        with patch.object(logs_mod, "Observer", return_value=failing_obs), \
             patch("watchdog.observers.polling.PollingObserver", return_value=fake_polling):
            obs = logs_mod.start_log_watcher([str(log_file)], q, loop)
        assert obs is fake_polling
        fake_polling.start.assert_called_once()
    finally:
        loop.close()


def test_config_rejects_nan_inverted_thresholds_and_invalid_ports():
    with patch.dict(os.environ, {"LOGXAL_SERVER_ID": "srv-1", "LOGXAL_SERVER_TOKEN": "tok-1"}, clear=False):
        from config import AgentConfig

        cfg = AgentConfig(server_id="srv-1", server_token="tok-1")
    cfg.update_from_backend(
        {
            "thresholds": {
                "cpu_warn": float("nan"),
                "cpu_crit": 80.0,
                "ram_warn": 95.0,
                "ram_crit": 85.0,
                "disk_warn": -5.0,
                "disk_crit": 150.0,
            },
            "monitored_ports": [80, "443", 0, 70000, "bad", True, 80],
        }
    )
    assert cfg.cpu_warn == 70.0
    assert cfg.cpu_crit == 80.0
    assert cfg.ram_warn == 85.0  # clamped to <= ram_crit
    assert cfg.ram_crit == 85.0
    assert cfg.disk_warn == 80.0
    assert cfg.disk_crit == 90.0
    assert cfg.monitored_ports == [80, 443]


def test_dedup_tracker_bounded_eviction_and_reset_cleanup():
    from utils.dedup import DedupTracker, MAX_TRACKED_KEYS

    tracker = DedupTracker()
    tracker.record_check("docker:ephemeral-1")
    assert "docker:ephemeral-1" in tracker._consecutive
    tracker.reset_check("docker:ephemeral-1")
    assert "docker:ephemeral-1" not in tracker._consecutive

    for i in range(MAX_TRACKED_KEYS + 50):
        tracker.mark_reported(f"metric:{i}", "warning")
    assert len(tracker._cooldowns) <= MAX_TRACKED_KEYS


def test_runner_empty_command_returns_clean_error():
    from executor.runner import execute_command

    res = execute_command("   ")
    assert res.success is False
    assert res.error == "empty_command"
    assert res.exit_code == -1


def test_incidents_preserves_original_timestamp_and_parses_retry_after():
    from reporters import incidents as inc_mod

    assert inc_mod._parse_retry_after("15") == 15.0
    assert inc_mod._parse_retry_after("999") == 60.0
    assert inc_mod._parse_retry_after("not-a-number") == 0.0

    captured = {}

    class FakeClient:
        async def post(self, path, json):
            captured.update(json)
            return SimpleNamespace(status_code=200, text="ok", headers={})

    cfg = SimpleNamespace(server_id="srv-1")
    orig_ts = "2026-12-12T02:00:00+00:00"
    outcome = asyncio.run(
        inc_mod._post_incident(
            FakeClient(),
            cfg,
            {"type": "cpu_high", "severity": "critical", "description": "high", "timestamp": orig_ts},
        )
    )
    assert outcome == "sent"
    assert captured["timestamp"] == orig_ts


def test_ws_clamp_lines_and_heartbeat_negative_ip_cache():
    from utils.ws_client import _clamp_lines
    from reporters import heartbeat as hb_mod

    assert _clamp_lines("abc", default=50) == 50
    assert _clamp_lines(-10, default=50) == 1
    assert _clamp_lines(999999, default=50) == 2000
    assert _clamp_lines("120", default=50) == 120

    hb_mod._cached_public_ip = None
    hb_mod._ip_cache_time = 0.0
    hb_mod._ip_cache_failed = False

    calls = 0

    class FailingAsyncClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def get(self, url):
            nonlocal calls
            calls += 1
            raise OSError("network unreachable")

    with patch.object(hb_mod.httpx, "AsyncClient", FailingAsyncClient):
        ip1 = asyncio.run(hb_mod._get_public_ip())
        ip2 = asyncio.run(hb_mod._get_public_ip())

    assert ip1 == "unknown"
    assert ip2 == "unknown"
    # PERF-01: _get_public_ip must make zero external IP-echo HTTP calls (ipify/httpbin removed)
    assert calls == 0


def test_docker_helper_timeout_does_not_permanently_cache():
    import subprocess
    from utils import docker_helper

    docker_helper.reset_docker_helper_cache()
    probe_calls = 0

    def fake_run(argv, **kwargs):
        nonlocal probe_calls
        probe_calls += 1
        assert "PATH" in (kwargs.get("env") or {})
        if probe_calls == 1:
            raise subprocess.TimeoutExpired(argv, 3)
        return SimpleNamespace(returncode=0, stdout="Docker version 27.0", stderr="")

    with patch.object(docker_helper.os, "geteuid", return_value=1000), \
         patch.object(docker_helper.os.path, "isfile", return_value=True), \
         patch.object(docker_helper.subprocess, "run", side_effect=fake_run):
        first = docker_helper.resolve_docker_readonly_command(["ps"])
        second = docker_helper.resolve_docker_readonly_command(["ps"])

    assert first == ["docker", "ps"]
    assert second == ["sudo", "-n", docker_helper._READONLY_WRAPPER, "ps"]
    assert probe_calls == 2


def test_restart_grace_window_and_expiry():
    from utils import restart_grace

    assert restart_grace.is_in_grace_window() is False
    restart_grace.record_restart("systemctl restart nginx")
    assert restart_grace.is_in_grace_window() is True
    assert restart_grace.get_last_restart_command() == "systemctl restart nginx"

    # Simulate expiry past RESTART_GRACE_SECONDS
    restart_grace._last_restart_monotonic -= restart_grace.RESTART_GRACE_SECONDS + 5
    assert restart_grace.is_in_grace_window() is False


def test_logger_scrubs_keys_and_embedded_credentials():
    from utils.logger import _scrub_sensitive

    event = {
        "event": "db_connect_failed",
        "token": "abc123",
        "error": "Failed connecting to postgresql://admin:my_db_pass@db.internal:5432/prod",
    }
    cleaned = _scrub_sensitive(None, "error", event)
    assert cleaned["token"] == "***REDACTED***"
    assert "my_db_pass" not in cleaned["error"]


def test_backup_crypto_bounds_and_truncated_payload():
    from utils import backup_crypto

    with patch.dict(
        os.environ,
        {
            "LOGXAL_BACKUP_CMD_TIMEOUT_SECONDS": "999999",
            "LOGXAL_BACKUP_TRANSFER_TIMEOUT_SECONDS": "999999",
        },
        clear=False,
    ):
        cmd_t, xfer_t = backup_crypto.get_backup_timeouts()
    assert cmd_t == 3600
    assert xfer_t == 1800

    with pytest.raises(ValueError, match="truncated"):
        backup_crypto.decrypt_backup(b"short", b"0" * 32)


def test_runtime_policy_dangling_symlink_kill_switch(tmp_path):
    from utils import runtime_policy

    dangling = tmp_path / "disable-remote-actions"
    os.symlink(str(tmp_path / "nonexistent-target"), str(dangling))
    with patch.dict(os.environ, {"LOGXAL_DISABLE_REMOTE_ACTIONS_FILE": str(dangling)}, clear=False):
        disabled, reason = runtime_policy.is_remote_actions_disabled(SimpleNamespace(remote_actions_disabled=False))
    assert disabled is True
    assert str(dangling) in reason


def test_backup_strips_logxal_env_and_blocks_file_scheme(tmp_path, monkeypatch):
    from executor import backup as backup_mod

    monkeypatch.setattr(backup_mod, "ALLOWED_TMP_ARTIFACT_PREFIXES", (str(tmp_path) + "/",))
    out_file = str(tmp_path / "dump.sql")

    with pytest.raises(SystemExit) as exc_info:
        with patch.object(backup_mod.subprocess, "run") as mock_run:
            def fake_run(argv, **kwargs):
                if argv[0] == "echo":
                    env = kwargs.get("env") or {}
                    assert not any(k.startswith("LOGXAL_") for k in env)
                    with open(out_file, "wb") as f:
                        f.write(b"sql-data")
                    return SimpleNamespace(returncode=0, stdout="", stderr="")
                raise AssertionError(f"curl should not run for file:// URL: {argv}")

            mock_run.side_effect = fake_run
            with patch.dict(os.environ, {"LOGXAL_SERVER_TOKEN": "should_not_leak"}, clear=False):
                backup_mod.run_backup_flow("echo ok", "00" * 32, "file:///etc/passwd", out_file)

    assert exc_info.value.code == 1
