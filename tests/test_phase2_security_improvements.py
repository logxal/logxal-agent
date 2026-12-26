"""Regression tests for Phase 2 Agent Security & Proxy Intelligence."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import patch

from collectors import logs, security_runtime
from utils.dedup import DedupTracker


def test_web_attack_merges_exploit_and_recon_for_same_ip_and_downgrades_spa_200(tmp_path):
    roots = {
        "home": str(tmp_path / "home"),
        "root_auth_keys": str(tmp_path / "root_ak"),
        "etc_crontab": str(tmp_path / "crontab"),
        "etc_cron_d": str(tmp_path / "cron.d"),
        "spool_cron": str(tmp_path / "spool"),
        "etc_sudoers": str(tmp_path / "sudoers"),
        "etc_sudoers_d": str(tmp_path / "sudoers.d"),
        "systemd": str(tmp_path / "systemd"),
    }
    nginx_log = tmp_path / "access.log"
    nginx_log.write_text("", encoding="utf-8")

    with (
        patch("collectors.security_runtime.psutil.process_iter", return_value=[]),
        patch("collectors.security_runtime.psutil.net_connections", return_value=[]),
    ):
        monitor = security_runtime.SecurityRuntimeMonitor(
            config_obj=SimpleNamespace(security_trusted_ips=[]),
            dedup_tracker=DedupTracker(),
            auth_log_paths=[],
            web_log_paths=[str(nginx_log)],
            persistence_roots=roots,
        )

        with open(nginx_log, "a", encoding="utf-8") as fh:
            for p in ("/.env", "/.git/config", "/wp-login.php", "/actuator/env", "/.env.local"):
                fh.write(f'35.195.199.35 - - [23/Dec/2026:22:40:19 +0100] "GET {p} HTTP/2.0" 200 6982\n')
            for i in range(45):
                fh.write(f'35.195.199.35 - - [23/Dec/2026:22:40:19 +0100] "GET /missing/{i} HTTP/2.0" 404 6982\n')

        events = monitor.run_tick()
        # Same IP must emit only ONE merged event, and uniform 6982-byte SPA 200s must NOT alert as critical
        assert len(events) == 1
        assert events[0]["type"] == "security_web_attack"
        assert events[0]["severity"] == "warning"
        sig = events[0]["metrics_snapshot"]["security_signal"]
        assert sig["attack_pattern"] == "exploit_probe"
        assert sig["spa_uniform_200"] is True
        assert sig["recon_hits"] == 45


def test_persistence_tamper_respects_deploy_grace_and_batches_multi_units(tmp_path, monkeypatch):
    systemd_dir = tmp_path / "systemd"
    systemd_dir.mkdir()
    roots = {
        "home": str(tmp_path / "home"),
        "root_auth_keys": str(tmp_path / "root_ak"),
        "etc_crontab": str(tmp_path / "crontab"),
        "etc_cron_d": str(tmp_path / "cron.d"),
        "spool_cron": str(tmp_path / "spool"),
        "etc_sudoers": str(tmp_path / "sudoers"),
        "etc_sudoers_d": str(tmp_path / "sudoers.d"),
        "systemd_dir": str(systemd_dir),
    }
    grace_file = tmp_path / "deploy-grace.json"
    monkeypatch.setattr(security_runtime, "_DEPLOY_GRACE_PATH", str(grace_file))

    with (
        patch("collectors.security_runtime.psutil.process_iter", return_value=[]),
        patch("collectors.security_runtime.psutil.net_connections", return_value=[]),
    ):
        monitor = security_runtime.SecurityRuntimeMonitor(
            config_obj=SimpleNamespace(security_trusted_ips=[]),
            dedup_tracker=DedupTracker(),
            auth_log_paths=[],
            web_log_paths=[],
            persistence_roots=roots,
        )

        # 1. Batch without grace -> 4 systemd units become 1 batched event
        for n in range(4):
            (systemd_dir / f"custom-{n}.service").write_text("[Service]\nExecStart=/bin/true\n", encoding="utf-8")
        events_batch = monitor.run_tick()
        assert len(events_batch) == 1
        assert events_batch[0]["metrics_snapshot"]["security_signal"]["change_kind"] == "batch_modified"

        # 2. Within deploy grace window for matching prefix -> suppressed cleanly
        import time
        grace_file.write_text(
            json.dumps({"expires_at": time.time() + 120, "allow_prefixes": [str(systemd_dir) + "/logxal-"]}),
            encoding="utf-8",
        )
        (systemd_dir / "logxal-backend.service").write_text("[Service]\nExecStart=/bin/true\n", encoding="utf-8")
        events_grace = monitor.run_tick()
        assert events_grace == []


def test_logs_suppresses_routine_sshd_disconnect_when_security_runtime_active():
    assert logs._ROUTINE_AUTH_SSH_NOISE_RE.search(
        "2026-12-23T21:24:57Z host sshd[2228546]: Disconnecting invalid user root 198.51.100.2 port 49252: Too many authentication failures [preauth]"
    )
    assert logs._ROUTINE_AUTH_SSH_NOISE_RE.search(
        "2026-12-23T21:24:57Z host sshd[2228546]: error: maximum authentication attempts exceeded for invalid user root from 198.51.100.2 port 49252 ssh2 [preauth]"
    )
