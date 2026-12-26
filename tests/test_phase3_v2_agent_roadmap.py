"""Tests for Phase 3 (WS 3.1 - WS 3.3) of the Logxal v2 Agent & Product Roadmap."""

from __future__ import annotations

import json
import os
import socket
import subprocess
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from collectors import logs as logs_mod
from collectors import processes as proc_mod
from collectors import security_runtime
from reporters import incidents as inc_mod
from utils import net_socket_reader, restart_grace, ws_client


def test_ws31_suspicious_exec_cmdline_fallback_reports_full_coverage(tmp_path):
    """Cross-UID `/proc/<pid>/exe` EACCES falls back cleanly to cmdline without marking degraded."""
    proc_readable_cmd = SimpleNamespace(
        info={
            "pid": 2222,
            "ppid": 1,
            "uids": SimpleNamespace(real=0),
            "name": "sshd",
            "exe": None,
            "cmdline": ["/usr/sbin/sshd", "-D"],
        }
    )
    mon = security_runtime.SecurityRuntimeMonitor(
        auth_log_paths=[],
        web_log_paths=[],
        persistence_roots=[],
        seek_to_end_on_init=False,
    )
    with patch("collectors.security_runtime.psutil.process_iter", return_value=[proc_readable_cmd]):
        events = mon._detect_suspicious_exec()

    assert events == []
    cov = mon._detector_coverage["suspicious_exec"]
    assert cov["status"] == "full"
    assert cov["unreadable_count"] == 0


def test_ws31_suspicious_exec_marks_degraded_only_when_both_exe_and_cmdline_fail():
    proc_blind = SimpleNamespace(
        info={
            "pid": 3333,
            "ppid": 1,
            "uids": SimpleNamespace(real=0),
            "name": "unknown",
            "exe": None,
            "cmdline": None,
        }
    )
    mon = security_runtime.SecurityRuntimeMonitor(
        auth_log_paths=[],
        web_log_paths=[],
        persistence_roots=[],
        seek_to_end_on_init=False,
    )
    with patch("collectors.security_runtime.psutil.process_iter", return_value=[proc_blind]):
        mon._detect_suspicious_exec()

    cov = mon._detector_coverage["suspicious_exec"]
    assert cov["status"] == "degraded_permissions"
    assert cov["unreadable_count"] == 1


def test_ws31_installer_and_updater_acl_hygiene_no_proc_or_docker_group():
    root = Path(__file__).resolve().parents[1]
    for name in ("install.sh", "update.sh"):
        text = (root / name).read_text(encoding="utf-8")
        assert "usermod -aG proc" not in text
        assert "usermod -aG docker" not in text
        assert "CAP_SYS_PTRACE" not in text
        assert "ReadOnlyPaths=-/var/log/letsencrypt" not in text
        assert "command -v setfacl" in text
        assert 'setfacl -d -m "u:${AGENT_USER}:rX" /var/log/letsencrypt' in text


def test_ws32_net_socket_reader_180s_ttl_and_force_refresh(monkeypatch):
    net_socket_reader.reset_net_pid_cache()
    monkeypatch.setattr(net_socket_reader.os, "geteuid", lambda: 1002)
    monkeypatch.setattr(
        net_socket_reader.os.path,
        "isfile",
        lambda p: p == net_socket_reader._SECURITY_NET_WRAPPER,
    )
    mono = {"now": 100.0}
    monkeypatch.setattr(net_socket_reader.time, "monotonic", lambda: mono["now"])
    calls = {"n": 0}

    def fake_run(*_a, **_kw):
        calls["n"] += 1
        return SimpleNamespace(
            returncode=0,
            stdout="tcp|LISTEN|0.0.0.0:80|0.0.0.0:*|101|nginx\n",
        )

    monkeypatch.setattr(net_socket_reader.subprocess, "run", fake_run)

    r1 = net_socket_reader.read_net_pid_map()
    assert calls["n"] == 1
    assert r1[("LISTEN", "0.0.0.0:80", "0.0.0.0:*")] == (101, "nginx")

    mono["now"] = 130.0  # 30s tick: cached!
    r2 = net_socket_reader.read_net_pid_map()
    assert calls["n"] == 1
    assert r2 == r1

    # Forced refresh before 15s min interval is throttled; after 15s refreshes cleanly
    mono["now"] = 110.0
    net_socket_reader.read_net_pid_map(force_refresh=True)
    assert calls["n"] == 1

    mono["now"] = 150.0
    net_socket_reader.read_net_pid_map(force_refresh=True)
    assert calls["n"] == 2


def test_ws32_docker_ps_caches_healthy_180s_and_invalidates_on_shim_change(monkeypatch):
    proc_mod.reset_docker_ps_cache()
    monkeypatch.setattr(proc_mod.shutil, "which", lambda _cmd: "/usr/bin/docker")
    mono = {"now": 1000.0}
    monkeypatch.setattr(proc_mod.time, "monotonic", lambda: mono["now"])

    shim_state = {"pids": frozenset({501})}
    monkeypatch.setattr(proc_mod, "_sample_docker_shim_pids", lambda: shim_state["pids"])

    calls = {"n": 0}
    def fake_run(*_a, **_kw):
        calls["n"] += 1
        return SimpleNamespace(
            returncode=0,
            stdout='{"Names":"web","Status":"Up 2 hours"}\n',
            stderr="",
        )

    monkeypatch.setattr(proc_mod.subprocess, "run", fake_run)

    assert proc_mod.check_docker_containers(["docker:web"]) == []
    assert calls["n"] == 1

    mono["now"] = 1055.0
    assert proc_mod.check_docker_containers(["docker:web"]) == []
    assert calls["n"] == 1

    # Simulate container restart changing containerd-shim PID -> instant invalidation!
    shim_state["pids"] = frozenset({999})
    assert proc_mod.check_docker_containers(["docker:web"]) == []
    assert calls["n"] == 2


def test_ws33_ws_keepalive_settings():
    src = Path(ws_client.__file__).read_text(encoding="utf-8")
    assert "ping_interval=25" in src
    assert "ping_timeout=30" in src


def test_ws33_transient_verify_target_skips_oom_and_probes_local_port():
    # Emergency lines must NEVER be delayed by verify-before-alert
    assert logs_mod.extract_transient_verify_target(
        ["Out of memory: Killed process 123 (node) while 127.0.0.1:3000 connection refused"],
        "node",
    ) is None

    target = logs_mod.extract_transient_verify_target(
        ["connect() failed (111: Connection refused) while connecting to upstream 127.0.0.1:8080"],
        "nginx",
    )
    assert target == {"port": 8080, "unix_socket": None, "process_name": "nginx"}

    # Reverse proxy without an explicit port/unix socket must NOT fake recovery via nginx PID
    assert logs_mod.extract_transient_verify_target(
        ["connect() failed (111: Connection refused) while reading response header"],
        "nginx",
    ) is None

    # Verify socket probe against an ephemeral local TCP listener
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        ephem_port = srv.getsockname()[1]
        assert logs_mod.verify_transient_recovered({"port": ephem_port, "process_name": "app"}) is True


@pytest.mark.asyncio
async def test_ws33_post_incident_attaches_compact_host_context_and_strips_internal():
    restart_grace.record_service_restart("nginx.service")
    mock_client = MagicMock()
    mock_client.post = AsyncMock(return_value=SimpleNamespace(status_code=200))
    cfg = SimpleNamespace(server_id="srv-test")

    status = await inc_mod._post_incident(
        mock_client,
        cfg,
        {
            "type": "log_error",
            "severity": "warning",
            "description": "502 bad gateway",
            "metrics_snapshot": {"_verify_transient": {"port": 8000}},
        },
    )
    assert status == "sent"
    sent_json = mock_client.post.await_args.kwargs["json"]
    snap = sent_json["metrics_snapshot"]
    assert "_verify_transient" not in snap
    host_ctx = snap["host_context"]
    assert "nginx.service" in host_ctx["recent_unit_restarts"]
    assert len(json.dumps(host_ctx)) <= 1500


def test_ws43_standalone_audit_sh_executes_without_saas_credentials():
    root = Path(__file__).resolve().parents[1]
    res = subprocess.run(
        ["bash", str(root / "audit.sh"), "--security-only", "--json", "--quiet"],
        capture_output=True,
        text=True,
        timeout=30,
        shell=False,
    )
    assert res.returncode == 0
    data = json.loads(res.stdout)
    assert "audit_version" in data
    assert "findings" in data
    assert "security_score" in data


def test_audit9_app_impact_order_framework_5xx_and_vendor_neutral_providers():
    from collections import deque
    from collectors import app_impact

    windows: dict[str, deque[float]] = {}
    cooldowns: dict[str, float] = {}

    # Bug #4: expired client JWT hitting /api/stripe/checkout or /api/paddle/portal must NOT false-alert
    for sample in (
        '198.51.100.12 - - [25/Dec/2026:12:00:00] "POST /api/stripe/checkout HTTP/1.1" 401 48',
        'INFO uvicorn.access POST /api/paddle/portal status=403 client=198.51.100.12',
    ):
        m, hold = app_impact.evaluate_app_impact(
            [sample],
            "/var/log/syslog",
            now_ts=10.0,
            pattern_windows=windows,
            escalate_cooldowns=cooldowns,
        )
        assert m is None and hold is False

    # Bug #5a: uvicorn.access ... 500 (framework before 5xx) triggers low-traffic Class C @ >= 3
    u_line = ['INFO uvicorn.access - "POST /api/orders HTTP/1.1" 500 Internal Server Error']
    app_impact.evaluate_app_impact(u_line, "/var/log/syslog", now_ts=20.0, pattern_windows=windows, escalate_cooldowns=cooldowns)
    app_impact.evaluate_app_impact(u_line, "/var/log/syslog", now_ts=22.0, pattern_windows=windows, escalate_cooldowns=cooldowns)
    m5, _ = app_impact.evaluate_app_impact(u_line, "/var/log/syslog", now_ts=25.0, pattern_windows=windows, escalate_cooldowns=cooldowns)
    assert m5 is not None and m5.category == "api_5xx_spike"

    # Bug #5b: Non-US / non-allowlist providers (Razorpay, Safepay, Brevo) work too
    m_pay, _ = app_impact.evaluate_app_impact(
        ['{"provider": "Razorpay", "status": 401, "error": "invalid_api_key"}'],
        "/var/log/syslog",
        now_ts=30.0,
        pattern_windows=windows,
        escalate_cooldowns=cooldowns,
    )
    assert m_pay is not None and m_pay.category == "payment_billing" and m_pay.trigger_reason == "fatal_config"

    m_mail, _ = app_impact.evaluate_app_impact(
        ['Brevo mailer request failed with 403 authentication failed'],
        "/var/log/syslog",
        now_ts=31.0,
        pattern_windows=windows,
        escalate_cooldowns=cooldowns,
    )
    assert m_mail is not None and m_mail.category == "email_delivery" and m_mail.trigger_reason == "fatal_config"


def test_audit9_syslog_startup_crash_preserved_started_units_ignored_and_host_ctx_cached(tmp_path, monkeypatch):
    import asyncio
    from collections import deque

    syslog_path = tmp_path / "syslog"
    nginx_err = tmp_path / "nginx" / "error.log"
    nginx_err.parent.mkdir()
    syslog_path.write_text("", encoding="utf-8")
    nginx_err.write_text("", encoding="utf-8")

    # Bug #8: build_host_context_snapshot caches net_connections across burst calls for 15s
    restart_grace.reset_host_context_cache()
    net_calls = {"n": 0}

    def fake_conns(*_a, **_kw):
        net_calls["n"] += 1
        return [SimpleNamespace(status="LISTEN", laddr=SimpleNamespace(ip="0.0.0.0", port=443))]

    monkeypatch.setattr(restart_grace.psutil, "net_connections", fake_conns)
    c1 = restart_grace.build_host_context_snapshot()
    c2 = restart_grace.build_host_context_snapshot()
    assert net_calls["n"] == 1
    assert c1["listening_ports"] == [443] == c2["listening_ports"]

    # Bug #7 & #9c: systemd startup crash in syslog NOT stripped; Started timers do NOT activate grace
    monkeypatch.setattr(restart_grace, "_last_restart_monotonic", None)
    monkeypatch.setattr(restart_grace, "_recent_unit_restarts", deque())
    monkeypatch.setattr(restart_grace, "is_package_maintenance_active", lambda: False)

    loop = asyncio.new_event_loop()
    q: asyncio.Queue = asyncio.Queue()
    try:
        handler = logs_mod.LogFileHandler([str(syslog_path), str(nginx_err)], q, loop)
        with open(syslog_path, "a", encoding="utf-8") as fh:
            fh.write("Dec 25 10:00:01 vps systemd[1]: Started certbot.service.\n")
            fh.write("Dec 25 10:00:02 vps systemd[1]: Started fstrim.service.\n")
            fh.write("Dec 25 10:00:03 vps systemd[1]: Started logrotate.service.\n")
            fh.write("Dec 25 10:00:04 vps nginx[10]: [emerg] 10#10: bind() to 0.0.0.0:80 failed (98: Address already in use)\n")
        handler._process_file(str(syslog_path))
        loop.run_until_complete(asyncio.sleep(0))
        assert restart_grace.is_in_grace_window() is False
        assert q.qsize() == 1
        ev = q.get_nowait()
        assert "Address already in use" in ev["log_context"]
    finally:
        loop.close()
