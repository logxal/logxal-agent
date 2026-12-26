import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from collectors.stack_health import check_stack_health


class _FakeCompleted:
    def __init__(self, returncode: int, stdout: str = "", stderr: str = ""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def test_nginx_bad_config_emits_incident(monkeypatch):
    def fake_run(*_args, **_kwargs):
        return _FakeCompleted(1, "", "nginx: [emerg] invalid")

    import collectors.stack_health as sh

    monkeypatch.setattr(sh.subprocess, "run", fake_run)

    cfg = SimpleNamespace(monitored_processes=["nginx"], service_identities=[])
    incidents = check_stack_health(cfg)

    assert any(i["type"] == "nginx_bad_config" for i in incidents)


def test_nginx_permission_denied_does_not_emit_bad_config(monkeypatch):
    def fake_run(*_args, **_kwargs):
        return _FakeCompleted(1, "", "Permission denied: /etc/letsencrypt/live/x/fullchain.pem")

    import collectors.stack_health as sh

    monkeypatch.setattr(sh.subprocess, "run", fake_run)
    monkeypatch.setattr(sh, "_PERMISSION_DENIED_COOLDOWNS", {})

    cfg = SimpleNamespace(monitored_processes=["nginx"], service_identities=[])
    incidents = check_stack_health(cfg)

    assert not any(i["type"] == "nginx_bad_config" for i in incidents)
    assert any(i["type"] == "monitoring_permission_denied" for i in incidents)


def test_docker_permission_denied_does_not_emit_daemon_unavailable(monkeypatch):
    def fake_run(*_args, **_kwargs):
        return _FakeCompleted(1, "", "Got permission denied while trying to connect to the Docker daemon socket")

    import collectors.stack_health as sh

    monkeypatch.setattr(sh.subprocess, "run", fake_run)
    monkeypatch.setattr(sh, "_PERMISSION_DENIED_COOLDOWNS", {})

    cfg = SimpleNamespace(monitored_processes=["docker"], service_identities=[])
    incidents = check_stack_health(cfg)

    assert not any(i["type"] == "docker_daemon_unavailable" for i in incidents)
    assert any(i["type"] == "monitoring_permission_denied" for i in incidents)


def test_postgres_missing_pg_isready_skips(monkeypatch):
    def fake_run(*_args, **_kwargs):
        raise FileNotFoundError()

    import collectors.stack_health as sh

    monkeypatch.setattr(sh.subprocess, "run", fake_run)

    cfg = SimpleNamespace(monitored_processes=["postgres"], service_identities=[])
    incidents = check_stack_health(cfg)

    assert not any(i["type"] == "postgres_not_ready" for i in incidents)


def test_redis_ping_failure_emits_incident(monkeypatch):
    class _Sock:
        def settimeout(self, _t):
            return None

        def connect(self, _addr):
            raise ConnectionRefusedError("refused")

        def close(self):
            return None

    import collectors.stack_health as sh

    monkeypatch.setattr(sh.socket, "socket", lambda *_a, **_k: _Sock())

    cfg = SimpleNamespace(monitored_processes=["redis"], service_identities=[])
    incidents = check_stack_health(cfg)

    assert any(i["type"] == "redis_not_responding" for i in incidents)


def test_http_probe_caps_read_bytes_to_4096(monkeypatch):
    import http.client
    import collectors.stack_health as sh

    read_limits: list[object] = []
    statuses = iter([404, 200])

    class _FakeResp:
        def __init__(self, code: int):
            self.status = code

        def read(self, amt=None):
            read_limits.append(amt)
            return b"x" * (amt or 8192)

    class _FakeConn:
        def __init__(self, *args, **kwargs):
            self.closed = False

        def request(self, *args, **kwargs):
            assert not self.closed

        def getresponse(self):
            return _FakeResp(next(statuses))

        def close(self):
            self.closed = True

    monkeypatch.setattr(http.client, "HTTPConnection", _FakeConn)
    ok, meta = sh._http_probe_any_ok(8080, ["/health", "/"])

    assert ok is True
    assert meta == {"path": "/", "status_code": 200}
    assert len(read_limits) == 2
    assert all(isinstance(limit, int) and 0 < limit <= 4096 for limit in read_limits)


def test_nginx_permission_denied_sudo_syntax_error_emits_critical_bad_config(monkeypatch):
    import collectors.stack_health as sh

    calls: list[list[str]] = []

    def fake_run(cmd, *_args, **_kwargs):
        calls.append(cmd)
        if len(calls) == 1:
            return _FakeCompleted(1, "", "nginx: [emerg] open() /etc/letsencrypt/live/app/privkey.pem failed (13: Permission denied)")
        return _FakeCompleted(1, "", "nginx: [emerg] unexpected end of file, expecting \";\" in /etc/nginx/conf.d/bad.conf:12")

    monkeypatch.setattr(sh.subprocess, "run", fake_run)
    monkeypatch.setattr(sh, "_PERMISSION_DENIED_COOLDOWNS", {})

    cfg = SimpleNamespace(monitored_processes=["nginx"], service_identities=[])
    incidents = sh.check_stack_health(cfg)

    assert len(calls) == 2
    bad_cfg = [i for i in incidents if i["type"] == "nginx_bad_config"]
    assert len(bad_cfg) == 1
    assert bad_cfg[0]["severity"] == "critical"
    assert bad_cfg[0]["health_signals"]["nginx"]["sudo_exit_code"] == 1
    assert not any(i["type"] == "monitoring_permission_denied" for i in incidents)


def test_permission_denied_cooldown_uses_monotonic_clock(monkeypatch):
    import collectors.stack_health as sh

    monkeypatch.setattr(sh, "_PERMISSION_DENIED_COOLDOWNS", {})
    monotonic_now = {"val": 25.0}  # Low uptime < 86400s should NOT suppress first incident
    monkeypatch.setattr(sh.time, "monotonic", lambda: monotonic_now["val"])
    monkeypatch.setattr(sh.time, "time", lambda: (_ for _ in ()).throw(AssertionError("wall-clock time.time must not be used for cooldowns")))

    incidents: list[dict] = []
    sh._maybe_emit_permission_denied(incidents, key="nginx", process_name="nginx", description="denied", health_signals={})
    assert len(incidents) == 1

    # Immediate repeat within 24h suppressed even if wall clock jumped backward
    monotonic_now["val"] = 35.0
    sh._maybe_emit_permission_denied(incidents, key="nginx", process_name="nginx", description="denied", health_signals={})
    assert len(incidents) == 1

    # After 24h monotonic elapsed, re-emits
    monotonic_now["val"] = 25.0 + sh._PERMISSION_DENIED_COOLDOWN_SECONDS + 1.0
    sh._maybe_emit_permission_denied(incidents, key="nginx", process_name="nginx", description="denied", health_signals={})
    assert len(incidents) == 2


def test_nginx_sudo_password_required_and_malformed_identity_ports(monkeypatch):
    import collectors.stack_health as sh

    calls = iter([
        _FakeCompleted(1, "", "Permission denied opening SSL key"),
        _FakeCompleted(1, "", "sudo: a password is required"),
    ])
    monkeypatch.setattr(sh.subprocess, "run", lambda *_a, **_k: next(calls))
    monkeypatch.setattr(sh, "_PERMISSION_DENIED_COOLDOWNS", {})
    monkeypatch.setattr(sh, "_tls_cert_days_remaining", lambda *_a, **_k: (None, "skip"))

    # Scalar malformed `ports`: 443 must not raise TypeError
    cfg = SimpleNamespace(
        monitored_processes=["nginx"],
        monitored_ports=[],
        service_identities=[{"runtime": "node", "ports": 443}],
    )
    incidents = sh.check_stack_health(cfg)
    assert any(i["type"] == "monitoring_permission_denied" for i in incidents)
    assert not any(i["type"] == "nginx_bad_config" for i in incidents)


def test_check_stack_health_skips_slow_probes_when_disabled(monkeypatch):
    import collectors.stack_health as sh

    run_cmds: list[list[str]] = []
    systemd_units: list[str] = []
    redis_ports: list[int] = []
    http_ports: list[int] = []
    tls_calls: list[tuple[str, int]] = []

    def fake_run_cmd(args: list[str], timeout_s: float = 0):
        run_cmds.append(list(args))
        return 0, "", ""

    def fake_systemctl(unit: str, timeout_s: float = 3):
        systemd_units.append(unit)
        return True, "active"

    def fake_redis(host: str, port: int, timeout_s: float = 1.5):
        redis_ports.append(port)
        return True, "pong"

    def fake_http(port: int, paths: list[str]):
        http_ports.append(port)
        return True, {"path": paths[0], "status_code": 200}

    def fake_tls(host: str, port: int, timeout_s: float = 2.5, sni_host=None):
        tls_calls.append((host, port))
        return 90, "2027-01-01T00:00:00+00:00"

    monkeypatch.setattr(sh, "_run_cmd", fake_run_cmd)
    monkeypatch.setattr(sh, "_systemctl_is_active", fake_systemctl)
    monkeypatch.setattr(sh, "_redis_ping", fake_redis)
    monkeypatch.setattr(sh, "_http_probe_any_ok", fake_http)
    monkeypatch.setattr(sh, "_tls_cert_days_remaining", fake_tls)
    monkeypatch.setattr(sh.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(sh.os.path, "isfile", lambda p: p == "/opt/logxal/logxal-agent/sudoers-ops/op_ufw.sh")
    monkeypatch.setattr(sh, "resolve_docker_readonly_command", lambda sub: ["docker", *sub])

    cfg = SimpleNamespace(
        monitored_processes=["nginx", "apache2", "docker", "ufw", "postgresql", "redis", "sshd", "fail2ban"],
        monitored_ports=[443],
        service_identities=[{"runtime": "python", "ports": [8000]}],
    )

    incidents_fast = check_stack_health(cfg, include_slow_probes=False)
    assert incidents_fast == []
    assert any(cmd[0] == "pg_isready" for cmd in run_cmds)
    assert redis_ports == [6379]
    assert set(systemd_units) == {"ssh", "fail2ban"}
    assert http_ports == [8000]
    assert not any(cmd[0] in {"nginx", "apachectl", "apache2ctl", "httpd", "docker", "ufw", "sudo"} for cmd in run_cmds)
    assert "ufw" not in systemd_units
    assert tls_calls == []

    for call_kwargs in ({"include_slow_probes": True}, {}):
        run_cmds.clear()
        systemd_units.clear()
        redis_ports.clear()
        http_ports.clear()
        tls_calls.clear()

        incidents_full = check_stack_health(cfg, **call_kwargs)
        assert incidents_full == []
        assert any(cmd[:2] == ["nginx", "-t"] for cmd in run_cmds)
        assert any(cmd[:2] == ["apachectl", "configtest"] for cmd in run_cmds)
        assert any(cmd[:2] == ["docker", "info"] for cmd in run_cmds)
        assert any(cmd[-1] == "status" and ("ufw" in cmd[0] or "op_ufw" in " ".join(cmd)) for cmd in run_cmds)
        assert "ufw" not in systemd_units
        assert tls_calls == [("127.0.0.1", 443)]
        assert any(cmd[0] == "pg_isready" for cmd in run_cmds)
        assert redis_ports == [6379]
        assert http_ports == [8000]


@pytest.mark.asyncio
async def test_metrics_loop_slow_probe_cadence_preserves_dedup_confirmation(monkeypatch):
    from reporters import metrics as metrics_mod
    from utils.dedup import DedupTracker

    sample = {
        "cpu_pct": 12.0,
        "ram_pct": 35.0,
        "swap_pct": 0.0,
        "disk_pct": 20.0,
        "load_avg_1": 0.1,
    }
    ufw_incident = {
        "type": "ufw_inactive",
        "severity": "warning",
        "status": "unhealthy",
        "process_name": "ufw",
        "description": "ufw is inactive",
    }
    redis_incident = {
        "type": "redis_not_responding",
        "severity": "critical",
        "status": "unhealthy",
        "process_name": "redis",
        "port": 6379,
        "description": "Redis ping failed",
    }

    slow_flags: list[bool] = []
    redis_consecutive_after_tick2: list[int] = []
    ufw_consecutive_after_tick2: list[int] = []
    tick_counter = 0
    tracker = DedupTracker()

    def fake_stack_health(_cfg, *, include_slow_probes: bool = True):
        slow_flags.append(include_slow_probes)
        if not include_slow_probes:
            return []
        if len(slow_flags) == 1:
            return [dict(ufw_incident), dict(redis_incident)]
        return [dict(ufw_incident)]

    async def fake_sleep(_interval):
        nonlocal tick_counter
        tick_counter += 1
        if tick_counter == 2:
            redis_consecutive_after_tick2.append(tracker._consecutive.get("health:redis_not_responding:redis", 0))
            ufw_consecutive_after_tick2.append(tracker._consecutive.get("health:ufw_inactive:ufw", 0))
        if tick_counter >= 11:
            raise asyncio.CancelledError

    monkeypatch.setattr(metrics_mod, "collect_metrics", lambda: dict(sample))
    monkeypatch.setattr(metrics_mod, "get_cpu_count", lambda: 4)
    monkeypatch.setattr(metrics_mod, "evaluate_thresholds", lambda *_a, **_kw: [])
    monkeypatch.setattr(metrics_mod, "check_processes", lambda *_a, **_kw: [])
    monkeypatch.setattr(metrics_mod, "check_docker_containers", lambda *_a, **_kw: [])
    monkeypatch.setattr(metrics_mod, "check_pm2_apps", lambda *_a, **_kw: [])
    monkeypatch.setattr(metrics_mod, "check_ports", lambda *_a, **_kw: [])
    monkeypatch.setattr(metrics_mod, "check_stack_health", fake_stack_health)
    monkeypatch.setattr(metrics_mod, "send_metrics", AsyncMock(return_value=True))
    monkeypatch.setattr(metrics_mod.asyncio, "sleep", fake_sleep)

    cfg = SimpleNamespace(
        monitored_processes=[],
        monitored_ports=[],
        service_identities=[],
    )
    incident_queue: asyncio.Queue = asyncio.Queue()
    run_event = asyncio.Event()
    run_event.set()

    with pytest.raises(asyncio.CancelledError):
        await metrics_mod.metrics_loop(
            client=object(),
            config=cfg,
            tracker=tracker,
            incident_queue=incident_queue,
            run_event=run_event,
            interval=60,
        )

    assert slow_flags == [
        True,
        False,
        False,
        False,
        False,
        True,
        False,
        False,
        False,
        False,
        True,
    ]
    assert redis_consecutive_after_tick2 == [0]
    assert ufw_consecutive_after_tick2 == [1]

    queued: list[dict] = []
    while not incident_queue.empty():
        queued.append(incident_queue.get_nowait())
    assert [inc["type"] for inc in queued] == ["ufw_inactive"]


@pytest.mark.asyncio
async def test_metrics_loop_delivers_self_throttled_permission_denied_immediately_and_preserves_counts_on_timeout(monkeypatch):
    from reporters import metrics as metrics_mod
    from utils.dedup import DedupTracker

    sample = {
        "cpu_pct": 10.0,
        "ram_pct": 30.0,
        "swap_pct": 0.0,
        "disk_pct": 20.0,
        "load_avg_1": 0.1,
    }
    perm_inc = {
        "type": "monitoring_permission_denied",
        "severity": "warning",
        "status": "unknown",
        "process_name": "nginx",
        "description": "permission denied",
        "health_signals": {"nginx": {"exit_code": 1}},
    }
    pg_inc = {
        "type": "postgres_not_ready",
        "severity": "critical",
        "status": "unhealthy",
        "process_name": "postgresql",
        "port": 5432,
        "description": "pg failed",
    }

    tracker = DedupTracker()
    call_idx = 0

    def fake_stack_health(_cfg, *, include_slow_probes: bool = True):
        nonlocal call_idx
        call_idx += 1
        if call_idx == 1:
            # Emits permission-denied once (24h cooldown) + 1st pg failure
            return [dict(perm_inc), dict(pg_inc)]
        if call_idx == 2:
            # Simulate 2nd pg failure
            return [dict(pg_inc)]
        if call_idx == 3:
            # Simulate slow probe/timeout budget exceeded on 3rd tick
            raise asyncio.TimeoutError
        # 4th tick: pg reaches 3rd confirmation (timeout did NOT reset count!)
        return [dict(pg_inc)]

    async def fake_to_thread(fn, *args, **kwargs):
        return fn(*args, **kwargs)

    sleep_ticks = 0

    async def fake_sleep(_interval):
        nonlocal sleep_ticks
        sleep_ticks += 1
        if sleep_ticks >= 4:
            raise asyncio.CancelledError

    monkeypatch.setattr(metrics_mod, "collect_metrics", lambda: dict(sample))
    monkeypatch.setattr(metrics_mod, "get_cpu_count", lambda: 4)
    monkeypatch.setattr(metrics_mod, "evaluate_thresholds", lambda *_a, **_kw: [])
    monkeypatch.setattr(metrics_mod, "check_processes", lambda *_a, **_kw: [])
    monkeypatch.setattr(metrics_mod, "check_docker_containers", lambda *_a, **_kw: [])
    monkeypatch.setattr(metrics_mod, "check_pm2_apps", lambda *_a, **_kw: [])
    monkeypatch.setattr(metrics_mod, "check_ports", lambda *_a, **_kw: [])
    monkeypatch.setattr(metrics_mod, "check_stack_health", fake_stack_health)
    monkeypatch.setattr(metrics_mod.asyncio, "to_thread", fake_to_thread)
    monkeypatch.setattr(metrics_mod, "send_metrics", AsyncMock(return_value=True))
    monkeypatch.setattr(metrics_mod.asyncio, "sleep", fake_sleep)

    cfg = SimpleNamespace(monitored_processes=[], monitored_ports=[], service_identities=[])
    incident_queue: asyncio.Queue = asyncio.Queue()
    run_event = asyncio.Event()
    run_event.set()

    with pytest.raises(asyncio.CancelledError):
        await metrics_mod.metrics_loop(
            client=object(),
            config=cfg,
            tracker=tracker,
            incident_queue=incident_queue,
            run_event=run_event,
            interval=60,
        )

    queued: list[dict] = []
    while not incident_queue.empty():
        queued.append(incident_queue.get_nowait())
    assert [inc["type"] for inc in queued] == ["monitoring_permission_denied", "postgres_not_ready"]
    assert "health:monitoring_permission_denied:nginx" not in tracker._consecutive


def test_probe_stack_health_reports_healthy_dedup_keys_and_retries_docker_timeout(monkeypatch):
    from pathlib import Path
    import collectors.stack_health as sh

    docker_calls = 0

    def fake_run(cmd, **_kwargs):
        nonlocal docker_calls
        joined = " ".join(cmd)
        if "nginx" in joined:
            return _FakeCompleted(0, "syntax is ok", "")
        if "pg_isready" in joined:
            return _FakeCompleted(0, "", "")
        if "docker" in joined:
            docker_calls += 1
            if docker_calls == 1:
                return _FakeCompleted(124, "", "Command timed out")
            return _FakeCompleted(0, "27.5.1", "")
        if "op_ufw" in joined or ("ufw" in joined and "status" in joined):
            return _FakeCompleted(120, "", "timed out")
        if "is-active" in joined:
            return _FakeCompleted(0, "active", "")
        return _FakeCompleted(0, "", "")

    class _OkSock:
        def settimeout(self, _t):
            return None

        def connect(self, _addr):
            return None

        def sendall(self, _data):
            return None

        def recv(self, _n):
            return b"+PONG\r\n"

        def close(self):
            return None

    monkeypatch.setattr(sh.subprocess, "run", fake_run)
    monkeypatch.setattr(sh.socket, "socket", lambda *_a, **_k: _OkSock())
    monkeypatch.setattr(sh.os, "geteuid", lambda: 1000)

    cfg = SimpleNamespace(
        monitored_processes=["nginx", "postgres", "redis-server", "docker", "sshd", "ufw"],
        monitored_ports=[],
        service_identities=[],
    )
    incidents, healthy_keys = sh.probe_stack_health(cfg, include_slow_probes=True)

    assert incidents == []
    assert docker_calls == 2
    assert "nginx_bad_config:nginx" in healthy_keys
    assert "postgres_not_ready:postgresql" in healthy_keys
    assert "redis_not_responding:redis" in healthy_keys
    assert "docker_daemon_unavailable:docker" in healthy_keys
    assert "sshd_inactive:sshd" in healthy_keys
    # AG-30: op_ufw timeout must NOT fall back to systemctl is-active ufw or emit false healthy recovery
    assert "ufw_inactive:ufw" not in healthy_keys

    agent_root = Path(__file__).resolve().parent.parent
    repo_root = agent_root.parent
    op_nginx = (agent_root / "sudoers-ops" / "op_nginx_test.sh").read_text(encoding="utf-8")
    assert "systemd-run" in op_nginx and "logxal-agent" in op_nginx
    unit_paths = [agent_root / "logxal-agent.service", agent_root / "install.sh"]
    deploy_unit = repo_root / "deploy" / "systemd" / "logxal-agent.service"
    if deploy_unit.is_file():
        unit_paths.append(deploy_unit)
    for unit_path in unit_paths:
        assert "-/var/log/nginx" in unit_path.read_text(encoding="utf-8")


def test_nginx_read_only_fs_error_escalates_to_sudo_wrapper(monkeypatch):
    import collectors.stack_health as sh

    calls: list[list[str]] = []

    def fake_run(cmd, **_kwargs):
        calls.append(list(cmd))
        if cmd == ["nginx", "-t"]:
            return _FakeCompleted(1, "", 'nginx: [emerg] open() "/var/log/nginx/error.log" failed (30: Read-only file system)')
        return _FakeCompleted(0, "syntax is ok", "")

    monkeypatch.setattr(sh.subprocess, "run", fake_run)
    cfg = SimpleNamespace(monitored_processes=["nginx"], service_identities=[])
    incidents, healthy = sh.probe_stack_health(cfg, include_slow_probes=True)

    assert incidents == []
    assert "nginx_bad_config:nginx" in healthy
    assert len(calls) == 2


@pytest.mark.asyncio
async def test_metrics_loop_threshold_collision_guard_and_chunked_recovery_drain(monkeypatch):
    from reporters import metrics as metrics_mod
    from utils.dedup import DedupTracker

    sample = {
        "cpu_pct": 10.0,
        "ram_pct": 25.0,
        "swap_pct": 95.0,
        "disk": [{"mountpoint": "/", "pct": 30.0, "free_gb": 50.0}],
        "load_avg_1": 10.0,
    }
    sent_resolved_batches: list[list[str]] = []

    async def fake_send(_client, _cfg, _payload, resolved_dedup_keys=None):
        sent_resolved_batches.append(list(resolved_dedup_keys or []))
        return True

    tick_counter = 0

    async def fake_sleep(_interval):
        nonlocal tick_counter
        tick_counter += 1
        if tick_counter >= 2:
            raise asyncio.CancelledError

    tracker = DedupTracker()
    monkeypatch.setattr(metrics_mod, "collect_metrics", lambda: dict(sample))
    monkeypatch.setattr(metrics_mod, "get_cpu_count", lambda: 2)
    monkeypatch.setattr(metrics_mod, "check_processes", lambda *_a, **_kw: [])
    monkeypatch.setattr(metrics_mod, "check_docker_containers", lambda *_a, **_kw: [])
    monkeypatch.setattr(metrics_mod, "check_pm2_apps", lambda *_a, **_kw: [])
    monkeypatch.setattr(metrics_mod, "check_ports", lambda *_a, **_kw: [])
    monkeypatch.setattr(metrics_mod, "probe_stack_health", lambda *_a, **_kw: ([], []))
    monkeypatch.setattr(metrics_mod, "send_metrics", fake_send)
    monkeypatch.setattr(metrics_mod, "_DEFAULT_SEND_METRICS", fake_send)
    monkeypatch.setattr(metrics_mod.asyncio, "sleep", fake_sleep)

    # 70 healthy ports exceeds 64 per-request cap -> must drain across two ticks without losing any
    many_ports = list(range(5000, 5070))
    cfg = SimpleNamespace(
        cpu_warn=70,
        cpu_crit=85,
        ram_warn=80,
        ram_crit=90,
        swap_warn=60,
        swap_crit=80,
        disk_warn=80,
        disk_crit=90,
        monitored_processes=[],
        monitored_ports=many_ports,
        service_identities=[],
    )
    incident_queue: asyncio.Queue = asyncio.Queue()
    run_event = asyncio.Event()
    run_event.set()

    with pytest.raises(asyncio.CancelledError):
        await metrics_mod.metrics_loop(
            client=object(),
            config=cfg,
            tracker=tracker,
            incident_queue=incident_queue,
            run_event=run_event,
            interval=60,
        )

    assert len(sent_resolved_batches) == 2
    assert len(sent_resolved_batches[0]) == 64
    assert len(sent_resolved_batches[1]) == 6
    all_sent = sent_resolved_batches[0] + sent_resolved_batches[1]
    assert "cpu_high:general" not in all_sent  # load_avg_1=10.0 > 4*2 kept load_high active
    assert "ram_high:general" not in all_sent  # swap_pct=95.0 > 80 kept swap_high active
    assert len([k for k in all_sent if k.startswith("port_down:")]) == 70
