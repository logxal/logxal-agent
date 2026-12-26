"""Comprehensive regression tests for Phase 05 (Agent Collectors, Runtime Security & Probes)."""

from __future__ import annotations

import asyncio
import http.client
import json
import os
import socket
import subprocess
import sys
import threading
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

AGENT_DIR = Path(__file__).resolve().parent.parent
if str(AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(AGENT_DIR))

from collectors import processes as proc_mod  # noqa: E402
from collectors import security_runtime as sec_rt  # noqa: E402
from collectors import service_detector as svc_det  # noqa: E402
from collectors import stack_health as sh  # noqa: E402
from executor import poller, runner, whitelist  # noqa: E402
from executor.safe_log_reader import expand_log_paths  # noqa: E402
from reporters import heartbeat, incidents as inc_mod, metrics as metrics_mod  # noqa: E402
from utils import config_cache, diag_inspectors, docker_helper, net_socket_reader, ws_client  # noqa: E402
from utils.dedup import DedupTracker  # noqa: E402


class _FakeCompleted:
    def __init__(self, returncode: int, stdout: str = "", stderr: str = ""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


# ---------------------------------------------------------------------------
# Cluster A: AG-51, LIVE-15, AG-34, AG-48, AG-36
# ---------------------------------------------------------------------------


def test_ag51_live15_op_docker_readonly_uses_unix_socket_without_go_cli():
    sock_path = Path(f"/tmp/lx_dsock_{os.getpid()}.sock")
    sock_path.unlink(missing_ok=True)
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(sock_path))
    server.listen(4)
    server.settimeout(3.0)

    def _serve() -> None:
        for _ in range(3):
            try:
                conn, _ = server.accept()
            except OSError:
                break
            with conn:
                req = conn.recv(4096).decode("utf-8", errors="replace")
                first_line = req.splitlines()[0] if req else ""
                if "/version" in first_line:
                    body = json.dumps({"Version": "27.5.1"}).encode("utf-8")
                elif "/_ping" in first_line:
                    body = b"OK"
                else:
                    body = json.dumps({"ServerVersion": "27.5.1", "Containers": 2}).encode("utf-8")
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                    + str(len(body)).encode("ascii")
                    + b"\r\nConnection: close\r\n\r\n"
                    + body
                )

    t = threading.Thread(target=_serve, daemon=True)
    t.start()
    try:
        stub_dir = Path(f"/tmp/lx_d_stub_{os.getpid()}")
        stub_dir.mkdir(exist_ok=True)
        stub_docker = stub_dir / "stub-docker"
        stub_docker.write_text("#!/usr/bin/env bash\necho 'SHOULD_NOT_RUN' >&2\nexit 99\n", encoding="utf-8")
        stub_docker.chmod(0o755)
        env = os.environ.copy()
        env["LOGXAL_TEST_DOCKER_SOCK"] = str(sock_path)
        env["LOGXAL_TEST_DOCKER_BIN"] = str(stub_docker)

        wrapper = AGENT_DIR / "sudoers-ops" / "op_docker_readonly.sh"
        r1 = subprocess.run(["bash", str(wrapper), "--version"], env=env, capture_output=True, text=True)
        r2 = subprocess.run(["bash", str(wrapper), "info", "--format", "{{.ServerVersion}}"], env=env, capture_output=True, text=True)
        r3 = subprocess.run(["bash", str(wrapper), "info"], env=env, capture_output=True, text=True)

        assert r1.returncode == 0 and "27.5.1" in r1.stdout
        assert r2.returncode == 0 and r2.stdout.strip() == "27.5.1"
        assert r3.returncode == 0 and r3.stdout.strip() == "OK"
        assert "SHOULD_NOT_RUN" not in (r1.stderr + r2.stderr + r3.stderr)
    finally:
        server.close()
        t.join(timeout=2)
        sock_path.unlink(missing_ok=True)
        if stub_dir.exists():
            for child in stub_dir.iterdir():
                child.unlink(missing_ok=True)
            stub_dir.rmdir()


def test_ag51_docker_ro_cache_ttl_and_run_cmd_timeout_kills_process_group(monkeypatch):
    assert docker_helper._RO_CACHE_TTL_SECONDS == 3600.0

    killed_pgids: list[int] = []

    class _FakeProc:
        pid = 43210

        def communicate(self, timeout=None):
            raise subprocess.TimeoutExpired(cmd=["sleep", "99"], timeout=timeout)

        def kill(self):
            pass

        def wait(self):
            return -9

    monkeypatch.setattr(sh.subprocess, "Popen", lambda *_a, **_kw: _FakeProc())
    monkeypatch.setattr(sh.os, "name", "posix")
    monkeypatch.setattr(sh.os, "killpg", lambda pgid, sig: killed_pgids.append(pgid))

    code, _out, err = sh._run_cmd(["sleep", "99"], timeout_s=1)
    assert code == 124
    assert err == "timeout"
    assert killed_pgids == [43210]


@pytest.mark.asyncio
async def test_ag34_security_runtime_loop_initializes_monitor_in_worker_thread(monkeypatch):
    called_in_to_thread: list[str] = []
    real_to_thread = asyncio.to_thread

    async def spy_to_thread(fn, *args, **kwargs):
        called_in_to_thread.append(getattr(fn, "__name__", str(fn)))
        if fn is sec_rt._create_security_monitor:
            raise asyncio.CancelledError
        return await real_to_thread(fn, *args, **kwargs)

    monkeypatch.setattr(sec_rt.asyncio, "to_thread", spy_to_thread)
    cfg = SimpleNamespace(
        security_runtime_enabled=True,
        monitored_ports=[22],
        security_trusted_ips=[],
        security_trusted_processes=[],
        service_identities=[],
    )
    run_event = asyncio.Event()
    run_event.set()
    with pytest.raises(asyncio.CancelledError):
        await sec_rt.security_runtime_loop(cfg, asyncio.Queue(), run_event, interval=60)

    assert "_create_security_monitor" in called_in_to_thread


@pytest.mark.asyncio
async def test_ag48_lease_renewal_cancels_cleanly_on_exit(monkeypatch):
    started = asyncio.Event()
    cancelled = asyncio.Event()

    async def fake_renew(_client, _cmd_id, _approval_token, _lease_token, _stop_event):
        started.set()
        try:
            await asyncio.sleep(60)
        except asyncio.CancelledError:
            cancelled.set()
            raise

    monkeypatch.setattr(poller, "_command_lease_loop", fake_renew)
    monkeypatch.setattr(poller, "report_result", AsyncMock())
    monkeypatch.setattr(poller, "report_rejection", AsyncMock())
    monkeypatch.setattr(poller, "is_remote_actions_disabled", lambda _cfg: (False, ""))
    monkeypatch.setattr(poller, "is_command_whitelisted", lambda *_a: (True, ""))
    monkeypatch.setattr(poller, "execute_command", lambda *_a: runner.CommandResult(exit_code=0, stdout="ok", stderr="", executed_at="2026-12-23T00:00:00Z", execution_duration_ms=5, success=True))

    client = SimpleNamespace(
        post=AsyncMock(
            return_value=SimpleNamespace(
                status_code=200,
                json=lambda: {"status": "claimed", "lease_token": "lease-1", "claim_nonce": "nonce-1"},
            )
        )
    )
    cfg = SimpleNamespace(
        command_whitelist=["df -h"],
        service_identities=[],
        remote_actions_disabled=False,
        watched_log_paths=[],
        monitored_log_files=[],
    )
    cmd = {"command_id": "cmd-1", "command_text": "df -h", "approval_token": "tok-1", "timeout_seconds": 10}
    await asyncio.wait_for(poller.process_command(client, cfg, cmd), timeout=3.5)
    assert started.is_set()
    assert cancelled.is_set()


def test_ag36_dedup_tracker_bounds_consecutive_size(monkeypatch):
    tracker = DedupTracker()
    monkeypatch.setattr("utils.dedup.MAX_TRACKED_KEYS", 5)
    for idx in range(12):
        tracker.record_check(f"metric:{idx}")
    assert len(tracker._consecutive) == 5
    assert "metric:0" not in tracker._consecutive
    assert "metric:11" in tracker._consecutive


# ---------------------------------------------------------------------------
# Cluster B: AG-09, LIVE-12, AG-33, AG-35
# ---------------------------------------------------------------------------


def test_ag09_live12_public_bind_net_pid_map_and_expected_ports(monkeypatch):
    assert sec_rt._is_public_bind_addr("0.0.0.0") is True
    assert sec_rt._is_public_bind_addr("::") is True
    assert sec_rt._is_public_bind_addr("93.184.216.34") is True
    assert sec_rt._is_public_bind_addr("127.0.0.1") is False
    assert sec_rt._is_public_bind_addr("::1") is False
    assert sec_rt._is_public_bind_addr("169.254.169.254") is False

    # Expected listener ports merge monitored_ports + service_identities
    cfg = SimpleNamespace(
        monitored_ports=[22, 80],
        service_identities=[{"ports": [443, "8080"]}],
    )
    assert sec_rt.SecurityRuntimeMonitor._get_expected_listener_ports(SimpleNamespace(_config=cfg)) == {22, 80, 443, 8080}

    # net_socket_reader parses sanitized op_security_net.sh lines without subprocess inside security_runtime.py
    monkeypatch.setattr(net_socket_reader.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(
        net_socket_reader.os.path,
        "isfile",
        lambda p: p == net_socket_reader._SECURITY_NET_WRAPPER,
    )
    monkeypatch.setattr(
        net_socket_reader.subprocess,
        "run",
        lambda *_a, **_kw: _FakeCompleted(0, "tcp|ESTAB|10.0.0.2:51000|203.0.113.5:4444|777|python3\n"),
    )
    rows = net_socket_reader.read_net_pid_map()
    assert rows[("ESTAB", "10.0.0.2:51000", "203.0.113.5:4444")] == (777, "python3")


def test_ag33_ag35_containment_starttime_end_to_end(monkeypatch):
    cmd_ok = "sudo /opt/logxal/logxal-agent/sudoers-ops/op_contain_proc.sh terminate-pid 4321 xmrig 987654321"
    ok, _reason = whitelist.is_command_whitelisted(cmd_ok, [])
    # Direct dispatch still goes through structured containment action rather than raw command string
    assert ok is False

    # Structured containment payload preserves expected_starttime
    from executor.runner import build_containment_argv

    monkeypatch.setattr(runner.os.path, "isfile", lambda p: p.endswith("op_contain_proc.sh"))
    valid, argv, err = build_containment_argv(
        "contain_terminate_process",
        {"pid": 4321, "expected_comm": "xmrig", "expected_starttime": "987654321"},
    )
    assert valid is True and err == ""
    assert argv[-4:] == ["terminate-pid", "4321", "xmrig", "987654321"]


# ---------------------------------------------------------------------------
# Cluster C: AG-12, AG-13, AG-14, AG-15, AG-16, AG-23, AG-24, AG-30, AG-31, AG-38, AG-42, AG-45
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_ag12_docker_perm_denied_emits_immediately_and_does_not_false_clear(monkeypatch):
    monkeypatch.setattr(proc_mod.shutil, "which", lambda _c: "/usr/bin/docker")
    monkeypatch.setattr(
        proc_mod.subprocess,
        "run",
        lambda *_a, **_kw: _FakeCompleted(1, "", "permission denied while trying to connect to Docker daemon socket"),
    )

    mono = {"t": 100.0}
    monkeypatch.setattr(proc_mod.time, "monotonic", lambda: mono["t"])

    sample = {"cpu_pct": 10.0, "ram_pct": 20.0, "swap_pct": 0.0, "disk": [], "load_avg_1": 0.2}
    resolved_batches: list[list[str]] = []

    async def fake_send(_c, _cfg, _payload, resolved_dedup_keys=None):
        resolved_batches.append(list(resolved_dedup_keys or []))
        return True

    tick_counter = 0

    async def fake_sleep(_sec):
        nonlocal tick_counter
        tick_counter += 1
        if tick_counter >= 2:
            raise asyncio.CancelledError

    monkeypatch.setattr(metrics_mod, "collect_metrics", lambda: dict(sample))
    monkeypatch.setattr(metrics_mod, "get_cpu_count", lambda: 2)
    monkeypatch.setattr(metrics_mod, "check_processes", lambda *_a: [])
    monkeypatch.setattr(metrics_mod, "check_pm2_apps", lambda *_a: [])
    monkeypatch.setattr(metrics_mod, "check_ports", lambda *_a: [])
    monkeypatch.setattr(metrics_mod, "probe_stack_health", lambda *_a, **_k: ([], []))
    monkeypatch.setattr(metrics_mod, "send_metrics", fake_send)
    monkeypatch.setattr(metrics_mod, "_DEFAULT_SEND_METRICS", fake_send)
    monkeypatch.setattr(metrics_mod.asyncio, "sleep", fake_sleep)

    cfg = SimpleNamespace(
        cpu_warn=70, cpu_crit=85, ram_warn=80, ram_crit=90, swap_warn=60, swap_crit=80, disk_warn=80, disk_crit=90,
        monitored_processes=["docker:web"], monitored_ports=[], service_identities=[],
    )
    q: asyncio.Queue = asyncio.Queue()
    run_event = asyncio.Event()
    run_event.set()
    tracker = DedupTracker()

    with pytest.raises(asyncio.CancelledError):
        await metrics_mod.metrics_loop(object(), cfg, tracker, q, run_event, interval=60)

    emitted = []
    while not q.empty():
        emitted.append(q.get_nowait())
    assert [i["type"] for i in emitted] == ["monitoring_permission_denied"]
    assert proc_mod.docker_health_query_succeeded() is False
    # Tick 2 (cooldown-suppressed) MUST NOT false-clear monitoring_permission_denied:docker or process_down:docker:web
    for batch in resolved_batches:
        assert "monitoring_permission_denied:docker" not in batch
        assert "process_down:docker:web" not in batch


def test_ag13_postgres_docker_uses_loopback_tcp_and_socket_no_response_falls_back(monkeypatch):
    seen_cmds: list[list[str]] = []

    def fake_docker_pg(cmd, *_a, **_kw):
        seen_cmds.append(list(cmd))
        return _FakeCompleted(0, "", "")

    monkeypatch.setattr(sh.subprocess, "run", fake_docker_pg)
    cfg = SimpleNamespace(
        monitored_processes=[],
        service_identities=[{"service_type": "postgresql", "manager_type": "docker", "ports": [5433]}],
    )
    assert sh.check_stack_health(cfg) == []
    assert seen_cmds == [["pg_isready", "-q", "-h", "127.0.0.1", "-p", "5433"]]

    # Native socket fails with 'no response' -> retries with -h 127.0.0.1 and succeeds
    seen_cmds.clear()

    def fake_fallback(cmd, *_a, **_kw):
        seen_cmds.append(list(cmd))
        if "-h" in cmd:
            return _FakeCompleted(0, "", "")
        return _FakeCompleted(2, "", "/var/run/postgresql:5432 - no response")

    monkeypatch.setattr(sh.subprocess, "run", fake_fallback)
    cfg_host = SimpleNamespace(monitored_processes=["postgresql"], service_identities=[])
    assert sh.check_stack_health(cfg_host) == []
    assert seen_cmds == [["pg_isready", "-q"], ["pg_isready", "-q", "-h", "127.0.0.1", "-p", "5432"]]


def test_ag14_expand_log_paths_picks_up_to_3_newest_regular_logs(tmp_path):
    log_dir = tmp_path / "pglogs"
    log_dir.mkdir()
    old_f = log_dir / "old.log"
    mid_f = log_dir / "mid.log"
    new_f = log_dir / "new.log"
    extra_f = log_dir / "oldest.log"
    gz_f = log_dir / "old.log.gz"
    sym_f = log_dir / "link.log"
    key_f = log_dir / "secrets.log"

    for idx, f in enumerate((extra_f, old_f, mid_f, new_f, gz_f, key_f)):
        f.write_text("line\n", encoding="utf-8")
        os.utime(f, (1000 + idx * 10, 1000 + idx * 10))
    sym_f.symlink_to(new_f)

    res = expand_log_paths([str(log_dir) + "/", "/var/log/nginx/error.log"])
    assert res == [str(new_f), str(mid_f), str(old_f), "/var/log/nginx/error.log"]


def test_ag15_pm2_god_daemon_matching_and_no_rogue_spawn(monkeypatch, tmp_path):
    monkeypatch.setattr(
        proc_mod.psutil,
        "process_iter",
        lambda *_a: [
            SimpleNamespace(info={"pid": 999, "name": "pm2 v5.3.0: god", "cmdline": ["PM2 v5.3.0: God Daemon (/home/deploy/.pm2)"]}),
        ],
    )
    assert proc_mod.check_processes(["pm2"]) == []

    # Without rpc.sock, neither check_pm2_apps nor _detect_pm2_processes executes pm2 jlist
    pm2_calls: list[list[str]] = []
    monkeypatch.setattr(proc_mod.shutil, "which", lambda c: "/usr/bin/pm2" if c == "pm2" else None)
    monkeypatch.setattr(svc_det.shutil, "which", lambda c: "/usr/bin/pm2" if c == "pm2" else None)
    monkeypatch.setattr(proc_mod, "_pm2_rpc_socket_exists", lambda _p: False)
    monkeypatch.setattr(proc_mod.subprocess, "run", lambda cmd, **_k: pm2_calls.append(cmd))
    monkeypatch.setattr(svc_det.subprocess, "run", lambda cmd, **_k: pm2_calls.append(cmd))

    assert proc_mod.check_pm2_apps(["pm2:api"]) == []
    assert svc_det._detect_pm2_processes() == {}
    assert pm2_calls == []


def test_ag16_detect_dev_processes_handles_blank_cwd(monkeypatch, tmp_path):
    monkeypatch.setattr(
        proc_mod.psutil,
        "process_iter",
        lambda *_a: [
            SimpleNamespace(info={"pid": 555, "name": "python3", "cmdline": ["/opt/apps/myapi/venv/bin/python3", "/opt/apps/myapi/main.py", "--uvicorn"], "cwd": ""}),
        ],
    )
    res = svc_det._detect_dev_processes()
    assert "uvicorn_app:1" in res
    assert res["uvicorn_app:1"]["evidence"]["effective_dir"] == "/opt/apps/myapi"


@pytest.mark.asyncio
async def test_ag23_op_journalctl_args_strip_no_entries_and_whitelist_parity(tmp_path, monkeypatch):
    stub_jctl = tmp_path / "stub-jctl"
    stub_jctl.write_text("#!/usr/bin/env bash\necho \"CMD:$*\"\n", encoding="utf-8")
    stub_jctl.chmod(0o755)
    env = os.environ.copy()
    env["LOGXAL_TEST_JOURNALCTL_BIN"] = str(stub_jctl)

    r_ok = subprocess.run(
        ["bash", str(AGENT_DIR / "sudoers-ops" / "op_journalctl.sh"), "nginx.service", "30", "err"],
        env=env,
        capture_output=True,
        text=True,
    )
    assert r_ok.returncode == 0
    assert "CMD:--no-pager -n 30 -u nginx.service --output=short-iso -p err" in r_ok.stdout

    r_bad = subprocess.run(
        ["bash", str(AGENT_DIR / "sudoers-ops" / "op_journalctl.sh"), "nginx.service", "999", "err"],
        env=env,
        capture_output=True,
        text=True,
    )
    assert r_bad.returncode != 0

    # inspect_journal strips "-- No entries --" and falls back to op_journalctl.sh with lines & priority
    cmds: list[tuple[str, ...]] = []

    class _EmptyProc:
        returncode = 0

        async def communicate(self):
            return b"-- No entries --\n", b""

    class _SudoProc:
        returncode = 0

        async def communicate(self):
            return b"2026-12-23T00:00:00Z host nginx[1]: ok\n", b""

    async def fake_exec(*cmd, **_kw):
        cmds.append(cmd)
        return _SudoProc() if cmd[0] == "sudo" else _EmptyProc()

    monkeypatch.setattr(diag_inspectors.asyncio, "create_subprocess_exec", fake_exec)
    monkeypatch.setattr(diag_inspectors.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(diag_inspectors.os.path, "isfile", lambda p: p == diag_inspectors.SUDOERS_OP_JOURNALCTL_PATH)

    jres = await diag_inspectors.inspect_journal({"unit": "nginx.service", "lines": 30, "priority": "err"})
    assert jres["ok"] is True
    assert jres["data"]["sudo_wrapper"] is True
    assert cmds[1] == ("sudo", "-n", diag_inspectors.SUDOERS_OP_JOURNALCTL_PATH, "nginx.service", "30", "err")


@pytest.mark.asyncio
async def test_ag24_log_monitor_loop_restarts_on_identities_change_and_new_file(tmp_path, monkeypatch):
    with patch.dict(os.environ, {"LOGXAL_SERVER_ID": "srv-1", "LOGXAL_SERVER_TOKEN": "tok-1"}, clear=False):
        import agent as agent_mod

    log1 = tmp_path / "app.log"
    log1.write_text("hi\n", encoding="utf-8")
    resolver_names: list[str | None] = []

    class _FakeObserver:
        def stop(self):
            pass

        def join(self, timeout=None):
            pass

    def fake_start(files, queue, loop, resolve_process_name=None, **_kw):
        resolver_names.append(resolve_process_name(str(log1)))
        return _FakeObserver()

    class _Cfg:
        def __init__(self):
            self.monitored_log_files = [str(log1)]
            self.watched_log_paths = []
            self.service_identities = [{"service_name": "oldsvc", "log_paths": [str(log1)]}]
            self.security_trusted_ips = []
            self.security_runtime_enabled = False

    cfg = _Cfg()
    monkeypatch.setattr(agent_mod, "start_log_watcher", fake_start)

    # First timeout updates identity mapping and pushes monotonic past CONFIG_CHECK_INTERVAL; second raises CancelledError
    ticks = {"wait": 0, "mono": 0.0}

    async def fake_wait_for(_coro, timeout=None):
        _coro.close()
        ticks["wait"] += 1
        if ticks["wait"] == 1:
            cfg.service_identities = [{"service_name": "newsvc", "log_paths": [str(log1)]}]
            ticks["mono"] = 400.0
            raise asyncio.TimeoutError
        raise asyncio.CancelledError

    monkeypatch.setattr(agent_mod.asyncio, "wait_for", fake_wait_for)
    monkeypatch.setattr(agent_mod.time, "monotonic", lambda: ticks["mono"])

    run_event = asyncio.Event()
    run_event.set()
    with pytest.raises(asyncio.CancelledError):
        await agent_mod.log_monitor_loop(cfg, asyncio.Queue(), run_event)

    assert resolver_names == ["oldsvc", "newsvc"]


def test_ag30_ag31_ag38_stack_health_tls_http_apache_and_compose(monkeypatch):
    # AG-31: Multi-domain SNI TLS probes produce distinct process_name alerts
    monkeypatch.setattr(sh, "_run_cmd", lambda *_a, **_k: (0, "", ""))
    monkeypatch.setattr(sh, "_systemctl_is_active", lambda *_a, **_k: (True, "active"))

    days_by_sni = {"alpha.example.com": 5, "beta.example.com": 45}
    probed_snis: list[str | None] = []

    def fake_tls(host, port, timeout_s=2.5, sni_host=None):
        probed_snis.append(sni_host)
        return days_by_sni.get(sni_host, 90), "2026-12-30T00:00:00Z"

    http_probed_ports: list[int] = []
    monkeypatch.setattr(sh, "_tls_cert_days_remaining", fake_tls)
    monkeypatch.setattr(sh, "_http_probe_any_ok", lambda port, paths=None: (http_probed_ports.append(port) or True, {"status_code": 200}))

    cfg = SimpleNamespace(
        monitored_processes=["ufw"],
        monitored_ports=[443],
        service_identities=[
            {"service_type": "nginx", "ports": [443], "metadata": {"server_name": "alpha.example.com beta.example.com"}},
            {"service_type": "docker_compose_service", "manager_type": "docker", "runtime": "node", "ports": [3001]},
            {"service_type": "node_app", "manager_type": "pm2", "runtime": "node", "ports": [3002]},
        ],
    )
    incidents, healthy = sh.probe_stack_health(cfg, include_slow_probes=True)
    assert set(probed_snis) == {"alpha.example.com", "beta.example.com"}
    tls_incs = [i for i in incidents if i["type"] == "tls_cert_expiring"]
    assert len(tls_incs) == 1
    assert tls_incs[0]["process_name"] == "alpha.example.com"
    assert "tls_cert_expiring:beta.example.com" in healthy
    assert http_probed_ports == [3002]  # docker_compose_service 3001 skipped


def test_ag38_http_probe_fallback_and_apache_sudo_escalation(monkeypatch):
    # AG-38: _http_probe_any_ok keeps trying '/' when '/health' returns 500
    statuses = iter([500, 200])

    class _Resp:
        def __init__(self, code):
            self.status = code

        def read(self, _n=4096):
            return b"ok"

    class _Conn:
        def request(self, *_a, **_k):
            pass

        def getresponse(self):
            return _Resp(next(statuses))

        def close(self):
            pass

    monkeypatch.setattr(http.client, "HTTPConnection", lambda *_a, **_k: _Conn())
    ok, meta = sh._http_probe_any_ok(8000, ["/health", "/"])
    assert ok is True
    assert meta == {"path": "/", "status_code": 200}

    # AG-38: Apache EROFS escalates to op_apache_test.sh
    calls: list[list[str]] = []

    def fake_apache(cmd, **_kw):
        calls.append(list(cmd))
        if cmd[:2] == ["apachectl", "configtest"]:
            return _FakeCompleted(1, "", "Read-only file system: /var/log/apache2/error.log")
        return _FakeCompleted(0, "Syntax OK", "")

    monkeypatch.setattr(sh.subprocess, "run", fake_apache)
    monkeypatch.setattr(sh.os.path, "isfile", lambda p: p == "/opt/logxal/logxal-agent/sudoers-ops/op_apache_test.sh")
    ap_inc, ap_healthy = sh.probe_stack_health(SimpleNamespace(monitored_processes=["apache2"], service_identities=[]), include_slow_probes=True)
    assert ap_inc == []
    assert "apache_bad_config:apache2" in ap_healthy
    assert calls[1] == ["sudo", "-n", "/opt/logxal/logxal-agent/sudoers-ops/op_apache_test.sh"]


@pytest.mark.asyncio
async def test_ag42_spool_drops_403_404_and_sleeps_retry_after(monkeypatch):
    assert {400, 403, 404, 405, 409, 413, 422} <= inc_mod._NON_RETRYABLE_STATUS_CODES

    slept: list[float] = []

    async def fake_sleep(sec):
        slept.append(float(sec))

    monkeypatch.setattr(inc_mod.asyncio, "sleep", fake_sleep)
    monkeypatch.setattr(inc_mod, "_spool_count", AsyncMock(return_value=2))
    monkeypatch.setattr(
        inc_mod,
        "_spool_pop_batch",
        AsyncMock(return_value=[(1, {"type": "x"}), (2, {"type": "y"})]),
    )
    deleted: list[int] = []
    monkeypatch.setattr(inc_mod, "_spool_delete_batch", AsyncMock(side_effect=lambda ids: deleted.extend(ids)))

    class _Client:
        def __init__(self):
            self.n = 0

        async def post(self, _url, json=None):
            self.n += 1
            if self.n == 1:
                return SimpleNamespace(status_code=403, text="forbidden", headers={})
            return SimpleNamespace(status_code=429, text="slow down", headers={"Retry-After": "4"})

    await inc_mod._drain_spool_batch(_Client(), SimpleNamespace(server_id="srv-1"), idle=False)
    assert deleted == [1]
    assert 4.0 in slept


@pytest.mark.asyncio
async def test_ag45_shared_atomic_config_cache_across_heartbeat_and_ws(tmp_path, monkeypatch):
    cache_file = tmp_path / "config_cache.json"
    monkeypatch.setattr(config_cache, "get_cache_path", lambda: str(cache_file))
    monkeypatch.setattr(ws_client, "_get_cache_path", lambda: str(cache_file))
    monkeypatch.setattr(heartbeat, "_get_public_ip", AsyncMock(return_value="127.0.0.1"))

    cfg = SimpleNamespace(
        server_id="srv-1",
        server_token="tok-1234567890abcdef",
        agent_version="1.0.0",
        update_from_backend=MagicMock(),
    )

    class _Client:
        async def post(self, _path, json=None):
            return SimpleNamespace(
                status_code=200,
                json=lambda: {"config": {"monitored_ports": [80, 443]}, "server_status": "online"},
            )

    assert await heartbeat.send_hello(_Client(), cfg) is True
    assert cache_file.exists()
    assert json.loads(cache_file.read_text(encoding="utf-8")) == {"monitored_ports": [80, 443]}
    if os.name == "posix":
        assert (cache_file.stat().st_mode & 0o777) == 0o600
