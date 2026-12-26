"""Comprehensive regression tests for Production Readiness & Safety Plan (P0-1, P1-1..P1-4, P2-1..P2-4, P3-1, P3-2)."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import psutil
import pytest

AGENT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(AGENT_DIR))

from collectors import security_runtime, stack_health, system  # noqa: E402
from executor import deploy_runner, poller, whitelist  # noqa: E402
from reporters import heartbeat  # noqa: E402
from utils import auth_journal_reader, docker_helper  # noqa: E402


# ---------------------------------------------------------------------------
# P0-1: Non-recursive /opt/logxal-apps ownership & mode 0755 across update/install
# ---------------------------------------------------------------------------


def test_p0_1_no_recursive_chown_on_apps_and_runtime_hardening_preserves_app_data(tmp_path):
    update_text = (AGENT_DIR / "update.sh").read_text(encoding="utf-8")
    install_text = (AGENT_DIR / "install.sh").read_text(encoding="utf-8")

    # Static guardrail: neither updater nor installer may recursively chown /opt/logxal-apps
    for line in update_text.splitlines() + install_text.splitlines():
        if "/opt/logxal-apps" in line and "chown " in line:
            assert "chown -R" not in line, f"Forbidden recursive chown on /opt/logxal-apps: {line}"
        if "/opt/logxal-proxy" in line and "chown -R" in line:
            assert "/opt/logxal-proxy/acme" in line and "/opt/logxal-proxy " not in line

    assert "chmod 755 \"$apps_dir\"" in update_text or "chmod 755 /opt/logxal-apps" in update_text

    # Execute the extracted update.sh helper logic against a fake app tree with restrictive file mode
    apps_dir = tmp_path / "opt" / "logxal-apps"
    pg_data = apps_dir / "client-app" / "pgdata"
    pg_data.mkdir(parents=True)
    secret_file = pg_data / "PG_VERSION"
    secret_file.write_text("16\n", encoding="utf-8")
    secret_file.chmod(0o600)
    proxy_dir = tmp_path / "opt" / "logxal-proxy"
    proxy_data = proxy_dir / "caddy_data"
    proxy_data.mkdir(parents=True)
    cert_file = proxy_data / "cert.pem"
    cert_file.write_text("CERT", encoding="utf-8")
    cert_file.chmod(0o640)
    state_dir = tmp_path / "var" / "lib" / "logxal"

    # Extract `_harden_runtime_dirs` from update.sh and invoke on temp dirs
    fn_block = update_text.split("_harden_runtime_dirs() {", 1)[1].split("\nif [[", 1)[0]
    script = (
        "set -euo pipefail\n"
        "_harden_runtime_dirs() {"
        + fn_block
        + "\n_harden_runtime_dirs "
        + f"{str(apps_dir)!r} {str(proxy_dir)!r} {str(state_dir)!r} $(id -un)\n"
    )
    proc = subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stderr

    assert stat.S_IMODE(apps_dir.stat().st_mode) == 0o755
    assert stat.S_IMODE(secret_file.stat().st_mode) == 0o600
    assert stat.S_IMODE(cert_file.stat().st_mode) == 0o640
    assert stat.S_IMODE((state_dir / "tmp").stat().st_mode) == 0o700


# ---------------------------------------------------------------------------
# P1-1: op_docker_deploy.sh Type=oneshot escape, snapshot creation & .service stop
# ---------------------------------------------------------------------------


def test_p1_1_op_docker_deploy_escapes_protect_system_strict_via_oneshot(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    recorded_cmd = tmp_path / "systemd_run_args.json"
    snap_tmp = tmp_path / "snap-tmp"
    snap_tmp.mkdir()

    # Fake systemd-run captures argv & env, clears cgroup indicator, and re-execs target command
    fake_srun = bin_dir / "systemd-run"
    fake_srun.write_text(
        f"""#!/usr/bin/env python3
import json, os, subprocess, sys
argv = sys.argv[1:]
sep = argv.index("--")
props = argv[:sep]
cmd = argv[sep + 1:]
with open({str(recorded_cmd)!r}, "w", encoding="utf-8") as fh:
    json.dump(props, fh)
child_env = os.environ.copy()
for tok in props:
    if tok.startswith("--setenv="):
        k, v = tok[len("--setenv="):].split("=", 1)
        child_env[k] = v
child_env["TMPDIR"] = {str(snap_tmp)!r}
sys.exit(subprocess.call(cmd, env=child_env))
""",
        encoding="utf-8",
    )
    fake_srun.chmod(0o755)

    docker_calls = tmp_path / "docker_calls.json"
    stub_docker = bin_dir / "docker"
    stub_docker.write_text(
        f"""#!/usr/bin/env python3
import json, os, sys
with open({str(docker_calls)!r}, "w", encoding="utf-8") as fh:
    json.dump({{"argv": sys.argv[1:], "in_scope": os.environ.get("LOGXAL_IN_SCOPE")}}, fh)
sys.exit(0)
""",
        encoding="utf-8",
    )
    stub_docker.chmod(0o755)

    managed_root = os.path.realpath(str(tmp_path / "managed"))
    app_dir = Path(managed_root) / "web"
    app_dir.mkdir(parents=True)
    compose_yml = app_dir / "docker-compose.yml"
    compose_yml.write_text("services:\n  web:\n    image: nginx:alpine\n", encoding="utf-8")

    cgroup_file = tmp_path / "cgroup"
    cgroup_file.write_text("0::/system.slice/logxal-agent.service\n", encoding="utf-8")

    env = os.environ.copy()
    env.pop("LOGXAL_IN_SCOPE", None)
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '/usr/bin:/bin')}"
    env["LOGXAL_TEST_CGROUP_FILE"] = str(cgroup_file)
    env["LOGXAL_TEST_MANAGED_ROOT"] = managed_root
    env["LOGXAL_TEST_DOCKER_BIN"] = str(stub_docker)

    proc = subprocess.run(
        [
            "bash",
            str(AGENT_DIR / "sudoers-ops" / "op_docker_deploy.sh"),
            "--unit=logxal-job-0123abcd9999.scope",
            "compose",
            "-f",
            str(compose_yml),
            "up",
            "-d",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stderr={proc.stderr}"

    srun_props = json.loads(recorded_cmd.read_text(encoding="utf-8"))
    assert "--property=Type=oneshot" in srun_props
    assert "--setenv=LOGXAL_IN_SCOPE=1" in srun_props
    # .scope is normalized to .service for Type=oneshot
    assert "--unit=logxal-job-0123abcd9999.service" in srun_props

    dcall = json.loads(docker_calls.read_text(encoding="utf-8"))
    assert dcall["in_scope"] == "1"
    assert dcall["argv"][0] == "compose"

    # Snapshot dir was cleaned up on exit
    assert list(snap_tmp.iterdir()) == []


# ---------------------------------------------------------------------------
# P1-2: /proc/self/mountinfo parsing for ProtectSystem=strict vs kernel ro
# ---------------------------------------------------------------------------


def test_p1_2_collect_metrics_distinguishes_vfs_ro_from_superblock_ro(tmp_path, monkeypatch):
    mountinfo = tmp_path / "mountinfo"
    # Field 6 = VFS opts (`ro,relatime`), Field after `- ext4 /dev/...` = superblock opts (`rw` vs `ro`)
    mountinfo.write_text(
        "28 24 252:1 / / ro,relatime shared:1 - ext4 /dev/vda1 rw,errors=remount-ro\n"
        "29 24 252:16 / /var/data ro,relatime shared:2 - ext4 /dev/vdb1 rw,relatime\n"
        "30 24 252:32 / /mnt/ioerr ro,relatime shared:3 - ext4 /dev/vdc1 ro,errors=remount-ro\n"
        "31 24 7:1 / /snap/core/1 ro,nodev shared:4 - squashfs /dev/loop1 ro\n",
        encoding="utf-8",
    )

    parts = [
        SimpleNamespace(mountpoint="/", fstype="ext4", opts="ro,relatime"),
        SimpleNamespace(mountpoint="/var/data", fstype="ext4", opts="ro,relatime"),
        SimpleNamespace(mountpoint="/mnt/ioerr", fstype="ext4", opts="ro,relatime"),
        SimpleNamespace(mountpoint="/snap/core/1", fstype="squashfs", opts="ro,nodev"),
    ]

    monkeypatch.setattr(system, "_MOUNTINFO_PATH", str(mountinfo))
    monkeypatch.setattr(system.psutil, "cpu_percent", lambda interval=None: 14.0)
    monkeypatch.setattr(system.psutil, "virtual_memory", lambda: SimpleNamespace(percent=50.0))
    monkeypatch.setattr(system.psutil, "swap_memory", lambda: SimpleNamespace(percent=0.0))
    monkeypatch.setattr(system.psutil, "disk_partitions", lambda all=False: parts)
    monkeypatch.setattr(
        system.psutil,
        "disk_usage",
        lambda m: SimpleNamespace(total=1000, percent=62.0 if m == "/var/data" else 40.0, free=20 * (1024 ** 3)),
    )
    monkeypatch.setattr(system.os, "getloadavg", lambda: (0.2, 0.2, 0.2))
    monkeypatch.setattr(system.psutil, "net_io_counters", lambda: None)

    metrics = system.collect_metrics()
    by_mount = {d["mountpoint"]: d for d in metrics["disk"]}

    # Secondary writable volume `/var/data` must NOT be dropped & `/` must NOT false-alert `read_only`
    assert set(by_mount.keys()) == {"/", "/var/data", "/mnt/ioerr"}
    assert "read_only" not in by_mount["/"]
    assert "read_only" not in by_mount["/var/data"]
    # Real kernel superblock `ro` surfaces read_only=True
    assert by_mount["/mnt/ioerr"].get("read_only") is True


# ---------------------------------------------------------------------------
# P1-3: op_ssltls.sh cert-exists & deploy_runner._certbot_cert_present
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_p1_3_op_ssltls_cert_exists_and_deploy_runner_integration(tmp_path, monkeypatch):
    le_root = tmp_path / "letsencrypt"
    archive_dir = le_root / "archive" / "app.example.com"
    live_dir = le_root / "live" / "app.example.com"
    archive_dir.mkdir(parents=True)
    live_dir.mkdir(parents=True)
    (archive_dir / "fullchain1.pem").write_text("CERTDATA", encoding="utf-8")
    (archive_dir / "privkey1.pem").write_text("KEYDATA", encoding="utf-8")
    (live_dir / "fullchain.pem").symlink_to(archive_dir / "fullchain1.pem")
    (live_dir / "privkey.pem").symlink_to(archive_dir / "privkey1.pem")

    # Escaping symlink case
    outside_secret = tmp_path / "etc_shadow"
    outside_secret.write_text("root:*:", encoding="utf-8")
    escape_live = le_root / "live" / "evil.example.com"
    escape_live.mkdir(parents=True)
    (escape_live / "fullchain.pem").symlink_to(outside_secret)
    (escape_live / "privkey.pem").write_text("KEY", encoding="utf-8")

    env = os.environ.copy()
    env["LOGXAL_TEST_LETSENCRYPT_DIR"] = str(le_root)
    script = str(AGENT_DIR / "sudoers-ops" / "op_ssltls.sh")

    ok = subprocess.run(["bash", script, "cert-exists", "app.example.com"], env=env, capture_output=True, text=True)
    assert ok.returncode == 0, ok.stderr

    missing = subprocess.run(["bash", script, "cert-exists", "missing.example.com"], env=env, capture_output=True, text=True)
    assert missing.returncode != 0

    escaped = subprocess.run(["bash", script, "cert-exists", "evil.example.com"], env=env, capture_output=True, text=True)
    assert escaped.returncode != 0
    assert "escapes" in escaped.stderr.lower()

    for bad_dom in ("../etc/passwd", "localhost", "a/b.com", "-dash.com", "*.example.com"):
        bad_res = subprocess.run(["bash", script, "cert-exists", bad_dom], env=env, capture_output=True, text=True)
        assert bad_res.returncode != 0
        assert whitelist.is_command_whitelisted(
            f"sudo /opt/logxal/logxal-agent/sudoers-ops/op_ssltls.sh cert-exists {bad_dom}", []
        )[0] is False

    assert whitelist.is_command_whitelisted(
        "sudo /opt/logxal/logxal-agent/sudoers-ops/op_ssltls.sh cert-exists app.example.com", []
    )[0] is True

    # deploy_runner._certbot_cert_present delegates to op_ssltls.sh cert-exists (not op_ls.sh)
    monkeypatch.setattr(deploy_runner.os.path, "isfile", lambda _p: False)
    priv_mock = AsyncMock(return_value=(0, ""))
    monkeypatch.setattr(deploy_runner, "_run_privileged_op", priv_mock)
    assert await deploy_runner._certbot_cert_present("app.example.com") is True
    priv_mock.assert_awaited_once_with("op_ssltls.sh", "cert-exists", "app.example.com", timeout=10)


# ---------------------------------------------------------------------------
# P1-4: SecurityRuntimeMonitor degraded coverage telemetry & journald SSH fallback
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_p1_4_security_runtime_coverage_and_journald_fallback_heartbeat(tmp_path, monkeypatch):
    # Prepare minimal persistence dirs with one restricted dir simulating non-root EACCES
    home_root = tmp_path / "home"
    home_root.mkdir()
    sudoers_d = tmp_path / "sudoers.d"
    sudoers_d.mkdir()
    restricted_dir = tmp_path / "spool_cron"
    restricted_dir.mkdir()
    roots = {
        "home_root": str(home_root),
        "root_auth_keys": str(tmp_path / "root_authorized_keys"),
        "etc_crontab": str(tmp_path / "crontab"),
        "etc_cron_d": str(tmp_path / "cron.d"),
        "spool_cron": str(restricted_dir),
        "etc_sudoers": str(tmp_path / "sudoers"),
        "etc_sudoers_d": str(sudoers_d),
        "systemd_dir": str(tmp_path / "systemd"),
    }

    real_listdir = os.listdir

    def _fake_listdir(p):
        if str(p) == str(restricted_dir):
            raise PermissionError(13, "Permission denied")
        return real_listdir(p)

    monkeypatch.setattr(os, "listdir", _fake_listdir)

    # Journald returns 16 failed SSH login lines (exceeds SSH_WARN_THRESHOLD = 15) after priming
    reader = auth_journal_reader.JournaldAuthReader()
    sample_fail = [
        f"Dec 18 14:00:{i:02d} vps sshd[{100 + i}]: Failed password for invalid user admin from 198.51.100.42 port 55{i:02d} ssh2"
        for i in range(16)
    ]
    call_idx = {"n": 0}

    def _fake_journal_query(unit: str):
        call_idx["n"] += 1
        if unit != "ssh":
            return True, [], ""
        # Prime gets header line only; first real tick returns 16 failed lines
        if call_idx["n"] <= 2:
            return True, ["Dec 18 13:59:00 vps sshd[1]: Server listening on 0.0.0.0 port 22."], ""
        return True, ["Dec 18 13:59:00 vps sshd[1]: Server listening on 0.0.0.0 port 22.", *sample_fail], ""

    monkeypatch.setattr(reader, "_query_unit", _fake_journal_query)

    # Simulated Linux process where BOTH exe and cmdline fail (AccessDenied) and net_connections with pid=None
    unreadable_proc = SimpleNamespace(
        info={"pid": 99999, "ppid": 1, "uids": SimpleNamespace(real=0), "name": "sshd", "exe": None, "cmdline": None}
    )
    hidden_conn = SimpleNamespace(
        status=psutil.CONN_ESTABLISHED,
        laddr=SimpleNamespace(ip="10.0.0.5", port=443),
        raddr=SimpleNamespace(ip="93.184.216.34", port=50000),
        pid=None,
    )

    monitor = security_runtime.SecurityRuntimeMonitor(
        auth_log_paths=[str(tmp_path / "missing_auth.log")],
        web_log_paths=[],
        persistence_roots=roots,
        seek_to_end_on_init=True,
        journal_auth_reader=reader.read_delta,
    )

    with (
        patch("collectors.security_runtime.psutil.process_iter", return_value=[unreadable_proc]),
        patch("collectors.security_runtime.psutil.net_connections", return_value=[hidden_conn]),
    ):
        incidents = monitor.run_tick()

    assert any(inc["type"] == "security_ssh_bruteforce" for inc in incidents)

    cov = monitor.get_coverage_status()
    assert cov["overall"] == "degraded_permissions"
    assert cov["detectors"]["suspicious_exec"]["status"] == "degraded_permissions"
    assert cov["detectors"]["persistence_tamper"]["status"] == "unavailable"
    assert cov["detectors"]["c2_network"]["status"] == "degraded_permissions"
    assert cov["detectors"]["ssh_bruteforce"]["status"] == "full"
    assert cov["detectors"]["ssh_bruteforce"]["source"] == "journald"

    # Heartbeat picks up runtime security coverage cleanly
    monkeypatch.setattr(heartbeat, "_get_public_ip", AsyncMock(return_value="203.0.113.5"))
    monkeypatch.setattr(heartbeat, "_safe_inventory", lambda: {})
    hb_client = MagicMock()
    hb_client.post = AsyncMock(return_value=SimpleNamespace(status_code=200, json=lambda: {}))
    hb_cfg = SimpleNamespace(server_id="srv-1", server_token="tok-1234567890123456", agent_version="2.0.0")
    await heartbeat.send_heartbeat(hb_client, hb_cfg, boot_time=0.0)
    sent_payload = hb_client.post.await_args.kwargs["json"]
    assert sent_payload["security_coverage"]["overall"] == "degraded_permissions"


# ---------------------------------------------------------------------------
# P2-1: uninstall.sh token precedence (/var/lib/logxal/token.env -> config.env) & warning
# ---------------------------------------------------------------------------


def test_p2_1_uninstall_prefers_rotated_token_and_warns_on_http_failure(tmp_path):
    received_auth: list[str] = []
    status_to_return = {"code": 401}

    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            received_auth.append(self.headers.get("Authorization", ""))
            self.send_response(status_to_return["code"])
            self.end_headers()

        def log_message(self, fmt, *args):
            return None

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        cfg_file = tmp_path / "config.env"
        cfg_file.write_text(
            f"LOGXAL_API_URL=http://127.0.0.1:{port}\nLOGXAL_SERVER_TOKEN=stale_initial_token\n",
            encoding="utf-8",
        )
        tok_file = tmp_path / "token.env"
        tok_file.write_text("LOGXAL_SERVER_TOKEN=rotated_fresh_token_123\n", encoding="utf-8")

        env = os.environ.copy()
        env.update(
            {
                "LOGXAL_UNINSTALL_TEST_NOTIFY_ONLY": "1",
                "LOGXAL_UNINSTALL_TEST_CONFIG_FILE": str(cfg_file),
                "LOGXAL_UNINSTALL_TEST_TOKEN_FILE": str(tok_file),
            }
        )
        proc = subprocess.run(
            ["bash", str(AGENT_DIR / "uninstall.sh")],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0
        assert received_auth == ["Bearer rotated_fresh_token_123"]
        assert "HTTP 401" in proc.stderr
    finally:
        server.shutdown()
        server.server_close()


# ---------------------------------------------------------------------------
# P2-2: Pre-journal command rejections spooled on transient outages, skipped on 4xx
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_p2_2_report_rejection_spools_transient_and_skips_4xx(monkeypatch):
    with patch("executor.poller.asyncio.sleep", new=AsyncMock()):
        # Permanent 403 -> NOT spooled
        c403 = MagicMock()
        c403.post = AsyncMock(return_value=SimpleNamespace(status_code=403))
        ok_403 = await poller.report_rejection(c403, "rej-403", "tok-1", "Forbidden")
        assert ok_403 is False
        assert await poller.command_journal.apending_result_count() == 0

        # Network error -> Spooled
        c_err = MagicMock()
        c_err.post = AsyncMock(side_effect=httpx.ConnectError("connection refused"))
        ok_net = await poller.report_rejection(c_err, "rej-net", "tok-2", "Agent is paused")
        assert ok_net is False
        assert await poller.command_journal.apending_result_count() == 1

        # 503 -> Spooled
        c_503 = MagicMock()
        c_503.post = AsyncMock(return_value=SimpleNamespace(status_code=503))
        ok_503 = await poller.report_rejection(c_503, "rej-503", "tok-3", "Killed")
        assert ok_503 is False
        assert await poller.command_journal.apending_result_count() == 2

    # Drain succeeds on 200
    drain_client = MagicMock()
    drain_client.post = AsyncMock(return_value=SimpleNamespace(status_code=200))
    drained = await poller.drain_pending_results(drain_client)
    assert drained == 2
    assert await poller.command_journal.apending_result_count() == 0


# ---------------------------------------------------------------------------
# P2-3: Custom-port Postgres/Redis, container DB skip, NOAUTH healthy
# ---------------------------------------------------------------------------


def test_p2_3_stack_health_custom_ports_docker_skip_and_noauth(monkeypatch):
    # 1. Docker-only Postgres & Redis with empty host ports -> skipped without running pg_isready or TCP 6379
    monkeypatch.setattr(
        stack_health.subprocess,
        "run",
        lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("subprocess.run must not probe container DBs")),
    )
    monkeypatch.setattr(
        stack_health.socket,
        "socket",
        lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("socket must not probe container Redis")),
    )
    docker_only_cfg = SimpleNamespace(
        monitored_processes=["postgresql", "redis"],
        service_identities=[
            {"service_type": "postgresql", "manager_type": "docker", "ports": []},
            {"service_type": "redis", "manager_type": "docker_container", "ports": []},
        ],
    )
    assert stack_health.check_stack_health(docker_only_cfg) == []

    # 2. Custom host ports (5433 and 6380) + Redis -NOAUTH
    pg_calls: list[list[str]] = []

    def fake_pg(cmd, *_a, **_kw):
        pg_calls.append(cmd)
        return SimpleNamespace(returncode=1, stdout="", stderr="not accepting connections")

    redis_connects: list[tuple[str, int]] = []

    class _FakeRedisSock:
        def settimeout(self, _t):
            pass

        def connect(self, addr):
            redis_connects.append(addr)

        def sendall(self, _b):
            pass

        def recv(self, _n):
            return b"-NOAUTH Authentication required.\r\n"

        def close(self):
            pass

    monkeypatch.setattr(stack_health.subprocess, "run", fake_pg)
    monkeypatch.setattr(stack_health.socket, "socket", lambda *_a, **_kw: _FakeRedisSock())

    custom_cfg = SimpleNamespace(
        monitored_processes=[],
        service_identities=[
            {"service_type": "postgresql", "manager_type": "systemd", "ports": [5433]},
            {"service_type": "redis", "manager_type": "systemd", "ports": [6380]},
        ],
    )
    incidents = stack_health.check_stack_health(custom_cfg)
    assert pg_calls == [["pg_isready", "-q", "-p", "5433"]]
    assert redis_connects == [("127.0.0.1", 6380)]
    assert [i["type"] for i in incidents] == ["postgres_not_ready"]


# ---------------------------------------------------------------------------
# P3-1: Cross-distro /usr/bin and /bin wrapper path resolution
# ---------------------------------------------------------------------------


def test_p3_1_wrappers_support_usr_bin_and_bin_and_avoid_bare_hardcoding(tmp_path):
    for name in ("op_nginx_reload.sh", "op_nginx_restart.sh", "op_caddy_restart.sh", "op_journalctl.sh", "op_df.sh"):
        text = (AGENT_DIR / "sudoers-ops" / name).read_text(encoding="utf-8")
        assert "/usr/bin/" in text and "/bin/" in text
        assert "PATH" not in [ln for ln in text.splitlines() if "command -v systemctl" in ln or "command -v df" in ln or "command -v journalctl" in ln]

    # Exercise op_df.sh and op_journalctl.sh runtime resolution
    stub_df = tmp_path / "stub-df"
    stub_df.write_text("#!/usr/bin/env bash\necho 'DEV_OK' \"$@\"\n", encoding="utf-8")
    stub_df.chmod(0o755)
    stub_jctl = tmp_path / "stub-jctl"
    stub_jctl.write_text("#!/usr/bin/env bash\necho 'JCTL_OK' \"$@\"\n", encoding="utf-8")
    stub_jctl.chmod(0o755)

    env = os.environ.copy()
    env["LOGXAL_TEST_DF_BIN"] = str(stub_df)
    env["LOGXAL_TEST_JOURNALCTL_BIN"] = str(stub_jctl)

    r_df = subprocess.run(["bash", str(AGENT_DIR / "sudoers-ops" / "op_df.sh"), "/"], env=env, capture_output=True, text=True)
    assert r_df.returncode == 0
    assert "DEV_OK -PB1 -- /" in r_df.stdout

    r_jctl = subprocess.run(["bash", str(AGENT_DIR / "sudoers-ops" / "op_journalctl.sh"), "ssh"], env=env, capture_output=True, text=True)
    assert r_jctl.returncode == 0
    assert "JCTL_OK --no-pager -n 50 -u ssh" in r_jctl.stdout


# ---------------------------------------------------------------------------
# P3-2: Documentation reflects supported OSes & operational safety controls
# ---------------------------------------------------------------------------


def test_p3_2_docs_cover_supported_linux_protect_system_and_coverage():
    readme = (AGENT_DIR / "README.md").read_text(encoding="utf-8")
    security = (AGENT_DIR / "SECURITY.md").read_text(encoding="utf-8")

    for doc in (readme, security):
        assert "Ubuntu" in doc and "Debian" in doc and "Rocky" in doc
        assert "ProtectSystem=strict" in doc
        assert "cert-exists" in doc or "op_ssltls.sh" in doc
        assert "get_coverage_status" in doc or "security_coverage" in doc
        assert "token.env" in doc
        assert "/proc/self/mountinfo" in doc


# ---------------------------------------------------------------------------
# P0-LIVE..P2-LIVE: Cgroup sizing, sudo churn reduction & whitelist prefix sync
# ---------------------------------------------------------------------------


def test_p0_live_systemd_cgroup_caps_and_docs_right_sized():
    repo_root = AGENT_DIR.parent
    agent_unit = (AGENT_DIR / "logxal-agent.service").read_text(encoding="utf-8")
    deploy_unit_path = repo_root / "deploy" / "systemd" / "logxal-agent.service"
    install_sh = (AGENT_DIR / "install.sh").read_text(encoding="utf-8")
    readme = (AGENT_DIR / "README.md").read_text(encoding="utf-8")
    security = (AGENT_DIR / "SECURITY.md").read_text(encoding="utf-8")

    if deploy_unit_path.is_file():
        assert agent_unit == deploy_unit_path.read_text(encoding="utf-8")
    for unit_text in (agent_unit, install_sh):
        assert "MemoryHigh=128M" in unit_text
        assert "MemoryMax=192M" in unit_text
        assert "MemorySwapMax=0" in unit_text
        assert "CPUQuota=30%" in unit_text
        assert "MemoryHigh=48M" not in unit_text
        assert "MemoryMax=64M" not in unit_text
        assert "CPUQuota=15%" not in unit_text

    assert "50-85 MB" in agent_unit
    for doc in (readme, security):
        assert "< 25 MB" not in doc and "<25 MB" not in doc
        assert "MemoryHigh=128M" in doc
        assert "MemoryMax=192M" in doc
        assert "CPUQuota=30%" in doc


def test_p1_live_journald_unit_caching_and_docker_probe_caching(monkeypatch):
    # 1. JournaldAuthReader caches active unit(s), stops querying empty aliases,
    #    re-probes every reprobe_interval_ticks, and re-probes immediately on failure.
    queried_units: list[str] = []
    fail_ssh = False

    def fake_query(self, unit: str):
        queried_units.append(unit)
        if unit == "ssh":
            if fail_ssh:
                return False, [], "Unit ssh.service not found"
            return True, ["Dec 18 22:00:00 host sshd[1]: Failed password for root from 198.51.100.10"], ""
        if unit == "sshd":
            if fail_ssh:
                return True, ["Dec 18 22:01:00 host sshd[2]: Failed password for admin from 198.51.100.11"], ""
            return True, [], ""
        return False, [], "unknown"

    monkeypatch.setattr(auth_journal_reader.JournaldAuthReader, "_query_unit", fake_query)
    reader = auth_journal_reader.JournaldAuthReader(reprobe_interval_ticks=2)

    # Tick 1 (prime): queries both ssh and sshd, discovers only ssh is active
    _, status1 = reader.read_delta(prime_only=True)
    assert queried_units == ["ssh", "sshd"]
    assert status1["active_units"] == ["ssh"]

    # Ticks 2 & 3: queries ONLY cached "ssh" unit
    queried_units.clear()
    reader.read_delta()
    reader.read_delta()
    assert queried_units == ["ssh", "ssh"]

    # Tick 4: reaches reprobe_interval_ticks -> queries both units again
    queried_units.clear()
    reader.read_delta()
    assert queried_units == ["ssh", "sshd"]

    # Tick 5: cached "ssh" fails -> immediately re-probes remaining "sshd" and switches cache
    queried_units.clear()
    fail_ssh = True
    delta5, status5 = reader.read_delta()
    assert queried_units == ["ssh", "sshd"]
    assert "Failed password for admin" in delta5
    assert status5["active_units"] == ["sshd"]

    # 2. Docker readonly helper caches prefix for >= 300s & backs off after repeated timeouts
    docker_helper.reset_docker_helper_cache()
    probe_calls: list[list[str]] = []
    now = [1000.0]

    def fake_probe_ok(argv, **_kwargs):
        probe_calls.append(list(argv))
        return SimpleNamespace(returncode=0, stdout="Docker version 27.0", stderr="")

    monkeypatch.setattr(docker_helper.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(docker_helper.os.path, "isfile", lambda p: p == docker_helper._READONLY_WRAPPER)
    monkeypatch.setattr(docker_helper.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(docker_helper.subprocess, "run", fake_probe_ok)

    assert docker_helper.resolve_docker_readonly_command(["ps"]) == ["sudo", "-n", docker_helper._READONLY_WRAPPER, "ps"]
    assert docker_helper.resolve_docker_readonly_command(["info"]) == ["sudo", "-n", docker_helper._READONLY_WRAPPER, "info"]
    assert len(probe_calls) == 1

    # Still cached at +250s -> zero extra --version calls
    now[0] += 250.0
    assert docker_helper.resolve_docker_readonly_command(["ps"]) == ["sudo", "-n", docker_helper._READONLY_WRAPPER, "ps"]
    assert len(probe_calls) == 1

    # After 2 consecutive timeouts, backs off for 300s so steady-state ticks do not spam --version
    docker_helper.reset_docker_helper_cache()
    probe_calls.clear()

    def fake_probe_timeout(argv, **_kwargs):
        probe_calls.append(list(argv))
        raise subprocess.TimeoutExpired(argv, 5)

    monkeypatch.setattr(docker_helper.subprocess, "run", fake_probe_timeout)
    assert docker_helper.resolve_docker_readonly_command(["ps"]) == ["docker", "ps"]
    assert docker_helper.resolve_docker_readonly_command(["info"]) == ["docker", "info"]
    assert docker_helper.resolve_docker_readonly_command(["ps"]) == ["docker", "ps"]
    assert len(probe_calls) == 2

    # Unprivileged socket availability check never spawns subprocess
    monkeypatch.setattr(docker_helper.shutil, "which", lambda c: "/usr/bin/docker" if c == "docker" else None)
    monkeypatch.setattr(docker_helper.os.path, "exists", lambda p: p == "/var/run/docker.sock")
    assert docker_helper.is_docker_available() is True
    monkeypatch.setattr(docker_helper.os.path, "exists", lambda _p: False)
    assert docker_helper.is_docker_available() is False


def test_p2_live_config_sync_docker_restart_prefix_without_spurious_warning(monkeypatch):
    monkeypatch.setenv("LOGXAL_SERVER_ID", "00000000-0000-0000-0000-000000000001")
    monkeypatch.setenv("LOGXAL_SERVER_TOKEN", "tok-test-live-fix3")
    from config import AgentConfig

    cfg = AgentConfig()
    logged_warnings: list[tuple[str, dict]] = []
    monkeypatch.setattr(
        whitelist.logger,
        "warning",
        lambda event, **kw: logged_warnings.append((event, kw)),
    )

    cfg.update_from_backend(
        {
            "command_whitelist": [
                "systemctl restart nginx",
                "docker restart",
                "df -h",
            ]
        }
    )

    assert "docker restart" in cfg.command_whitelist
    assert not any(ev == "command_not_whitelisted" for ev, _ in logged_warnings)

    # Execution-time validation still strictly rejects bare "docker restart" (without container arg)
    bare_ok, _ = whitelist.is_command_whitelisted("docker restart", cfg.command_whitelist)
    assert bare_ok is False
    # Valid container restart remains allowed
    valid_ok, _ = whitelist.is_command_whitelisted("docker restart web-api-1", cfg.command_whitelist)
    assert valid_ok is True
    # Metacharacter payloads masquerading as prefix are still blocked during sync
    bad_entry_ok, _ = whitelist.is_valid_config_whitelist_entry("docker restart; id")
    assert bad_entry_ok is False
