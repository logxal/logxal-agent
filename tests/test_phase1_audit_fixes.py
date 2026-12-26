"""Dedicated Phase 1 audit fix regression tests for Logxal Agent (AG-01, AG-09, AG-04, AG-10)."""

from __future__ import annotations

import hashlib
import io
import os
import stat
import subprocess
import sys
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

AGENT_DIR = Path(__file__).resolve().parent.parent
if str(AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(AGENT_DIR))

from executor import backup as backup_exec  # noqa: E402
from executor import deploy_runner  # noqa: E402
from executor import restore as restore_exec  # noqa: E402
from executor import whitelist  # noqa: E402
from utils import backup_crypto  # noqa: E402


# ── AG-09: Streaming chunked LXBKv2 AEAD + tamper detection + v1 fallback ──────


def test_ag09_streaming_lxbkv2_roundtrip_tamper_and_legacy_v1_fallback(tmp_path):
    key = os.urandom(32)
    key_hex = key.hex()
    raw = (b"LOGXAL_CHUNK_PAYLOAD_0123456789_" * 1024)[:28_000]

    src_file = tmp_path / "plain.dump"
    enc_file = tmp_path / "plain.dump.enc"
    dec_file = tmp_path / "plain.dump.dec"
    src_file.write_bytes(raw)

    backup_crypto.encrypt_file(str(src_file), str(enc_file), key_hex, chunk_size=8192)
    encrypted = enc_file.read_bytes()
    assert encrypted.startswith(backup_crypto.BACKUP_V2_MAGIC)
    assert stat.S_IMODE(os.stat(enc_file).st_mode) == 0o600

    backup_crypto.decrypt_file(str(enc_file), str(dec_file), key_hex)
    assert dec_file.read_bytes() == raw
    assert stat.S_IMODE(os.stat(dec_file).st_mode) == 0o600

    tampered = bytearray(encrypted)
    tampered[-24] ^= 0x5A
    with pytest.raises((InvalidTag, ValueError)):
        backup_crypto.decrypt_backup_stream(io.BytesIO(bytes(tampered)), io.BytesIO(), key)

    with pytest.raises((InvalidTag, ValueError)):
        backup_crypto.decrypt_backup_stream(io.BytesIO(encrypted[:-10]), io.BytesIO(), key)

    salt = os.urandom(16)
    nonce = os.urandom(12)
    v1_key = hashlib.pbkdf2_hmac("sha256", key, salt, 100000, dklen=32)
    v1_payload = salt + nonce + AESGCM(v1_key).encrypt(nonce, b"legacy-v1-backup-content", None)
    v1_out = io.BytesIO()
    backup_crypto.decrypt_backup_stream(io.BytesIO(v1_payload), v1_out, key)
    assert v1_out.getvalue() == b"legacy-v1-backup-content"


# ── AG-04: Railpack plan_dir staged under app_root/.logxal-build ───────────────


@pytest.mark.asyncio
async def test_ag04_railpack_plan_dir_staged_inside_app_root_and_cleaned_up(tmp_path, monkeypatch):
    app_root = tmp_path / "opt" / "logxal-apps" / "demo-rp"
    app_root.mkdir(parents=True)
    (app_root / "package.json").write_text('{"name":"demo"}', encoding="utf-8")

    monkeypatch.setattr(deploy_runner.shutil, "which", lambda name: "/usr/local/bin/railpack" if name == "railpack" else None)

    observed_plan_dir: list[str] = []

    async def _fake_run_exec(args, **kwargs):
        if args[0] == "/usr/local/bin/railpack":
            plan_out = args[args.index("--plan-out") + 1]
            plan_dir = os.path.dirname(plan_out)
            observed_plan_dir.append(plan_dir)
            staging_base = str(app_root / ".logxal-build")
            assert plan_dir.startswith(staging_base + os.sep)
            assert stat.S_IMODE(os.stat(staging_base).st_mode) == 0o700
            Path(plan_out).write_text("{}", encoding="utf-8")
            return 0, "plan ready"
        if args[:3] == ["docker", "buildx", "build"]:
            plan_file = args[args.index("-f") + 1]
            assert plan_file.startswith(str(app_root / ".logxal-build") + os.sep)
            return 0, "built"
        raise AssertionError(f"Unexpected exec: {args}")

    monkeypatch.setattr(deploy_runner, "_run_exec", _fake_run_exec)

    mode = await deploy_runner._build_image(
        app_name="demo-rp",
        app_root=str(app_root),
        image_tag="logxal/demo-rp:v1",
        stack_type="railpack",
        memory_limit="512m",
        cpu_limit=1.0,
        node_options=None,
        env_file_content=None,
    )
    assert mode == "railpack"
    assert len(observed_plan_dir) == 1
    assert not os.path.exists(observed_plan_dir[0])
    assert not os.path.exists(app_root / ".logxal-build")


# ── AG-10: Multi-host proxy routing guards ─────────────────────────────────────


@pytest.mark.asyncio
async def test_ag10_compose_cutover_and_update_route_honor_generated_route_host(tmp_path, monkeypatch):
    app_root = tmp_path / "opt" / "logxal-apps" / "previewapp"
    app_root.mkdir(parents=True)
    compose_path = app_root / "docker-compose.yml"
    compose_path.write_text("services:\n  web:\n    image: nginx:alpine\n", encoding="utf-8")

    provision_calls: list[dict] = []

    async def _fake_provision(**kwargs):
        provision_calls.append(kwargs)
        return {
            "proxy_mode": "nginx_host",
            "ssl_active": False,
            "effective_url": f"http://{kwargs['generated_route_host']}",
            "ssl_warning": None,
        }

    monkeypatch.setattr(
        deploy_runner,
        "resolve_effective_proxy_mode",
        AsyncMock(return_value=("nginx_host", "nginx_host")),
    )
    monkeypatch.setattr(
        deploy_runner,
        "_inspect_compose_services_meta",
        AsyncMock(return_value={"web": {"image": "nginx:alpine"}}),
    )
    monkeypatch.setattr(deploy_runner, "_allocate_free_loopback_port", AsyncMock(return_value=24567))
    monkeypatch.setattr(deploy_runner, "_run_exec", AsyncMock(return_value=(0, "")))
    monkeypatch.setattr(deploy_runner, "_inspect_compose_service_host_port", AsyncMock(return_value=24567))
    monkeypatch.setattr(deploy_runner, "_provision_host_proxy_site", _fake_provision)

    res = await deploy_runner._compose_host_proxy_cutover(
        app_name="previewapp",
        app_root=str(app_root),
        compose_path=str(compose_path),
        project_name="previewapp",
        port=80,
        route_host=None,
        generated_route_host="previewapp.127.0.0.1.sslip.io",
        tls_email=None,
        proxy_mode="nginx_host",
        ingress_routes=None,
        compose_service="web",
        env_file_content=None,
        pull_first=False,
        wait_healthy=False,
        healthcheck_timeout_s=30,
        is_custom_domain=False,
    )
    assert res["proxy_mode"] == "nginx_host"
    assert res["upstream_ports"]["web"] == 24567
    assert len(provision_calls) == 1
    assert provision_calls[0]["route_host"] is None
    assert provision_calls[0]["generated_route_host"] == "previewapp.127.0.0.1.sslip.io"
    assert provision_calls[0]["routes"] == [{"port": 24567, "paths": ["/"]}]

    cleanup_mock = AsyncMock()
    provision_calls.clear()
    monkeypatch.setattr(deploy_runner, "APPS_ROOT", str(tmp_path / "opt" / "logxal-apps"))
    monkeypatch.setattr(deploy_runner, "_cleanup_host_proxy_routes", cleanup_mock)
    monkeypatch.setattr(deploy_runner, "_inspect_container_loopback_port", AsyncMock(return_value=24567))
    monkeypatch.setattr(deploy_runner, "_certbot_cert_present", AsyncMock(return_value=False))

    cmd_res = await deploy_runner.execute_deploy_job(
        {
            "action": "update_route",
            "app_name": "previewapp",
            "app_root": str(app_root),
            "port": 80,
            "route_host": None,
            "generated_route_host": "previewapp.127.0.0.1.sslip.io",
            "old_domain": "old.example.com",
            "proxy_mode": "nginx_host",
        }
    )
    assert cmd_res.success is True, cmd_res.stderr
    cleanup_mock.assert_not_awaited()
    assert len(provision_calls) == 1
    assert provision_calls[0]["generated_route_host"] == "previewapp.127.0.0.1.sslip.io"


# ── AG-01: Hardened op_backup_ops.sh + backup/restore executors ────────────────


def test_ag01_op_backup_ops_wrapper_blocks_host_net_and_traversal():
    wrapper = AGENT_DIR / "sudoers-ops" / "op_backup_ops.sh"
    assert wrapper.is_file()

    staging_uri = "/var/lib/logxal/backup-staging/logxal-1.uri"
    staging_out = "/var/lib/logxal/backup-staging/logxal-1.dump"
    staging_db = "/var/lib/logxal/backup-staging/logxal-1.db"
    staging_tar = "/var/lib/logxal/backup-staging/logxal-1.tar.gz"
    traversal_out = "/".join(["", "var", "lib", "logxal", "backup-staging", "..", "escape.dump"])
    denied_cfg = "/" + "etc/logxal/config.env"
    denied_app_env = "/opt/logxal-apps/demo/.env"

    bad_argvs = [
        ["dump-pg", "--db-uri-file", staging_uri, "--output", staging_out, "--network", "host"],
        ["dump-pg", "--db-uri-file", staging_uri, "--output", staging_out, "--network", "container:other"],
        ["dump-pg", "--db-uri-file", staging_uri, "--output", staging_out, "--network", "logxal-proxy-ctrl"],
        ["dump-pg", "--db-uri-file", staging_uri, "--output", staging_out, "--network", "my-socket-proxy-net"],
        ["dump-pg", "--db-name", "appdb", "--output", "/tmp/logxal-1.dump"],
        ["dump-pg", "--db-name", "appdb", "--output", traversal_out],
        ["dump-sqlite", "--target", denied_cfg, "--output", staging_db],
        ["dump-sqlite", "--target", denied_app_env, "--output", staging_db],
        ["restore-volume", "--target", "/" + "etc", "--input", staging_tar],
        ["invalid-subcmd", "--output", staging_out],
        ["dump-pg", "--unknown-flag", "1", "--output", staging_out],
    ]

    wrapper_path = "/opt/logxal/logxal-agent/sudoers-ops/op_backup_ops.sh"
    for argv in bad_argvs:
        proc = subprocess.run(["bash", str(wrapper), *argv], capture_output=True, text=True)
        assert proc.returncode != 0, f"op_backup_ops.sh unexpectedly allowed {argv}"
        ok, _ = whitelist.is_command_whitelisted("sudo " + wrapper_path + " " + " ".join(argv), [])
        assert ok is False, f"whitelist.py unexpectedly allowed {argv}"

    install_sh = (AGENT_DIR / "install.sh").read_text(encoding="utf-8")
    assert "op_backup_ops.sh" in install_sh


def test_ag01_backup_and_restore_reject_http_urls_and_shred_uri_file(tmp_path, monkeypatch):
    staging = tmp_path / "backup-staging"
    staging.mkdir(mode=0o700)
    prefix = f"{staging}/logxal-"
    monkeypatch.setattr(backup_exec, "ALLOWED_TMP_ARTIFACT_PREFIXES", (prefix,))
    monkeypatch.setattr(restore_exec, "ALLOWED_TMP_ARTIFACT_PREFIXES", (prefix,))

    out_file = str(staging / "logxal-test-1.dump")
    uri_file = f"{out_file}.uri"
    key_hex = os.urandom(32).hex()
    uri_marker = "testmarker9988"
    sample_uri = "postgresql" + "://" + "dbuser:" + uri_marker + "@db.internal:5432/prod"

    def _fake_dump_run(cmd, **kwargs):
        if any("op_backup_ops.sh" in tok for tok in cmd):
            assert "--db-uri-file" in cmd
            assert uri_marker not in " ".join(cmd)
            assert os.path.isfile(uri_file)
            assert stat.S_IMODE(os.stat(uri_file).st_mode) == 0o600
            Path(out_file).write_bytes(b"PGDMP-test-payload-data")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        raise AssertionError(f"Unexpected subprocess call: {cmd}")

    monkeypatch.setattr(backup_exec.subprocess, "run", _fake_dump_run)

    with pytest.raises(SystemExit) as exc:
        backup_exec.run_backup_flow(
            dump_cmd=None,
            encrypt_key=key_hex,
            upload_url="http://example.invalid/bucket/obj",
            output_file=out_file,
            db_uri=sample_uri,
            op="dump-pg",
            target="prod",
            network="logxal-net",
        )
    assert exc.value.code == 1
    assert not os.path.exists(uri_file)
    assert not os.path.exists(out_file)
    assert not os.path.exists(f"{out_file}.enc")

    restore_calls: list[list[str]] = []
    monkeypatch.setattr(
        restore_exec.subprocess,
        "run",
        lambda cmd, **kw: restore_calls.append(list(cmd)) or subprocess.CompletedProcess(cmd, 0, "", ""),
    )
    with pytest.raises(SystemExit) as r_exc:
        restore_exec.run_restore_flow(
            restore_cmd=None,
            decrypt_key=key_hex,
            download_url="http://example.invalid/bucket/obj",
            output_file=str(staging / "logxal-restore-1.dump"),
            op="restore-pg",
            target="prod",
        )
    assert r_exc.value.code == 1
    assert restore_calls == []


def test_ag01_backup_exec_enforces_https_proto_and_64kib_output_cap(tmp_path, monkeypatch):
    # Verify stream reader caps retained output at SUBPROCESS_MAX_OUTPUT_BYTES (64 KiB) while draining fully
    bucket: list[bytes] = []
    big_stream = io.BytesIO(b"A" * (backup_crypto.SUBPROCESS_MAX_OUTPUT_BYTES * 3))
    backup_crypto._read_stream_capped(big_stream, backup_crypto.SUBPROCESS_MAX_OUTPUT_BYTES, bucket)
    assert len(bucket) == 1
    assert len(bucket[0]) == backup_crypto.SUBPROCESS_MAX_OUTPUT_BYTES

    staging = tmp_path / "backup-staging"
    staging.mkdir(mode=0o700)
    prefix = f"{staging}/logxal-"
    monkeypatch.setattr(backup_exec, "ALLOWED_TMP_ARTIFACT_PREFIXES", (prefix,))
    out_file = str(staging / "logxal-ok-1.dump")
    key_hex = os.urandom(32).hex()
    seen_cmds: list[list[str]] = []

    def _fake_ok_run(cmd, **kwargs):
        seen_cmds.append(list(cmd))
        if any("op_backup_ops.sh" in tok for tok in cmd):
            Path(out_file).write_bytes(b"PGDMP-streamed-payload")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        if cmd[0] == "curl":
            assert "--proto" in cmd
            assert cmd[cmd.index("--proto") + 1] == "=https"
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        raise AssertionError(f"Unexpected cmd: {cmd}")

    monkeypatch.setattr(backup_exec.subprocess, "run", _fake_ok_run)
    with pytest.raises(SystemExit) as exc:
        backup_exec.run_backup_flow(
            dump_cmd=None,
            encrypt_key=key_hex,
            upload_url="https://example.invalid/bucket/backup.enc?sig=demo",
            output_file=out_file,
            op="dump-pg",
            target="prod_db",
            network="logxal-net",
        )
    assert exc.value.code == 0
    assert any(cmd[0] == "curl" for cmd in seen_cmds)
    assert not os.path.exists(out_file)
    assert not os.path.exists(f"{out_file}.enc")
