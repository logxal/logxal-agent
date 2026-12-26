"""Comprehensive regression & integration tests for Phase 06 (Backups, Audit, Harden & Lifecycle)."""

from __future__ import annotations

import hashlib
import hmac
import http.server
import io
import json
import os
import subprocess
import sys
import tarfile
import threading
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

AGENT_DIR = Path(__file__).resolve().parent.parent
if str(AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(AGENT_DIR))

from collectors.service_detector import DETECTABLE_SERVICES  # noqa: E402
from utils import auth, backup_crypto  # noqa: E402


# ---------------------------------------------------------------------------
# Cluster A: AG-11, AG-37
# ---------------------------------------------------------------------------


def test_ag11_op_backup_ops_volume_no_path_doubling_and_postgres_peer_auth(tmp_path):
    wrapper = AGENT_DIR / "sudoers-ops" / "op_backup_ops.sh"
    src = wrapper.read_text(encoding="utf-8")

    # Local Postgres dump/restore switches to postgres OS user when root
    assert "_run_as_postgres" in src
    assert "runuser -u postgres --" in src
    assert '_run_as_postgres pg_dump -Fc "$DB_NAME" > "$WORK_OUT"' in src
    assert '_publish_work_output "$WORK_OUT" "$OUTPUT_FILE"' in src
    assert '_run_as_postgres pg_restore --clean --if-exists --single-transaction -d "$DB_NAME" < "$WORK_INPUT"' in src

    # Real runtime dump-volume -> restore-volume must NOT double nested directory path
    staging_root = tmp_path / "staging"
    staging_root.mkdir(mode=0o700)
    src_dir = tmp_path / "apps" / "myapp"
    src_dir.mkdir(parents=True)
    (src_dir / "config.yml").write_text("port: 8080\n", encoding="utf-8")
    (src_dir / "sub").mkdir()
    (src_dir / "sub" / "data.txt").write_text("hello-vol\n", encoding="utf-8")

    archive_file = staging_root / "logxal-backup-vol.tar.gz"
    env = os.environ.copy()
    env["LOGXAL_BACKUP_TEST_ROOT"] = str(tmp_path)
    env["LOGXAL_BACKUP_STAGING_DIR"] = str(staging_root)

    res_dump = subprocess.run(
        ["bash", str(wrapper), "dump-volume", "--target", str(src_dir), "--output", str(archive_file)],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_dump.returncode == 0, res_dump.stderr
    assert archive_file.is_file()

    with tarfile.open(archive_file, "r:gz") as tf:
        names = tf.getnames()
    assert not any(str(src_dir).lstrip("/") in n for n in names), f"Path doubled in archive: {names}"

    restore_dir = tmp_path / "apps" / "restored"
    restore_dir.mkdir(parents=True)
    res_restore = subprocess.run(
        ["bash", str(wrapper), "restore-volume", "--input", str(archive_file), "--target", str(restore_dir)],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_restore.returncode == 0, res_restore.stderr
    assert (restore_dir / "config.yml").read_text(encoding="utf-8") == "port: 8080\n"
    assert (restore_dir / "sub" / "data.txt").read_text(encoding="utf-8") == "hello-vol\n"


def test_ag37_legacy_v1_streaming_decryption_and_tamper_atomicity(tmp_path):
    key = os.urandom(32)
    key_hex = key.hex()
    salt = os.urandom(16)
    nonce = os.urandom(12)
    # Multi-chunk (>200 KiB > 64 KiB stream block size) plaintext
    plaintext = (b"Logxal-v1-block-" * 14000) + b"END"
    derived_key = hashlib.pbkdf2_hmac("sha256", key, salt, 100000, dklen=32)
    v1_ciphertext = AESGCM(derived_key).encrypt(nonce, plaintext, None)
    blob = salt + nonce + v1_ciphertext

    enc_path = tmp_path / "legacy_v1.enc"
    enc_path.write_bytes(blob)
    out_path = tmp_path / "restored_v1.bin"

    # Spy stream to ensure decrypt_backup_stream never issues an unbounded single read(-1)
    read_sizes: list[int] = []

    class _CountingStream:
        def __init__(self, inner: io.BytesIO):
            self._inner = inner

        def read(self, n: int = -1) -> bytes:
            read_sizes.append(n)
            return self._inner.read(n)

    out_buf = io.BytesIO()
    total = backup_crypto.decrypt_backup_stream(_CountingStream(io.BytesIO(blob)), out_buf, key)
    assert total == len(plaintext)
    assert out_buf.getvalue() == plaintext
    assert -1 not in read_sizes
    assert max(read_sizes) <= backup_crypto._V1_STREAM_CHUNK_BYTES

    # decrypt_file works cleanly and never leaves partial/unauthenticated plaintext on InvalidTag
    backup_crypto.decrypt_file(str(enc_path), str(out_path), key_hex)
    assert out_path.read_bytes() == plaintext

    bad_enc = tmp_path / "tampered_v1.enc"
    tampered = bytearray(blob)
    tampered[-5] ^= 0xFF
    bad_enc.write_bytes(bytes(tampered))
    tampered_out = tmp_path / "should_not_exist.bin"

    with pytest.raises(InvalidTag):
        backup_crypto.decrypt_file(str(bad_enc), str(tampered_out), key_hex)
    assert not tampered_out.exists()
    assert not any(p.name.endswith(".tmp") for p in tmp_path.iterdir())


# ---------------------------------------------------------------------------
# Cluster B: AG-18, AG-39, AG-53, LIVE-17
# ---------------------------------------------------------------------------


def test_ag18_harden_sh_uses_independent_systemd_rollback_timer():
    src = (AGENT_DIR / "harden.sh").read_text(encoding="utf-8")
    assert 'ROLLBACK_UNIT="logxal-ufw-rollback-$$"' in src
    assert "--no-block --collect --quiet" in src
    assert "--on-active=60s" in src
    assert 'systemctl stop "${ROLLBACK_UNIT}.timer" "${ROLLBACK_UNIT}.service"' in src


def test_ag39_ag53_live17_audit_sh_scoping_zero_failed_logins_and_live_checks(tmp_path):
    audit_sh = AGENT_DIR / "audit.sh"
    src = audit_sh.read_text(encoding="utf-8")

    # AG-39: cgroup escape when running inside logxal-agent.service / logxal-job-*
    assert "LOGXAL_AUDIT_SCOPED" in src
    assert "--property=MemoryMax=512M" in src
    assert "logxal-agent\\.service|logxal-job-" in src

    # AG-53: no `grep ... -c ... || echo` producing '0\n0'
    import re

    for line in src.splitlines():
        if re.search(r"\bgrep\b[^|]*\s-[a-zA-Z]*c\b", line) and "|| echo" in line:
            pytest.fail(f"Unsafe grep -c || echo pattern remains in audit.sh: {line}")

    # LIVE-17: checks present + certbot letsencrypt.log removed from service_detector
    assert "docker_ufw_bypass" in src
    assert "redis_unauthenticated_" in src
    assert "logxal_dir_perms" in src
    assert DETECTABLE_SERVICES["certbot"]["log_paths"] == []

    # AG-53 + LIVE-17 runtime execution with 0 failed logins AND insecure /etc/logxal dir mode
    auth_log = tmp_path / "auth.log"
    auth_log.write_text("Dec 23 12:00:00 host sshd[1]: Accepted publickey for ubuntu\n", encoding="utf-8")
    bad_etc = tmp_path / "etc_logxal"
    bad_etc.mkdir()
    bad_etc.chmod(0o777)

    env = os.environ.copy()
    env["LOGXAL_AUDIT_AUTH_LOG"] = str(auth_log)
    env["LOGXAL_AUDIT_ETC_DIR"] = str(bad_etc)

    proc = subprocess.run(
        ["bash", str(audit_sh), "--security-only", "--json"],
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "integer expression expected" not in proc.stderr
    parsed = json.loads(proc.stdout)
    finding_ids = {f["id"] for f in parsed.get("findings", [])}
    assert "logxal_dir_perms" in finding_ids


# ---------------------------------------------------------------------------
# Cluster C: AG-26, AG-46, AG-47
# ---------------------------------------------------------------------------


def test_ag26_uninstall_sh_sends_valid_hmac_signature_headers(tmp_path):
    captured: list[dict[str, str]] = []

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            captured.append(
                {
                    "path": self.path,
                    "auth": self.headers.get("Authorization", ""),
                    "ts": self.headers.get("X-Logxal-Timestamp", ""),
                    "sig": self.headers.get("X-Logxal-Signature", ""),
                }
            )
            self.send_response(200)
            self.end_headers()

        def log_message(self, *_args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        token = "rotated_hmac_secret_token_98765"
        cfg_file = tmp_path / "config.env"
        cfg_file.write_text(f"LOGXAL_API_URL=http://127.0.0.1:{port}\nLOGXAL_SERVER_TOKEN=stale\n", encoding="utf-8")
        tok_file = tmp_path / "token.env"
        tok_file.write_text(f"LOGXAL_SERVER_TOKEN={token}\n", encoding="utf-8")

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
        assert proc.returncode == 0, proc.stderr
        assert len(captured) == 1
        req = captured[0]
        assert req["path"] == "/agent/uninstall"
        assert req["auth"] == f"Bearer {token}"
        assert req["ts"].isdigit()
        expected_ts, expected_sig = auth.sign_agent_request(token, "POST", "/agent/uninstall", b"", timestamp=int(req["ts"]))
        assert req["ts"] == expected_ts
        assert hmac.compare_digest(req["sig"], expected_sig)
    finally:
        server.shutdown()
        server.server_close()


def test_ag26_ag46_ag47_install_and_update_lifecycle_hardening():
    install_src = (AGENT_DIR / "install.sh").read_text(encoding="utf-8")
    update_src = (AGENT_DIR / "update.sh").read_text(encoding="utf-8")

    # AG-26: install.sh baseline audit upload includes X-Logxal-Timestamp and X-Logxal-Signature
    assert '"X-Logxal-Timestamp": ts_str' in install_src
    assert '"X-Logxal-Signature": sig_hex' in install_src
    assert "hmac.new(" in install_src

    # AG-46: update.sh re-syncs rolled-back requirements when DEPS_MODIFIED=1
    assert "DEPS_MODIFIED=0" in update_src
    assert "DEPS_MODIFIED=1" in update_src
    assert 'if [[ "${DEPS_MODIFIED:-0}" -eq 1' in update_src

    # AG-47: install.sh exits 1 on apt-get failures and escapes SERVER_NAME before config.env
    assert 'apt-get update -qq || { _report_error "E_APT_UPDATE_FAIL"' in install_src
    assert 'apt-get install -y -qq python3.11 python3.11-venv python3.11-dev || { _report_error "E_PYTHON_INSTALL_FAIL"' in install_src
    assert "SAFE_SERVER_NAME=" in install_src
    assert 'LOGXAL_SERVER_NAME="${SAFE_SERVER_NAME}"' in install_src
