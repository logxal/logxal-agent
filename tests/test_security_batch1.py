"""Batch 1 security regression tests for sudoers-ops, _safe_fs, whitelist, runner, and update.sh."""

from __future__ import annotations

import os
import stat
import subprocess
import tempfile
from pathlib import Path

import pytest

from executor.runner import map_to_sudoers_wrapper
from executor.whitelist import is_command_whitelisted

AGENT_DIR = Path(__file__).resolve().parent.parent
SUDOERS_OPS = AGENT_DIR / "sudoers-ops"


def test_crit01_sudoers_ops_privilege_escalation_vectors_blocked():
    # 1. op_chmod must reject SUID/SGID modes, world-writable 0777, /tmp/, and exact base dirs
    for args in (
        ["4755", "/opt/logxal-apps/app/bin"],
        ["6777", "/opt/logxal-apps/app/bin"],
        ["0777", "/opt/logxal-apps/app/bin"],
        ["0600", "/tmp/evil"],
        ["0755", "/etc/nginx"],
        ["0755", "/etc/caddy//"],
    ):
        res = subprocess.run(
            ["bash", str(SUDOERS_OPS / "op_chmod.sh"), *args],
            capture_output=True,
            text=True,
        )
        assert res.returncode != 0, f"op_chmod unexpectedly succeeded for {args}"

    # 2. op_rm must reject // base dir wipe and /tmp targets
    for args in (
        ["-rf", "/opt/logxal-apps//"],
        ["-rf", "/tmp//"],
        ["-rf", "/etc/nginx/"],
        ["-f", "/tmp/anything"],
    ):
        res = subprocess.run(
            ["bash", str(SUDOERS_OPS / "op_rm.sh"), *args],
            capture_output=True,
            text=True,
        )
        assert res.returncode != 0, f"op_rm unexpectedly succeeded for {args}"

    # 3. op_cp must reject copying INTO /tmp/ or traversal
    res_cp_tmp = subprocess.run(
        ["bash", str(SUDOERS_OPS / "op_cp.sh"), "/opt/logxal-apps/a/b", "/tmp/stolen"],
        capture_output=True,
        text=True,
    )
    assert res_cp_tmp.returncode != 0

    # 4. op_ln must reject /tmp/ and /etc/cron.d targets
    for args in (
        ["-sf", "/opt/logxal-apps/a/b", "/tmp/link"],
        ["-sf", "/opt/logxal-apps/a/script", "/etc/cron.d/pwn"],
    ):
        res_ln = subprocess.run(
            ["bash", str(SUDOERS_OPS / "op_ln.sh"), *args],
            capture_output=True,
            text=True,
        )
        assert res_ln.returncode != 0

    # 5. op_ssltls must use strict allowlist (blocking --nginx-ctl, --renew-hook, prefix --pre-hoo, inline =)
    for args in (
        ["certonly", "--nginx-ctl", "/tmp/pwn.sh", "-d", "example.com"],
        ["certonly", "--renew-hook", "/tmp/pwn.sh", "-d", "example.com"],
        ["certonly", "--pre-hoo", "/tmp/pwn.sh", "-d", "example.com"],
        ["certonly", "--config=/tmp/evil.conf", "-d", "example.com"],
        ["delete", "--cert-name", "--nginx-ctl", "/tmp/pwn.sh"],
    ):
        res_ssl = subprocess.run(
            ["bash", str(SUDOERS_OPS / "op_ssltls.sh"), *args],
            capture_output=True,
            text=True,
        )
        assert res_ssl.returncode != 0, f"op_ssltls unexpectedly allowed {args}"
        assert "Forbidden argument detected" in res_ssl.stderr or "Error:" in res_ssl.stderr


def test_safe_fs_pinned_dir_fd_jail(monkeypatch, tmp_path):
    """Verify _safe_fs performs cp/chmod/rm/ls inside confined dir_fd jail and blocks symlinks."""
    import importlib.util

    spec = importlib.util.spec_from_file_location("_safe_fs", str(SUDOERS_OPS / "_safe_fs.py"))
    assert spec and spec.loader
    safe_fs = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(safe_fs)

    # Create isolated fake root layout cleanly using monkeypatch on MANAGED_ROOTS/TMP_ROOT?
    # Note _open_root_fd opens from "/"; validate traversal logic via _validate_and_match_root & _open_parent_fd rejection
    with pytest.raises(safe_fs.SafeFsError, match="strictly forbidden"):
        safe_fs._validate_and_match_root("/opt/logxal-apps//", safe_fs.MANAGED_ROOTS)
    with pytest.raises(safe_fs.SafeFsError, match="Path traversal"):
        safe_fs._validate_and_match_root("/opt/logxal-apps/a/../../etc/shadow", safe_fs.MANAGED_ROOTS)

    # Create a real symlink inside /tmp pointing outside and verify O_NOFOLLOW blocks op_cp source
    outside_target = tmp_path / "secret.txt"
    outside_target.write_text("secret")
    with tempfile.TemporaryDirectory(dir="/tmp") as tdir:
        evil_src = os.path.join(tdir, "evil_link")
        os.symlink(str(outside_target), evil_src)
        res = subprocess.run(
            ["bash", str(SUDOERS_OPS / "op_cp.sh"), evil_src, "/opt/logxal-apps/nonexistent/file"],
            capture_output=True,
            text=True,
        )
        assert res.returncode != 0
        assert "symlink" in res.stderr.lower() or "does not exist" in res.stderr.lower()


def test_crit02_whitelist_rce_ssrf_and_cert_name_fixes():
    wl = ["ls -la", "sed -i ", "git clone", "certbot certonly --nginx -d"]

    blocked_commands = [
        'python3 -c "import os; os.system(\'id\')" python3 -m executor.backup',
        "python3 -m http.server 8000",
        "python3 -m executor.backup --dump-cmd \"sh -c 'id'\"",
        "curl http://127.0.0.1:3000 169.254.169.254/latest/meta-data/",
        "curl --unix-socket /var/run/docker.sock http://localhost/info",
        "curl -sL http://127.0.0.1:3000/redirect",
        "curl --resolve example.com:80:169.254.169.254 http://localhost/",
        "curl -x http://127.0.0.1:8080 http://127.0.0.1/",
        "head -n 20 ../../etc/shadow",
        "head -n 20 /etc/shadow",
        "find /opt/logxal-apps/app -exec /bin/sh -c id +",
        "git -C /opt/logxal-apps/app -c core.sshCommand=id pull",
        "git clone --upload-pack=/tmp/pwn https://github.com/a/b /opt/logxal-apps/app",
        "sudo /usr/bin/systemd-run --wait --property=ExecStartPre=/bin/sh /bin/ls /opt/logxal-apps/app",
        "sudo /usr/bin/systemd-run --wait /bin/chmod 4755 /opt/logxal-apps/app/bin",
        "sudo /opt/logxal/logxal-agent/sudoers-ops/op_ssltls.sh certonly --nginx-ctl /tmp/pwn -d example.com",
        "sudo /opt/logxal/logxal-agent/sudoers-ops/op_ssltls.sh certonly --pre-hoo /tmp/pwn -d example.com",
        "sed -i 's/a/b/e' /etc/passwd",
        "ls /opt/logxal-apps/app sudoers-ops/op_ls.sh",
    ]
    for cmd in blocked_commands:
        allowed, reason = is_command_whitelisted(cmd, wl)
        assert not allowed, f"Bypass succeeded: {cmd} ({reason})"

    # Legitimate certbot delete with '--cert-name' (previously broken by '-c' substring bug) MUST succeed
    allowed_del, reason_del = is_command_whitelisted(
        "sudo /opt/logxal/logxal-agent/sudoers-ops/op_ssltls.sh delete --cert-name example.com --non-interactive",
        [],
    )
    assert allowed_del, f"Legitimate certbot delete was rejected: {reason_del}"

    # Runner must NOT skip wrapper mapping when sudoers-ops/op_ is merely a trailing arg
    spoof = ["sudo", "/usr/bin/systemd-run", "--wait", "/bin/ls", "/opt/logxal-apps/app/sudoers-ops/op_fake"]
    assert map_to_sudoers_wrapper(spoof)[1].endswith("/op_ls.sh")


def test_update_sh_parses_config_without_sourcing(tmp_path):
    """Ensure malicious $(...) or backticks inside config.env are rejected and never executed."""
    pwn_marker = tmp_path / "pwned"
    cfg = tmp_path / "config.env"
    cfg.write_text(f'LOGXAL_API_URL="$(touch {pwn_marker})"\nLOGXAL_RELEASE_REPO=""\n')

    script = (
        f"CONFIG_FILE='{cfg}'; "
        + "\n".join(
            line for line in (AGENT_DIR / "update.sh").read_text().splitlines()
            if line.startswith("_read_env_value") or "BACKEND_URL=" in line
        )
    )
    # Extract exact _read_env_value function body cleanly
    update_text = (AGENT_DIR / "update.sh").read_text()
    start = update_text.index("_read_env_value() {")
    end = update_text.index("\n}\n", start) + 3
    func_def = update_text[start:end]
    res = subprocess.run(
        [
            "bash",
            "-c",
            f"error() {{ echo \"$1\" >&2; }}; {func_def}\n_read_env_value LOGXAL_API_URL '{cfg}'",
        ],
        capture_output=True,
        text=True,
    )
    assert res.returncode != 0
    assert not pwn_marker.exists(), "Shell injection executed during config parsing!"
