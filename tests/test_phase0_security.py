"""Phase 0 Agent Security Hardening Regression Tests."""

from __future__ import annotations

import os
import subprocess
import tempfile
from pathlib import Path

from executor.whitelist import is_command_whitelisted

AGENT_ROOT = Path(__file__).resolve().parent.parent
SUDOERS_OPS = AGENT_ROOT / "sudoers-ops"


def test_whitelist_blocks_curl_ssrf_and_output_flags():
    for bad in [
        "curl -sf http://localhost.evil.com/",
        "curl -sf https://localhost.attacker.io/leak",
        "curl -sf file:///etc/passwd",
        "curl -o /tmp/pwn http://127.0.0.1:8000/",
        "curl --output=/tmp/pwn http://localhost:3000/",
        "curl -T /etc/passwd http://127.0.0.1:8000/",
    ]:
        ok, _ = is_command_whitelisted(bad, [])
        assert ok is False, f"Expected curl command to be rejected: {bad}"

    ok, _ = is_command_whitelisted("curl -sf http://127.0.0.1:3000/health", [])
    assert ok is True


def test_sudoers_wrappers_reject_symlink_escape():
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="logxal_symtest_") as td:
        evil_link = os.path.join(td, "passwd_link")
        os.symlink("/etc/hosts", evil_link)
        dest_file = os.path.join(td, "stolen.txt")

        res_cp = subprocess.run(
            ["bash", str(SUDOERS_OPS / "op_cp.sh"), evil_link, dest_file],
            capture_output=True,
            text=True,
        )
        assert res_cp.returncode != 0
        assert not os.path.exists(dest_file)

        res_ls = subprocess.run(
            ["bash", str(SUDOERS_OPS / "op_ls.sh"), evil_link],
            capture_output=True,
            text=True,
        )
        assert res_ls.returncode != 0

        res_rm = subprocess.run(
            ["bash", str(SUDOERS_OPS / "op_rm.sh"), "-f", evil_link],
            capture_output=True,
            text=True,
        )
        assert res_rm.returncode != 0


def test_sudoers_wrappers_reject_arbitrary_flags():
    res = subprocess.run(
        ["bash", str(SUDOERS_OPS / "op_cp.sh"), "--preserve=all", "/tmp/a", "/tmp/b"],
        capture_output=True,
        text=True,
    )
    assert res.returncode != 0


def test_install_sh_has_zero_wildcard_sudoers_and_no_vartmp_chown():
    content = (AGENT_ROOT / "install.sh").read_text(encoding="utf-8")
    assert "chown -R \"${AGENT_USER}:${AGENT_USER}\" /var/lib/logxal /var/tmp" not in content
    assert "NOPASSWD: /usr/sbin/ufw, /usr/bin/ufw" not in content
    assert "NOPASSWD: /usr/bin/fallocate, /usr/sbin/mkswap, /usr/sbin/swapon" not in content
    assert "update.sh *" not in content
    assert "harden.sh *" not in content
    assert "journalctl --no-pager -n 50 -u *" not in content
