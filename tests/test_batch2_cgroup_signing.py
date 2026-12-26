"""Batch 2 agent tests: fail-closed install.sh Ed25519 pinning, op_scoped_exec, and cgroup escape."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

from executor import runner
from executor.whitelist import is_command_whitelisted

AGENT_DIR = Path(__file__).resolve().parent.parent
SUDOERS_OPS = AGENT_DIR / "sudoers-ops"


def test_install_sh_pins_exact_release_public_key_and_requires_py310():
    install_src = (AGENT_DIR / "install.sh").read_text(encoding="utf-8")
    pub_key_lines = [ln.strip() for ln in (AGENT_DIR / "release-public.key").read_text().splitlines() if ln.strip()]
    for line in pub_key_lines:
        assert line in install_src, f"release-public.key line missing from install.sh: {line}"

    # Must not allow Python 3.9 or unpinned pip install fallback
    assert "python3.9" not in install_src
    assert "|| \\\n\"$INSTALL_DIR/venv/bin/pip\" install psutil" not in install_src
    # Must fail closed on fresh VPS if LOGXAL_REQUIRE_SIG=1
    assert "Mandatory Ed25519 release signature missing" in install_src
    assert "--require-virtualenv -r" in install_src


def test_uninstall_sh_has_no_internal_backend_path():
    uninstall_src = (AGENT_DIR / "uninstall.sh").read_text(encoding="utf-8")
    assert "logxal-backend" not in uninstall_src


def test_op_scoped_exec_confinement_and_runner_routing(monkeypatch):
    # Whitelist allows git via op_scoped_exec and docker via op_docker_deploy (never op_scoped_exec for docker)
    assert is_command_whitelisted(
        "sudo /opt/logxal/logxal-agent/sudoers-ops/op_scoped_exec.sh git clone https://github.com/org/repo /opt/logxal-apps/app",
        [],
    )[0] is True
    assert is_command_whitelisted(
        "sudo /opt/logxal/logxal-agent/sudoers-ops/op_scoped_exec.sh docker compose -f /opt/logxal-apps/app/docker-compose.yml up -d",
        [],
    )[0] is False
    assert is_command_whitelisted(
        "sudo /opt/logxal/logxal-agent/sudoers-ops/op_docker_deploy.sh docker compose -f /opt/logxal-apps/app/docker-compose.yml up -d",
        [],
    )[0] is True
    assert is_command_whitelisted(
        "sudo /opt/logxal/logxal-agent/sudoers-ops/op_scoped_exec.sh /bin/sh -c id",
        [],
    )[0] is False
    assert is_command_whitelisted(
        "sudo /opt/logxal/logxal-agent/sudoers-ops/op_scoped_exec.sh python3 -c 'import os'",
        [],
    )[0] is False

    # Runtime bash script rejects disallowed binaries (including docker) and flags
    res_docker = subprocess.run(
        ["bash", str(SUDOERS_OPS / "op_scoped_exec.sh"), "docker", "ps"],
        capture_output=True,
        text=True,
    )
    assert res_docker.returncode != 0
    assert "op_docker_deploy" in res_docker.stderr or "Disallowed" in res_docker.stderr

    res_sh = subprocess.run(
        ["bash", str(SUDOERS_OPS / "op_scoped_exec.sh"), "/bin/bash", "-c", "id"],
        capture_output=True,
        text=True,
    )
    assert res_sh.returncode != 0
    assert "Disallowed binary" in res_sh.stderr

    res_py = subprocess.run(
        ["bash", str(SUDOERS_OPS / "op_scoped_exec.sh"), "python3", "-m", "http.server"],
        capture_output=True,
        text=True,
    )
    assert res_py.returncode != 0
    assert "only allows python3 -m executor.backup|executor.restore" in res_py.stderr

    # Runner routing uses op_scoped_exec.sh for heavy ops when systemd-run wildcard unavailable
    monkeypatch.setattr(runner, "can_use_systemd_run", lambda: False)
    real_exists = os.path.exists
    real_isfile = os.path.isfile
    monkeypatch.setattr(
        os.path,
        "exists",
        lambda p: True if p == "/run/systemd/system" else real_exists(p),
    )
    monkeypatch.setattr(
        os.path,
        "isfile",
        lambda p: True if p == "/opt/logxal/logxal-agent/sudoers-ops/op_scoped_exec.sh" else real_isfile(p),
    )

    wrapped_git, _ = runner.build_isolated_command(["git", "-C", "/opt/logxal-apps/a", "pull"], {"PATH": "/usr/bin"})
    assert wrapped_git[:3] == ["sudo", "-n", "/opt/logxal/logxal-agent/sudoers-ops/op_scoped_exec.sh"]
    wrapped_df, _ = runner.build_isolated_command(["df", "-h"], {"PATH": "/usr/bin"})
    assert wrapped_df == ["df", "-h"]
