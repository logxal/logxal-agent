"""Regression tests for harden --preserve-ports, update.sh VERSION check, GIT_ASKPASS, and IPv6 sockets."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock

from executor import whitelist
from utils import net_socket_reader

_AGENT_ROOT = Path(__file__).resolve().parent.parent


def test_harden_preserve_ports_validated_as_value_flag():
    ok_eq, _ = whitelist.is_command_whitelisted(
        "sudo /opt/logxal/logxal-agent/harden.sh --enable-ufw --preserve-ports=8080,8443",
        [],
    )
    assert ok_eq is True

    ok_sp, _ = whitelist.is_command_whitelisted(
        "sudo /opt/logxal/logxal-agent/harden.sh --enable-ufw --preserve-ports 8080,8443",
        [],
    )
    assert ok_sp is True

    bad_bare, _ = whitelist.is_command_whitelisted(
        "sudo /opt/logxal/logxal-agent/harden.sh --preserve-ports --enable-ufw",
        [],
    )
    assert bad_bare is False

    bad_port, _ = whitelist.is_command_whitelisted(
        "sudo /opt/logxal/logxal-agent/harden.sh --preserve-ports=99999",
        [],
    )
    assert bad_port is False


def test_update_sh_and_uninstall_sh_security_invariants():
    update_src = (_AGENT_ROOT / "update.sh").read_text(encoding="utf-8")
    assert 'EXTRACTED_VERSION != "$TARGET_VERSION"' in update_src or '"$EXTRACTED_VERSION" != "$TARGET_VERSION"' in update_src

    uninstall_src = (_AGENT_ROOT / "sudoers-ops" / "op_uninstall_cleanup.sh").read_text(encoding="utf-8")
    assert "O_NOFOLLOW" in uninstall_src
    assert "dd if=/dev/zero" not in uninstall_src

    runner_src = (_AGENT_ROOT / "executor" / "runner.py").read_text(encoding="utf-8")
    assert "https://x-access-token@github.com" in runner_src
    assert '"Password for \\\'https://github.com\\\'\"*' in runner_src or "Password for \\'https://github.com\\'\"" in runner_src
    assert '"Password for \'https://github.com"*' not in runner_src


def test_net_socket_reader_indexes_ipv6_listen_wildcard(monkeypatch):
    fake_out = "tcp|LISTEN|[::]:443|*:*|1234|nginx\ntcp|LISTEN|*:8080|*:*|5678|node\n"
    net_socket_reader.reset_net_pid_cache()
    monkeypatch.setattr(net_socket_reader.os, "path", MagicMock(isfile=lambda _p: True))
    monkeypatch.setattr(
        net_socket_reader.subprocess,
        "run",
        lambda *a, **kw: MagicMock(returncode=0, stdout=fake_out),
    )

    mapping = net_socket_reader.read_net_pid_map(euid=1000, force_refresh=True)
    assert mapping[("LISTEN", "[::]:443", "*")] == (1234, "nginx")
    assert mapping[("LISTEN", "[::]:443", "[::]:*")] == (1234, "nginx")
    assert mapping[("LISTEN", "[::]:8080", "*")] == (5678, "node")
    assert mapping[("LISTEN", "0.0.0.0:8080", "*")] == (5678, "node")
