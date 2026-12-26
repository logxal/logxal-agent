"""Regression tests for P0/P1/P2 audit remediations across agent ws_client, runner isolation, Railpack builds, TLS probing, and installer scripts."""

from __future__ import annotations

import datetime
import socket
import ssl
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

AGENT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(AGENT_DIR))

from collectors import stack_health  # noqa: E402
from executor import deploy_runner, runner  # noqa: E402
from utils import ws_client  # noqa: E402


def test_ws_client_cache_path_uses_os_without_nameerror(monkeypatch):
    # Exercise /etc/logxal os.access(...) branch (where missing `import os` raised NameError)
    monkeypatch.setattr(ws_client.Path, "is_dir", lambda self: str(self) == "/etc/logxal")
    monkeypatch.setattr(ws_client.os, "access", lambda *_a: True)
    assert ws_client._get_cache_path() == ws_client.LEGACY_CONFIG_CACHE_PATH

    monkeypatch.setattr(ws_client.Path, "is_dir", lambda _self: False)
    assert ws_client._get_cache_path() == ws_client.DEV_CONFIG_CACHE_PATH


def test_runner_isolates_railpack_in_heavy_cgroup_scope():
    with (
        patch("executor.runner.can_use_systemd_run", return_value=False),
        patch("executor.runner.os.path.exists", return_value=True),
        patch("executor.runner.os.path.isfile", return_value=True),
    ):
        wrapped_args, _env = runner.build_isolated_command(
            ["railpack", "prepare", "/app", "--plan-out", "/tmp/p.json"],
            {"FOO": "bar"},
        )
    assert wrapped_args[:2] == ["sudo", "-n"]
    assert wrapped_args[2].endswith("op_scoped_exec.sh")
    assert wrapped_args[3] == "railpack"


@pytest.mark.asyncio
async def test_deploy_runner_railpack_uses_pinned_frontend_and_requires_local_cli_when_no_override(tmp_path):
    assert deploy_runner.RAILPACK_CLI_VERSION == "v0.44.0"
    assert deploy_runner.RAILPACK_FRONTEND_SYNTAX == "ghcr.io/railwayapp/railpack-frontend:v0.44.0"
    assert deploy_runner.RAILPACK_IMAGE == ""

    (tmp_path / "package.json").write_text('{"name":"demo","scripts":{"build":"next build"}}', encoding="utf-8")

    with (
        patch.object(deploy_runner, "RAILPACK_IMAGE", ""),
        patch("executor.deploy_runner.shutil.which", return_value=None),
        patch("executor.deploy_runner.os.path.isfile", return_value=False),
    ):
        with pytest.raises(RuntimeError, match="Railpack CLI binary is not installed"):
            await deploy_runner._build_image(
                app_name="demo",
                app_root=str(tmp_path),
                image_tag="demo:blue-1",
                stack_type="nextjs",
                memory_limit="2g",
                cpu_limit=1.0,
                node_options=None,
                env_file_content=None,
            )


def _generate_self_signed_der(days_valid: int = 30) -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=days_valid))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER)


def test_tls_cert_days_remaining_omits_sni_for_ip_and_decodes_der_when_cert_none(monkeypatch):
    der_bytes = _generate_self_signed_der(days_valid=15)
    wrap_calls: list[dict] = []

    class _FakeSSLSock:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def getpeercert(self, binary_form: bool = False):
            return der_bytes if binary_form else {}

    class _FakeCtx:
        def wrap_socket(self, _sock, **kwargs):
            wrap_calls.append(kwargs)
            return _FakeSSLSock()

    class _FakeSock:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    monkeypatch.setattr(stack_health.ssl, "create_default_context", lambda: _FakeCtx())
    monkeypatch.setattr(stack_health.socket, "create_connection", lambda *_a, **_k: _FakeSock())

    days, _not_after = stack_health._tls_cert_days_remaining("127.0.0.1", 443)
    assert isinstance(days, int)
    assert 13 <= days <= 15
    assert wrap_calls == [{}]


def test_install_update_scripts_and_systemd_unit_consistency():
    install_sh = (AGENT_DIR / "install.sh").read_text(encoding="utf-8")
    update_sh = (AGENT_DIR / "update.sh").read_text(encoding="utf-8")
    agent_unit = (AGENT_DIR / "logxal-agent.service").read_text(encoding="utf-8")
    deploy_unit_path = AGENT_DIR.parent / "deploy" / "systemd" / "logxal-agent.service"

    assert "docker buildx version" in install_sh
    assert "docker compose version" in install_sh
    assert "v0.44.0" in install_sh
    assert "checksums.txt" in install_sh

    assert '/sudoers-ops/op_*.sh' in update_sh or 'sudoers-ops/op_*.sh' in update_sh
    for helper in ("op_install_docker.sh", "op_ssltls.sh", "op_scoped_exec.sh"):
        assert (AGENT_DIR / "sudoers-ops" / helper).is_file()
    assert "visudo -c" in update_sh
    assert "v0.44.0" in update_sh
    assert "RestartPreventExitStatus=78" in agent_unit
    if deploy_unit_path.is_file():
        assert agent_unit == deploy_unit_path.read_text(encoding="utf-8")
