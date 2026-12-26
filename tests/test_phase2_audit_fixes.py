"""Regression test suite for Phase 2 agent audit fixes (AG-08, BE-14)."""

from __future__ import annotations

import hashlib
import hmac
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from utils.auth import create_http_client, get_auth_headers, sign_agent_request

AGENT_ROOT = Path(__file__).resolve().parents[1]


def test_be14_sign_agent_request_matches_canonical_hmac():
    token = "lx_agent_unit_test_token_001"
    body = b'{"status":"online","cpu":14.2}'
    ts_str, sig_hex = sign_agent_request(token, "post", "/agent/heartbeat", body, timestamp=1700000000)

    assert ts_str == "1700000000"
    assert len(sig_hex) == 64

    expected_body_hash = hashlib.sha256(body).hexdigest()
    canonical = f"1700000000\nPOST\n/agent/heartbeat\n{expected_body_hash}".encode("utf-8")
    expected_sig = hmac.new(token.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
    assert sig_hex == expected_sig


def test_be14_get_auth_headers_attaches_hmac_when_method_and_path_provided():
    cfg = SimpleNamespace(server_token="lx_agent_unit_test_token_002", agent_version="1.2.3")
    headers = get_auth_headers(cfg, method="POST", path="/agent/metrics", body_bytes=b"{}")
    assert headers["Authorization"] == "Bearer lx_agent_unit_test_token_002"
    assert "X-Logxal-Timestamp" in headers
    assert "X-Logxal-Signature" in headers
    assert len(headers["X-Logxal-Signature"]) == 64


@pytest.mark.asyncio
async def test_be14_create_http_client_event_hook_signs_and_tracks_token_rotation():
    cfg = SimpleNamespace(
        api_url="https://api.example.test",
        server_token="lx_agent_token_v1",
        agent_version="1.2.3",
    )
    captured: list[httpx.Request] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        return httpx.Response(200, json={"ok": True})

    client = create_http_client(cfg)
    client._transport = httpx.MockTransport(_handler)
    try:
        resp1 = await client.post("/agent/heartbeat", content=b'{"ok":1}')
        assert resp1.status_code == 200

        # Simulate live token rotation on config
        cfg.server_token = "lx_agent_token_v2"
        resp2 = await client.post("/agent/heartbeat", content=b'{"ok":2}')
        assert resp2.status_code == 200
    finally:
        await client.aclose()

    assert len(captured) == 2
    req1, req2 = captured
    assert req1.headers["Authorization"] == "Bearer lx_agent_token_v1"
    assert req2.headers["Authorization"] == "Bearer lx_agent_token_v2"

    for req, tok in ((req1, "lx_agent_token_v1"), (req2, "lx_agent_token_v2")):
        ts = int(req.headers["X-Logxal-Timestamp"])
        _, expected_sig = sign_agent_request(tok, req.method, req.url.path, req.content, timestamp=ts)
        assert req.headers["X-Logxal-Signature"] == expected_sig


def test_ag08_installer_and_updater_hardening():
    install_sh = (AGENT_ROOT / "install.sh").read_text(encoding="utf-8")
    update_sh = (AGENT_ROOT / "update.sh").read_text(encoding="utf-8")

    # Install token sent via header, not URL query parameter
    assert 'X-Install-Token:' in install_sh
    assert 'validate-install-token?token=' not in install_sh

    # Hash-locked pip install preferred when requirements.lock exists
    assert "requirements.lock" in install_sh
    assert "--require-hashes" in install_sh

    # Legacy root `pm2 restart all` sudoers rule removed from installer and cleaned by updater
    assert "/usr/local/bin/pm2 restart all" not in install_sh
    assert "pm2 restart all" in update_sh

    # Sudoers staged via mktemp, validated with visudo -c -f, installed atomically with 0440
    assert "visudo -c -f" in install_sh
    assert "E_SUDOERS_INVALID" in install_sh
    assert "install -o root -g root -m 0440" in install_sh
