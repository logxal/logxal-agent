"""
logxal Agent — Authentication Utilities

Provides a shared httpx.AsyncClient factory with Bearer token injection,
per-request timestamped HMAC-SHA256 signing, and helper for authenticated headers.
"""

from __future__ import annotations

import hashlib
import hmac
import time
from typing import TYPE_CHECKING

import httpx

if TYPE_CHECKING:
    from config import AgentConfig


def sign_agent_request(
    server_token: str,
    method: str,
    path: str,
    body_bytes: bytes = b"",
    *,
    timestamp: int | None = None,
) -> tuple[str, str]:
    """Compute timestamped HMAC-SHA256 headers `(timestamp_str, signature_hex)` for agent requests."""
    ts_str = str(int(time.time()) if timestamp is None else int(timestamp))
    body_hash = hashlib.sha256(body_bytes or b"").hexdigest()
    canonical = f"{ts_str}\n{method.upper()}\n{path}\n{body_hash}".encode("utf-8")
    sig_hex = hmac.new(server_token.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
    return ts_str, sig_hex


def get_auth_headers(
    config: "AgentConfig",
    *,
    method: str | None = None,
    path: str | None = None,
    body_bytes: bytes = b"",
) -> dict[str, str]:
    """Build standard request headers with Bearer token auth and optional HMAC request signature."""
    headers = {
        "Authorization": f"Bearer {config.server_token}",
        "Content-Type": "application/json",
        "User-Agent": f"logxal-agent/{config.agent_version}",
    }
    if method and path and config.server_token:
        ts_str, sig_hex = sign_agent_request(config.server_token, method, path, body_bytes)
        headers["X-Logxal-Timestamp"] = ts_str
        headers["X-Logxal-Signature"] = sig_hex
    return headers


def create_http_client(config: "AgentConfig") -> httpx.AsyncClient:
    """
    Create a shared httpx.AsyncClient with:
    - Bearer token in default headers
    - Automatic per-request HMAC-SHA256 signing hook (`X-Logxal-Timestamp`, `X-Logxal-Signature`)
    - Connection pooling and sensible timeouts
    """

    async def _attach_request_signature(request: httpx.Request) -> None:
        token = getattr(config, "server_token", "") or ""
        if not token:
            return
        request.headers["Authorization"] = f"Bearer {token}"
        body = request.content if request.content is not None else b""
        raw_query = request.url.query
        query_str = raw_query.decode("utf-8", errors="ignore") if isinstance(raw_query, bytes) else str(raw_query or "")
        signed_path = f"{request.url.path}?{query_str}" if query_str else request.url.path
        ts_str, sig_hex = sign_agent_request(token, request.method, signed_path, body)
        request.headers["X-Logxal-Timestamp"] = ts_str
        request.headers["X-Logxal-Signature"] = sig_hex
        request.headers["X-Logxal-Sig-Version"] = "v2"

    return httpx.AsyncClient(
        base_url=config.api_url,
        headers={
            "Authorization": f"Bearer {config.server_token}",
            "Content-Type": "application/json",
            "User-Agent": f"logxal-agent/{config.agent_version}",
        },
        event_hooks={"request": [_attach_request_signature]},
        timeout=httpx.Timeout(
            connect=10.0,
            read=30.0,
            write=10.0,
            pool=5.0,
        ),
        limits=httpx.Limits(
            max_connections=10,
            max_keepalive_connections=5,
        ),
    )
