import pytest

from reporters import heartbeat


class DummyConfig:
    server_id = "server-1"
    server_token = "token"
    agent_version = "1.0.0"

    def __init__(self):
        self.updated_payload = None
        self.updated_token = None

    def update_from_backend(self, payload):
        self.updated_payload = payload

    def update_token(self, token, client=None):
        self.updated_token = token


class DummyResponse:
    status_code = 200

    def json(self):
        return {
            "config": {
                "thresholds": {"cpu_warn": 55},
                "monitored_ports": [80, 443],
            },
            "latest_agent_version": "1.0.0",
        }


class DummyClient:
    def __init__(self):
        self.calls = []

    async def post(self, path, json):
        self.calls.append((path, json))
        return DummyResponse()


@pytest.mark.asyncio
async def test_send_heartbeat_applies_backend_config(monkeypatch):
    config = DummyConfig()
    client = DummyClient()

    async def fake_public_ip():
        return "127.0.0.1"

    monkeypatch.setattr(heartbeat, "_get_public_ip", fake_public_ip)

    await heartbeat.send_heartbeat(client, config, boot_time=0)

    assert client.calls[0][0] == "/agent/heartbeat"
    assert config.updated_payload == {
        "thresholds": {"cpu_warn": 55},
        "monitored_ports": [80, 443],
    }
