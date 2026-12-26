"""
logxal Agent — Configuration Loader

Loads configuration from environment variables with LOGXAL_ prefix.
In production: reads from /etc/logxal/config.env
In development: reads from .env in project root
"""

from __future__ import annotations

import math
import os
from pathlib import Path
from typing import TYPE_CHECKING, Optional

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from utils.config_cache import (  # noqa: F401
    CONFIG_CACHE_PATH,
    DEV_CONFIG_CACHE_PATH,
    LEGACY_CONFIG_CACHE_PATH,
    get_cache_path,
    load_config_cache,
    save_config_cache,
)

if TYPE_CHECKING:
    import httpx


_ROTATED_TOKEN_OVERRIDE = "/var/lib/logxal/token.env"  # nosec B105  # noqa: S105


def _detect_env_file() -> str:
    """
    Use /etc/logxal/config.env if it exists (production),
    otherwise fall back to .env in the project root (development).
    """
    prod_path = "/etc/logxal/config.env"
    if os.path.isfile(prod_path):
        return prod_path
    return ".env"


def _detect_env_files() -> tuple[str, ...]:
    primary = _detect_env_file()
    if primary == "/etc/logxal/config.env" and os.path.isfile(_ROTATED_TOKEN_OVERRIDE):
        return (primary, _ROTATED_TOKEN_OVERRIDE)
    return (primary,)


class AgentConfig(BaseSettings):
    """
    Agent configuration validated via Pydantic.
    All fields map to LOGXAL_<FIELD> environment variables.
    """

    model_config = SettingsConfigDict(
        env_prefix="LOGXAL_",
        env_file=_detect_env_files(),
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # --- Server Identity ---
    server_id: str
    server_token: str
    api_url: str = "http://localhost:8000"
    server_name: str = "unnamed-server"
    agent_version: str = Path(Path(__file__).parent / "VERSION.txt").read_text().strip() if (Path(__file__).parent / "VERSION.txt").exists() else "1.0.0"

    # --- Alert Channels ---
    discord_bot_token: Optional[str] = None
    discord_channel_id: Optional[str] = None
    telegram_bot_token: Optional[str] = None
    telegram_chat_id: Optional[str] = None

    # --- Optional Database Monitoring ---
    monitor_postgres: bool = False
    monitor_mysql: bool = False
    monitor_redis: bool = False
    postgres_dsn: Optional[str] = None
    redis_url: Optional[str] = None

    # --- Thresholds (synced from backend, these are fallback defaults) ---
    cpu_warn: float = 70.0
    cpu_crit: float = 85.0
    ram_warn: float = 80.0
    ram_crit: float = 90.0
    disk_warn: float = 80.0
    disk_crit: float = 90.0
    swap_warn: float = 60.0
    swap_crit: float = 80.0

    # --- Dynamic config (populated from backend /agent/config) ---
    # These are NOT loaded from env — set at runtime after config sync
    monitored_processes: list[str] = [
        "nginx", "apache2", "httpd",
        "postgres", "postgresql",
        "mysql", "mysqld",
        "redis-server", "redis",
        "docker", "pm2",
    ]
    monitored_ports: list[int] = [22, 80, 443]
    monitored_log_files: list[str] = [
        "/var/log/syslog",
        "/var/log/auth.log",
        "/var/log/nginx/error.log",
    ]
    watched_log_paths: list[str] = []  # Additional log files to monitor (stack-agnostic)
    command_whitelist: list[str] = [
        "systemctl restart nginx",
        "systemctl restart apache2",
        "systemctl restart postgresql",
        "systemctl restart mysql",
        "systemctl restart redis",
        "nginx -t",
        "df -h",
        "free -m",
        "ps aux",
        "pm2 restart all",
        "journalctl -n 50 -u nginx",
    ]

    # How often to auto-rescan services (hours). Default 6h, configurable from backend.
    rescan_interval_hours: int = 6
    service_identities: list[dict] = []
    remote_actions_disabled: bool = False
    security_runtime_enabled: bool = True
    security_trusted_ips: list[str] = []
    security_trusted_processes: list[str] = []

    @field_validator("api_url")
    @classmethod
    def strip_trailing_slash(cls, v: str) -> str:
        return v.rstrip("/")

    def update_from_backend(self, backend_config: dict) -> None:
        """
        Update dynamic configuration from backend /agent/config response.
        Only updates fields that are present in the response.
        Validates types before applying to prevent crashes from bad data.
        """
        if "thresholds" in backend_config and isinstance(backend_config["thresholds"], dict):
            t = backend_config["thresholds"]
            # Validate each threshold as a finite percentage in (0, 100]
            for field in ("cpu_warn", "cpu_crit", "ram_warn", "ram_crit", "disk_warn", "disk_crit", "swap_warn", "swap_crit"):
                if field in t:
                    try:
                        val = float(t[field])
                        if math.isfinite(val) and 0.0 < val <= 100.0:
                            setattr(self, field, val)
                    except (TypeError, ValueError):
                        pass  # Silently ignore invalid threshold values
            # Ensure warn <= crit invariant for every threshold pair
            for warn_f, crit_f in (("cpu_warn", "cpu_crit"), ("ram_warn", "ram_crit"), ("disk_warn", "disk_crit"), ("swap_warn", "swap_crit")):
                if getattr(self, warn_f) > getattr(self, crit_f):
                    setattr(self, warn_f, getattr(self, crit_f))

        # Validate list fields
        str_list_fields = (
            "monitored_processes",
            "monitored_log_files",
            "watched_log_paths",
        )
        for attr_name in str_list_fields:
            if attr_name in backend_config:
                value = backend_config[attr_name]
                if isinstance(value, list):
                    sanitized: list[str] = []
                    for item in value:
                        if not isinstance(item, str) or "\x00" in item:
                            continue
                        cleaned = item.strip()
                        if cleaned:
                            sanitized.append(cleaned)
                    setattr(self, attr_name, sanitized)

        if "service_identities" in backend_config:
            value = backend_config["service_identities"]
            if isinstance(value, list):
                sanitized_identities: list[dict] = []
                for item in value:
                    if not isinstance(item, dict):
                        continue
                    entry = dict(item)
                    raw_log_paths = entry.get("log_paths")
                    if raw_log_paths is not None:
                        if isinstance(raw_log_paths, (list, tuple)):
                            entry["log_paths"] = [
                                lp.strip()
                                for lp in raw_log_paths
                                if isinstance(lp, str) and "\x00" not in lp and lp.strip()
                            ]
                        else:
                            entry["log_paths"] = []
                    raw_ports = entry.get("ports")
                    if raw_ports is not None:
                        if isinstance(raw_ports, (list, tuple)):
                            clean_ports: list[int] = []
                            for rp in raw_ports:
                                if isinstance(rp, bool):
                                    continue
                                try:
                                    p_int = int(rp)
                                    if 1 <= p_int <= 65535:
                                        clean_ports.append(p_int)
                                except (TypeError, ValueError):
                                    continue
                            entry["ports"] = clean_ports
                        else:
                            entry["ports"] = []
                    sanitized_identities.append(entry)
                self.service_identities = sanitized_identities

        if "monitored_ports" in backend_config and isinstance(backend_config["monitored_ports"], list):
            valid_ports: list[int] = []
            for raw_port in backend_config["monitored_ports"]:
                if isinstance(raw_port, bool):
                    continue
                try:
                    p = int(raw_port)
                    if 1 <= p <= 65535 and p not in valid_ports:
                        valid_ports.append(p)
                except (TypeError, ValueError):
                    continue
            self.monitored_ports = valid_ports

        # F-02: Do not allow remote backend payloads to inject arbitrary command prefixes.
        # Keep `command_whitelist` filtered strictly to commands passing static safety checks.
        if "command_whitelist" in backend_config and isinstance(backend_config["command_whitelist"], list):
            from executor.whitelist import is_valid_config_whitelist_entry

            filtered: list[str] = []
            for item in backend_config["command_whitelist"]:
                if not isinstance(item, str) or not item.strip():
                    continue
                cleaned = item.strip()
                allowed, _ = is_valid_config_whitelist_entry(cleaned)
                if allowed:
                    filtered.append(cleaned)
            if filtered or not backend_config["command_whitelist"]:
                self.command_whitelist = filtered

        if "remote_actions_disabled" in backend_config:
            self.remote_actions_disabled = bool(backend_config["remote_actions_disabled"])

        if "security_runtime_enabled" in backend_config:
            self.security_runtime_enabled = bool(backend_config["security_runtime_enabled"])

        if "security_trusted_ips" in backend_config:
            raw_ips = backend_config["security_trusted_ips"]
            if isinstance(raw_ips, list):
                self.security_trusted_ips = [
                    str(item).strip()
                    for item in raw_ips[:50]
                    if isinstance(item, str) and item.strip()
                ]
            elif raw_ips is None:
                self.security_trusted_ips = []

        if "security_trusted_processes" in backend_config:
            raw_procs = backend_config["security_trusted_processes"]
            if isinstance(raw_procs, list):
                self.security_trusted_processes = [
                    str(item).strip()
                    for item in raw_procs[:50]
                    if isinstance(item, str) and item.strip()
                ]
            elif raw_procs is None:
                self.security_trusted_processes = []

        # Update scalar config fields
        if "rescan_interval_hours" in backend_config:
            try:
                hours = int(backend_config["rescan_interval_hours"])
                if 1 <= hours <= 24:
                    self.rescan_interval_hours = hours
            except (TypeError, ValueError):
                pass

    def update_token(self, new_token: str, client: "httpx.AsyncClient" = None) -> None:
        """
        Update the server token (called when backend rotates token via heartbeat response).
        Also persists the new token to the config file on disk and updates the client
        header atomically to prevent race conditions.
        """
        import logging
        import re

        if (
            not isinstance(new_token, str)
            or not (16 <= len(new_token) <= 512)
            or not re.match(r"\A[A-Za-z0-9._~+/-]+=*\Z", new_token)
        ):
            logging.getLogger("logxal-agent.config").warning(
                "Rejected invalid rotated server token (type=%s, length=%s); preserving existing token",
                type(new_token).__name__,
                len(new_token) if isinstance(new_token, str) else "n/a",
            )
            return

        self.server_token = new_token
        
        if client is not None:
            client.headers["Authorization"] = f"Bearer {new_token}"

        # Persist to config file (atomic write) or writable /var/lib/logxal/token.env override
        # when ProtectSystem=strict / root:logxal 0640 mounts /etc/logxal read-only.
        env_file = Path(_detect_env_file())
        if env_file.exists():
            lines = env_file.read_text().splitlines()
            updated = False
            for i, line in enumerate(lines):
                if line.startswith("LOGXAL_SERVER_TOKEN="):
                    lines[i] = f"LOGXAL_SERVER_TOKEN={new_token}"
                    updated = True
                    break
            if not updated:
                lines.append(f"LOGXAL_SERVER_TOKEN={new_token}")

            override_file = Path(_ROTATED_TOKEN_OVERRIDE)
            try:
                tmp_path = env_file.with_suffix(".tmp")
                fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write("\n".join(lines) + "\n")
                tmp_path.replace(env_file)
                try:
                    if override_file.exists():
                        override_file.unlink()
                except OSError:
                    pass
                return
            except OSError:
                pass

            try:
                override_file.parent.mkdir(parents=True, exist_ok=True)
                tmp_override = override_file.with_suffix(".tmp")
                fd = os.open(tmp_override, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(f"LOGXAL_SERVER_TOKEN={new_token}\n")
                tmp_override.replace(override_file)
            except OSError as exc:
                import logging

                logging.getLogger("logxal-agent.config").warning(
                    "Failed to persist rotated server token to %s or %s: %s",
                    env_file,
                    override_file,
                    exc,
                )


from utils.runtime_policy import (
    DEFAULT_LOCAL_KILL_SWITCH_PATH,
    LOCAL_POLICY_VERSION,
    is_remote_actions_disabled,
)

config = AgentConfig()
