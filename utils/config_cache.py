"""Atomic backend config cache persistence shared across HTTP, WS, and heartbeat loops."""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Optional

logger = logging.getLogger("logxal-agent.config_cache")

CONFIG_CACHE_PATH = "/var/lib/logxal/config_cache.json"
LEGACY_CONFIG_CACHE_PATH = "/etc/logxal/config_cache.json"
DEV_CONFIG_CACHE_PATH = ".config_cache.json"


def get_cache_path() -> str:
    """Return writable config cache path for production vs development."""
    if Path("/var/lib/logxal").is_dir():
        return CONFIG_CACHE_PATH
    if Path("/etc/logxal").is_dir() and os.access("/etc/logxal", os.W_OK):
        return LEGACY_CONFIG_CACHE_PATH
    return DEV_CONFIG_CACHE_PATH


def save_config_cache(backend_config: dict, *, cache_path: Optional[str] = None) -> bool:
    """Atomically persist backend config cache to disk (0o600 temp file + replace)."""
    if not isinstance(backend_config, dict):
        return False
    target_path = Path(cache_path or get_cache_path())
    tmp_path = target_path.with_suffix(".json.tmp")
    try:
        if target_path.parent and str(target_path.parent) not in ("", "."):
            target_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(backend_config, indent=2))
        os.replace(tmp_path, target_path)
        return True
    except OSError:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass
        return False


def load_config_cache(config_obj, *, cache_path: Optional[str] = None) -> bool:
    """Load cached backend configuration from disk if available and valid JSON."""
    candidates = [cache_path] if cache_path else [get_cache_path(), LEGACY_CONFIG_CACHE_PATH]
    for cand in candidates:
        if cand and os.path.isfile(cand):
            try:
                cached = json.loads(Path(cand).read_text(encoding="utf-8"))
                config_obj.update_from_backend(cached)
                logger.info("config_loaded_from_cache path=%s", cand)
                return True
            except (json.JSONDecodeError, OSError) as exc:
                logger.warning("config_cache_load_failed path=%s error=%s", cand, exc)
    return False
