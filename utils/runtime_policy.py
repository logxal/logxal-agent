"""
Logxal Agent — Standalone runtime policy constants & kill-switch checks.

Kept separate from `config.py` so helper/executor modules can import
`LOCAL_POLICY_VERSION` and `is_remote_actions_disabled` without instantiating
`AgentConfig()` at module import time during unit tests.
"""

from __future__ import annotations

import os
from typing import Any, Optional

LOCAL_POLICY_VERSION = "2026-12-v1"
DEFAULT_LOCAL_KILL_SWITCH_PATH = "/etc/logxal/disable-remote-actions"


def is_remote_actions_disabled(config_obj: Optional[Any] = None) -> tuple[bool, str]:
    """Return `(disabled, reason)` checking both local VPS kill-switch file and backend flag."""
    override_path = os.environ.get("LOGXAL_DISABLE_REMOTE_ACTIONS_FILE", "").strip()
    local_paths = [override_path] if override_path else [DEFAULT_LOCAL_KILL_SWITCH_PATH]
    for path in local_paths:
        if path and os.path.lexists(path):
            return True, f"Remote actions disabled locally via {path}"

    target = config_obj
    if target is None:
        try:
            from config import config as _default_config

            target = _default_config
        except Exception:
            target = None

    if target is not None and bool(getattr(target, "remote_actions_disabled", False)):
        return True, "Remote actions disabled via dashboard kill switch"
    return False, ""
