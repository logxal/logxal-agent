"""Thread-safe local counter accumulator for filtered low-risk noise events."""

from __future__ import annotations

import threading

_LOCK = threading.Lock()
_DELTA: dict[str, int] = {}
_VALID_KINDS = frozenset({
    "web_404_scan",
    "ssh_preauth_noise",
    "upgrade_window_suppressed",
    "verified_recovered_transient",
})


def record_noise_shield_event(kind: str, count: int = 1) -> None:
    """Record a suppressed noise event batch for periodic Noise Shield rollup."""
    if kind not in _VALID_KINDS or count <= 0:
        return
    with _LOCK:
        _DELTA[kind] = min(1_000_000, _DELTA.get(kind, 0) + int(count))


def consume_noise_shield_delta() -> dict[str, int]:
    """Drain and return pending counts so reporters/metrics can flush them atomically."""
    with _LOCK:
        if not _DELTA:
            return {}
        out = dict(_DELTA)
        _DELTA.clear()
        return out


def restore_noise_shield_delta(delta: dict[str, int]) -> None:
    """Restore unsent delta counts back into the accumulator when metrics flush fails."""
    if not delta:
        return
    with _LOCK:
        for k, v in delta.items():
            if k in _VALID_KINDS and isinstance(v, int) and v > 0:
                _DELTA[k] = min(1_000_000, _DELTA.get(k, 0) + v)
