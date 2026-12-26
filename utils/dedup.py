"""
logxal Agent — Alert Deduplication and Cooldown Tracker

Implements:
1. 3-check confirmation window — anomaly must be seen 3 consecutive times
2. 15-minute cooldown — same metric+severity not re-fired for 15 min
3. Alert storm detection — >20 unique incidents in 10 min → single storm alert
"""

from __future__ import annotations

import time
from collections import OrderedDict, deque

from utils.logger import get_logger

logger = get_logger("dedup")

# Cooldown period in seconds (15 minutes)
COOLDOWN_SECONDS = 15 * 60

# Confirmation window — anomaly must be seen N consecutive checks
CONFIRMATION_THRESHOLD = 3

# Alert storm — max unique incident types in 10 minutes
STORM_WINDOW_SECONDS = 10 * 60
STORM_THRESHOLD = 20

# Cap tracked cooldown/consecutive keys to bound RAM on hosts with ephemeral containers/mounts
MAX_TRACKED_KEYS = 200

# Dedicated capacity for Phase 2 security entity cooldowns (prevents distributed scans from evicting metric cooldowns)
SECURITY_MAX_TRACKED_KEYS = 2000
MIN_SECURITY_COOLDOWN_SECONDS = 300.0
MAX_SECURITY_COOLDOWN_SECONDS = 900.0


class DedupTracker:
    """
    Tracks alert deduplication state:
    - consecutive_counts: how many consecutive checks an anomaly has been seen
    - cooldowns: when each metric+severity was last reported (monotonic clock)
    - storm tracking: timestamps of all unique incident types (monotonic clock)
    """

    def __init__(self) -> None:
        # {dedup_key: consecutive_count} bounded LRU to avoid ephemeral metric bloat (`AG-36`)
        self._consecutive: OrderedDict[str, int] = OrderedDict()

        # {dedup_key: last_reported_monotonic}
        self._cooldowns: dict[str, float] = {}

        # Dedicated bounded security entity cooldown store: {entity_key: (last_reported_monotonic, ttl_seconds)}
        self._security_cooldowns: OrderedDict[str, tuple[float, float]] = OrderedDict()

        # Timestamps of unique incident types for storm detection
        # Bounded to 1000 to prevent memory growth during massive alert storms
        self._storm_window: deque[float] = deque(maxlen=1000)
        self._storm_types: deque[str] = deque(maxlen=1000)

        # Whether we're currently in storm mode
        self._storm_active: bool = False

    @staticmethod
    def make_key(metric: str, severity: str) -> str:
        """Create a deduplication key from metric name and severity."""
        return f"{metric}:{severity}"

    def record_check(self, metric: str) -> None:
        """
        Record that an anomaly was detected for the given metric.
        Increments the consecutive check counter and evicts oldest keys past MAX_TRACKED_KEYS.
        """
        self._consecutive[metric] = self._consecutive.get(metric, 0) + 1
        if isinstance(self._consecutive, OrderedDict):
            self._consecutive.move_to_end(metric)
        while len(self._consecutive) > MAX_TRACKED_KEYS:
            if isinstance(self._consecutive, OrderedDict):
                self._consecutive.popitem(last=False)
            else:
                self._consecutive.pop(next(iter(self._consecutive)), None)

    def reset_check(self, metric: str) -> None:
        """
        Reset the consecutive counter (metric recovered to normal).
        Removes the key so ephemeral container/mount names do not leak memory.
        """
        self._consecutive.pop(metric, None)

    def is_confirmed(self, metric: str) -> bool:
        """
        Returns True if the anomaly has been seen for CONFIRMATION_THRESHOLD
        consecutive checks.
        """
        return self._consecutive.get(metric, 0) >= CONFIRMATION_THRESHOLD

    def is_on_cooldown(self, metric: str, severity: str) -> bool:
        """
        Returns True if this metric+severity was reported within the last
        COOLDOWN_SECONDS window.
        """
        key = self.make_key(metric, severity)
        last_reported = self._cooldowns.get(key)
        if last_reported is None:
            return False
        if (time.monotonic() - last_reported) >= COOLDOWN_SECONDS:
            self._cooldowns.pop(key, None)
            return False
        return True

    def mark_reported(self, metric: str, severity: str) -> None:
        """Mark a metric+severity combination as reported (starts cooldown)."""
        now = time.monotonic()
        key = self.make_key(metric, severity)
        self._cooldowns[key] = now
        if len(self._cooldowns) > MAX_TRACKED_KEYS:
            expired = [k for k, ts in self._cooldowns.items() if (now - ts) >= COOLDOWN_SECONDS]
            for k in expired:
                self._cooldowns.pop(k, None)
            if len(self._cooldowns) > MAX_TRACKED_KEYS:
                oldest = sorted(self._cooldowns.items(), key=lambda kv: kv[1])
                for k, _ in oldest[: len(self._cooldowns) - MAX_TRACKED_KEYS]:
                    self._cooldowns.pop(k, None)

    def is_security_on_cooldown(
        self, entity_key: str, *, ttl_seconds: float | None = None
    ) -> bool:
        """Check whether a security entity key is currently within its cooldown TTL."""
        entry = self._security_cooldowns.get(entity_key)
        if entry is None:
            return False
        last_reported, stored_ttl = entry
        effective_ttl = stored_ttl if ttl_seconds is None else max(
            MIN_SECURITY_COOLDOWN_SECONDS,
            min(float(ttl_seconds), MAX_SECURITY_COOLDOWN_SECONDS),
        )
        if (time.monotonic() - last_reported) >= effective_ttl:
            self._security_cooldowns.pop(entity_key, None)
            return False
        return True

    def mark_security_reported(
        self, entity_key: str, *, ttl_seconds: float = 600.0
    ) -> None:
        """Record a security entity alert with an explicit 300s-900s cooldown TTL."""
        now = time.monotonic()
        bounded_ttl = max(
            MIN_SECURITY_COOLDOWN_SECONDS,
            min(float(ttl_seconds), MAX_SECURITY_COOLDOWN_SECONDS),
        )
        if entity_key in self._security_cooldowns:
            self._security_cooldowns.move_to_end(entity_key)
        self._security_cooldowns[entity_key] = (now, bounded_ttl)
        if len(self._security_cooldowns) > SECURITY_MAX_TRACKED_KEYS:
            expired = [
                k
                for k, (ts, item_ttl) in self._security_cooldowns.items()
                if (now - ts) >= item_ttl
            ]
            for k in expired:
                self._security_cooldowns.pop(k, None)
            while len(self._security_cooldowns) > SECURITY_MAX_TRACKED_KEYS:
                self._security_cooldowns.popitem(last=False)

    def check_storm(self, incident_type: str) -> bool:
        """
        Track incident types for storm detection.
        Returns True if we're in alert storm mode (>20 unique types in 10 min).
        """
        now = time.monotonic()

        # Clean up entries outside the storm window
        while self._storm_window and (now - self._storm_window[0]) > STORM_WINDOW_SECONDS:
            self._storm_window.popleft()
            self._storm_types.popleft()

        # Add current incident type
        self._storm_window.append(now)
        self._storm_types.append(incident_type)

        # Count total burst events and unique types in the window
        total_events = len(self._storm_window)
        unique_types = len(set(self._storm_types))

        if unique_types > STORM_THRESHOLD or total_events > STORM_THRESHOLD:
            if not self._storm_active:
                self._storm_active = True
                logger.warning(
                    "alert_storm_detected",
                    unique_types=unique_types,
                    total_events=total_events,
                    window_seconds=STORM_WINDOW_SECONDS,
                )
            return True

        self._storm_active = False
        return False

    def should_report(
        self, metric: str, severity: str, *, is_security: bool = False
    ) -> bool:
        """
        Main decision function: should this incident be reported?

        Returns True if:
        - It's a security event (always bypasses dedup/cooldown), OR
        - The anomaly is confirmed (3 consecutive checks) AND not on cooldown

        Returns False otherwise.
        """
        # Security events ALWAYS bypass dedup and cooldown
        if is_security:
            return True

        # Must pass 3-check confirmation window
        if not self.is_confirmed(metric):
            return False

        # Must not be on cooldown
        if self.is_on_cooldown(metric, severity):
            return False

        return True
