"""
Logxal Agent — Bounded Offline Incident Spool & Command Execution Journal (AG-07)

Crash-resilient, strictly bounded on-disk queue using Python's standard library
sqlite3 in WAL mode. Buffers incidents during backend outages without memory bloat.
Hard disk cap: 25 MB (~6400 SQLite pages).

AG-07 Event-Loop Responsiveness:
- Reuses a persistent SQLite connection per instance (no per-call connect + 3 PRAGMAs).
- Exposes async methods (`aenqueue`, `apop_batch`, `adelete_batch`, `acount`,
  `atry_begin`, `amark_completed`, `areconcile_interrupted_on_startup`) dispatched
  to a dedicated single-worker SQLite thread executor so disk I/O and WAL checkpoints
  never stall the asyncio event loop.
"""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
import json
import os
import sqlite3
import threading
import time
import weakref
from typing import Callable, Optional, TypeVar

from utils.logger import get_logger

logger = get_logger("utils.spool")

DEFAULT_PROD_SPOOL_PATH = "/var/log/logxal/spool.db"
DEFAULT_DEV_SPOOL_PATH = ".spool.db"

# Max disk page count: 6400 pages * 4096 bytes/page = ~25 MB ceiling
MAX_PAGE_COUNT = 6400
MAX_ROW_CAP = 5000
MAX_CMD_JOURNAL_ROWS = 500
MAX_PENDING_RESULT_ROWS = 200
CMD_JOURNAL_RETENTION_SECONDS = 7 * 86400

_CORRUPTION_ERROR_MARKERS = (
    "malformed",
    "not a database",
    "corrupt",
    "disk image is malformed",
)

_T = TypeVar("_T")
_SQLITE_WORKER_EXECUTOR = ThreadPoolExecutor(max_workers=1, thread_name_prefix="logxal-sqlite")
_REGISTRY_LOCK = threading.Lock()
_PATH_LOCKS: dict[str, threading.RLock] = {}
_STORE_REGISTRY: "weakref.WeakSet[_BaseSQLiteStore]" = weakref.WeakSet()


def _get_path_lock(norm_path: str) -> threading.RLock:
    with _REGISTRY_LOCK:
        lock = _PATH_LOCKS.get(norm_path)
        if lock is None:
            lock = threading.RLock()
            _PATH_LOCKS[norm_path] = lock
        return lock


def _is_corruption_error(exc: Exception) -> bool:
    """Return True when SQLite reports structural DB corruption rather than lock/disk errors."""
    if not isinstance(exc, sqlite3.DatabaseError):
        return False
    msg = str(exc).lower()
    return any(marker in msg for marker in _CORRUPTION_ERROR_MARKERS)


def _quarantine_sqlite_db(db_path: str) -> Optional[str]:
    """Move a corrupted SQLite DB to `<db_path>.corrupt` and remove stale WAL/SHM sidecars."""
    corrupt_path: Optional[str] = None
    if db_path and os.path.exists(db_path):
        candidate = f"{db_path}.corrupt"
        try:
            os.replace(db_path, candidate)
            corrupt_path = candidate
        except OSError as exc:
            logger.error("spool_db_quarantine_move_failed", path=db_path, error=str(exc))
    for suffix in ("-wal", "-shm"):
        sidecar = f"{db_path}{suffix}"
        if os.path.exists(sidecar):
            try:
                os.remove(sidecar)
            except OSError:
                pass
    return corrupt_path


class _BaseSQLiteStore:
    """Shared thread-safe SQLite WAL lifecycle and corruption quarantine/rebuild base."""

    def __init__(self, db_path: Optional[str] = None) -> None:
        self.db_path = db_path or get_default_spool_path()
        self._norm_path = self.db_path if self.db_path == ":memory:" else os.path.abspath(self.db_path)
        self._lock = threading.RLock() if self.db_path == ":memory:" else _get_path_lock(self._norm_path)
        self._conn: Optional[sqlite3.Connection] = None
        with _REGISTRY_LOCK:
            _STORE_REGISTRY.add(self)

    def _get_conn(self) -> sqlite3.Connection:
        if self._conn is not None:
            try:
                self._conn.execute("SELECT 1;")
                return self._conn
            except sqlite3.Error as exc:
                self._reset_conn()
                if _is_corruption_error(exc):
                    raise
        conn = sqlite3.connect(
            self.db_path,
            timeout=5.0,
            check_same_thread=False,
        )
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            conn.execute(f"PRAGMA max_page_count={int(MAX_PAGE_COUNT)};")  # noqa: S608  # nosec B608
        except Exception:
            try:
                conn.close()
            except Exception:
                pass
            raise
        self._conn = conn
        return conn

    def _reset_conn(self) -> None:
        conn = self._conn
        self._conn = None
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

    def close(self) -> None:
        with self._lock:
            self._reset_conn()

    def _create_schema_locked(self) -> None:
        raise NotImplementedError

    def _matching_stores(self) -> list["_BaseSQLiteStore"]:
        if self.db_path == ":memory:":
            return [self]
        with _REGISTRY_LOCK:
            return [s for s in list(_STORE_REGISTRY) if s._norm_path == self._norm_path]

    def _quarantine_and_rebuild_locked(self, operation: str, exc: Exception) -> bool:
        peers = self._matching_stores()
        for peer in peers:
            peer._reset_conn()
        corrupt_path = _quarantine_sqlite_db(self.db_path)
        logger.error(
            "spool_db_quarantined_and_rebuilt",
            path=self.db_path,
            corrupt_path=corrupt_path,
            operation=operation,
            error=str(exc),
        )
        try:
            self._create_schema_locked()
            for peer in peers:
                if peer is not self:
                    try:
                        peer._create_schema_locked()
                    except Exception as peer_exc:
                        logger.error(
                            "spool_peer_rebuild_failed",
                            path=self.db_path,
                            peer_type=type(peer).__name__,
                            error=str(peer_exc),
                        )
            return True
        except Exception as rebuild_exc:
            logger.error(
                "spool_db_rebuild_failed",
                path=self.db_path,
                operation=operation,
                error=str(rebuild_exc),
            )
            self._reset_conn()
            return False

    def _recover_or_reset_locked(self, operation: str, exc: Exception, attempt: int) -> bool:
        if attempt == 0 and _is_corruption_error(exc):
            return self._quarantine_and_rebuild_locked(operation, exc)
        if attempt == 0 and isinstance(exc, sqlite3.DatabaseError) and self.db_path and self.db_path != ":memory:":
            try:
                if os.path.isfile(self.db_path) and os.path.getsize(self.db_path) >= 16:
                    with open(self.db_path, "rb") as _hdr_fh:
                        if _hdr_fh.read(16) != b"SQLite format 3\x00":
                            return self._quarantine_and_rebuild_locked(operation, exc)
            except OSError:
                pass
        if attempt == 0 and isinstance(exc, sqlite3.OperationalError) and "no such table" in str(exc).lower():
            self._reset_conn()
            try:
                self._create_schema_locked()
                return True
            except Exception:
                self._reset_conn()
                return False
        self._reset_conn()
        return False

    def _init_schema_with_recovery(self, error_event: str) -> None:
        try:
            os.makedirs(os.path.dirname(os.path.abspath(self.db_path)), exist_ok=True)
            with self._lock:
                for attempt in range(2):
                    try:
                        self._create_schema_locked()
                        return
                    except Exception as exc:
                        if self._recover_or_reset_locked("init", exc, attempt):
                            continue
                        logger.error(error_event, path=self.db_path, error=str(exc))
                        return
        except Exception as exc:
            logger.error(error_event, path=self.db_path, error=str(exc))
            self._reset_conn()


async def _run_on_sqlite_worker(fn: Callable[..., _T], *args) -> _T:
    """Run a blocking SQLite operation on the dedicated single-worker thread."""
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(_SQLITE_WORKER_EXECUTOR, fn, *args)


def get_default_spool_path() -> str:
    """Return spool db path based on directory presence."""
    if os.path.isdir("/var/log/logxal"):
        return DEFAULT_PROD_SPOOL_PATH
    return DEFAULT_DEV_SPOOL_PATH


class IncidentSpool(_BaseSQLiteStore):
    """
    Thread-safe, bounded SQLite WAL spool for persisting incidents
    when backend delivery fails.
    """

    def __init__(self, db_path: Optional[str] = None) -> None:
        super().__init__(db_path=db_path)
        self._init_db()

    def _create_schema_locked(self) -> None:
        conn = self._get_conn()
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS spool_incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                payload TEXT NOT NULL,
                created_at REAL NOT NULL,
                retry_count INTEGER DEFAULT 0
            );
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_spool_created ON spool_incidents(created_at);"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_spool_severity ON spool_incidents(severity);"
        )
        conn.commit()

    def _init_db(self) -> None:
        self._init_schema_with_recovery("spool_init_failed")

    def enqueue(self, incident: dict) -> bool:
        """
        Store an incident in the on-disk spool.
        Applies eviction if row limit or disk cap is approached.
        """
        severity = str(incident.get("severity", "warning")).lower()
        incident_type = str(incident.get("type", "unknown"))
        payload_str = json.dumps(incident)
        now = time.time()

        with self._lock:
            for attempt in range(2):
                try:
                    conn = self._get_conn()
                    cursor = conn.cursor()
                    cursor.execute("SELECT COUNT(*) FROM spool_incidents;")
                    count = cursor.fetchone()[0]
                    try:
                        page_count = conn.execute("PRAGMA page_count;").fetchone()[0]
                    except sqlite3.Error:
                        page_count = 0

                    if count >= MAX_ROW_CAP or page_count >= (MAX_PAGE_COUNT - 256):
                        cursor.execute(
                            """
                            DELETE FROM spool_incidents
                            WHERE id IN (
                                SELECT id FROM spool_incidents
                                WHERE severity NOT IN ('critical', 'fatal', 'security')
                                ORDER BY id ASC LIMIT 250
                            );
                            """
                        )
                        if cursor.rowcount == 0:
                            cursor.execute(
                                """
                                DELETE FROM spool_incidents
                                WHERE id IN (
                                    SELECT id FROM spool_incidents
                                    ORDER BY id ASC LIMIT 50
                                );
                                """
                            )
                        logger.warning("spool_eviction_triggered", before_count=count, page_count=page_count)

                    cursor.execute(
                        """
                        INSERT INTO spool_incidents (incident_type, severity, payload, created_at, retry_count)
                        VALUES (?, ?, ?, ?, 0);
                        """,
                        (incident_type, severity, payload_str, now),
                    )
                    conn.commit()
                    logger.info("incident_enqueued_to_spool", type=incident_type, severity=severity)
                    return True
                except sqlite3.OperationalError as e:
                    if self._recover_or_reset_locked("enqueue", e, attempt):
                        continue
                    logger.error("spool_insert_failed", error=str(e))
                    return False
                except Exception as e:
                    if self._recover_or_reset_locked("enqueue", e, attempt):
                        continue
                    logger.error("spool_enqueue_error", error=str(e))
                    return False
        return False

    def pop_batch(self, limit: int = 10) -> list[tuple[int, dict]]:
        """
        Fetch up to `limit` oldest spooled incidents.
        Returns list of (row_id, incident_dict).
        """
        with self._lock:
            for attempt in range(2):
                results: list[tuple[int, dict]] = []
                try:
                    conn = self._get_conn()
                    cursor = conn.cursor()
                    cursor.execute(
                        """
                        SELECT id, payload FROM spool_incidents
                        ORDER BY
                            retry_count ASC,
                            CASE WHEN severity IN ('critical', 'fatal', 'security') THEN 0 ELSE 1 END ASC,
                            id ASC
                        LIMIT ?;
                        """,
                        (limit,),
                    )
                    rows = cursor.fetchall()
                    for row_id, payload_str in rows:
                        try:
                            incident = json.loads(payload_str)
                            results.append((row_id, incident))
                        except json.JSONDecodeError:
                            cursor.execute("DELETE FROM spool_incidents WHERE id = ?;", (row_id,))
                            conn.commit()
                    return results
                except Exception as e:
                    if self._recover_or_reset_locked("pop_batch", e, attempt):
                        continue
                    logger.error("spool_pop_batch_error", error=str(e))
                    return results
        return []

    def delete_batch(self, ids: list[int]) -> None:
        """Delete successfully reported incidents by row ID."""
        if not ids:
            return
        with self._lock:
            for attempt in range(2):
                try:
                    conn = self._get_conn()
                    placeholders = ",".join("?" for _ in ids)
                    conn.execute(
                        f"DELETE FROM spool_incidents WHERE id IN ({placeholders});",  # noqa: S608  # nosec B608
                        ids,
                    )
                    conn.commit()
                    remaining = conn.execute("SELECT COUNT(*) FROM spool_incidents;").fetchone()[0]
                    if remaining == 0:
                        try:
                            conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
                        except sqlite3.OperationalError:
                            pass
                    return
                except Exception as e:
                    if self._recover_or_reset_locked("delete_batch", e, attempt):
                        continue
                    logger.error("spool_delete_batch_error", error=str(e))
                    return

    def count(self) -> int:
        """Return count of currently spooled incidents."""
        with self._lock:
            for attempt in range(2):
                try:
                    conn = self._get_conn()
                    cursor = conn.cursor()
                    cursor.execute("SELECT COUNT(*) FROM spool_incidents;")
                    return cursor.fetchone()[0]
                except Exception as e:
                    if self._recover_or_reset_locked("count", e, attempt):
                        continue
                    return 0
        return 0

    def record_retry_failure(self, row_id: int, max_retries: int = 12) -> bool:
        """Increment retry_count on transient send failure; dead-letter after max_retries."""
        with self._lock:
            for attempt in range(2):
                try:
                    conn = self._get_conn()
                    conn.execute(
                        "UPDATE spool_incidents SET retry_count = COALESCE(retry_count, 0) + 1 WHERE id = ?;",
                        (int(row_id),),
                    )
                    row = conn.execute(
                        "SELECT retry_count FROM spool_incidents WHERE id = ?;",
                        (int(row_id),),
                    ).fetchone()
                    dropped = False
                    if row is not None and int(row[0] or 0) >= max_retries:
                        conn.execute("DELETE FROM spool_incidents WHERE id = ?;", (int(row_id),))
                        dropped = True
                        logger.warning("spool_incident_dead_lettered", row_id=row_id, retries=int(row[0] or 0))
                    conn.commit()
                    return dropped
                except Exception as e:
                    if self._recover_or_reset_locked("record_retry_failure", e, attempt):
                        continue
                    logger.error("spool_record_retry_error", error=str(e))
                    return False
        return False

    # --- Async non-blocking wrappers executed on the dedicated SQLite worker thread ---
    async def aenqueue(self, incident: dict) -> bool:
        return await _run_on_sqlite_worker(self.enqueue, incident)

    async def apop_batch(self, limit: int = 10) -> list[tuple[int, dict]]:
        return await _run_on_sqlite_worker(self.pop_batch, limit)

    async def adelete_batch(self, ids: list[int]) -> None:
        await _run_on_sqlite_worker(self.delete_batch, ids)

    async def arecord_retry_failure(self, row_id: int, max_retries: int = 12) -> bool:
        return await _run_on_sqlite_worker(self.record_retry_failure, row_id, max_retries)

    async def acount(self) -> int:
        return await _run_on_sqlite_worker(self.count)


# Global spool instance
spool = IncidentSpool()


class CommandExecutionJournal(_BaseSQLiteStore):
    """Durable pre-execution journal in SQLite WAL (`spool.db`) preventing duplicate
    execution across crashes, lease expiries, or WebSocket/HTTP reconnect races.
    """

    def __init__(self, db_path: Optional[str] = None) -> None:
        super().__init__(db_path=db_path)
        self._mem_fallback: dict[str, Optional[dict]] = {}
        self._active_commands: set[str] = set()
        self._init_table()

    @staticmethod
    def _is_storage_exhausted_error(exc: Exception) -> bool:
        if not isinstance(exc, sqlite3.OperationalError):
            return False
        msg = str(exc).lower()
        return any(
            token in msg
            for token in ("disk is full", "database or disk is full", "readonly", "unable to open")
        )

    def _create_schema_locked(self) -> None:
        conn = self._get_conn()
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS executed_commands (
                command_id TEXT PRIMARY KEY,
                claim_nonce TEXT,
                status TEXT NOT NULL,
                started_at REAL NOT NULL,
                completed_at REAL,
                result_json TEXT
            );
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_executed_cmds_started ON executed_commands(started_at);"
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS pending_command_results (
                command_id TEXT PRIMARY KEY,
                approval_token TEXT NOT NULL,
                lease_token TEXT,
                claim_nonce TEXT,
                payload_json TEXT NOT NULL,
                created_at REAL NOT NULL
            );
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_pending_cmd_results_created ON pending_command_results(created_at);"
        )
        conn.commit()

    def _init_table(self) -> None:
        self._init_schema_with_recovery("cmd_journal_init_failed")

    def try_begin(self, command_id: str, claim_nonce: Optional[str] = None) -> tuple[bool, Optional[dict]]:
        """Atomically record intent BEFORE spawning a subprocess.

        Returns `(True, None)` if this `command_id` has never been started and may now execute.
        Returns `(False, cached_result_dict_or_None)` if already started/completed previously.
        """
        if not command_id:
            return False, None
        cmd_key = str(command_id)
        now = time.time()
        with self._lock:
            if cmd_key in self._mem_fallback:
                return False, self._mem_fallback[cmd_key]
            for attempt in range(2):
                try:
                    conn = self._get_conn()
                    cur = conn.cursor()
                    cur.execute(
                        "DELETE FROM executed_commands WHERE started_at < ?;",
                        (now - CMD_JOURNAL_RETENTION_SECONDS,),
                    )
                    cur.execute("SELECT COUNT(*) FROM executed_commands;")
                    if cur.fetchone()[0] >= MAX_CMD_JOURNAL_ROWS:
                        cur.execute(
                            """
                            DELETE FROM executed_commands
                            WHERE command_id IN (
                                SELECT command_id FROM executed_commands
                                ORDER BY started_at ASC LIMIT 100
                            );
                            """
                        )

                    cur.execute(
                        "SELECT status, result_json FROM executed_commands WHERE command_id = ?;",
                        (cmd_key,),
                    )
                    existing = cur.fetchone()
                    if existing is not None:
                        row_status, raw_json = existing[0], existing[1]
                        cached = None
                        if raw_json:
                            try:
                                cached = json.loads(raw_json)
                            except json.JSONDecodeError:
                                cached = None
                        if cached is None and (
                            row_status == "unknown"
                            or (row_status == "running" and cmd_key not in self._active_commands)
                        ):
                            cached = {
                                "exit_code": -1,
                                "stdout": "",
                                "stderr": "Command interrupted before completion; outcome unknown.",
                                "execution_duration_ms": 0,
                                "success": False,
                                "error": "interrupted_during_agent_restart",
                            }
                            if row_status == "running":
                                cur.execute(
                                    """
                                    UPDATE executed_commands
                                    SET status = 'unknown', completed_at = COALESCE(completed_at, ?), result_json = COALESCE(result_json, ?)
                                    WHERE command_id = ?;
                                    """,
                                    (now, json.dumps(cached), cmd_key),
                                )
                        conn.commit()
                        return False, cached

                    cur.execute(
                        """
                        INSERT INTO executed_commands (command_id, claim_nonce, status, started_at)
                        VALUES (?, ?, 'running', ?);
                        """,
                        (cmd_key, str(claim_nonce) if claim_nonce else None, now),
                    )
                    self._active_commands.add(cmd_key)
                    conn.commit()
                    return True, None
                except Exception as exc:
                    if self._recover_or_reset_locked("try_begin", exc, attempt):
                        continue
                    if self._is_storage_exhausted_error(exc):
                        logger.warning(
                            "cmd_journal_disk_full_fallback",
                            command_id=cmd_key,
                            error=str(exc),
                        )
                        if len(self._mem_fallback) >= MAX_CMD_JOURNAL_ROWS:
                            oldest_key = next(iter(self._mem_fallback))
                            self._mem_fallback.pop(oldest_key, None)
                        self._mem_fallback[cmd_key] = None
                        self._active_commands.add(cmd_key)
                        return True, None
                    logger.error("cmd_journal_begin_failed", command_id=cmd_key, error=str(exc))
                    return False, None
        return False, None

    def mark_completed(self, command_id: str, result_dict: Optional[dict] = None) -> None:
        if not command_id:
            return
        cmd_key = str(command_id)
        now = time.time()
        serialized = json.dumps(result_dict) if isinstance(result_dict, dict) else None
        with self._lock:
            self._active_commands.discard(cmd_key)
            if cmd_key in self._mem_fallback:
                self._mem_fallback[cmd_key] = result_dict if isinstance(result_dict, dict) else None
            for attempt in range(2):
                try:
                    conn = self._get_conn()
                    conn.execute(
                        """
                        UPDATE executed_commands
                        SET status = 'completed', completed_at = ?, result_json = ?
                        WHERE command_id = ?;
                        """,
                        (now, serialized, cmd_key),
                    )
                    conn.commit()
                    return
                except Exception as exc:
                    if self._recover_or_reset_locked("mark_completed", exc, attempt):
                        continue
                    logger.warning("cmd_journal_complete_failed", command_id=cmd_key, error=str(exc))
                    return

    def is_active(self, command_id: str) -> bool:
        if not command_id:
            return False
        with self._lock:
            return str(command_id) in self._active_commands

    def enqueue_pending_result(
        self,
        command_id: str,
        approval_token: str,
        payload_dict: dict,
        lease_token: Optional[str] = None,
        claim_nonce: Optional[str] = None,
    ) -> bool:
        """Persist an undelivered command result to bounded SQLite queue (max 200 rows)."""
        if not command_id or not isinstance(payload_dict, dict):
            return False
        cmd_key = str(command_id)
        now = time.time()
        serialized = json.dumps(payload_dict)
        with self._lock:
            for attempt in range(2):
                try:
                    conn = self._get_conn()
                    cur = conn.cursor()
                    cur.execute(
                        "DELETE FROM pending_command_results WHERE created_at < ?;",
                        (now - CMD_JOURNAL_RETENTION_SECONDS,),
                    )
                    cur.execute(
                        "SELECT COUNT(*) FROM pending_command_results WHERE command_id != ?;",
                        (cmd_key,),
                    )
                    existing_count = int(cur.fetchone()[0] or 0)
                    if existing_count >= MAX_PENDING_RESULT_ROWS:
                        excess = existing_count - MAX_PENDING_RESULT_ROWS + 1
                        cur.execute(
                            """
                            DELETE FROM pending_command_results
                            WHERE command_id IN (
                                SELECT command_id FROM pending_command_results
                                WHERE command_id != ?
                                ORDER BY created_at ASC LIMIT ?
                            );
                            """,
                            (cmd_key, excess),
                        )
                    cur.execute(
                        """
                        INSERT OR REPLACE INTO pending_command_results
                            (command_id, approval_token, lease_token, claim_nonce, payload_json, created_at)
                        VALUES (?, ?, ?, ?, ?, ?);
                        """,
                        (cmd_key, str(approval_token), lease_token, claim_nonce, serialized, now),
                    )
                    conn.commit()
                    return True
                except Exception as exc:
                    if self._recover_or_reset_locked("enqueue_pending_result", exc, attempt):
                        continue
                    logger.warning("pending_result_enqueue_failed", command_id=cmd_key, error=str(exc))
                    return False
        return False

    def pop_pending_results(self, limit: int = 20) -> list[dict]:
        """Return oldest pending undelivered command results (without deleting until ACKed)."""
        with self._lock:
            for attempt in range(2):
                try:
                    conn = self._get_conn()
                    cur = conn.execute(
                        """
                        SELECT command_id, approval_token, lease_token, claim_nonce, payload_json, created_at
                        FROM pending_command_results
                        ORDER BY created_at ASC
                        LIMIT ?;
                        """,
                        (max(1, int(limit)),),
                    )
                    rows = []
                    for cmd_id, tok, lease_tok, nonce, raw_payload, created_at in cur.fetchall():
                        try:
                            payload = json.loads(raw_payload)
                        except json.JSONDecodeError:
                            continue
                        if isinstance(payload, dict):
                            rows.append(
                                {
                                    "command_id": cmd_id,
                                    "approval_token": tok,
                                    "lease_token": lease_tok,
                                    "claim_nonce": nonce,
                                    "payload": payload,
                                    "created_at": created_at,
                                }
                            )
                    return rows
                except Exception as exc:
                    if self._recover_or_reset_locked("pop_pending_results", exc, attempt):
                        continue
                    logger.warning("pending_result_pop_failed", error=str(exc))
                    return []
        return []

    def delete_pending_result(self, command_id: str) -> None:
        if not command_id:
            return
        cmd_key = str(command_id)
        with self._lock:
            for attempt in range(2):
                try:
                    conn = self._get_conn()
                    conn.execute("DELETE FROM pending_command_results WHERE command_id = ?;", (cmd_key,))
                    conn.commit()
                    return
                except Exception as exc:
                    if self._recover_or_reset_locked("delete_pending_result", exc, attempt):
                        continue
                    logger.warning("pending_result_delete_failed", command_id=cmd_key, error=str(exc))
                    return

    def pending_result_count(self) -> int:
        with self._lock:
            for attempt in range(2):
                try:
                    conn = self._get_conn()
                    cur = conn.execute("SELECT COUNT(*) FROM pending_command_results;")
                    return int(cur.fetchone()[0] or 0)
                except Exception as exc:
                    if self._recover_or_reset_locked("pending_result_count", exc, attempt):
                        continue
                    return 0
        return 0

    def reconcile_interrupted_on_startup(self) -> int:
        """Mark any leftover in-flight 'running' commands from a crash as 'unknown'."""
        interrupted_payload = json.dumps(
            {
                "exit_code": -1,
                "stdout": "",
                "stderr": "Command interrupted during agent restart; outcome unknown.",
                "execution_duration_ms": 0,
                "success": False,
                "error": "interrupted_during_agent_restart",
            }
        )
        with self._lock:
            for attempt in range(2):
                try:
                    conn = self._get_conn()
                    cur = conn.execute(
                        """
                        UPDATE executed_commands
                        SET status = 'unknown', completed_at = ?, result_json = COALESCE(result_json, ?)
                        WHERE status = 'running';
                        """,
                        (time.time(), interrupted_payload),
                    )
                    conn.commit()
                    return int(cur.rowcount or 0)
                except Exception as exc:
                    if self._recover_or_reset_locked("reconcile_interrupted_on_startup", exc, attempt):
                        continue
                    logger.warning("cmd_journal_startup_reconcile_failed", error=str(exc))
                    return 0
        return 0

    # --- Async non-blocking wrappers executed on the dedicated SQLite worker thread ---
    async def atry_begin(self, command_id: str, claim_nonce: Optional[str] = None) -> tuple[bool, Optional[dict]]:
        return await _run_on_sqlite_worker(self.try_begin, command_id, claim_nonce)

    async def amark_completed(self, command_id: str, result_dict: Optional[dict] = None) -> None:
        await _run_on_sqlite_worker(self.mark_completed, command_id, result_dict)

    async def areconcile_interrupted_on_startup(self) -> int:
        return await _run_on_sqlite_worker(self.reconcile_interrupted_on_startup)

    async def ais_active(self, command_id: str) -> bool:
        return await _run_on_sqlite_worker(self.is_active, command_id)

    async def aenqueue_pending_result(
        self,
        command_id: str,
        approval_token: str,
        payload_dict: dict,
        lease_token: Optional[str] = None,
        claim_nonce: Optional[str] = None,
    ) -> bool:
        return await _run_on_sqlite_worker(
            self.enqueue_pending_result,
            command_id,
            approval_token,
            payload_dict,
            lease_token,
            claim_nonce,
        )

    async def apop_pending_results(self, limit: int = 20) -> list[dict]:
        return await _run_on_sqlite_worker(self.pop_pending_results, limit)

    async def adelete_pending_result(self, command_id: str) -> None:
        await _run_on_sqlite_worker(self.delete_pending_result, command_id)

    async def apending_result_count(self) -> int:
        return await _run_on_sqlite_worker(self.pending_result_count)


command_journal = CommandExecutionJournal()
