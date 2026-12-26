"""Regression tests for full-stack production readiness remediation (P1-4, P1-5, P2-2)."""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from collectors import logs as logs_mod
from utils import ws_client
from utils.spool import CommandExecutionJournal, IncidentSpool


@pytest.mark.asyncio
async def test_p1_4_ws_client_accepts_both_server_status_and_status_keys(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(ws_client, "_get_cache_path", lambda: str(tmp_path / ".config_cache.json"))
    run_event = asyncio.Event()
    run_event.set()
    client = AsyncMock()
    config = SimpleNamespace(update_from_backend=lambda _d: None)

    await ws_client._handle_message(
        None,
        {"type": "server_status", "status": "paused"},
        client,
        config,
        run_event,
    )
    assert not run_event.is_set()

    await ws_client._handle_message(
        None,
        {"type": "server_status", "server_status": "online"},
        client,
        config,
        run_event,
    )
    assert run_event.is_set()

    await ws_client._handle_message(
        None,
        {"type": "server_status", "server_status": "paused", "status": "paused"},
        client,
        config,
        run_event,
    )
    assert not run_event.is_set()

    await ws_client._handle_message(
        None,
        {"type": "bootstrap", "status": "paused", "config": {}, "commands": []},
        client,
        config,
        run_event,
    )
    assert not run_event.is_set()


def test_p1_5_log_watcher_separates_permission_denied_from_missing_and_installers_add_adm(tmp_path: Path, monkeypatch):
    denied_path = str(tmp_path / "auth.log")
    missing_path = str(tmp_path / "missing.log")
    readable_file = tmp_path / "app.log"
    readable_file.write_text("hello\n", encoding="utf-8")

    warnings: list[tuple[str, dict]] = []
    infos: list[tuple[str, dict]] = []
    monkeypatch.setattr(logs_mod.logger, "warning", lambda event, **kw: warnings.append((event, kw)))
    monkeypatch.setattr(logs_mod.logger, "info", lambda event, **kw: infos.append((event, kw)))

    real_open = logs_mod.os.open

    def fake_open(path, flags, *args, **kwargs):
        if path == denied_path:
            raise PermissionError("Permission denied")
        if path == missing_path:
            raise FileNotFoundError("No such file")
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(logs_mod.os, "open", fake_open)
    loop = asyncio.new_event_loop()
    try:
        obs_none = logs_mod.start_log_watcher([denied_path, missing_path], asyncio.Queue(), loop)
        assert obs_none is None
        assert any(
            ev == "log_files_permission_denied" and kw.get("paths") == [denied_path]
            for ev, kw in warnings
        )
        assert any(
            ev == "no_log_files_to_watch"
            and kw.get("permission_denied_count") == 1
            and kw.get("missing_count") == 1
            for ev, kw in infos
        )

        # Readable file still watches while logging permission warning for unreadable companion file
        warnings.clear()
        obs_partial = logs_mod.start_log_watcher([denied_path, str(readable_file)], asyncio.Queue(), loop)
        assert obs_partial is not None
        obs_partial.stop()
        obs_partial.join(timeout=2.0)
        assert any(ev == "log_files_permission_denied" and kw.get("paths") == [denied_path] for ev, kw in warnings)
    finally:
        loop.close()

    agent_root = Path(__file__).resolve().parents[1]
    repo_root = agent_root.parent
    install_sh = (agent_root / "install.sh").read_text(encoding="utf-8")
    update_sh = (agent_root / "update.sh").read_text(encoding="utf-8")
    assert 'usermod -aG adm "$AGENT_USER"' in install_sh
    assert 'usermod -aG adm "$AGENT_USER"' in update_sh
    deploy_update_path = repo_root / "deploy" / "update-vps.sh"
    if deploy_update_path.is_file():
        assert "usermod -aG adm logxal" in deploy_update_path.read_text(encoding="utf-8")


def test_p2_2_incident_spool_quarantines_and_rebuilds_corrupt_db(tmp_path: Path):
    db_path = tmp_path / "spool.db"
    wal_path = tmp_path / "spool.db-wal"
    shm_path = tmp_path / "spool.db-shm"
    corrupt_backup = tmp_path / "spool.db.corrupt"

    # Pre-seed an old .corrupt file to verify os.replace overwrites without unbounded growth
    corrupt_backup.write_bytes(b"old-corrupt")
    db_path.write_bytes(b"NOT_A_VALID_SQLITE_HEADER_BYTES" * 8)
    wal_path.write_bytes(b"stale-wal")
    shm_path.write_bytes(b"stale-shm")

    spool = IncidentSpool(db_path=str(db_path))
    assert corrupt_backup.exists()
    assert corrupt_backup.read_bytes().startswith(b"NOT_A_VALID_SQLITE_HEADER_BYTES")
    assert not wal_path.exists() or b"stale-wal" not in wal_path.read_bytes()
    assert spool.enqueue({"type": "disk_high", "severity": "warning"}) is True
    assert spool.count() == 1

    # Mid-run corruption after close/reopen triggers quarantine + immediate retry without dropping incident
    spool.close()
    assert not wal_path.exists() and not shm_path.exists()
    db_path.write_bytes(b"CORRUPTED_MID_RUN" * 16)
    wal_path.write_bytes(b"stale-wal-2")
    assert spool.enqueue({"type": "oom_killer", "severity": "critical"}) is True
    assert corrupt_backup.read_bytes().startswith(b"CORRUPTED_MID_RUN")
    assert not wal_path.exists() or b"stale-wal-2" not in wal_path.read_bytes()
    assert spool.count() == 1
    popped = spool.pop_batch(limit=10)
    assert len(popped) == 1
    assert popped[0][1]["type"] == "oom_killer"
    spool.close()


def test_p2_2_command_journal_quarantines_and_rebuilds_corrupt_db(tmp_path: Path):
    db_path = tmp_path / "test_cmd_journal.db"
    wal_path = tmp_path / "test_cmd_journal.db-wal"
    shm_path = tmp_path / "test_cmd_journal.db-shm"

    spool_first = CommandExecutionJournal(db_path=str(db_path))
    assert spool_first.try_begin("cmd-initial") == (True, None)
    spool_first.close()

    # Overwrite DB with corrupt bytes + sidecars and verify mid-run recovery
    db_path.write_bytes(b"GARBAGE_BYTES_CORRUPTED" * 20)
    wal_path.write_bytes(b"stale-wal")
    shm_path.write_bytes(b"stale-shm")

    can_run, cached = spool_first.try_begin("cmd-after-corruption", claim_nonce="nonce-1")
    assert can_run is True
    assert cached is None
    corrupt_path = tmp_path / "test_cmd_journal.db.corrupt"
    assert corrupt_path.exists()
    assert corrupt_path.read_bytes().startswith(b"GARBAGE_BYTES_CORRUPTED")
    assert not wal_path.exists() or b"stale-wal" not in wal_path.read_bytes()

    spool_first.mark_completed("cmd-after-corruption", {"exit_code": 0, "stdout": "ok"})
    assert spool_first.try_begin("cmd-after-corruption") == (False, {"exit_code": 0, "stdout": "ok"})
    spool_first.close()
    assert not wal_path.exists() and not shm_path.exists()


def test_audit_shared_db_quarantine_rebuilds_both_spool_and_journal_without_split_brain(tmp_path: Path):
    shared_db = tmp_path / "shared_spool.db"
    spool = IncidentSpool(db_path=str(shared_db))
    journal = CommandExecutionJournal(db_path=str(shared_db))

    assert spool.enqueue({"type": "cpu_high", "severity": "warning"}) is True
    assert journal.try_begin("cmd-before-corrupt") == (True, None)
    assert journal._conn is not None

    # Simulate corruption detected by spool while journal STILL holds an open connection on the old inode
    spool._reset_conn()
    shared_db.write_bytes(b"CORRUPT_SHARED_SQLITE_BYTES" * 16)
    (tmp_path / "shared_spool.db-wal").write_bytes(b"stale-wal")

    # Spool quarantines shared_db, resets BOTH connections (preventing stale-inode split brain),
    # and rebuilds schemas for BOTH IncidentSpool and CommandExecutionJournal
    assert spool.enqueue({"type": "oom_killer", "severity": "critical"}) is True
    assert spool.count() == 1
    assert (tmp_path / "shared_spool.db.corrupt").exists()

    # Sibling journal sees the newly rebuilt table immediately instead of writing to orphaned .corrupt inode
    assert journal.try_begin("cmd-after-corrupt") == (True, None)
    assert journal.enqueue_pending_result("cmd-after-corrupt", "tok-1", {"exit_code": 0}) is True
    assert journal.pending_result_count() == 1

    spool.close()
    journal.close()
