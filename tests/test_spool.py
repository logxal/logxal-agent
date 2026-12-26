import os
import tempfile
import pytest

from utils.spool import IncidentSpool


def test_spool_enqueue_and_pop():
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = os.path.join(tmpdir, "test_spool.db")
        spool = IncidentSpool(db_path=db_path)

        assert spool.count() == 0

        # Enqueue warning incident
        inc1 = {"type": "cpu_high", "severity": "warning", "description": "CPU high"}
        assert spool.enqueue(inc1) is True

        # Enqueue critical incident
        inc2 = {"type": "oom_killer", "severity": "critical", "description": "Out of memory"}
        assert spool.enqueue(inc2) is True

        assert spool.count() == 2

        # pop_batch should return critical incident first
        batch = spool.pop_batch(limit=10)
        assert len(batch) == 2
        
        # Priority order: inc2 (critical) then inc1 (warning)
        assert batch[0][1]["type"] == "oom_killer"
        assert batch[1][1]["type"] == "cpu_high"

        # Delete the critical incident
        spool.delete_batch([batch[0][0]])
        assert spool.count() == 1

        # Delete remaining
        spool.delete_batch([batch[1][0]])
        assert spool.count() == 0


def test_spool_eviction_prefers_retaining_critical(monkeypatch):
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = os.path.join(tmpdir, "test_spool_evict.db")
        spool = IncidentSpool(db_path=db_path)

        # Temporarily lower MAX_ROW_CAP for fast eviction testing
        from utils import spool as spool_module
        monkeypatch.setattr(spool_module, "MAX_ROW_CAP", 5)

        # Add 4 warnings
        for i in range(4):
            spool.enqueue({"type": f"warn_{i}", "severity": "warning"})

        # Add 1 critical
        spool.enqueue({"type": "crit_1", "severity": "critical"})

        assert spool.count() == 5

        # Adding 6th item triggers eviction of oldest low-severity
        spool.enqueue({"type": "warn_new", "severity": "warning"})

        # Critical should still be intact
        items = [item[1]["type"] for item in spool.pop_batch(limit=10)]
        assert "crit_1" in items


def test_spool_prioritizes_and_retains_security_severity(monkeypatch):
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = os.path.join(tmpdir, "test_spool_security.db")
        spool = IncidentSpool(db_path=db_path)

        from utils import spool as spool_module
        monkeypatch.setattr(spool_module, "MAX_ROW_CAP", 4)

        assert spool.enqueue({"type": "warn_old", "severity": "warning"}) is True
        assert spool.enqueue({"type": "sec_ssh", "severity": "security"}) is True
        assert spool.enqueue({"type": "warn_mid", "severity": "warning"}) is True
        assert spool.enqueue({"type": "warn_tail", "severity": "warning"}) is True

        # Trigger eviction of low-severity rows while retaining 'security'
        assert spool.enqueue({"type": "warn_new", "severity": "warning"}) is True

        batch = spool.pop_batch(limit=10)
        types = [item[1]["type"] for item in batch]
        assert "sec_ssh" in types
        # Security incident must drain before warning incidents
        assert batch[0][1]["type"] == "sec_ssh"
