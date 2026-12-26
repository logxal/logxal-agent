import pytest
import os
from executor.runner import execute_write_file

def test_execute_write_file_allowed(tmp_path, monkeypatch):
    # Mock ALLOWED_WRITE_DIRECTORIES for the test
    import executor.runner
    monkeypatch.setattr(executor.runner, "ALLOWED_WRITE_DIRECTORIES", [str(tmp_path)])
    
    test_path = str(tmp_path / "test_file.txt")
    result = execute_write_file(test_path, "hello world")
    
    assert result["success"] is True
    assert os.path.exists(test_path)
    with open(test_path, "r") as f:
        assert f.read() == "hello world"

def test_execute_write_file_denied():
    result = execute_write_file("/etc/passwd", "hack")
    
    assert result["success"] is False
    assert "outside allowed directories" in result["error"]

def test_execute_write_file_traversal(tmp_path, monkeypatch):
    import executor.runner
    monkeypatch.setattr(executor.runner, "ALLOWED_WRITE_DIRECTORIES", [str(tmp_path)])
    
    test_path = str(tmp_path / "../test_file.txt")
    result = execute_write_file(test_path, "hack")
    
    assert result["success"] is False
    assert "traversal" in result["error"]


def test_execute_write_file_permission_fallback(tmp_path, monkeypatch):
    import executor.runner
    monkeypatch.setattr(executor.runner, "ALLOWED_WRITE_DIRECTORIES", [str(tmp_path)])
    
    test_path = str(tmp_path / "protected_file.txt")
    
    called_privileged = []
    def mock_privileged(path, content):
        called_privileged.append((path, content))
        return {"success": True}

    monkeypatch.setattr(executor.runner, "_privileged_write_file", mock_privileged)
    monkeypatch.setattr(
        executor.runner,
        "atomic_write_text",
        lambda p, _c, mode=None: (_ for _ in ()).throw(PermissionError(13, "Permission denied", p)),
    )

    result = execute_write_file(test_path, "privileged content")
    assert result["success"] is True
    assert len(called_privileged) == 1
    assert called_privileged[0] == (test_path, "privileged content")


def test_execute_write_file_rejects_symlink_without_privileged_fallback(tmp_path, monkeypatch):
    import executor.runner

    monkeypatch.setattr(executor.runner, "ALLOWED_WRITE_DIRECTORIES", [str(tmp_path)])
    target = tmp_path / "real.txt"
    target.write_text("original", encoding="utf-8")
    link_path = tmp_path / "symlink.txt"
    os.symlink(target, link_path)

    called_privileged = []
    monkeypatch.setattr(
        executor.runner,
        "_privileged_write_file",
        lambda p, c: called_privileged.append((p, c)) or {"success": True},
    )

    result = execute_write_file(str(link_path), "overwritten")
    assert result["success"] is False
    assert result["error"] == "Symlink target denied"
    assert called_privileged == []
    assert target.read_text(encoding="utf-8") == "original"


def test_execute_write_file_rejects_exact_root_dir_and_enforces_0077_umask(tmp_path, monkeypatch):
    import stat
    import executor.runner

    monkeypatch.setattr(executor.runner, "ALLOWED_WRITE_DIRECTORIES", [str(tmp_path) + "/"])
    root_res = execute_write_file(str(tmp_path) + "/", "hack")
    assert root_res["success"] is False

    app_file = tmp_path / "app.env"
    ok_res = execute_write_file(str(app_file), "SECRET=1")
    assert ok_res["success"] is True
    assert (stat.S_IMODE(os.stat(app_file).st_mode) & 0o077) == 0
