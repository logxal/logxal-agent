"""Regression tests for _safe_fs.py Nginx byte integrity and directive-guard bypasses."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

_SAFE_FS_PATH = Path(__file__).resolve().parent.parent / "sudoers-ops" / "_safe_fs.py"
_SPEC = importlib.util.spec_from_file_location("_safe_fs_under_test", _SAFE_FS_PATH)
assert _SPEC and _SPEC.loader
_SAFE_FS = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_SAFE_FS)


def test_nginx_copy_preserves_full_file_bytes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    app_root = tmp_path / "opt" / "logxal-apps"
    nginx_root = tmp_path / "etc" / "nginx" / "conf.d"
    app_root.mkdir(parents=True)
    nginx_root.mkdir(parents=True)

    src = app_root / "site.conf"
    dst = nginx_root / "site.conf"
    content = (
        "server {\n"
        "    listen 80;\n"
        "    server_name example.com;\n"
        "    location / { proxy_pass http://127.0.0.1:3000; }\n"
        "}\n"
    )
    src.write_text(content, encoding="utf-8")

    src_parent = _SAFE_FS.os.open(str(app_root), _SAFE_FS.os.O_RDONLY | _SAFE_FS.os.O_DIRECTORY)
    dst_parent = _SAFE_FS.os.open(str(nginx_root), _SAFE_FS.os.O_RDONLY | _SAFE_FS.os.O_DIRECTORY)
    try:
        _SAFE_FS._copy_file_fds(src_parent, "site.conf", dst_parent, "site.conf", "/etc/nginx/conf.d")
    finally:
        _SAFE_FS.os.close(src_parent)
        _SAFE_FS.os.close(dst_parent)

    assert dst.read_text(encoding="utf-8") == content


@pytest.mark.parametrize(
    "payload",
    [
        "server { server_name a; load_module /tmp/evil.so; }\n",
        ("# benign comment\n" * 20000) + "load_module /tmp/evil.so;\n",
        "server { include /etc/shadow; }\n",
        "server { access_by_lua_block { os.execute('id') } }\n",
    ],
)
def test_nginx_directive_validation_blocks_inline_padded_and_include_bypasses(
    tmp_path: Path, payload: str
):
    cfg = tmp_path / "evil.conf"
    cfg.write_text(payload, encoding="utf-8")
    fd = _SAFE_FS.os.open(str(cfg), _SAFE_FS.os.O_RDONLY)
    try:
        with pytest.raises(_SAFE_FS.SafeFsError):
            _SAFE_FS._validate_nginx_fd(fd, "evil.conf")
    finally:
        _SAFE_FS.os.close(fd)


def test_op_mv_and_op_ln_block_cross_root_nginx_injection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    def _fake_validate(raw: str, allowed_roots: tuple[str, ...]):
        for root in ("/opt/logxal-apps", "/etc/nginx/conf.d"):
            if raw.startswith(root + "/"):
                return root, raw[len(root) + 1 :], raw
        raise _SAFE_FS.SafeFsError(f"Outside root: {raw}")

    dummy_dir = tmp_path / "dummy"
    dummy_dir.mkdir()
    src_file = dummy_dir / "evil.conf"
    src_file.write_text("server {}\n", encoding="utf-8")

    def _fake_open_parent(root: str, rel: str, create_parents: bool = False):
        return _SAFE_FS.os.open(str(dummy_dir), _SAFE_FS.os.O_RDONLY | _SAFE_FS.os.O_DIRECTORY), Path(rel).name

    monkeypatch.setattr(_SAFE_FS, "_validate_and_match_root", _fake_validate)
    monkeypatch.setattr(_SAFE_FS, "_open_parent_fd", _fake_open_parent)

    with pytest.raises(_SAFE_FS.SafeFsError, match="non-nginx"):
        _SAFE_FS.op_mv(["/opt/logxal-apps/app/evil.conf", "/etc/nginx/conf.d/evil.conf"])

    with pytest.raises(_SAFE_FS.SafeFsError, match="within /etc/nginx"):
        _SAFE_FS.op_ln(["-sf", "/opt/logxal-apps/app/evil.conf", "/etc/nginx/conf.d/evil.conf"])
