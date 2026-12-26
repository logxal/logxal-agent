#!/usr/bin/env python3
"""
TOCTOU-free confined privileged filesystem operations for logxal-agent sudoers-ops.

All path resolution strictly uses pinned directory file descriptors (dir_fd) and
os.O_NOFOLLOW on every path component inside allowed roots so symlinks cannot be
swapped mid-operation and '..' traversal cannot escape confined directories.
"""

from __future__ import annotations

import errno
import os
import posixpath
import re
import shutil
import stat
import sys
from datetime import datetime, timezone
from typing import Iterable


MANAGED_ROOTS = (
    "/etc/nginx/sites-available",
    "/etc/nginx/sites-enabled",
    "/etc/nginx/conf.d",
    "/etc/caddy/sites",
    "/opt/logxal-apps",
    "/var/log/logxal",
)
LN_ALLOWED_ROOTS = (
    "/etc/nginx/sites-available",
    "/etc/nginx/sites-enabled",
    "/etc/nginx/conf.d",
    "/etc/caddy/sites",
    "/opt/logxal-apps",
)
TMP_ROOT = "/tmp"  # nosec B108  # noqa: S108
STAGED_TMP_ROOTS = ("/tmp", "/var/lib/logxal/tmp")  # nosec B108  # noqa: S108
_MAX_NGINX_CONFIG_BYTES = 2 * 1024 * 1024  # 2 MiB
_FORBIDDEN_NGINX_DIRECTIVE_RE = re.compile(
    r"(?i)(?:^|[;{}\s])(?:"
    r"load_module|user|pid|ssl_engine|perl_modules|perl_require|"
    r"include|env|js_import|js_include|worker_rlimit_core|"
    r"(?:init|init_worker|set|rewrite|access|content|balancer|header_filter|body_filter|log)_by_lua(?:_block|_file)?|"
    r"lua_package_(?:path|cpath)"
    r")\b"
)


def _validate_nginx_fd(fd: int, label: str) -> None:
    """Validate full nginx config content on an open fd and always rewind to offset 0."""
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        raise SafeFsError(f"Nginx config '{label}' must be a regular file")
    if st.st_size > _MAX_NGINX_CONFIG_BYTES:
        raise SafeFsError(f"Nginx config '{label}' exceeds maximum allowed size")
    os.lseek(fd, 0, os.SEEK_SET)
    try:
        chunks: list[bytes] = []
        total = 0
        while True:
            buf = os.read(fd, 65536)
            if not buf:
                break
            total += len(buf)
            if total > _MAX_NGINX_CONFIG_BYTES:
                raise SafeFsError(f"Nginx config '{label}' exceeds maximum allowed size")
            chunks.append(buf)
        raw_text = b"".join(chunks).decode("utf-8", errors="replace")
        stripped_lines = [line.split("#", 1)[0] for line in raw_text.splitlines()]
        if _FORBIDDEN_NGINX_DIRECTIVE_RE.search("\n".join(stripped_lines)):
            raise SafeFsError("Forbidden nginx privileged directive in config file")
    finally:
        os.lseek(fd, 0, os.SEEK_SET)

FORBIDDEN_EXACT = {
    "/",
    "/bin",
    "/boot",
    "/dev",
    "/etc",
    "/etc/caddy",
    "/etc/cron.d",
    "/etc/cron.daily",
    "/etc/cron.hourly",
    "/etc/cron.monthly",
    "/etc/cron.weekly",
    "/etc/nginx",
    "/etc/sudoers.d",
    "/home",
    "/lib",
    "/lib64",
    "/opt",
    "/opt/logxal",
    "/opt/logxal-apps",
    "/proc",
    "/root",
    "/run",
    "/sbin",
    "/sys",
    "/tmp",  # nosec B108  # noqa: S108
    "/usr",
    "/var",
    "/var/log",
    "/var/log/logxal",
}

ALLOWED_CHMOD_MODES = {
    "0600", "600",
    "0640", "640",
    "0644", "644",
    "0750", "750",
    "0755", "755",
}


class SafeFsError(Exception):
    """Raised when path confinement or flag validation rejects an operation."""


def _validate_and_match_root(
    raw_path: str,
    allowed_roots: tuple[str, ...],
    *,
    allow_exact_root: bool = False,
) -> tuple[str, list[str], str]:
    """
    Validate lexical invariants before touching the filesystem.

    Returns (matched_root, relative_segments, normalized_path).
    """
    if not raw_path or "\x00" in raw_path:
        raise SafeFsError(f"Empty or invalid path: {raw_path!r}")
    if not raw_path.startswith("/"):
        raise SafeFsError(f"Path outside allowed directories (must be absolute): {raw_path}")

    raw_segments = [seg for seg in raw_path.split("/") if seg != ""]
    if ".." in raw_segments or "." in raw_segments:
        raise SafeFsError(f"Path traversal ('..') is not allowed: {raw_path}")

    norm = "/" + "/".join(raw_segments) if raw_segments else "/"
    if not allow_exact_root and norm in FORBIDDEN_EXACT:
        raise SafeFsError(f"Operation on path '{raw_path}' is strictly forbidden")

    matched_root: str | None = None
    for root in sorted(allowed_roots, key=len, reverse=True):
        if norm == root:
            if not allow_exact_root:
                raise SafeFsError(f"Operation on path '{raw_path}' is strictly forbidden")
            matched_root = root
            break
        if norm.startswith(root + "/"):
            matched_root = root
            break

    if matched_root is None:
        raise SafeFsError(f"Path outside allowed directories: {raw_path}")

    if norm in ("/", "/etc", "/var", "/opt", "/tmp") and not (allow_exact_root and matched_root == norm):  # nosec B108  # noqa: S108
        raise SafeFsError(f"Operation on path '{raw_path}' is strictly forbidden")

    rel_str = norm[len(matched_root):].lstrip("/")
    rel_segments = [seg for seg in rel_str.split("/") if seg]
    if not allow_exact_root and not rel_segments:
        raise SafeFsError(f"Operation on path '{raw_path}' is strictly forbidden")

    return matched_root, rel_segments, norm


def _open_root_fd(root: str, *, create_root: bool = False) -> int:
    """
    Open an allowed root directory safely without following untrusted symlinks.
    Permits OS-managed macOS /private/* prefixes when owned by root (uid 0).
    """
    parts = [p for p in root.split("/") if p]
    flags_dir = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0)
    cur_fd = os.open("/", flags_dir)
    try:
        for idx, seg in enumerate(parts):
            try:
                nxt_fd = os.open(seg, flags_dir | os.O_NOFOLLOW, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR, getattr(errno, "EMLINK", errno.ELOOP)):
                    st = os.lstat(seg, dir_fd=cur_fd)
                    if stat.S_ISLNK(st.st_mode):
                        # On macOS /etc -> private/etc, /tmp -> private/tmp, /var -> private/var (root-owned OS links)
                        if sys.platform == "darwin" and idx == 0 and st.st_uid == 0:
                            nxt_fd = os.open(seg, flags_dir, dir_fd=cur_fd)
                        else:
                            raise SafeFsError(f"Path outside allowed directories (symlinked root component '{seg}'): {root}")
                    else:
                        raise SafeFsError(f"Non-directory root component '{seg}': {root}")
                elif exc.errno == errno.ENOENT and create_root and idx == len(parts) - 1:
                    os.mkdir(seg, 0o755, dir_fd=cur_fd)
                    nxt_fd = os.open(seg, flags_dir | os.O_NOFOLLOW, dir_fd=cur_fd)
                elif exc.errno == errno.ENOENT:
                    raise SafeFsError(f"Target directory does not exist: {root}")
                else:
                    raise
            os.close(cur_fd)
            cur_fd = nxt_fd
        return cur_fd
    except Exception:
        os.close(cur_fd)
        raise


def _open_parent_fd(
    root: str,
    rel_segments: list[str],
    *,
    create_parents: bool = False,
) -> tuple[int, str]:
    """
    Traverse intermediate segments inside `root` strictly with O_NOFOLLOW | O_DIRECTORY.
    Returns (parent_fd, leaf_name). When rel_segments is empty (for root listing), returns (root_fd, "").
    """
    root_fd = _open_root_fd(root, create_root=create_parents)
    if not rel_segments:
        return root_fd, ""

    cur_fd = root_fd
    flags_dir = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    try:
        for seg in rel_segments[:-1]:
            try:
                nxt_fd = os.open(seg, flags_dir, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR, getattr(errno, "EMLINK", errno.ELOOP)):
                    raise SafeFsError(f"Symlink escape or non-directory component '{seg}' blocked under {root}")
                if exc.errno == errno.ENOENT and create_parents:
                    os.mkdir(seg, 0o755, dir_fd=cur_fd)
                    app_ids = _app_owner_ids(root)
                    if app_ids is not None:
                        os.chown(seg, app_ids[0], app_ids[1], dir_fd=cur_fd, follow_symlinks=False)
                    nxt_fd = os.open(seg, flags_dir, dir_fd=cur_fd)
                else:
                    raise
            os.close(cur_fd)
            cur_fd = nxt_fd
        return cur_fd, rel_segments[-1]
    except Exception:
        os.close(cur_fd)
        raise


def _app_owner_ids(dst_root: str) -> tuple[int, int] | None:
    """When running as root for /opt/logxal-apps, resolve `logxal` (uid, gid) so agent retains ownership (`AG-29`)."""
    if os.geteuid() != 0 or dst_root != "/opt/logxal-apps":
        return None
    try:
        import pwd

        pw = pwd.getpwnam("logxal")
        return pw.pw_uid, pw.pw_gid
    except Exception:
        return None


def _logxal_uid() -> int | None:
    try:
        import pwd

        return pwd.getpwnam("logxal").pw_uid
    except Exception:
        return None


def _default_file_mode(root: str, leaf_name: str, src_mode: int) -> int:
    if leaf_name == ".env" or leaf_name.startswith(".env."):
        return 0o600
    if root.startswith(("/etc/nginx", "/etc/caddy")):
        # Ensure nginx / caddy service users can read staged config files regardless of UMask=0077
        return 0o644
    return (stat.S_IMODE(src_mode) & 0o755) or 0o640


def _copy_file_fds(
    src_parent_fd: int,
    src_name: str,
    dst_parent_fd: int,
    dst_name: str,
    dst_root: str,
    *,
    preserve: bool = False,
    overwrite: bool = True,
) -> None:
    src_flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    try:
        src_fd = os.open(src_name, src_flags, dir_fd=src_parent_fd)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP)):
            raise SafeFsError(f"Refusing to follow symlink source: {src_name}")
        raise

    try:
        st_src = os.fstat(src_fd)
        if not stat.S_ISREG(st_src.st_mode):
            raise SafeFsError(f"Source '{src_name}' must be a regular file")

        dst_mode = _default_file_mode(dst_root, dst_name, st_src.st_mode)
        if preserve:
            dst_mode = stat.S_IMODE(st_src.st_mode) & 0o755

        # Reject existing destination symlink at leaf before replacing
        try:
            st_existing = os.lstat(dst_name, dir_fd=dst_parent_fd)
            if stat.S_ISLNK(st_existing.st_mode):
                raise SafeFsError(f"Refusing to overwrite symlink destination: {dst_name}")
            if stat.S_ISDIR(st_existing.st_mode):
                raise SafeFsError(f"Destination '{dst_name}' is a directory")
            if not overwrite:
                return
        except FileNotFoundError:
            pass

        dst_flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        if dst_root.startswith("/etc/nginx"):
            _validate_nginx_fd(src_fd, src_name)
        dst_fd = os.open(dst_name, dst_flags, dst_mode, dir_fd=dst_parent_fd)
        try:
            os.lseek(src_fd, 0, os.SEEK_SET)
            with os.fdopen(os.dup(src_fd), "rb") as fsrc, os.fdopen(os.dup(dst_fd), "wb") as fdst:
                shutil.copyfileobj(fsrc, fdst, length=65536)
            os.fchmod(dst_fd, dst_mode)
            if dst_root.startswith("/etc/nginx") and os.geteuid() == 0:
                os.fchown(dst_fd, 0, 0)
            app_ids = _app_owner_ids(dst_root)
            if app_ids is not None:
                os.fchown(dst_fd, app_ids[0], app_ids[1])
        finally:
            os.close(dst_fd)
    finally:
        os.close(src_fd)


def _copy_dir_fds(
    src_dir_fd: int,
    dst_dir_fd: int,
    dst_root: str,
    *,
    preserve: bool = False,
    overwrite: bool = True,
) -> None:
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    with os.fdopen(os.dup(src_dir_fd), "rb", closefd=True) as _:
        pass  # validate readable fd; listdir accepts fd on Linux/macOS Python 3.8+
    for entry in os.listdir(src_dir_fd):
        st = os.lstat(entry, dir_fd=src_dir_fd)
        if stat.S_ISLNK(st.st_mode):
            raise SafeFsError(f"Refusing to copy symlink '{entry}' during recursive copy")
        if stat.S_ISDIR(st.st_mode):
            try:
                sub_dst_fd = os.open(entry, dir_flags, dir_fd=dst_dir_fd)
            except FileNotFoundError:
                os.mkdir(entry, 0o755, dir_fd=dst_dir_fd)
                app_ids = _app_owner_ids(dst_root)
                if app_ids is not None:
                    os.chown(entry, app_ids[0], app_ids[1], dir_fd=dst_dir_fd, follow_symlinks=False)
                sub_dst_fd = os.open(entry, dir_flags, dir_fd=dst_dir_fd)
            sub_src_fd = os.open(entry, dir_flags, dir_fd=src_dir_fd)
            try:
                _copy_dir_fds(sub_src_fd, sub_dst_fd, dst_root, preserve=preserve, overwrite=overwrite)
            finally:
                os.close(sub_src_fd)
                os.close(sub_dst_fd)
        elif stat.S_ISREG(st.st_mode):
            _copy_file_fds(src_dir_fd, entry, dst_dir_fd, entry, dst_root, preserve=preserve, overwrite=overwrite)


def op_cp(args: list[str]) -> int:
    recursive = False
    force = True
    preserve = False
    overwrite = True
    paths: list[str] = []
    parsing_flags = True
    for arg in args:
        if parsing_flags and arg == "--":
            parsing_flags = False
            continue
        if parsing_flags and arg.startswith("-"):
            if arg in ("-r", "-R"):
                recursive = True
            elif arg == "-f":
                force = True
            elif arg == "-p":
                preserve = True
            elif arg == "-n":
                overwrite = False
            elif arg in ("-rf", "-fr"):
                recursive = True
                force = True
            else:
                raise SafeFsError(f"Disallowed flag for op_cp: {arg}")
        else:
            paths.append(arg)

    if len(paths) != 2:
        raise SafeFsError("op_cp requires exactly source and destination paths")

    src_raw, dst_raw = paths
    # Source may live in /tmp/ or /var/lib/logxal/tmp/ ONLY as a non-recursive single file (for staged root config writes).
    src_root, src_rel, _ = _validate_and_match_root(src_raw, MANAGED_ROOTS + STAGED_TMP_ROOTS)
    dst_root, dst_rel, _ = _validate_and_match_root(dst_raw, MANAGED_ROOTS)

    if src_root in STAGED_TMP_ROOTS and recursive:
        raise SafeFsError("Recursive copy from temporary staging directory is not allowed")

    src_parent_fd, src_leaf = _open_parent_fd(src_root, src_rel, create_parents=False)
    try:
        try:
            st_src = os.lstat(src_leaf, dir_fd=src_parent_fd)
        except OSError as exc:
            if exc.errno in (errno.ELOOP,):
                raise SafeFsError(f"Refusing to follow symlink source: {src_raw}")
            raise
        if stat.S_ISLNK(st_src.st_mode):
            raise SafeFsError(f"Refusing to copy symlink source: {src_raw}")
        if src_root in STAGED_TMP_ROOTS:
            if src_root == "/tmp" and not src_leaf.startswith("logxal_"):  # nosec B108  # noqa: S108
                raise SafeFsError("Temporary /tmp copy source must use logxal_ filename prefix")
            if os.geteuid() == 0:
                lx_uid = _logxal_uid()
                if lx_uid is not None and st_src.st_uid != lx_uid:
                    raise SafeFsError("Temporary staging copy source must be owned by logxal")

        # Open/create dst parent ONLY after verifying src exists and isn't a symlink
        dst_parent_fd, dst_leaf = _open_parent_fd(dst_root, dst_rel, create_parents=True)
        try:
            if stat.S_ISDIR(st_src.st_mode):
                if not recursive:
                    raise SafeFsError(f"Source '{src_raw}' is a directory; pass -r to copy directories")
                dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
                src_dir_fd = os.open(src_leaf, dir_flags, dir_fd=src_parent_fd)
                try:
                    try:
                        dst_dir_fd = os.open(dst_leaf, dir_flags, dir_fd=dst_parent_fd)
                    except FileNotFoundError:
                        os.mkdir(dst_leaf, 0o755, dir_fd=dst_parent_fd)
                        app_ids = _app_owner_ids(dst_root)
                        if app_ids is not None:
                            os.chown(dst_leaf, app_ids[0], app_ids[1], dir_fd=dst_parent_fd, follow_symlinks=False)
                        dst_dir_fd = os.open(dst_leaf, dir_flags, dir_fd=dst_parent_fd)
                    try:
                        _copy_dir_fds(src_dir_fd, dst_dir_fd, dst_root, preserve=preserve, overwrite=overwrite)
                    finally:
                        os.close(dst_dir_fd)
                finally:
                    os.close(src_dir_fd)
            else:
                # If dst is an existing directory, place inside it as dst_leaf/src_leaf
                try:
                    st_dst = os.lstat(dst_leaf, dir_fd=dst_parent_fd)
                    if stat.S_ISDIR(st_dst.st_mode):
                        dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
                        target_dir_fd = os.open(dst_leaf, dir_flags, dir_fd=dst_parent_fd)
                        try:
                            _copy_file_fds(
                                src_parent_fd, src_leaf, target_dir_fd, src_leaf,
                                dst_root, preserve=preserve, overwrite=overwrite and force,
                            )
                        finally:
                            os.close(target_dir_fd)
                        return 0
                except FileNotFoundError:
                    pass
                _copy_file_fds(
                    src_parent_fd, src_leaf, dst_parent_fd, dst_leaf,
                    dst_root, preserve=preserve, overwrite=overwrite and force,
                )
        finally:
            os.close(dst_parent_fd)
    finally:
        os.close(src_parent_fd)
    return 0


def op_mv(args: list[str]) -> int:
    overwrite = True
    paths: list[str] = []
    parsing_flags = True
    for arg in args:
        if parsing_flags and arg == "--":
            parsing_flags = False
            continue
        if parsing_flags and arg.startswith("-"):
            if arg == "-f":
                overwrite = True
            elif arg == "-n":
                overwrite = False
            else:
                raise SafeFsError(f"Disallowed flag for op_mv: {arg}")
        else:
            paths.append(arg)

    if len(paths) != 2:
        raise SafeFsError("op_mv requires exactly source and destination paths")

    src_raw, dst_raw = paths
    src_root, src_rel, _ = _validate_and_match_root(src_raw, MANAGED_ROOTS)
    dst_root, dst_rel, _ = _validate_and_match_root(dst_raw, MANAGED_ROOTS)

    src_parent_fd, src_leaf = _open_parent_fd(src_root, src_rel, create_parents=False)
    try:
        st_src = os.lstat(src_leaf, dir_fd=src_parent_fd)
        if stat.S_ISLNK(st_src.st_mode):
            raise SafeFsError(f"Refusing to move symlink source: {src_raw}")
        if dst_root.startswith("/etc/nginx"):
            if not src_root.startswith("/etc/nginx"):
                raise SafeFsError("Refusing to move non-nginx file directly into /etc/nginx; use op_cp instead")
            if not stat.S_ISREG(st_src.st_mode):
                raise SafeFsError(f"Refusing to move non-regular file into /etc/nginx: {src_raw}")
            chk_fd = os.open(
                src_leaf,
                os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
                dir_fd=src_parent_fd,
            )
            try:
                _validate_nginx_fd(chk_fd, src_leaf)
                if os.geteuid() == 0:
                    os.fchown(chk_fd, 0, 0)
            finally:
                os.close(chk_fd)

        dst_parent_fd, dst_leaf = _open_parent_fd(dst_root, dst_rel, create_parents=True)
        try:
            if not overwrite:
                try:
                    os.lstat(dst_leaf, dir_fd=dst_parent_fd)
                    return 0
                except FileNotFoundError:
                    pass
            else:
                try:
                    st_dst = os.lstat(dst_leaf, dir_fd=dst_parent_fd)
                    if stat.S_ISLNK(st_dst.st_mode):
                        raise SafeFsError(f"Refusing to overwrite symlink destination: {dst_raw}")
                except FileNotFoundError:
                    pass
            os.rename(src_leaf, dst_leaf, src_dir_fd=src_parent_fd, dst_dir_fd=dst_parent_fd)
        finally:
            os.close(dst_parent_fd)
    finally:
        os.close(src_parent_fd)
    return 0


def op_ln(args: list[str]) -> int:
    symbolic = False
    force = False
    paths: list[str] = []
    parsing_flags = True
    for arg in args:
        if parsing_flags and arg == "--":
            parsing_flags = False
            continue
        if parsing_flags and arg.startswith("-"):
            if arg == "-s":
                symbolic = True
            elif arg == "-f":
                force = True
            elif arg in ("-sf", "-fs"):
                symbolic = True
                force = True
            else:
                raise SafeFsError(f"Disallowed flag for op_ln: {arg}")
        else:
            paths.append(arg)

    if len(paths) != 2:
        raise SafeFsError("op_ln requires exactly target and link paths")
    # Hardlinks are never supported; op_ln exclusively creates symbolic links
    symbolic = True

    target_raw, link_raw = paths
    target_root, target_rel, target_norm = _validate_and_match_root(target_raw, LN_ALLOWED_ROOTS)
    link_root, link_rel, _ = _validate_and_match_root(link_raw, LN_ALLOWED_ROOTS)

    if link_root.startswith("/etc/nginx") and not target_root.startswith("/etc/nginx"):
        raise SafeFsError("Symlinks inside /etc/nginx may only target files within /etc/nginx")

    # Verify target parent hierarchy contains no symlinks
    target_parent_fd, target_leaf = _open_parent_fd(target_root, target_rel, create_parents=False)
    try:
        try:
            st_tgt = os.lstat(target_leaf, dir_fd=target_parent_fd)
            if stat.S_ISLNK(st_tgt.st_mode):
                raise SafeFsError(f"Refusing to chain symlink target: {target_raw}")
            if link_root.startswith("/etc/nginx") and stat.S_ISREG(st_tgt.st_mode):
                chk_fd = os.open(
                    target_leaf,
                    os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
                    dir_fd=target_parent_fd,
                )
                try:
                    _validate_nginx_fd(chk_fd, target_leaf)
                finally:
                    os.close(chk_fd)
        except FileNotFoundError:
            pass  # Target may be created after link creation or pre-checked
    finally:
        os.close(target_parent_fd)

    link_parent_fd, link_leaf = _open_parent_fd(link_root, link_rel, create_parents=True)
    try:
        try:
            st_existing = os.lstat(link_leaf, dir_fd=link_parent_fd)
            if stat.S_ISDIR(st_existing.st_mode):
                raise SafeFsError(f"Link destination '{link_raw}' is a directory")
            if force:
                os.unlink(link_leaf, dir_fd=link_parent_fd)
            else:
                raise SafeFsError(f"Link destination already exists: {link_raw}")
        except FileNotFoundError:
            pass
        os.symlink(target_norm, link_leaf, dir_fd=link_parent_fd)
    finally:
        os.close(link_parent_fd)
    return 0


def _rmtree_dir_fd(parent_fd: int, dir_name: str, current_dir_abs: str) -> None:
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    dfd = os.open(dir_name, dir_flags, dir_fd=parent_fd)
    sub_abs = posixpath.join(current_dir_abs, dir_name)
    try:
        for entry in os.listdir(dfd):
            st = os.lstat(entry, dir_fd=dfd)
            if stat.S_ISDIR(st.st_mode):
                _rmtree_dir_fd(dfd, entry, sub_abs)
            elif stat.S_ISLNK(st.st_mode):
                # Validate symlink does not escape before unlinking
                _validate_symlink_safe(dfd, entry, sub_abs)
                os.unlink(entry, dir_fd=dfd)
            else:
                os.unlink(entry, dir_fd=dfd)
    finally:
        os.close(dfd)
    os.rmdir(dir_name, dir_fd=parent_fd)


def _validate_symlink_safe(parent_fd: int, leaf_name: str, parent_dir_abs: str) -> None:
    link_target = os.readlink(leaf_name, dir_fd=parent_fd)
    # Symlinks inside nginx/caddy sites-enabled must resolve within MANAGED_ROOTS (not /etc/hosts, /)
    resolved = posixpath.normpath(
        link_target if link_target.startswith("/") else posixpath.join(parent_dir_abs, link_target)
    )
    if resolved in FORBIDDEN_EXACT or not any(resolved == r or resolved.startswith(r + "/") for r in MANAGED_ROOTS):
        raise SafeFsError(f"Symlink points outside allowed directories: {link_target}")


def op_rm(args: list[str]) -> int:
    recursive = False
    force = False
    remove_empty_dir = False
    paths: list[str] = []
    parsing_flags = True
    for arg in args:
        if parsing_flags and arg == "--":
            parsing_flags = False
            continue
        if parsing_flags and arg.startswith("-"):
            if arg == "-f":
                force = True
            elif arg in ("-r", "-R"):
                recursive = True
            elif arg in ("-rf", "-fr"):
                recursive = True
                force = True
            elif arg == "-d":
                remove_empty_dir = True
            else:
                raise SafeFsError(f"Disallowed flag for op_rm: {arg}")
        else:
            paths.append(arg)

    if not paths:
        raise SafeFsError("op_rm requires at least one target path")

    for target_raw in paths:
        target_root, target_rel, _ = _validate_and_match_root(target_raw, MANAGED_ROOTS)
        try:
            parent_fd, leaf = _open_parent_fd(target_root, target_rel, create_parents=False)
        except SafeFsError as exc:
            # Missing intermediate dir with -f? Only ignore ENOENT semantics if message is missing dir, never symlink/traversal!
            if force and "does not exist" in str(exc):
                continue
            raise
        except FileNotFoundError:
            if force:
                continue
            raise

        try:
            try:
                st = os.lstat(leaf, dir_fd=parent_fd)
            except FileNotFoundError:
                if force:
                    continue
                raise SafeFsError(f"Target does not exist: {target_raw}")

            parent_abs = posixpath.dirname(posixpath.join(target_root, *target_rel))
            if stat.S_ISLNK(st.st_mode):
                _validate_symlink_safe(parent_fd, leaf, parent_abs)
                os.unlink(leaf, dir_fd=parent_fd)
            elif stat.S_ISDIR(st.st_mode):
                if recursive:
                    _rmtree_dir_fd(parent_fd, leaf, parent_abs)
                elif remove_empty_dir:
                    os.rmdir(leaf, dir_fd=parent_fd)
                else:
                    raise SafeFsError(f"Refusing to remove directory without -r: {target_raw}")
            else:
                os.unlink(leaf, dir_fd=parent_fd)
        finally:
            os.close(parent_fd)
    return 0


def op_chmod(args: list[str]) -> int:
    if len(args) < 2:
        raise SafeFsError("Usage: op_chmod.sh <mode> <path>...")
    mode_str = args[0]
    if mode_str not in ALLOWED_CHMOD_MODES:
        raise SafeFsError(
            f"Disallowed chmod mode '{mode_str}'. Only 0600, 0640, 0644, 0750, 0755 are allowed."
        )
    mode_val = int(mode_str, 8)
    targets = [a for a in args[1:] if a != "--"]
    if not targets or any(t.startswith("-") for t in targets):
        raise SafeFsError("Flags are not permitted in op_chmod targets")

    no_follow_flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    for target_raw in targets:
        target_root, target_rel, _ = _validate_and_match_root(target_raw, MANAGED_ROOTS)
        parent_fd, leaf = _open_parent_fd(target_root, target_rel, create_parents=False)
        try:
            try:
                fd = os.open(leaf, no_follow_flags, dir_fd=parent_fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP)):
                    raise SafeFsError(f"Refusing to chmod symlink: {target_raw}")
                raise
            try:
                os.fchmod(fd, mode_val)
            finally:
                os.close(fd)
        finally:
            os.close(parent_fd)
    return 0


def _fmt_mode(mode: int) -> str:
    ftype = "-"
    if stat.S_ISDIR(mode):
        ftype = "d"
    elif stat.S_ISLNK(mode):
        ftype = "l"
    perms = [
        "r" if mode & stat.S_IRUSR else "-",
        "w" if mode & stat.S_IWUSR else "-",
        "x" if mode & stat.S_IXUSR else "-",
        "r" if mode & stat.S_IRGRP else "-",
        "w" if mode & stat.S_IWGRP else "-",
        "x" if mode & stat.S_IXGRP else "-",
        "r" if mode & stat.S_IROTH else "-",
        "w" if mode & stat.S_IWOTH else "-",
        "x" if mode & stat.S_IXOTH else "-",
    ]
    return ftype + "".join(perms)


def op_ls(args: list[str]) -> int:
    long_fmt = False
    show_all = False
    dir_only = False
    paths: list[str] = []
    parsing_flags = True
    for arg in args:
        if parsing_flags and arg == "--":
            parsing_flags = False
            continue
        if parsing_flags and arg.startswith("-"):
            if arg in ("-l", "-a", "-la", "-al", "-h", "-lh", "-lah", "-d"):
                if "l" in arg:
                    long_fmt = True
                if "a" in arg:
                    show_all = True
                if arg == "-d":
                    dir_only = True
            else:
                raise SafeFsError(f"Disallowed flag for op_ls: {arg}")
        else:
            paths.append(arg)

    if not paths:
        raise SafeFsError("op_ls requires at least one allowed target path")

    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    for target_raw in paths:
        target_root, target_rel, _ = _validate_and_match_root(
            target_raw, MANAGED_ROOTS, allow_exact_root=True
        )
        parent_fd, leaf = _open_parent_fd(target_root, target_rel, create_parents=False)
        try:
            if not leaf:
                entries = sorted(os.listdir(parent_fd))
                dir_fd = parent_fd
                close_dir = False
                st_target = os.fstat(parent_fd)
            else:
                st_target = os.lstat(leaf, dir_fd=parent_fd)
                if stat.S_ISLNK(st_target.st_mode):
                    raise SafeFsError(f"Refusing to follow symlink in op_ls: {target_raw}")
                if stat.S_ISDIR(st_target.st_mode) and not dir_only:
                    dir_fd = os.open(leaf, dir_flags, dir_fd=parent_fd)
                    close_dir = True
                    entries = sorted(os.listdir(dir_fd))
                else:
                    dir_fd = parent_fd
                    close_dir = False
                    entries = [leaf]
            try:
                if len(paths) > 1:
                    print(f"{target_raw}:")
                for entry in entries:
                    if not show_all and entry.startswith(".") and entries != [leaf]:
                        continue
                    st_e = os.lstat(entry, dir_fd=dir_fd)
                    if long_fmt:
                        mtime = datetime.fromtimestamp(st_e.st_mtime, tz=timezone.utc).strftime("%Y-%m-%d %H:%M")
                        print(f"{_fmt_mode(st_e.st_mode)} {st_e.st_uid} {st_e.st_gid} {st_e.st_size:>8} {mtime} {entry}")
                    else:
                        print(entry)
            finally:
                if close_dir:
                    os.close(dir_fd)
        finally:
            os.close(parent_fd)
    return 0


def main() -> int:
    if len(sys.argv) < 2:
        print("Error: _safe_fs requires operation name", file=sys.stderr)
        return 1
    op = sys.argv[1]
    op_args = sys.argv[2:]
    handlers = {
        "cp": op_cp,
        "mv": op_mv,
        "ln": op_ln,
        "rm": op_rm,
        "chmod": op_chmod,
        "ls": op_ls,
    }
    handler = handlers.get(op)
    if handler is None:
        print(f"Error: Unsupported safe_fs operation: {op}", file=sys.stderr)
        return 1
    try:
        return handler(op_args)
    except SafeFsError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
