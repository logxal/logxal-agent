import hashlib
import io
import os
import re
import stat
import struct
import subprocess
import threading
from collections.abc import Callable
from typing import BinaryIO

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from utils.redactor import REDACTED_MARKER, scrub_secrets

BACKUP_STAGING_DIR: str = "/var/lib/logxal/backup-staging"
ALLOWED_TMP_ARTIFACT_PREFIXES: tuple[str, ...] = (
    f"{BACKUP_STAGING_DIR}/logxal-",
    "/tmp/logxal-",  # noqa: S108  # nosec B108
)
SHRED_CHUNK_SIZE: int = 65536
SUBPROCESS_MAX_OUTPUT_BYTES: int = 64 * 1024
_NOFOLLOW_FLAG: int = getattr(os, "O_NOFOLLOW", 0)
_PRESIGNED_PARAM_RE = re.compile(
    r"(?i)(\b(?:X-Amz-Signature|X-Amz-Credential|X-Amz-Security-Token|Signature|AWSAccessKeyId)=)[^&\s'\"`)]+"
)

# Streaming chunked AEAD format (LXBKv2) — wire-compatible with backend app/utils/backup_encryption.py
BACKUP_V2_MAGIC: bytes = b"LXBKv2\x00\x00"
BACKUP_V2_HEADER_LEN: int = 8 + 16 + 8 + 4  # magic || salt || nonce_prefix || chunk_size (BE uint32)
BACKUP_V2_DEFAULT_CHUNK_SIZE: int = 4 * 1024 * 1024  # 4 MiB (bounded RAM for 512M cgroup)
BACKUP_V2_MAX_CHUNK_SIZE: int = 8 * 1024 * 1024
BACKUP_V2_HKDF_INFO: bytes = b"logxal-backup-v2"
BACKUP_V2_FRAME_HEADER_LEN: int = 5  # uint32 BE ct_len + uint8 is_final


def _parse_positive_int_env(var_name: str, default: int, *, max_value: int = 3600) -> int:
    raw = os.environ.get(var_name)
    if raw is None or not str(raw).strip():
        return default
    try:
        parsed = int(str(raw).strip())
    except ValueError:
        return default
    if parsed <= 0:
        return default
    return min(parsed, max_value)


def get_backup_timeouts() -> tuple[int, int]:
    """Return `(cmd_timeout_seconds, transfer_timeout_seconds)` from env with safe bounds."""
    return (
        _parse_positive_int_env("LOGXAL_BACKUP_CMD_TIMEOUT_SECONDS", 600, max_value=3600),
        _parse_positive_int_env("LOGXAL_BACKUP_TRANSFER_TIMEOUT_SECONDS", 300, max_value=1800),
    )


def _read_stream_capped(stream, max_bytes: int, bucket: list[bytes]) -> None:
    """Drain a subprocess pipe completely while retaining at most `max_bytes` in RAM."""
    if stream is None:
        return
    kept = 0
    chunks: list[bytes] = []
    try:
        while True:
            block = stream.read(8192)
            if not block:
                break
            if kept < max_bytes:
                remaining = max_bytes - kept
                piece = block[:remaining]
                chunks.append(piece)
                kept += len(piece)
    except Exception:
        pass
    finally:
        try:
            stream.close()
        except Exception:
            pass
    bucket.append(b"".join(chunks))


def run_subprocess_bounded(
    cmd: list[str],
    *,
    stdin=None,
    input_data: str | bytes | None = None,
    env: dict[str, str] | None = None,
    timeout: int = 600,
    max_output_bytes: int = SUBPROCESS_MAX_OUTPUT_BYTES,
    text: bool = True,
) -> subprocess.CompletedProcess:
    """Run a subprocess with shell=False and memory-bounded stdout/stderr capture.

    Prevents noisy pg_dump/pg_restore/curl stderr logs from exhausting the agent's
    512M cgroup while draining pipes so children never block on full pipe buffers.
    """
    stdin_arg = subprocess.PIPE if input_data is not None else stdin
    proc = subprocess.Popen(
        cmd,
        stdin=stdin_arg,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        shell=False,
    )

    out_bucket: list[bytes] = []
    err_bucket: list[bytes] = []
    t_out = threading.Thread(
        target=_read_stream_capped,
        args=(proc.stdout, max_output_bytes, out_bucket),
        daemon=True,
    )
    t_err = threading.Thread(
        target=_read_stream_capped,
        args=(proc.stderr, max_output_bytes, err_bucket),
        daemon=True,
    )
    t_out.start()
    t_err.start()

    if input_data is not None and proc.stdin is not None:
        payload = input_data.encode("utf-8") if isinstance(input_data, str) else input_data
        try:
            proc.stdin.write(payload)
            proc.stdin.flush()
        except BrokenPipeError:
            pass
        finally:
            try:
                proc.stdin.close()
            except Exception:
                pass

    try:
        rc = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.wait(timeout=5)
        except Exception:
            pass
        t_out.join(timeout=2)
        t_err.join(timeout=2)
        raw_out = out_bucket[0] if out_bucket else b""
        raw_err = err_bucket[0] if err_bucket else b""
        raise subprocess.TimeoutExpired(
            cmd=cmd,
            timeout=timeout,
            output=raw_out.decode("utf-8", errors="replace") if text else raw_out,
            stderr=raw_err.decode("utf-8", errors="replace") if text else raw_err,
        )

    t_out.join(timeout=5)
    t_err.join(timeout=5)
    raw_out = out_bucket[0] if out_bucket else b""
    raw_err = err_bucket[0] if err_bucket else b""
    if text:
        return subprocess.CompletedProcess(
            cmd,
            rc,
            stdout=raw_out.decode("utf-8", errors="replace"),
            stderr=raw_err.decode("utf-8", errors="replace"),
        )
    return subprocess.CompletedProcess(cmd, rc, stdout=raw_out, stderr=raw_err)


def open_readonly_nofollow(path: str):
    """Open an existing regular file read-only while refusing symlinks."""
    if os.path.islink(path):
        raise ValueError(f"Refusing to read symlink file: {path!r}")
    fd = os.open(path, os.O_RDONLY | _NOFOLLOW_FLAG)
    fh = os.fdopen(fd, "rb")
    try:
        st = os.fstat(fh.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Refusing non-regular input file: {path!r}")
        return fh
    except Exception:
        fh.close()
        raise


def fchmod_nofollow(path: str, mode: int = 0o600) -> None:
    """Apply restrictive file permissions without following symlinks."""
    if os.path.islink(path):
        raise ValueError(f"Refusing to chmod symlink file: {path!r}")
    if not os.path.exists(path):
        return
    fd = os.open(path, os.O_RDONLY | _NOFOLLOW_FLAG)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Refusing non-regular file for chmod: {path!r}")
        os.fchmod(fd, mode)
    finally:
        os.close(fd)


def validate_tmp_artifact_path(
    path: str,
    allowed_prefixes: tuple[str, ...] = ALLOWED_TMP_ARTIFACT_PREFIXES,
) -> str:
    """Validate that a temporary artifact path is confined, normalized, and non-symlinked."""
    if not isinstance(path, str) or not path or "\x00" in path:
        raise ValueError("Invalid temporary artifact path")
    normalized_slashes = path.replace("\\", "/")
    if normalized_slashes.endswith("/"):
        raise ValueError(f"Temporary artifact path must name a file: {path!r}")
    parts = normalized_slashes.split("/")
    if ".." in parts or "." in parts:
        raise ValueError(f"Temporary artifact path must not contain traversal segments: {path!r}")
    if os.path.normpath(path) != path:
        raise ValueError(f"Temporary artifact path must be normalized: {path!r}")

    matching_prefix = next((prefix for prefix in allowed_prefixes if path.startswith(prefix)), None)
    if matching_prefix is None:
        raise ValueError(f"Temporary artifact path outside allowed prefix: {path!r}")

    if os.path.islink(path):
        raise ValueError(f"Refusing symlink temporary artifact path: {path!r}")

    # Check intermediate directories created beneath the allowed base dir without
    # rejecting OS-level root symlinks (e.g. macOS /tmp -> /private/tmp).
    prefix_base_dir = os.path.dirname(matching_prefix.rstrip("/")) or "/"
    cur = os.path.dirname(path)
    while cur and cur != "/" and cur != prefix_base_dir:
        if os.path.islink(cur):
            raise ValueError(f"Refusing symlink parent directory in artifact path: {cur!r}")
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent

    if os.path.lexists(path) and not os.path.isfile(path):
        raise ValueError(f"Temporary artifact path is not a regular file: {path!r}")
    return path


def scrub_backup_text(text: str | bytes | None, extra_secrets: tuple[str | None, ...] = ()) -> str:
    """Scrub presigned URL query signatures, backup secrets, and credential patterns."""
    if text is None:
        return ""
    raw = text.decode("utf-8", errors="replace") if isinstance(text, bytes) else str(text)
    sanitized = _PRESIGNED_PARAM_RE.sub(lambda m: f"{m.group(1)}{REDACTED_MARKER}", raw)
    for secret in extra_secrets:
        if secret and len(secret) >= 6 and secret in sanitized:
            sanitized = sanitized.replace(secret, REDACTED_MARKER)
    return scrub_secrets(sanitized)


def shred_file_nofollow(
    path: str | None,
    *,
    chunk_size: int = SHRED_CHUNK_SIZE,
    on_shred_error: Callable[[Exception], None] | None = None,
    on_remove_error: Callable[[Exception], None] | None = None,
) -> None:
    """Zero-fill a regular file in bounded chunks without following symlinks, then unlink it."""
    if not path:
        return
    if os.path.islink(path):
        if on_shred_error is not None:
            on_shred_error(ValueError(f"Refusing to shred symlink: {path}"))
        return
    if not os.path.exists(path):
        return

    try:
        fd = os.open(path, os.O_RDWR | _NOFOLLOW_FLAG)
        with os.fdopen(fd, "r+b") as fh:
            st = os.fstat(fh.fileno())
            if stat.S_ISREG(st.st_mode) and st.st_size > 0:
                remaining = st.st_size
                zero_chunk = b"\x00" * min(remaining, chunk_size)
                while remaining > 0:
                    to_write = min(remaining, len(zero_chunk))
                    fh.write(zero_chunk if to_write == len(zero_chunk) else zero_chunk[:to_write])
                    remaining -= to_write
                fh.flush()
                os.fsync(fh.fileno())
    except Exception as exc:
        if on_shred_error is not None:
            on_shred_error(exc)

    if os.path.islink(path):
        return
    try:
        os.remove(path)
    except FileNotFoundError:
        pass
    except Exception as exc:
        if on_remove_error is not None:
            on_remove_error(exc)


def _read_exact(stream: BinaryIO, length: int) -> bytes:
    buf = bytearray()
    while len(buf) < length:
        chunk = stream.read(length - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def _derive_v2_key(key: bytes, salt: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=BACKUP_V2_HKDF_INFO,
    ).derive(key)


def _open_private_write_nofollow(path: str):
    """Open output file mode 0600 for binary writing while refusing symlinks."""
    if os.path.islink(path):
        raise ValueError(f"Refusing to write symlink file: {path!r}")
    old_umask = os.umask(0o077)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | _NOFOLLOW_FLAG, 0o600)
        fh = os.fdopen(fd, "wb")
        os.fchmod(fh.fileno(), 0o600)
        return fh
    finally:
        os.umask(old_umask)


def encrypt_backup_stream(
    src: BinaryIO,
    dst: BinaryIO,
    key: bytes,
    *,
    chunk_size: int = BACKUP_V2_DEFAULT_CHUNK_SIZE,
) -> int:
    """Stream-encrypt `src` into `dst` using chunked AES-256-GCM (`LXBKv2`).

    Wire format (identical to backend `app/utils/backup_encryption.py`):
      header = b"LXBKv2\\x00\\x00" (8B) || salt (16B) || nonce_prefix (8B) || chunk_size (uint32 BE)
      frame  = ct_len (uint32 BE) || is_final (uint8: 0|1) || ciphertext_with_tag
      nonce  = nonce_prefix || chunk_index (uint32 BE)
      aad    = chunk_index (uint32 BE) || is_final (uint8)
    """
    if chunk_size < 4096 or chunk_size > BACKUP_V2_MAX_CHUNK_SIZE:
        raise ValueError(f"chunk_size must be between 4096 and {BACKUP_V2_MAX_CHUNK_SIZE}")

    salt = os.urandom(16)
    nonce_prefix = os.urandom(8)
    aesgcm = AESGCM(_derive_v2_key(key, salt))

    header = BACKUP_V2_MAGIC + salt + nonce_prefix + struct.pack(">I", chunk_size)
    dst.write(header)
    written = len(header)

    chunk_index = 0
    current = src.read(chunk_size)
    if not current:
        nonce = nonce_prefix + struct.pack(">I", 0)
        aad = struct.pack(">IB", 0, 1)
        ct = aesgcm.encrypt(nonce, b"", aad)
        frame = struct.pack(">IB", len(ct), 1) + ct
        dst.write(frame)
        return written + len(frame)

    while True:
        nxt = src.read(chunk_size)
        is_final = 1 if not nxt else 0
        if chunk_index >= 0xFFFFFFFF:
            raise ValueError("Backup stream exceeded maximum chunk count")
        nonce = nonce_prefix + struct.pack(">I", chunk_index)
        aad = struct.pack(">IB", chunk_index, is_final)
        ct = aesgcm.encrypt(nonce, current, aad)
        frame_hdr = struct.pack(">IB", len(ct), is_final)
        dst.write(frame_hdr)
        dst.write(ct)
        written += len(frame_hdr) + len(ct)
        if is_final:
            break
        chunk_index += 1
        current = nxt
    return written


_V1_STREAM_CHUNK_BYTES = 65536


def _truncate_stream_safely(dst: BinaryIO) -> None:
    """Best-effort erase unauthenticated output if stream decryption aborts."""
    try:
        dst.seek(0)
        dst.truncate(0)
    except Exception:
        pass


def _decrypt_v1_stream(src: BinaryIO, prefix: bytes, dst: BinaryIO, key: bytes) -> int:
    """Stream-decrypt legacy v1 AES-256-GCM backups in 64 KiB chunks with 16-byte sliding tag."""
    need_hdr = 28 - len(prefix)
    header_rest = _read_exact(src, need_hdr) if need_hdr > 0 else b""
    hdr = prefix + header_rest
    if len(hdr) < 28:
        raise ValueError("Encrypted backup payload is truncated or malformed")

    salt = hdr[:16]
    nonce = hdr[16:28]
    derived_key = hashlib.pbkdf2_hmac("sha256", key, salt, 100000, dklen=32)
    decryptor = Cipher(algorithms.AES(derived_key), modes.GCM(nonce)).decryptor()

    tail = b""
    total_plain = 0
    try:
        while True:
            chunk = src.read(_V1_STREAM_CHUNK_BYTES)
            if not chunk:
                break
            buf = tail + chunk
            if len(buf) > 16:
                ct_part = buf[:-16]
                tail = buf[-16:]
                pt = decryptor.update(ct_part)
                if pt:
                    dst.write(pt)
                    total_plain += len(pt)
            else:
                tail = buf

        if len(tail) != 16:
            raise ValueError("Encrypted backup payload is truncated or malformed")

        rem = decryptor.finalize_with_tag(tail)
        if rem:
            dst.write(rem)
            total_plain += len(rem)
        return total_plain
    except Exception:
        _truncate_stream_safely(dst)
        raise


def _decrypt_v1_bytes(encrypted_data: bytes, key: bytes) -> bytes:
    """Legacy single-buffer v1 decryption wrapper delegating to streaming decryptor."""
    if not isinstance(encrypted_data, (bytes, bytearray)) or len(encrypted_data) < 44:
        raise ValueError("Encrypted backup payload is truncated or malformed")
    src = io.BytesIO(bytes(encrypted_data))
    out = io.BytesIO()
    prefix = _read_exact(src, len(BACKUP_V2_MAGIC))
    _decrypt_v1_stream(src, prefix, out, key)
    return out.getvalue()


def decrypt_backup_stream(src: BinaryIO, dst: BinaryIO, key: bytes) -> int:
    """Stream-decrypt an `LXBKv2` (or legacy v1) backup stream into `dst`."""
    prefix = _read_exact(src, len(BACKUP_V2_MAGIC))
    if prefix != BACKUP_V2_MAGIC:
        # Stream legacy v1 backups in 64 KiB chunks instead of buffering full payload in RAM
        return _decrypt_v1_stream(src, prefix, dst, key)

    header_rest = _read_exact(src, BACKUP_V2_HEADER_LEN - len(BACKUP_V2_MAGIC))
    if len(header_rest) != BACKUP_V2_HEADER_LEN - len(BACKUP_V2_MAGIC):
        raise ValueError("Truncated v2 backup header")

    salt = header_rest[:16]
    nonce_prefix = header_rest[16:24]
    (chunk_size,) = struct.unpack(">I", header_rest[24:28])
    if chunk_size < 4096 or chunk_size > BACKUP_V2_MAX_CHUNK_SIZE:
        raise ValueError("Invalid chunk_size in v2 backup header")

    aesgcm = AESGCM(_derive_v2_key(key, salt))
    chunk_index = 0
    total_plain = 0
    saw_final = False

    while True:
        frame_hdr = _read_exact(src, BACKUP_V2_FRAME_HEADER_LEN)
        if not frame_hdr:
            break
        if len(frame_hdr) != BACKUP_V2_FRAME_HEADER_LEN:
            raise ValueError("Truncated v2 backup frame header")
        ct_len, is_final = struct.unpack(">IB", frame_hdr)
        if is_final not in (0, 1):
            raise ValueError("Invalid v2 backup final flag")
        if ct_len < 16 or ct_len > chunk_size + 16:
            raise ValueError("Invalid v2 backup ciphertext chunk length")
        ct = _read_exact(src, ct_len)
        if len(ct) != ct_len:
            raise ValueError("Truncated v2 backup ciphertext frame")
        nonce = nonce_prefix + struct.pack(">I", chunk_index)
        aad = struct.pack(">IB", chunk_index, is_final)
        pt = aesgcm.decrypt(nonce, ct, aad)
        dst.write(pt)
        total_plain += len(pt)
        chunk_index += 1
        if is_final == 1:
            saw_final = True
            if src.read(1):
                raise ValueError("Unexpected trailing data after final v2 backup chunk")
            break

    if not saw_final:
        raise ValueError("Missing final chunk in v2 backup stream")
    return total_plain


def encrypt_backup(
    data: bytes,
    key: bytes,
    *,
    chunk_size: int = BACKUP_V2_DEFAULT_CHUNK_SIZE,
) -> bytes:
    """Encrypt backup data with streaming chunked AES-256-GCM (`LXBKv2`)."""
    out = io.BytesIO()
    encrypt_backup_stream(io.BytesIO(data), out, key, chunk_size=chunk_size)
    return out.getvalue()


def decrypt_backup(encrypted_data: bytes, key: bytes) -> bytes:
    """Decrypt `LXBKv2` or legacy v1 backup data."""
    if not isinstance(encrypted_data, (bytes, bytearray)):
        raise ValueError("Encrypted backup payload is truncated or malformed")
    raw = bytes(encrypted_data)
    if raw.startswith(BACKUP_V2_MAGIC):
        out = io.BytesIO()
        decrypt_backup_stream(io.BytesIO(raw), out, key)
        return out.getvalue()
    return _decrypt_v1_bytes(raw, key)


def compute_checksum(data: bytes) -> str:
    """Compute SHA-256 checksum for integrity verification."""
    return hashlib.sha256(data).hexdigest()


def encrypt_file(
    input_path: str,
    output_path: str,
    key_hex: str,
    *,
    chunk_size: int = BACKUP_V2_DEFAULT_CHUNK_SIZE,
) -> None:
    """Stream-encrypt a regular file (LXBKv2, 4 MiB chunks) into a mode 0600 file without following symlinks."""
    key = bytes.fromhex(key_hex)
    with open_readonly_nofollow(input_path) as src_fh:
        with _open_private_write_nofollow(output_path) as dst_fh:
            encrypt_backup_stream(src_fh, dst_fh, key, chunk_size=chunk_size)
            dst_fh.flush()
            os.fsync(dst_fh.fileno())


def decrypt_file(input_path: str, output_path: str, key_hex: str) -> None:
    """Atomically stream-decrypt an LXBKv2 (or legacy v1) file into a mode 0600 file.

    Decrypts to a private staging sibling first and promotes via `os.replace()`
    only after AEAD authentication completes, preventing unauthenticated plaintext
    exposure on `InvalidTag` or truncated input.
    """
    if os.path.islink(output_path):
        raise ValueError(f"Refusing to write symlink output file: {output_path!r}")
    key = bytes.fromhex(key_hex)
    tmp_path = f"{output_path}.dec.{os.getpid()}.tmp"
    if os.path.lexists(tmp_path):
        os.unlink(tmp_path)
    try:
        with open_readonly_nofollow(input_path) as src_fh:
            with _open_private_write_nofollow(tmp_path) as dst_fh:
                decrypt_backup_stream(src_fh, dst_fh, key)
                dst_fh.flush()
                os.fsync(dst_fh.fileno())
        os.replace(tmp_path, output_path)
    except Exception:
        shred_file_nofollow(tmp_path)
        raise
