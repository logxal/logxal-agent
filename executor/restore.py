import argparse
import json
import os
import shlex
import subprocess
import sys

from utils.backup_crypto import (
    ALLOWED_TMP_ARTIFACT_PREFIXES as _DEFAULT_TMP_PREFIXES,
    BACKUP_STAGING_DIR,
    SUBPROCESS_MAX_OUTPUT_BYTES,
    decrypt_file,
    get_backup_timeouts,
    open_readonly_nofollow,
    run_subprocess_bounded,
    scrub_backup_text,
    shred_file_nofollow,
    validate_tmp_artifact_path,
)
from utils.logger import get_logger

logger = get_logger("executor.restore")

ALLOWED_TMP_ARTIFACT_PREFIXES: tuple[str, ...] = _DEFAULT_TMP_PREFIXES
_REAL_SUBPROCESS_RUN = subprocess.run
_ALLOWED_RESTORE_OPS = frozenset({"restore-pg", "restore-mysql", "restore-sqlite", "restore-volume"})


def _resolve_backup_ops_wrapper() -> str:
    installed = "/opt/logxal/logxal-agent/sudoers-ops/op_backup_ops.sh"
    if os.path.isfile(installed):
        return installed
    local = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "sudoers-ops",
        "op_backup_ops.sh",
    )
    return local if os.path.isfile(local) else installed


def _validate_tmp_artifact_path(path: str) -> str:
    """Validate that a temporary restore artifact path stays confined and non-symlinked."""
    return validate_tmp_artifact_path(path, allowed_prefixes=ALLOWED_TMP_ARTIFACT_PREFIXES)


def _shred_and_remove(path: str) -> None:
    """Zero-fill and remove temporary restore files in bounded chunks without following symlinks."""
    shred_file_nofollow(
        path,
        on_shred_error=lambda exc: logger.warning("temp_shred_warning", path=path, error=scrub_backup_text(str(exc))),
        on_remove_error=lambda exc: logger.warning("cleanup_failed", path=path, error=scrub_backup_text(str(exc))),
    )


def _run_cmd_capped(
    cmd: list[str],
    *,
    stdin=None,
    input_data: str | None = None,
    env: dict[str, str] | None = None,
    timeout: int = 600,
    text: bool = True,
) -> subprocess.CompletedProcess:
    """Run subprocess with 64 KiB output cap while preserving `subprocess.run` mockability in tests."""
    if subprocess.run is _REAL_SUBPROCESS_RUN:
        return run_subprocess_bounded(
            cmd,
            stdin=stdin,
            input_data=input_data,
            env=env,
            timeout=timeout,
            max_output_bytes=SUBPROCESS_MAX_OUTPUT_BYTES,
            text=text,
        )
    kwargs: dict = {
        "capture_output": True,
        "env": env,
        "shell": False,
        "timeout": timeout,
    }
    if text:
        kwargs["text"] = True
    if input_data is not None:
        kwargs["input"] = input_data
    elif stdin is not None:
        kwargs["stdin"] = stdin
    res = subprocess.run(cmd, **kwargs)
    for attr in ("stdout", "stderr"):
        val = getattr(res, attr, None)
        if isinstance(val, (str, bytes)) and len(val) > SUBPROCESS_MAX_OUTPUT_BYTES:
            setattr(res, attr, val[:SUBPROCESS_MAX_OUTPUT_BYTES])
    return res


def _write_uri_secret_file(output_file: str, db_uri: str) -> str:
    """Stage DB_URI inside a mode-0600 file next to output_file (never pass DB_URI in argv)."""
    uri_path = f"{output_file}.uri"
    _validate_tmp_artifact_path(uri_path)
    if os.path.islink(uri_path):
        raise ValueError(f"Refusing symlink uri secret path: {uri_path!r}")
    parent = os.path.dirname(uri_path)
    if parent:
        os.makedirs(parent, mode=0o700, exist_ok=True)
    fd = os.open(uri_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        os.fchmod(fh.fileno(), 0o600)
        fh.write(db_uri)
        fh.flush()
    return uri_path


def _build_structured_restore_argv(
    *,
    op: str,
    target: str | None,
    input_file: str,
    uri_file: str | None,
    network: str | None,
) -> list[str]:
    if op not in _ALLOWED_RESTORE_OPS:
        raise ValueError(f"Unsupported restore op: {op!r}")
    wrapper = _resolve_backup_ops_wrapper()
    argv: list[str] = ["sudo", "-n", wrapper, op, "--input", input_file]
    if op in ("restore-pg", "restore-mysql"):
        if uri_file:
            argv.extend(["--db-uri-file", uri_file])
            if network:
                argv.extend(["--network", network])
        elif target:
            argv.extend(["--db-name", target])
        else:
            raise ValueError(f"{op} requires --target or db_uri")
    else:
        if not target:
            raise ValueError(f"{op} requires --target")
        argv.extend(["--target", target])
    return argv


def run_restore_flow(
    restore_cmd: str | None,
    decrypt_key: str | None,
    download_url: str | None,
    output_file: str,
    db_uri: str | None = None,
    *,
    op: str | None = None,
    target: str | None = None,
    network: str | None = None,
):
    logger.info("starting_restore_flow", output_file=output_file, op=op or "legacy")
    if not decrypt_key or not download_url:
        logger.error("restore_missing_required_secrets")
        sys.exit(1)

    secrets = (decrypt_key, db_uri, download_url)
    encrypted_file = f"{output_file}.enc"
    uri_file: str | None = None
    in_path: str | None = None
    cmd_tokens: list[str] = []

    if not op:
        if not restore_cmd:
            logger.error("restore_missing_cmd")
            sys.exit(1)
        tokens = shlex.split(restore_cmd)
        if "<" in tokens and tokens[0] != "docker":
            red_idx = tokens.index("<")
            cmd_tokens = tokens[:red_idx]
            in_path = tokens[red_idx + 1] if red_idx + 1 < len(tokens) else output_file
        else:
            cmd_tokens = tokens

    try:
        _validate_tmp_artifact_path(output_file)
        _validate_tmp_artifact_path(encrypted_file)
        if in_path is not None:
            _validate_tmp_artifact_path(in_path)
    except ValueError as exc:
        logger.error("restore_invalid_artifact_path", error=scrub_backup_text(str(exc), secrets))
        sys.exit(1)

    cmd_timeout, transfer_timeout = get_backup_timeouts()
    old_umask = os.umask(0o077)

    try:
        out_parent = os.path.dirname(output_file)
        if out_parent == BACKUP_STAGING_DIR and not os.path.exists(out_parent):
            try:
                os.makedirs(out_parent, mode=0o700, exist_ok=True)
            except OSError:
                pass

        # 1. Download from S3 (strict HTTPS-only, URL via stdin --config, fail on HTTP errors)
        logger.info("downloading_encrypted_dump")
        if "\n" in download_url or "\r" in download_url or not download_url.startswith("https://"):
            logger.error("download_invalid_url")
            sys.exit(1)
        escaped_url = download_url.replace("\\", "\\\\").replace('"', '\\"')
        curl_cfg = f'url = "{escaped_url}"\n'
        try:
            result = _run_cmd_capped(
                ["curl", "-fsS", "-o", encrypted_file, "--proto", "=https", "--connect-timeout", "15", "--config", "-"],
                input_data=curl_cfg,
                timeout=transfer_timeout,
                text=True,
            )
        except subprocess.TimeoutExpired as exc:
            logger.error(
                "download_timed_out",
                timeout_seconds=transfer_timeout,
                stderr=scrub_backup_text(exc.stderr, secrets),
            )
            sys.exit(1)
        if result.returncode != 0:
            logger.error("download_failed", stderr=scrub_backup_text(result.stderr, secrets))
            sys.exit(1)

        # 2. Stream-decrypt the file (LXBKv2 or legacy v1)
        logger.info("decrypting_dump")
        try:
            decrypt_file(encrypted_file, output_file, decrypt_key)
        except Exception as exc:
            logger.error("decryption_failed", error=scrub_backup_text(str(exc), secrets))
            sys.exit(1)

        # 3. Run the restore command (preferring structured root-owned op_backup_ops.sh wrapper)
        logger.info("running_restore_cmd", structured=bool(op))
        restore_env = {k: v for k, v in os.environ.items() if not k.startswith("LOGXAL_")}

        if op:
            if db_uri:
                try:
                    uri_file = _write_uri_secret_file(output_file, db_uri)
                except Exception as exc:
                    logger.error("restore_uri_stage_failed", error=scrub_backup_text(str(exc), secrets))
                    sys.exit(1)
            try:
                exec_argv = _build_structured_restore_argv(
                    op=op,
                    target=target,
                    input_file=output_file,
                    uri_file=uri_file,
                    network=network,
                )
            except ValueError as exc:
                logger.error("restore_invalid_op", error=scrub_backup_text(str(exc), secrets))
                sys.exit(1)
            try:
                result = _run_cmd_capped(
                    exec_argv,
                    env=restore_env,
                    timeout=cmd_timeout,
                    text=True,
                )
            except subprocess.TimeoutExpired as exc:
                logger.error(
                    "restore_timed_out",
                    timeout_seconds=cmd_timeout,
                    stderr=scrub_backup_text(exc.stderr, secrets),
                    stdout=scrub_backup_text(exc.stdout, secrets),
                )
                sys.exit(1)
            stdout_txt = result.stdout or ""
            stderr_txt = result.stderr or ""
        elif in_path is not None:
            if db_uri:
                restore_env["DB_URI"] = db_uri
            try:
                _validate_tmp_artifact_path(in_path)
                in_fh = open_readonly_nofollow(in_path)
            except Exception as exc:
                logger.error("restore_invalid_input_file", error=scrub_backup_text(str(exc), secrets))
                sys.exit(1)
            with in_fh:
                try:
                    result = _run_cmd_capped(
                        cmd_tokens,
                        stdin=in_fh,
                        env=restore_env,
                        timeout=cmd_timeout,
                        text=False,
                    )
                except subprocess.TimeoutExpired as exc:
                    logger.error(
                        "restore_timed_out",
                        timeout_seconds=cmd_timeout,
                        stderr=scrub_backup_text(exc.stderr, secrets),
                        stdout=scrub_backup_text(exc.stdout, secrets),
                    )
                    sys.exit(1)
            stdout_txt = (result.stdout or b"").decode("utf-8", errors="replace") if isinstance(result.stdout, bytes) else (result.stdout or "")
            stderr_txt = (result.stderr or b"").decode("utf-8", errors="replace") if isinstance(result.stderr, bytes) else (result.stderr or "")
        else:
            if db_uri:
                restore_env["DB_URI"] = db_uri
            try:
                result = _run_cmd_capped(
                    cmd_tokens,
                    env=restore_env,
                    timeout=cmd_timeout,
                    text=True,
                )
            except subprocess.TimeoutExpired as exc:
                logger.error(
                    "restore_timed_out",
                    timeout_seconds=cmd_timeout,
                    stderr=scrub_backup_text(exc.stderr, secrets),
                    stdout=scrub_backup_text(exc.stdout, secrets),
                )
                sys.exit(1)
            stdout_txt = result.stdout or ""
            stderr_txt = result.stderr or ""

        if result.returncode != 0:
            logger.error(
                "restore_failed",
                stderr=scrub_backup_text(stderr_txt, secrets),
                stdout=scrub_backup_text(stdout_txt, secrets),
            )
            sys.exit(1)

        logger.info("restore_completed_successfully")
        sys.exit(0)
    finally:
        os.umask(old_umask)
        if uri_file:
            _shred_and_remove(uri_file)
        _shred_and_remove(output_file)
        _shred_and_remove(encrypted_file)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Logxal Agent Restore Executor")
    parser.add_argument("--op", required=False, default=None, help="Structured op_backup_ops subcommand")
    parser.add_argument("--target", required=False, default=None, help="Database name or host/volume target")
    parser.add_argument("--network", required=False, default=None, help="Scoped Docker network for containerized DB restore")
    parser.add_argument("--restore-cmd", required=False, default=None, help="Legacy command to run to restore the dump")
    parser.add_argument("--decrypt-key", required=False, default=None, help="Hex-encoded AES-GCM decryption key")
    parser.add_argument("--download-url", required=False, default=None, help="Presigned S3 GET URL (https:// only)")
    parser.add_argument("--output-file", required=True, help="Path to temporary decrypted output file")
    parser.add_argument("--secrets-file", required=False, default=None, help="Ephemeral 0600 JSON secrets file")

    args = parser.parse_args()
    secrets_data: dict = {}
    if args.secrets_file and os.path.lexists(args.secrets_file):
        try:
            with open_readonly_nofollow(args.secrets_file) as sfh:
                secrets_data = json.load(sfh) or {}
        except Exception as exc:
            logger.error("restore_secrets_file_read_failed", error=scrub_backup_text(str(exc)))
            sys.exit(1)

    eff_key = args.decrypt_key or secrets_data.get("decrypt_key") or os.environ.get("LOGXAL_DECRYPT_KEY")
    eff_url = args.download_url or secrets_data.get("download_url") or os.environ.get("LOGXAL_DOWNLOAD_URL")
    eff_db_uri = secrets_data.get("db_uri") or os.environ.get("DB_URI")

    run_restore_flow(
        restore_cmd=args.restore_cmd,
        decrypt_key=eff_key,
        download_url=eff_url,
        output_file=args.output_file,
        db_uri=eff_db_uri,
        op=args.op,
        target=args.target,
        network=args.network,
    )
