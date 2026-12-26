import argparse
import hashlib
import json
import os
import shlex
import subprocess
import sys

from utils.backup_crypto import (
    ALLOWED_TMP_ARTIFACT_PREFIXES as _DEFAULT_TMP_PREFIXES,
    BACKUP_STAGING_DIR,
    SUBPROCESS_MAX_OUTPUT_BYTES,
    compute_checksum,
    encrypt_file,
    fchmod_nofollow,
    get_backup_timeouts,
    open_readonly_nofollow,
    run_subprocess_bounded,
    scrub_backup_text,
    shred_file_nofollow,
    validate_tmp_artifact_path,
)
from utils.logger import get_logger

logger = get_logger("executor.backup")

ALLOWED_TMP_ARTIFACT_PREFIXES: tuple[str, ...] = _DEFAULT_TMP_PREFIXES
_REAL_SUBPROCESS_RUN = subprocess.run
_ALLOWED_DUMP_OPS = frozenset({"dump-pg", "dump-mysql", "dump-sqlite", "dump-volume"})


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
    """Validate that a temporary backup artifact path stays confined and non-symlinked."""
    return validate_tmp_artifact_path(path, allowed_prefixes=ALLOWED_TMP_ARTIFACT_PREFIXES)


def _shred_and_remove(path: str) -> None:
    """Overwrite temporary backup artifact bytes cleanly without following symlinks."""
    shred_file_nofollow(
        path,
        on_shred_error=lambda exc: logger.warning("temp_shred_warning", path=path, error=scrub_backup_text(str(exc))),
        on_remove_error=lambda exc: logger.warning("cleanup_failed", path=path, error=scrub_backup_text(str(exc))),
    )


def _run_cmd_capped(
    cmd: list[str],
    *,
    input_data: str | None = None,
    env: dict[str, str] | None = None,
    timeout: int = 600,
) -> subprocess.CompletedProcess:
    """Run subprocess with 64 KiB output cap while preserving `subprocess.run` mockability in tests."""
    if subprocess.run is _REAL_SUBPROCESS_RUN:
        return run_subprocess_bounded(
            cmd,
            input_data=input_data,
            env=env,
            timeout=timeout,
            max_output_bytes=SUBPROCESS_MAX_OUTPUT_BYTES,
            text=True,
        )
    res = subprocess.run(
        cmd,
        input=input_data,
        capture_output=True,
        text=True,
        env=env,
        shell=False,
        timeout=timeout,
    )
    if isinstance(getattr(res, "stdout", None), str) and len(res.stdout) > SUBPROCESS_MAX_OUTPUT_BYTES:
        res.stdout = res.stdout[:SUBPROCESS_MAX_OUTPUT_BYTES]
    if isinstance(getattr(res, "stderr", None), str) and len(res.stderr) > SUBPROCESS_MAX_OUTPUT_BYTES:
        res.stderr = res.stderr[:SUBPROCESS_MAX_OUTPUT_BYTES]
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


def _build_structured_dump_argv(
    *,
    op: str,
    target: str | None,
    output_file: str,
    uri_file: str | None,
    network: str | None,
) -> list[str]:
    if op not in _ALLOWED_DUMP_OPS:
        raise ValueError(f"Unsupported backup op: {op!r}")
    wrapper = _resolve_backup_ops_wrapper()
    argv: list[str] = ["sudo", "-n", wrapper, op, "--output", output_file]
    if op in ("dump-pg", "dump-mysql"):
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


def run_backup_flow(
    dump_cmd: str | None,
    encrypt_key: str | None,
    upload_url: str | None,
    output_file: str,
    db_uri: str | None = None,
    *,
    op: str | None = None,
    target: str | None = None,
    network: str | None = None,
):
    logger.info("starting_backup_flow", output_file=output_file, op=op or "legacy")
    if not encrypt_key or not upload_url:
        logger.error("backup_missing_required_secrets")
        sys.exit(1)

    secrets = (encrypt_key, db_uri, upload_url)
    encrypted_file = f"{output_file}.enc"
    uri_file: str | None = None
    try:
        _validate_tmp_artifact_path(output_file)
        _validate_tmp_artifact_path(encrypted_file)
    except ValueError as exc:
        logger.error("backup_invalid_artifact_path", error=scrub_backup_text(str(exc), secrets))
        sys.exit(1)

    cmd_timeout, transfer_timeout = get_backup_timeouts()
    old_umask = os.umask(0o077)
    try:
        # Ensure private staging parent exists before dumping
        out_parent = os.path.dirname(output_file)
        if out_parent == BACKUP_STAGING_DIR and not os.path.exists(out_parent):
            try:
                os.makedirs(out_parent, mode=0o700, exist_ok=True)
            except OSError:
                pass

        # 1. Run the dump command (preferring structured root-owned op_backup_ops.sh wrapper)
        logger.info("running_dump_cmd", structured=bool(op))
        dump_env = {k: v for k, v in os.environ.items() if not k.startswith("LOGXAL_")}
        if op:
            if db_uri:
                try:
                    uri_file = _write_uri_secret_file(output_file, db_uri)
                except Exception as exc:
                    logger.error("backup_uri_stage_failed", error=scrub_backup_text(str(exc), secrets))
                    sys.exit(1)
            try:
                exec_argv = _build_structured_dump_argv(
                    op=op,
                    target=target,
                    output_file=output_file,
                    uri_file=uri_file,
                    network=network,
                )
            except ValueError as exc:
                logger.error("backup_invalid_op", error=scrub_backup_text(str(exc), secrets))
                sys.exit(1)
        else:
            if not dump_cmd:
                logger.error("backup_missing_dump_cmd")
                sys.exit(1)
            if db_uri:
                dump_env["DB_URI"] = db_uri
            exec_argv = shlex.split(dump_cmd)

        try:
            result = _run_cmd_capped(
                exec_argv,
                env=dump_env,
                timeout=cmd_timeout,
            )
        except subprocess.TimeoutExpired as exc:
            logger.error(
                "dump_timed_out",
                timeout_seconds=cmd_timeout,
                stderr=scrub_backup_text(exc.stderr, secrets),
            )
            sys.exit(1)
        if result.returncode != 0:
            logger.error("dump_failed", stderr=scrub_backup_text(result.stderr, secrets))
            sys.exit(1)

        try:
            fchmod_nofollow(output_file, 0o600)
        except ValueError as exc:
            logger.error("backup_invalid_dump_output", error=scrub_backup_text(str(exc), secrets))
            sys.exit(1)

        # 2. Stream-encrypt the dump (LXBKv2, 4 MiB chunks) into a 0600 file
        logger.info("encrypting_dump")
        try:
            encrypt_file(output_file, encrypted_file, encrypt_key)
        except Exception as exc:
            logger.error("encryption_failed", error=scrub_backup_text(str(exc), secrets))
            sys.exit(1)

        # 3. Compute true SHA-256 checksum & size via chunked read (bounded RAM, no symlink follow)
        digest = hashlib.sha256()
        size_bytes = 0
        try:
            with open_readonly_nofollow(encrypted_file) as enc_fh:
                while True:
                    chunk = enc_fh.read(65536)
                    if not chunk:
                        break
                    digest.update(chunk)
                    size_bytes += len(chunk)
        except Exception as exc:
            logger.error("checksum_failed", error=scrub_backup_text(str(exc), secrets))
            sys.exit(1)
        checksum_sha256 = digest.hexdigest()

        # 4. Upload to S3 via presigned PUT URL (strict HTTPS-only, URL via stdin --config)
        logger.info("uploading_encrypted_dump", size_bytes=size_bytes)
        if "\n" in upload_url or "\r" in upload_url or not upload_url.startswith("https://"):
            logger.error("upload_invalid_url")
            sys.exit(1)
        escaped_url = upload_url.replace("\\", "\\\\").replace('"', '\\"')
        curl_cfg = f'url = "{escaped_url}"\n'
        try:
            upload_res = _run_cmd_capped(
                [
                    "curl",
                    "-fsS",
                    "-X",
                    "PUT",
                    "--upload-file",
                    encrypted_file,
                    "--proto",
                    "=https",
                    "--connect-timeout",
                    "15",
                    "--config",
                    "-",
                ],
                input_data=curl_cfg,
                timeout=transfer_timeout,
            )
        except subprocess.TimeoutExpired as exc:
            logger.error(
                "upload_timed_out",
                timeout_seconds=transfer_timeout,
                stderr=scrub_backup_text(exc.stderr, secrets),
            )
            sys.exit(1)
        if upload_res.returncode != 0:
            logger.error("upload_failed", stderr=scrub_backup_text(upload_res.stderr, secrets))
            sys.exit(1)

        logger.info(
            "backup_completed_successfully",
            size_bytes=size_bytes,
            checksum_sha256=checksum_sha256,
        )
        # Emit structured metadata marker parsed by backend Celery worker (replaces synthetic checksums)
        print(
            "LOGXAL_BACKUP_RESULT="
            + json.dumps({"checksum_sha256": checksum_sha256, "size_bytes": size_bytes})
        )
        sys.exit(0)
    finally:
        os.umask(old_umask)
        if uri_file:
            _shred_and_remove(uri_file)
        _shred_and_remove(output_file)
        _shred_and_remove(encrypted_file)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Logxal Agent Backup Executor")
    parser.add_argument("--op", required=False, default=None, help="Structured op_backup_ops subcommand")
    parser.add_argument("--target", required=False, default=None, help="Database name or host/volume target")
    parser.add_argument("--network", required=False, default=None, help="Scoped Docker network for containerized DB dump")
    parser.add_argument("--dump-cmd", required=False, default=None, help="Legacy command to run the dump")
    parser.add_argument("--encrypt-key", required=False, default=None, help="Hex-encoded encryption key")
    parser.add_argument("--upload-url", required=False, default=None, help="Presigned S3 PUT URL (https:// only)")
    parser.add_argument("--output-file", required=True, help="Path where the dump will be stored before encryption")
    parser.add_argument("--secrets-file", required=False, default=None, help="Ephemeral 0600 JSON secrets file")

    args = parser.parse_args()
    secrets_data: dict = {}
    if args.secrets_file and os.path.lexists(args.secrets_file):
        try:
            with open_readonly_nofollow(args.secrets_file) as sfh:
                secrets_data = json.load(sfh) or {}
        except Exception as exc:
            logger.error("backup_secrets_file_read_failed", error=scrub_backup_text(str(exc)))
            sys.exit(1)

    eff_key = args.encrypt_key or secrets_data.get("encrypt_key") or os.environ.get("LOGXAL_ENCRYPT_KEY")
    eff_url = args.upload_url or secrets_data.get("upload_url") or os.environ.get("LOGXAL_UPLOAD_URL")
    eff_db_uri = secrets_data.get("db_uri") or os.environ.get("DB_URI")
    run_backup_flow(
        args.dump_cmd,
        eff_key,
        eff_url,
        args.output_file,
        db_uri=eff_db_uri,
        op=args.op,
        target=args.target,
        network=args.network,
    )
