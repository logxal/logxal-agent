#!/usr/bin/env bash
# ==============================================================================
# Logxal Sudoers Operation: Confined Database & Volume Backup/Restore (AG-01)
# Security invariants:
# - Parameterized subcommands ONLY (dump-pg, dump-mysql, dump-sqlite, dump-volume,
#   restore-pg, restore-mysql, restore-sqlite, restore-volume) — ZERO raw shell strings.
# - NEVER uses `--network host`, `-v /tmp:/tmp`, or host-root bind mounts.
# - Stages all artifacts inside private `0700` `/var/lib/logxal/backup-staging/`
#   with strict realpath + symlink confinement.
# - Reads DB_URI from a `0600` file (never argv); runs confined containers with
#   `--cap-drop=ALL --security-opt=no-new-privileges --pids-limit=128 --memory=256m`.
# ==============================================================================
set -euo pipefail

umask 077

# P1-3: Escape logxal-agent.service / logxal-job-* cgroup into a transient root scope
if [[ -z "${LOGXAL_IN_SCOPE:-}" && "$(id -u)" -eq 0 ]] && command -v systemd-run >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
    if grep -qE "logxal-agent\.service|logxal-job-" /proc/self/cgroup 2>/dev/null; then
        SELF_PATH="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || echo "${BASH_SOURCE[0]}")"
        exec systemd-run \
            --wait --collect --pipe --quiet \
            --property=Type=oneshot \
            --property=StandardInput=null \
            --property=MemoryMax=512M --property=TasksMax=64 \
            --property=TimeoutStartSec=900s --property=TimeoutStopSec=15s \
            --property=KillMode=control-group \
            --setenv=LOGXAL_IN_SCOPE=1 \
            -- /bin/bash "$SELF_PATH" "$@" </dev/null
    fi
fi

if [[ $# -lt 1 ]]; then
    echo "Error: op_backup_ops requires a subcommand" >&2
    exit 1
fi

SUBCMD="$1"
shift

case "$SUBCMD" in
    dump-pg|dump-mysql|dump-sqlite|dump-volume|restore-pg|restore-mysql|restore-sqlite|restore-volume)
        ;;
    *)
        echo "Error: Disallowed op_backup_ops subcommand: $SUBCMD" >&2
        exit 1
        ;;
esac

# Hardcode staging directory when running as root; allow test override only when non-root.
if [[ "$(id -u)" -eq 0 ]]; then
    STAGING_DIR="/var/lib/logxal/backup-staging"
else
    STAGING_DIR="${LOGXAL_BACKUP_STAGING_DIR:-/var/lib/logxal/backup-staging}"
fi

_resolve_path() {
    local raw="$1"
    if command -v python3 >/dev/null 2>&1; then
        python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$raw" 2>/dev/null || true
    elif command -v realpath >/dev/null 2>&1; then
        realpath -m "$raw" 2>/dev/null || true
    else
        printf '%s' "$raw"
    fi
}

_ensure_staging_dir() {
    mkdir -p -m 0700 "$STAGING_DIR"
    if [[ -L "$STAGING_DIR" || ! -d "$STAGING_DIR" ]]; then
        echo "Error: Backup staging directory is invalid or a symlink: $STAGING_DIR" >&2
        exit 1
    fi
    if [[ "$(id -u)" -eq 0 ]] && id -u logxal >/dev/null 2>&1; then
        chown logxal:logxal "$STAGING_DIR"
    fi
    chmod 0700 "$STAGING_DIR"
}

_stage_input_immutable() {
    local src="$1"
    local dst="$2"
    python3 - "$src" "$dst" <<'PYEOF'
import os, shutil, sys
src_p, dst_p = sys.argv[1], sys.argv[2]
rflags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
wflags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
rfd = os.open(src_p, rflags)
try:
    st = os.fstat(rfd)
    if not os.path.isfile(src_p) or (st.st_mode & 0o170000) != 0o100000:
        raise OSError("Input is not a regular file")
    wfd = os.open(dst_p, wflags, 0o600)
    with os.fdopen(rfd, "rb") as rf, os.fdopen(wfd, "wb") as wf:
        rfd = -1
        shutil.copyfileobj(rf, wf, length=65536)
        wf.flush()
        os.fsync(wf.fileno())
finally:
    if rfd >= 0:
        os.close(rfd)
PYEOF
}

_publish_work_output() {
    local src="$1"
    local dst="$2"
    python3 - "$src" "$dst" <<'PYEOF'
import os, shutil, stat, sys
src_p, dst_p = sys.argv[1], sys.argv[2]
rflags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
wflags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
rfd = os.open(src_p, rflags)
try:
    st_r = os.fstat(rfd)
    if not stat.S_ISREG(st_r.st_mode):
        raise OSError("Staged backup output is not a regular file")
    wfd = os.open(dst_p, wflags, 0o600)
    try:
        st_w = os.fstat(wfd)
        if not stat.S_ISREG(st_w.st_mode):
            raise OSError("Destination backup output is not a regular file")
        with os.fdopen(rfd, "rb") as rf, os.fdopen(wfd, "wb") as wf:
            rfd = -1
            wfd = -1
            shutil.copyfileobj(rf, wf, length=65536)
            wf.flush()
            os.fsync(wf.fileno())
    finally:
        if wfd >= 0:
            os.close(wfd)
finally:
    if rfd >= 0:
        os.close(rfd)
PYEOF
    _handoff_output_file "$dst"
}

_validate_staging_file() {
    local raw="$1"
    local label="$2"
    if [[ -z "$raw" || "$raw" != /* || "$raw" == *".."* || "$raw" == *"/" ]]; then
        echo "Error: Invalid ${label} path: ${raw}" >&2
        exit 1
    fi
    if [[ -L "$raw" ]]; then
        echo "Error: Refusing symlink for ${label}: ${raw}" >&2
        exit 1
    fi
    local staging_real parent_real base_name
    staging_real="$(_resolve_path "$STAGING_DIR")"
    parent_real="$(_resolve_path "$(dirname "$raw")")"
    base_name="$(basename "$raw")"
    if [[ "$parent_real" != "$staging_real" ]]; then
        echo "Error: ${label} must reside directly inside ${STAGING_DIR}: ${raw}" >&2
        exit 1
    fi
    if [[ ! "$base_name" =~ ^logxal-[A-Za-z0-9._-]{1,160}$ ]]; then
        echo "Error: ${label} filename must match logxal-<safe>: ${base_name}" >&2
        exit 1
    fi
}

_validate_db_name() {
    local val="$1"
    if [[ ! "$val" =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$ ]]; then
        echo "Error: Invalid database identifier: ${val}" >&2
        exit 1
    fi
}

_validate_network() {
    local net="$1"
    local low
    low="$(printf '%s' "$net" | tr '[:upper:]' '[:lower:]')"
    if [[ -z "$low" || "$low" == "host" || "$low" == container:* || "$low" == "logxal-proxy-ctrl" || "$low" == *"socket-proxy"* ]]; then
        echo "Error: Forbidden Docker network for backup/restore: ${net}" >&2
        exit 1
    fi
    if [[ ! "$net" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$ ]]; then
        echo "Error: Invalid Docker network name: ${net}" >&2
        exit 1
    fi
}

_validate_host_target_path() {
    local raw="$1"
    if [[ -z "$raw" || "$raw" != /* || "$raw" == *".."* ]]; then
        echo "Error: Invalid host target path: ${raw}" >&2
        exit 1
    fi
    if [[ -L "$raw" ]]; then
        echo "Error: Refusing symlink target path: ${raw}" >&2
        exit 1
    fi
    local resolved low base
    resolved="$(_resolve_path "$raw")"
    low="$(printf '%s' "$resolved" | tr '[:upper:]' '[:lower:]')"
    base="$(basename "$low")"

    # Block denied system directories and sensitive credential files
    case "$low" in
        /etc|/etc/*|/root|/root/*|/proc|/proc/*|/sys|/sys/*|/dev|/dev/*|/boot|/boot/*|/usr|/usr/*|/bin|/bin/*|/sbin|/sbin/*|/lib|/lib/*|/lib64|/lib64/*|/var/log|/var/log/*|/var/run|/var/run/*|/run|/run/*|/var/lib/logxal|/var/lib/logxal/*|/var/lib/dpkg|/var/lib/dpkg/*|/var/lib/apt|/var/lib/apt/*|/var/lib/systemd|/var/lib/systemd/*)
            echo "Error: Forbidden system target path: ${raw}" >&2
            exit 1
            ;;
    esac
    if [[ "$low" == *"/.ssh/"* || "$low" == *"/.ssh" ]]; then
        echo "Error: Forbidden SSH target path: ${raw}" >&2
        exit 1
    fi
    case "$base" in
        .env|.env.*|config.env|*secrets.*|*id_rsa*|*id_ed25519*|*authorized_keys*|*.age|*.key|*.pem|*.p12|*.pfx)
            echo "Error: Forbidden sensitive file target: ${raw}" >&2
            exit 1
            ;;
    esac
    if [[ "$(id -u)" -ne 0 && -n "${LOGXAL_BACKUP_TEST_ROOT:-}" ]]; then
        local test_root
        test_root="$(_resolve_path "$LOGXAL_BACKUP_TEST_ROOT")"
        if [[ -n "$test_root" && ( "$resolved" == "${test_root}/"* || "$resolved" == "$test_root" ) ]]; then
            return 0
        fi
    fi
    # LOGXAL-065: Explicit allowed roots only (removed blanket /var/lib/*)
    case "$resolved" in
        /opt/logxal-apps/*|/var/lib/docker/volumes/*|/srv/*)
            ;;
        *)
            echo "Error: Target path outside allowed backup roots: ${raw} -> ${resolved}" >&2
            exit 1
            ;;
    esac
}

_validate_volume_name() {
    local vol="$1"
    if [[ ! "$vol" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$ ]]; then
        echo "Error: Invalid Docker volume name: ${vol}" >&2
        exit 1
    fi
}

_handoff_output_file() {
    local out_file="$1"
    if [[ -L "$out_file" || ! -f "$out_file" ]]; then
        echo "Error: Expected regular output artifact missing: ${out_file}" >&2
        exit 1
    fi
    chmod 0600 "$out_file"
    if [[ "$(id -u)" -eq 0 ]] && id -u logxal >/dev/null 2>&1; then
        chown logxal:logxal "$out_file"
    fi
}

_find_docker() {
    local bin="/usr/bin/docker"
    if [[ "$(id -u)" -ne 0 && -n "${LOGXAL_BACKUP_TEST_DOCKER_BIN:-}" ]]; then
        bin="$LOGXAL_BACKUP_TEST_DOCKER_BIN"
    elif [[ ! -x "$bin" ]]; then
        bin="$(command -v docker || true)"
    fi
    if [[ -z "$bin" || ! -x "$bin" ]]; then
        echo "Error: docker binary not found" >&2
        exit 1
    fi
    printf '%s' "$bin"
}

_validate_tar_archive() {
    local archive_file="$1"
    local target_dir="${2:-}"
    python3 - "$archive_file" "$target_dir" <<'PYEOF'
import os, posixpath, sys, tarfile

archive_path = sys.argv[1]
target_arg = sys.argv[2]
target_dir = os.path.realpath(target_arg) if target_arg.startswith("/") else None

with tarfile.open(archive_path, "r:*") as tf:
    for m in tf.getmembers():
        name = m.name or ""
        if "\x00" in name or name.startswith("/"):
            sys.stderr.write(f"Error: Unsafe archive member path: {name}\n")
            sys.exit(1)
        norm = posixpath.normpath(name)
        if norm == ".." or norm.startswith("../") or "/../" in norm:
            sys.stderr.write(f"Error: Unsafe archive member path: {name}\n")
            sys.exit(1)
        if m.isdev() or m.isfifo():
            sys.stderr.write(f"Error: Forbidden special file in archive: {name}\n")
            sys.exit(1)
        if target_dir is not None:
            dest = os.path.realpath(os.path.join(target_dir, name))
            if dest != target_dir and not dest.startswith(target_dir + os.sep):
                sys.stderr.write(f"Error: Archive member escapes target root: {name}\n")
                sys.exit(1)
        if m.issym() or m.islnk():
            link_target = m.linkname or ""
            if "\x00" in link_target or link_target.startswith("/"):
                sys.stderr.write(f"Error: Archive absolute link rejected: {name} -> {link_target}\n")
                sys.exit(1)
            base_rel = posixpath.dirname(norm) if m.issym() else ""
            rel_link = posixpath.normpath(posixpath.join(base_rel, link_target))
            if rel_link == ".." or rel_link.startswith("../") or "/../" in rel_link:
                sys.stderr.write(f"Error: Archive link escapes target root: {name} -> {link_target}\n")
                sys.exit(1)
            if target_dir is not None:
                base = os.path.dirname(dest) if m.issym() else target_dir
                resolved_link = os.path.realpath(os.path.join(base, link_target))
                if resolved_link != target_dir and not resolved_link.startswith(target_dir + os.sep):
                    sys.stderr.write(f"Error: Archive link escapes target root: {name} -> {link_target}\n")
                    sys.exit(1)
PYEOF
}

_resolve_default_docker_net() {
    local docker_bin="$1"
    local req_net="$2"
    if [[ -n "$req_net" ]]; then
        _validate_network "$req_net"
        printf '%s' "$req_net"
        return 0
    fi
    if "$docker_bin" network inspect logxal-net >/dev/null 2>&1; then
        printf '%s' "logxal-net"
    else
        printf '%s' "bridge"
    fi
}

_run_as_postgres() {
    if [[ "$(id -u)" -eq 0 ]] && id -u postgres >/dev/null 2>&1; then
        if command -v runuser >/dev/null 2>&1; then
            runuser -u postgres -- "$@"
        else
            su -s /bin/sh postgres -c '"$0" "$@"' -- "$@"
        fi
    else
        "$@"
    fi
}

# Parse strict option flags (no unknown flags or positional injection)
OUTPUT_FILE=""
INPUT_FILE=""
DB_NAME=""
DB_URI_FILE=""
TARGET=""
NETWORK=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --output)
            [[ $# -ge 2 ]] || { echo "Error: --output requires a value" >&2; exit 1; }
            OUTPUT_FILE="$2"
            shift 2
            ;;
        --input)
            [[ $# -ge 2 ]] || { echo "Error: --input requires a value" >&2; exit 1; }
            INPUT_FILE="$2"
            shift 2
            ;;
        --db-name)
            [[ $# -ge 2 ]] || { echo "Error: --db-name requires a value" >&2; exit 1; }
            DB_NAME="$2"
            shift 2
            ;;
        --db-uri-file)
            [[ $# -ge 2 ]] || { echo "Error: --db-uri-file requires a value" >&2; exit 1; }
            DB_URI_FILE="$2"
            shift 2
            ;;
        --target)
            [[ $# -ge 2 ]] || { echo "Error: --target requires a value" >&2; exit 1; }
            TARGET="$2"
            shift 2
            ;;
        --network)
            [[ $# -ge 2 ]] || { echo "Error: --network requires a value" >&2; exit 1; }
            NETWORK="$2"
            shift 2
            ;;
        *)
            echo "Error: Disallowed option in op_backup_ops: $1" >&2
            exit 1
            ;;
    esac
done

_ensure_staging_dir

# Private root-owned working directory for ephemeral container mounts and immutable
# restore inputs (SEC-C5 / SEC-H3). Helper containers with --cap-drop=ALL run as UID 0
# inside the container and cannot traverse 0700 logxal:logxal STAGING_DIR, while copying
# restore inputs into root-owned WORK_DIR prevents post-validation swap TOCTOU.
if [[ "$(id -u)" -eq 0 ]]; then
    WORK_BASE="/var/lib/logxal/backup-work"
    mkdir -p -m 0700 "$WORK_BASE"
    if [[ -L "$WORK_BASE" || ! -d "$WORK_BASE" ]]; then
        echo "Error: Backup work directory is invalid or a symlink: $WORK_BASE" >&2
        exit 1
    fi
    chown root:root "$WORK_BASE"
    chmod 0700 "$WORK_BASE"
else
    WORK_BASE="$STAGING_DIR"
fi
WORK_DIR="$(mktemp -d "${WORK_BASE}/.logxal_work_XXXXXX")"
chmod 0700 "$WORK_DIR"
trap 'rm -rf -- "${WORK_DIR:-}" "${MYSQL_CNF:-}"' EXIT

DB_URI=""
if [[ -n "$DB_URI_FILE" ]]; then
    _validate_staging_file "$DB_URI_FILE" "db-uri-file"
    if [[ ! -f "$DB_URI_FILE" ]]; then
        echo "Error: db-uri-file not found: $DB_URI_FILE" >&2
        exit 1
    fi
    DB_URI="$(cat "$DB_URI_FILE")"
    if [[ -z "$DB_URI" ]]; then
        echo "Error: db-uri-file is empty" >&2
        exit 1
    fi
fi

case "$SUBCMD" in
    dump-pg)
        _validate_staging_file "$OUTPUT_FILE" "output"
        if [[ -n "$DB_URI" ]]; then
            DOCKER_BIN="$(_find_docker)"
            NET_NAME="$(_resolve_default_docker_net "$DOCKER_BIN" "$NETWORK")"
            OUT_BASE="$(basename "$OUTPUT_FILE")"
            export DB_URI
            "$DOCKER_BIN" run --rm \
                --network "$NET_NAME" \
                --cap-drop=ALL \
                --security-opt=no-new-privileges \
                --pids-limit=128 \
                --memory=512m \
                -v "${WORK_DIR}:/staging" \
                -e DB_URI \
                postgres:17-alpine \
                sh -c 'pg_dump -Fc -d "$DB_URI" -f "/staging/$1"' -- "$OUT_BASE"
            _publish_work_output "${WORK_DIR}/${OUT_BASE}" "$OUTPUT_FILE"
        else
            [[ -n "$DB_NAME" ]] || { echo "Error: dump-pg requires --db-name or --db-uri-file" >&2; exit 1; }
            _validate_db_name "$DB_NAME"
            OUT_BASE="$(basename "$OUTPUT_FILE")"
            WORK_OUT="${WORK_DIR}/${OUT_BASE}"
            if ! _run_as_postgres pg_dump -Fc "$DB_NAME" > "$WORK_OUT"; then
                rm -f -- "$WORK_OUT"
                exit 1
            fi
            _publish_work_output "$WORK_OUT" "$OUTPUT_FILE"
        fi
        ;;

    restore-pg)
        _validate_staging_file "$INPUT_FILE" "input"
        [[ -f "$INPUT_FILE" ]] || { echo "Error: input file missing: $INPUT_FILE" >&2; exit 1; }
        IN_BASE="$(basename "$INPUT_FILE")"
        WORK_INPUT="${WORK_DIR}/${IN_BASE}"
        _stage_input_immutable "$INPUT_FILE" "$WORK_INPUT"
        if [[ -n "$DB_URI" ]]; then
            DOCKER_BIN="$(_find_docker)"
            NET_NAME="$(_resolve_default_docker_net "$DOCKER_BIN" "$NETWORK")"
            export DB_URI
            "$DOCKER_BIN" run --rm \
                --network "$NET_NAME" \
                --cap-drop=ALL \
                --security-opt=no-new-privileges \
                --pids-limit=128 \
                --memory=512m \
                -v "${WORK_DIR}:/staging:ro" \
                -e DB_URI \
                postgres:17-alpine \
                sh -c 'pg_restore --clean --if-exists --single-transaction -d "$DB_URI" "/staging/$1"' -- "$IN_BASE"
        else
            [[ -n "$DB_NAME" ]] || { echo "Error: restore-pg requires --db-name or --db-uri-file" >&2; exit 1; }
            _validate_db_name "$DB_NAME"
            _run_as_postgres pg_restore --clean --if-exists --single-transaction -d "$DB_NAME" < "$WORK_INPUT"
        fi
        ;;

    dump-mysql)
        _validate_staging_file "$OUTPUT_FILE" "output"
        if [[ -n "$DB_URI" ]]; then
            DOCKER_BIN="$(_find_docker)"
            NET_NAME="$(_resolve_default_docker_net "$DOCKER_BIN" "$NETWORK")"
            OUT_BASE="$(basename "$OUTPUT_FILE")"
            MYSQL_CNF="$(mktemp "${WORK_DIR}/.logxal_mysql_XXXXXX.cnf")"
            chmod 0600 "$MYSQL_CNF"
            MYSQL_DB="$(DB_URI="$DB_URI" MYSQL_CNF="$MYSQL_CNF" python3 - <<'PY'
import os, sys
from urllib.parse import urlsplit, unquote

uri = os.environ["DB_URI"].strip()
cnf_path = os.environ["MYSQL_CNF"]
parsed = urlsplit(uri)
if parsed.scheme.lower() not in ("mysql", "mysql2", "mariadb"):
    sys.stderr.write("Error: Unsupported MySQL URI scheme\n")
    sys.exit(1)
db_name = unquote((parsed.path or "").lstrip("/"))
if not db_name or "/" in db_name:
    sys.stderr.write("Error: MySQL URI must include a valid database name\n")
    sys.exit(1)
host = parsed.hostname or "127.0.0.1"
port = parsed.port or 3306
user = unquote(parsed.username or "")
password = unquote(parsed.password or "")

def _esc(val: str) -> str:
    return val.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "").replace("\r", "")

lines = ["[client]", f'host="{_esc(host)}"', f"port={int(port)}"]
if user:
    lines.append(f'user="{_esc(user)}"')
if password:
    lines.append(f'password="{_esc(password)}"')
with open(cnf_path, "w", encoding="utf-8") as fh:
    fh.write("\n".join(lines) + "\n")
os.chmod(cnf_path, 0o600)
print(db_name)
PY
)"
            CNF_BASE="$(basename "$MYSQL_CNF")"
            "$DOCKER_BIN" run --rm \
                --network "$NET_NAME" \
                --cap-drop=ALL \
                --security-opt=no-new-privileges \
                --pids-limit=128 \
                --memory=512m \
                -v "${WORK_DIR}:/staging" \
                mysql:8-debian \
                sh -c 'mysqldump --defaults-extra-file="/staging/$2" --single-transaction -r "/staging/$1" -- "$3"' -- "$OUT_BASE" "$CNF_BASE" "$MYSQL_DB"
            rm -f -- "$MYSQL_CNF"
            _publish_work_output "${WORK_DIR}/${OUT_BASE}" "$OUTPUT_FILE"
        else
            [[ -n "$DB_NAME" ]] || { echo "Error: dump-mysql requires --db-name or --db-uri-file" >&2; exit 1; }
            _validate_db_name "$DB_NAME"
            OUT_BASE="$(basename "$OUTPUT_FILE")"
            WORK_OUT="${WORK_DIR}/${OUT_BASE}"
            mysqldump --single-transaction -r "$WORK_OUT" -- "$DB_NAME"
            _publish_work_output "$WORK_OUT" "$OUTPUT_FILE"
        fi
        ;;

    restore-mysql)
        _validate_staging_file "$INPUT_FILE" "input"
        [[ -f "$INPUT_FILE" ]] || { echo "Error: input file missing: $INPUT_FILE" >&2; exit 1; }
        IN_BASE="$(basename "$INPUT_FILE")"
        WORK_INPUT="${WORK_DIR}/${IN_BASE}"
        _stage_input_immutable "$INPUT_FILE" "$WORK_INPUT"
        if [[ -n "$DB_URI" ]]; then
            DOCKER_BIN="$(_find_docker)"
            NET_NAME="$(_resolve_default_docker_net "$DOCKER_BIN" "$NETWORK")"
            MYSQL_CNF="$(mktemp "${WORK_DIR}/.logxal_mysql_XXXXXX.cnf")"
            chmod 0600 "$MYSQL_CNF"
            MYSQL_DB="$(DB_URI="$DB_URI" MYSQL_CNF="$MYSQL_CNF" python3 - <<'PY'
import os, sys
from urllib.parse import urlsplit, unquote

uri = os.environ["DB_URI"].strip()
cnf_path = os.environ["MYSQL_CNF"]
parsed = urlsplit(uri)
if parsed.scheme.lower() not in ("mysql", "mysql2", "mariadb"):
    sys.stderr.write("Error: Unsupported MySQL URI scheme\n")
    sys.exit(1)
db_name = unquote((parsed.path or "").lstrip("/"))
if not db_name or "/" in db_name:
    sys.stderr.write("Error: MySQL URI must include a valid database name\n")
    sys.exit(1)
host = parsed.hostname or "127.0.0.1"
port = parsed.port or 3306
user = unquote(parsed.username or "")
password = unquote(parsed.password or "")

def _esc(val: str) -> str:
    return val.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "").replace("\r", "")

lines = ["[client]", f'host="{_esc(host)}"', f"port={int(port)}"]
if user:
    lines.append(f'user="{_esc(user)}"')
if password:
    lines.append(f'password="{_esc(password)}"')
with open(cnf_path, "w", encoding="utf-8") as fh:
    fh.write("\n".join(lines) + "\n")
os.chmod(cnf_path, 0o600)
print(db_name)
PY
)"
            CNF_BASE="$(basename "$MYSQL_CNF")"
            "$DOCKER_BIN" run --rm \
                --network "$NET_NAME" \
                --cap-drop=ALL \
                --security-opt=no-new-privileges \
                --pids-limit=128 \
                --memory=512m \
                -v "${WORK_DIR}:/staging:ro" \
                mysql:8-debian \
                sh -c 'mysql --defaults-extra-file="/staging/$2" -- "$3" < "/staging/$1"' -- "$IN_BASE" "$CNF_BASE" "$MYSQL_DB"
            rm -f -- "$MYSQL_CNF"
        else
            [[ -n "$DB_NAME" ]] || { echo "Error: restore-mysql requires --db-name or --db-uri-file" >&2; exit 1; }
            _validate_db_name "$DB_NAME"
            mysql -- "$DB_NAME" < "$WORK_INPUT"
        fi
        ;;

    dump-sqlite)
        _validate_staging_file "$OUTPUT_FILE" "output"
        [[ -n "$TARGET" ]] || { echo "Error: dump-sqlite requires --target" >&2; exit 1; }
        _validate_host_target_path "$TARGET"
        [[ -f "$TARGET" && ! -L "$TARGET" ]] || { echo "Error: SQLite database file not found or symlink: $TARGET" >&2; exit 1; }
        OUT_BASE="$(basename "$OUTPUT_FILE")"
        WORK_OUT="${WORK_DIR}/${OUT_BASE}"
        python3 - "$TARGET" "$WORK_OUT" <<'PYEOF'
import os, sqlite3, sys

src_path, dst_path = sys.argv[1], sys.argv[2]
tmp_path = f"{dst_path}.tmp.{os.getpid()}"
src = None
dst = None
try:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp_path, flags, 0o600)
    os.close(fd)
    src = sqlite3.connect(src_path, timeout=30.0)
    dst = sqlite3.connect(tmp_path, timeout=30.0)
    src.backup(dst)
    dst.commit()
    dst.close()
    dst = None
    src.close()
    src = None
    with open(tmp_path, "rb") as fh:
        os.fsync(fh.fileno())
    os.chmod(tmp_path, 0o600)
    os.replace(tmp_path, dst_path)
    tmp_path = ""
finally:
    if dst is not None:
        dst.close()
    if src is not None:
        src.close()
    if tmp_path and os.path.exists(tmp_path):
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
PYEOF
        _publish_work_output "$WORK_OUT" "$OUTPUT_FILE"
        ;;

    restore-sqlite)
        _validate_staging_file "$INPUT_FILE" "input"
        [[ -f "$INPUT_FILE" ]] || { echo "Error: input file missing: $INPUT_FILE" >&2; exit 1; }
        [[ -n "$TARGET" ]] || { echo "Error: restore-sqlite requires --target" >&2; exit 1; }
        _validate_host_target_path "$TARGET"
        IN_BASE="$(basename "$INPUT_FILE")"
        WORK_INPUT="${WORK_DIR}/${IN_BASE}"
        _stage_input_immutable "$INPUT_FILE" "$WORK_INPUT"
        python3 - "$WORK_INPUT" "$TARGET" <<'PYEOF'
import os, shutil, stat, sys

src_path, dst_path = sys.argv[1], sys.argv[2]
abs_dst = os.path.abspath(dst_path)
dst_dir = os.path.dirname(abs_dst)
base_name = os.path.basename(abs_dst)
dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
cur_fd = os.open("/", dir_flags)
try:
    for part in [p for p in dst_dir.split("/") if p]:
        nxt = os.open(part, dir_flags, dir_fd=cur_fd)
        os.close(cur_fd)
        cur_fd = nxt
except OSError as exc:
    os.close(cur_fd)
    sys.stderr.write(f"Error: SQLite target parent directory invalid or contains symlink: {dst_dir} ({exc})\n")
    sys.exit(1)

orig_mode = 0o640
orig_uid = None
orig_gid = None
try:
    st = os.lstat(base_name, dir_fd=cur_fd)
    if stat.S_ISLNK(st.st_mode):
        os.close(cur_fd)
        sys.stderr.write(f"Error: Refusing symlink SQLite target: {dst_path}\n")
        sys.exit(1)
    orig_mode = stat.S_IMODE(st.st_mode)
    orig_uid = st.st_uid
    orig_gid = st.st_gid
except FileNotFoundError:
    pass

tmp_name = f".{base_name}.restore.{os.getpid()}"
flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
fd = -1
try:
    fd = os.open(tmp_name, flags, 0o600, dir_fd=cur_fd)
    with os.fdopen(fd, "wb") as out_fh, open(src_path, "rb") as in_fh:
        fd = -1
        shutil.copyfileobj(in_fh, out_fh, length=65536)
        out_fh.flush()
        os.fsync(out_fh.fileno())
    os.chmod(tmp_name, orig_mode, dir_fd=cur_fd)
    if os.geteuid() == 0 and orig_uid is not None and orig_gid is not None:
        os.chown(tmp_name, orig_uid, orig_gid, dir_fd=cur_fd)
    os.replace(tmp_name, base_name, src_dir_fd=cur_fd, dst_dir_fd=cur_fd)
    tmp_name = ""
    for suffix in ("-wal", "-shm", "-journal"):
        try:
            os.unlink(f"{base_name}{suffix}", dir_fd=cur_fd)
        except OSError:
            pass
    try:
        os.fsync(cur_fd)
    except OSError:
        pass
finally:
    if fd >= 0:
        try:
            os.close(fd)
        except OSError:
            pass
    if tmp_name:
        try:
            os.unlink(tmp_name, dir_fd=cur_fd)
        except OSError:
            pass
    os.close(cur_fd)
PYEOF
        ;;

    dump-volume)
        _validate_staging_file "$OUTPUT_FILE" "output"
        [[ -n "$TARGET" ]] || { echo "Error: dump-volume requires --target" >&2; exit 1; }
        if [[ "$TARGET" == /* ]]; then
            _validate_host_target_path "$TARGET"
            OUT_BASE="$(basename "$OUTPUT_FILE")"
            WORK_OUT="${WORK_DIR}/${OUT_BASE}"
            if [[ -d "$TARGET" ]]; then
                tar czf "$WORK_OUT" -C "$TARGET" -- .
            elif [[ -f "$TARGET" && ! -L "$TARGET" ]]; then
                TARGET_BASE="$(basename "$TARGET")"
                [[ "$TARGET_BASE" != -* ]] || { echo "Error: invalid target filename" >&2; exit 1; }
                tar czf "$WORK_OUT" -C "$(dirname "$TARGET")" -- "$TARGET_BASE"
            else
                echo "Error: dump-volume host target must be a regular file or directory" >&2
                exit 1
            fi
            _publish_work_output "$WORK_OUT" "$OUTPUT_FILE"
        else
            _validate_volume_name "$TARGET"
            DOCKER_BIN="$(_find_docker)"
            OUT_BASE="$(basename "$OUTPUT_FILE")"
            "$DOCKER_BIN" run --rm \
                --network=none \
                --cap-drop=ALL \
                --security-opt=no-new-privileges \
                --pids-limit=128 \
                --memory=512m \
                -v "${TARGET}:/vol:ro" \
                -v "${WORK_DIR}:/staging" \
                alpine:3.20 \
                tar czf "/staging/${OUT_BASE}" -C /vol .
            _publish_work_output "${WORK_DIR}/${OUT_BASE}" "$OUTPUT_FILE"
        fi
        ;;

    restore-volume)
        _validate_staging_file "$INPUT_FILE" "input"
        [[ -f "$INPUT_FILE" ]] || { echo "Error: input file missing: $INPUT_FILE" >&2; exit 1; }
        [[ -n "$TARGET" ]] || { echo "Error: restore-volume requires --target" >&2; exit 1; }
        IN_BASE="$(basename "$INPUT_FILE")"
        WORK_INPUT="${WORK_DIR}/${IN_BASE}"
        _stage_input_immutable "$INPUT_FILE" "$WORK_INPUT"
        if [[ "$TARGET" == /* ]]; then
            _validate_host_target_path "$TARGET"
            _validate_tar_archive "$WORK_INPUT" "$TARGET"
            python3 - "$WORK_INPUT" "$TARGET" <<'PYEOF'
import os, posixpath, shutil, stat, sys, tarfile

archive_path, target_root = sys.argv[1], os.path.abspath(sys.argv[2])
dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
root_fd = os.open("/", dir_flags)
try:
    for part in [p for p in target_root.split("/") if p]:
        nxt = os.open(part, dir_flags, dir_fd=root_fd)
        os.close(root_fd)
        root_fd = nxt
except OSError as exc:
    os.close(root_fd)
    sys.stderr.write(f"Error: Volume restore target invalid or symlink: {target_root} ({exc})\n")
    sys.exit(1)

def _open_sub_dir(parent_fd: int, rel_parts: list[str], create: bool) -> int:
    cur = os.dup(parent_fd)
    try:
        for seg in rel_parts:
            if not seg or seg in (".", ".."):
                continue
            try:
                nxt = os.open(seg, dir_flags, dir_fd=cur)
            except FileNotFoundError:
                if not create:
                    raise
                os.mkdir(seg, 0o755, dir_fd=cur)
                nxt = os.open(seg, dir_flags, dir_fd=cur)
            os.close(cur)
            cur = nxt
        return cur
    except Exception:
        os.close(cur)
        raise

try:
    with tarfile.open(archive_path, "r:*") as tf:
        for m in tf.getmembers():
            norm = posixpath.normpath(m.name or "")
            if not norm or norm == ".":
                continue
            parts = [p for p in norm.split("/") if p and p != "."]
            if not parts or any(p == ".." for p in parts):
                continue
            if m.isdir():
                dfd = _open_sub_dir(root_fd, parts, create=True)
                os.close(dfd)
            elif m.isfile():
                parent_fd = _open_sub_dir(root_fd, parts[:-1], create=True)
                try:
                    leaf = parts[-1]
                    try:
                        st = os.lstat(leaf, dir_fd=parent_fd)
                        if stat.S_ISLNK(st.st_mode):
                            os.unlink(leaf, dir_fd=parent_fd)
                    except FileNotFoundError:
                        pass
                    wflags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
                    wfd = os.open(leaf, wflags, 0o644, dir_fd=parent_fd)
                    with os.fdopen(wfd, "wb") as out_fh:
                        src_fh = tf.extractfile(m)
                        if src_fh is not None:
                            with src_fh:
                                shutil.copyfileobj(src_fh, out_fh, length=65536)
                finally:
                    os.close(parent_fd)
            elif m.issym():
                parent_fd = _open_sub_dir(root_fd, parts[:-1], create=True)
                try:
                    leaf = parts[-1]
                    try:
                        os.unlink(leaf, dir_fd=parent_fd)
                    except FileNotFoundError:
                        pass
                    os.symlink(m.linkname, leaf, dir_fd=parent_fd)
                finally:
                    os.close(parent_fd)
finally:
    os.close(root_fd)
PYEOF
        else
            _validate_volume_name "$TARGET"
            _validate_tar_archive "$WORK_INPUT" ""
            DOCKER_BIN="$(_find_docker)"
            "$DOCKER_BIN" run --rm \
                --network=none \
                --cap-drop=ALL \
                --security-opt=no-new-privileges \
                --pids-limit=128 \
                --memory=512m \
                -v "${TARGET}:/vol" \
                -v "${WORK_DIR}:/staging:ro" \
                alpine:3.20 \
                tar xzf "/staging/${IN_BASE}" -C /vol
        fi
        ;;
esac
