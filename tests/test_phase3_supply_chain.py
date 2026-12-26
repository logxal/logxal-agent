"""Phase 3 tests: pinned runtime deps, systemd unit parity/hardening, Ed25519 tamper-abort verification."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
import pytest

AGENT_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = AGENT_DIR.parent


def test_requirements_txt_strictly_pinned_and_clean():
    req_lines = [
        ln.split("#", 1)[0].strip()
        for ln in (AGENT_DIR / "requirements.txt").read_text().splitlines()
        if ln.split("#", 1)[0].strip()
    ]
    assert len(req_lines) == 10
    assert "PyYAML==6.0.2" in req_lines
    for line in req_lines:
        assert re.match(r"^[a-zA-Z0-9_-]+==\d+\.\d+\.\d+$", line), f"Unpinned runtime dep: {line}"
    joined = "\n".join(req_lines).lower()
    for forbidden in ("nuitka", "ordered-set", "pytest"):
        assert forbidden not in joined


def test_requirements_lock_exists_and_matches_requirements_txt():
    lock_path = AGENT_DIR / "requirements.lock"
    assert lock_path.is_file(), "requirements.lock must exist for --require-hashes installs"
    lock_text = lock_path.read_text(encoding="utf-8")
    assert "--hash=sha256:" in lock_text
    req_lines = [
        ln.split("#", 1)[0].strip()
        for ln in (AGENT_DIR / "requirements.txt").read_text(encoding="utf-8").splitlines()
        if ln.split("#", 1)[0].strip()
    ]
    normalized_lock = lock_text.lower()
    for req in req_lines:
        assert req.lower() in normalized_lock, f"{req} missing from requirements.lock"


def test_systemd_units_are_byte_identical_and_hardened():
    agent_unit = (AGENT_DIR / "logxal-agent.service").read_text()
    deploy_unit_path = REPO_ROOT / "deploy/systemd/logxal-agent.service"
    assert "RestartPreventExitStatus=78" in agent_unit
    if deploy_unit_path.is_file():
        assert agent_unit == deploy_unit_path.read_text()

    for required in (
        "MemoryHigh=128M",
        "MemoryMax=192M",
        "MemorySwapMax=0",
        "CPUQuota=30%",
        "TasksMax=48",
        "OOMScoreAdjust=-500",
        "UMask=0077",
        "ProtectKernelTunables=yes",
        "ProtectKernelModules=yes",
        "ProtectControlGroups=yes",
        "LockPersonality=yes",
        "PrivateDevices=yes",
        "RestrictNamespaces=yes",
        "Environment=TMPDIR=/var/lib/logxal/tmp",
    ):
        assert required in agent_unit


def test_release_public_key_is_valid_ed25519_and_rejects_tampered_bytes():
    pub_pem = (AGENT_DIR / "release-public.key").read_bytes().strip()
    pub = serialization.load_pem_public_key(pub_pem)
    assert isinstance(pub, ed25519.Ed25519PublicKey)

    # Roundtrip + 1-byte tamper rejection with an ephemeral keypair
    priv = ed25519.Ed25519PrivateKey.generate()
    pub_ephem = priv.public_key()
    archive = b"deterministic-logxal-agent-archive-payload"
    sig = priv.sign(archive)
    pub_ephem.verify(sig, archive)

    tampered = bytearray(archive)
    tampered[0] ^= 0xFF
    with pytest.raises(InvalidSignature):
        pub_ephem.verify(sig, bytes(tampered))


def test_update_and_install_scripts_fail_closed_and_syntax_valid():
    update_src = (AGENT_DIR / "update.sh").read_text()
    install_src = (AGENT_DIR / "install.sh").read_text()

    # Zero silent '|| true' bypasses on checksum/signature fetch in update.sh
    assert ".sha256\" -o /tmp/logxal-agent-update.tar.gz.sha256 2>/dev/null || true" not in update_src
    assert ".sig\" -o /tmp/logxal-agent-update.tar.gz.sig 2>/dev/null || true" not in update_src
    assert "SHA-256 checksum mismatch" in update_src
    assert "Ed25519 signature verification failed" in update_src

    # install.sh must not use stale install.logxal.io or unverified get.docker.com
    assert "install.logxal.io" not in install_src
    assert "get.docker.com" not in install_src
    assert "SHA-256 checksum mismatch" in install_src
    assert "Ed25519 release signature verification failed" in install_src

    # Verify bash -n syntax on all shell scripts
    scripts = [
        AGENT_DIR / "install.sh",
        AGENT_DIR / "update.sh",
        AGENT_DIR / "uninstall.sh",
        AGENT_DIR / "audit.sh",
        AGENT_DIR / "harden.sh",
        *sorted((AGENT_DIR / "sudoers-ops").glob("*.sh")),
    ]
    for script in scripts:
        proc = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True)
        assert proc.returncode == 0, f"bash -n failed for {script}: {proc.stderr}"


def test_open_source_community_health_files_present():
    for rel in (
        "LICENSE",
        "README.md",
        "SECURITY.md",
        "CONTRIBUTING.md",
        "CODE_OF_CONDUCT.md",
        "requirements-dev.txt",
        "release-public.key",
        ".github/PULL_REQUEST_TEMPLATE.md",
        ".github/ISSUE_TEMPLATE/bug_report.yml",
        ".github/ISSUE_TEMPLATE/feature_request.yml",
        ".github/workflows/ci.yml",
        ".github/workflows/release.yml",
    ):
        assert (AGENT_DIR / rel).is_file(), f"Missing open-source artifact: {rel}"
    # Dependabot config lives at the monorepo root so PRs are not opened on the read-only mirror.
    root_dependabot = REPO_ROOT / ".github/dependabot.yml"
    if (REPO_ROOT / ".github").is_dir():
        assert root_dependabot.is_file(), "Missing monorepo root .github/dependabot.yml"
    # Agent release changelog was consolidated into docs/architecture/technical-specs.md
    specs = REPO_ROOT / "docs/architecture/technical-specs.md"
    if specs.is_file():
        assert "### 2.16. Agent Release Changelog" in specs.read_text()
    assert "MIT License" in (AGENT_DIR / "LICENSE").read_text()
