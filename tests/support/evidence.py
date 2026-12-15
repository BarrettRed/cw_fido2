"""Test evidence recorder."""

from __future__ import annotations

import json
import os
import re
import secrets
import subprocess
from datetime import datetime, timezone
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[2]
EVIDENCE_DIR = ROOT_DIR / "artifacts" / "evidence"

_TC_RE = re.compile(r"test_tc_(\d+)")
_COMMIT_CACHE: str | None = None
_RUN_ID_CACHE: str | None = None


def get_evidence_dir() -> Path:
    """Return active evidence directory (EVIDENCE_DIR env override or artifacts/evidence)."""
    override = os.environ.get("EVIDENCE_DIR", "").strip()
    return Path(override) if override else EVIDENCE_DIR


def current_commit() -> str:
    """Return short git HEAD commit hash or 'unknown'."""
    global _COMMIT_CACHE
    if _COMMIT_CACHE is not None:
        return _COMMIT_CACHE
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=ROOT_DIR,
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
        _COMMIT_CACHE = out or "unknown"
    except (OSError, subprocess.SubprocessError):
        _COMMIT_CACHE = "unknown"
    return _COMMIT_CACHE


def get_run_id() -> str:
    """Return run identifier (EVIDENCE_RUN_ID env override or process-scoped ID)."""
    global _RUN_ID_CACHE
    env_run_id = os.environ.get("EVIDENCE_RUN_ID", "").strip()
    if env_run_id:
        return env_run_id
    if _RUN_ID_CACHE is None:
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        _RUN_ID_CACHE = f"{ts}-{secrets.token_hex(3)}"
    return _RUN_ID_CACHE


def extract_tc_id(node_name: str) -> str | None:
    """Extract canonical TC-NN identifier from a pytest item name."""
    match = _TC_RE.search(node_name)
    if not match:
        return None
    return f"TC-{int(match.group(1)):02d}"


def utc_now_iso() -> str:
    """Return current UTC timestamp formatted with microseconds."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def write_evidence(
    tc: str,
    *,
    result: str,
    started: str,
    finished: str,
    http_statuses: list[int],
    audit_events: list[str],
    notes: str = "",
) -> Path:
    """Write a test-case evidence JSON artifact to TC-NN.json."""
    out_dir = get_evidence_dir()
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{tc}.json"
    payload = {
        "tc": tc,
        "result": result,
        "started": started,
        "finished": finished,
        "commit": current_commit(),
        "run_id": get_run_id(),
        "http_statuses": http_statuses,
        "audit_events": audit_events,
        "notes": notes,
    }
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return path
