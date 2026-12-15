"""Audit log with a SHA-256 hash chain and HMAC head anchor."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sys
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.orm import Session as DbSession
from sqlalchemy.orm import sessionmaker

from app.core.clock import Clock
from app.db.models import AuditLog

GENESIS = "0" * 64
ADVISORY_KEY = 0x46494432  # "FID2"

LEVELS = ("info", "warn", "high", "critical")

DEFAULT_LEVELS: dict[str, str] = {
    "auth.success": "info",
    "auth.fail.challenge": "warn",
    "auth.fail.origin": "high",
    "auth.fail.up": "warn",
    "auth.fail.uv": "warn",
    "auth.fail.be": "high",
    "auth.fail.credential": "warn",
    "auth.fail.signature": "high",
    "auth.fail.counter": "high",
    "auth.fail.user_disabled": "warn",
    "auth.fail.breakglass_closed": "high",
    "auth.fail.rate_limited": "warn",
    "reg.success": "info",
    "reg.reject.origin": "high",
    "reg.reject.be": "warn",
    "reg.reject.aaguid": "warn",
    "reg.reject.attestation": "warn",
    "stepup.success": "info",
    "stepup.fail.origin": "high",
    "stepup.fail.be": "high",
    "stepup.fail.signature": "high",
    "stepup.fail.counter": "high",
    "session.created": "info",
    "session.revoked": "info",
    "user.create": "info",
    "user.disable": "info",
    "invite.create": "info",
    "token.revoke": "info",
    "token.clear_suspect": "warn",
    "aaguid.change": "warn",
    "breakglass.request": "critical",
    "breakglass.approve": "critical",
    "breakglass.use": "critical",
    "breakglass.expired": "warn",
    "audit.verify": "info",
    "portal.switching_order": "info",
    "compare.totp.success": "info",
    "compare.totp.fail": "warn",
}


def level_for(event: str) -> str:
    if event in DEFAULT_LEVELS:
        return DEFAULT_LEVELS[event]
    if ".fail." in event or ".reject." in event:
        return "warn"
    return "info"


def format_ts(ts: datetime) -> str:
    return ts.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def hashable_record(row: AuditLog | dict[str, Any]) -> dict[str, Any]:
    get = (lambda k: row[k]) if isinstance(row, dict) else (lambda k: getattr(row, k))
    ts = get("ts")
    return {
        "id": int(get("id")),
        "ts": ts if isinstance(ts, str) else format_ts(ts),
        "level": get("level"),
        "event": get("event"),
        "user_id": get("user_id"),
        "actor_id": get("actor_id"),
        "cred_id_hash": get("cred_id_hash"),
        "aaguid": get("aaguid"),
        "origin": get("origin"),
        "src_ip": get("src_ip"),
        "result": get("result"),
        "reason": get("reason"),
        "details": get("details") or {},
    }


def compute_hash(prev_hash: str, record: dict[str, Any]) -> str:
    return hashlib.sha256(prev_hash.encode("ascii") + canonical_json(record)).hexdigest()


def cred_hash(credential_id: bytes | None) -> str | None:
    return hashlib.sha256(credential_id).hexdigest() if credential_id else None


def _atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def resolve_hmac_key(hmac_key: str, anchor_path: Path | None) -> bytes:
    """Resolve the HMAC anchor key from env or persist a generated key alongside the anchor."""
    if hmac_key:
        return hmac_key.encode("utf-8")
    if anchor_path is None:
        return b""
    key_file = anchor_path.parent / ".audit_hmac_key"
    if key_file.exists():
        return key_file.read_text(encoding="ascii").strip().encode("ascii")
    generated = secrets.token_hex(32)
    _atomic_write_text(key_file, generated + "\n")
    return generated.encode("ascii")


def compute_anchor_mac(key: bytes, record_id: int, record_hash: str) -> str:
    """Compute HMAC-SHA256 over '<id>:<hash>'."""
    msg = f"{record_id}:{record_hash}".encode("ascii")
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def read_anchor(anchor_path: Path) -> dict[str, Any] | None:
    """Read anchor JSON file if present; return None if missing or {'_malformed': True} if invalid."""
    if not anchor_path.exists():
        return None
    try:
        loaded = json.loads(anchor_path.read_text(encoding="utf-8"))
        if not isinstance(loaded, dict):
            return {"_malformed": True}
        return loaded
    except Exception:
        return {"_malformed": True}


def write_anchor_atomic(anchor_path: Path, key: bytes, record_id: int, record_hash: str) -> None:
    """Atomically advance the audit head anchor if record_id exceeds the saved anchor id."""
    existing = read_anchor(anchor_path)
    if existing is not None and not existing.get("_malformed"):
        cur_id = existing.get("id")
        if isinstance(cur_id, int) and not isinstance(cur_id, bool) and cur_id >= record_id:
            return
    payload = {
        "id": record_id,
        "hash": record_hash,
        "mac": compute_anchor_mac(key, record_id, record_hash),
    }
    _atomic_write_text(anchor_path, json.dumps(payload, sort_keys=True) + "\n")


class AuditLogger:
    def __init__(
        self,
        sm: sessionmaker,
        clock: Clock,
        jsonl_path: str,
        stdout: bool = True,
        *,
        anchor_path: str = "",
        hmac_key: str = "",
    ) -> None:
        self._sm = sm
        self._clock = clock
        self._jsonl = Path(jsonl_path) if jsonl_path else None
        self._stdout = stdout
        self._file_lock = threading.Lock()
        if self._jsonl:
            self._jsonl.parent.mkdir(parents=True, exist_ok=True)
        self._anchor_path = Path(anchor_path) if anchor_path else None
        self._hmac_key = resolve_hmac_key(hmac_key, self._anchor_path) if self._anchor_path else b""

    @property
    def anchor_path(self) -> Path | None:
        return self._anchor_path

    @property
    def hmac_key(self) -> bytes:
        return self._hmac_key

    def log(
        self,
        event: str,
        *,
        result: str,
        level: str | None = None,
        user_id: Any = None,
        actor_id: Any = None,
        credential_id: bytes | None = None,
        cred_id_hash: str | None = None,
        aaguid: str | None = None,
        origin: str | None = None,
        src_ip: str | None = None,
        reason: str | None = None,
        details: dict[str, Any] | None = None,
        update_anchor: bool = True,
    ) -> dict[str, Any]:
        level = level or level_for(event)
        assert level in LEVELS, level
        with self._sm() as db:
            with db.begin():
                db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": ADVISORY_KEY})
                last = db.execute(
                    select(AuditLog.id, AuditLog.hash).order_by(AuditLog.id.desc()).limit(1)
                ).first()
                prev_hash = last.hash if last else GENESIS
                new_id = (last.id + 1) if last else 1
                now = self._clock.now()
                rec = {
                    "id": new_id,
                    "ts": format_ts(now),
                    "level": level,
                    "event": event,
                    "user_id": str(user_id) if user_id is not None else None,
                    "actor_id": str(actor_id) if actor_id is not None else None,
                    "cred_id_hash": cred_id_hash or cred_hash(credential_id),
                    "aaguid": aaguid,
                    "origin": origin,
                    "src_ip": src_ip,
                    "result": result,
                    "reason": reason,
                    "details": details or {},
                }
                h = compute_hash(prev_hash, rec)
                db.add(
                    AuditLog(
                        id=new_id,
                        ts=now.astimezone(timezone.utc),
                        level=level,
                        event=event,
                        user_id=rec["user_id"],
                        actor_id=rec["actor_id"],
                        cred_id_hash=rec["cred_id_hash"],
                        aaguid=aaguid,
                        origin=origin,
                        src_ip=src_ip,
                        result=result,
                        reason=reason,
                        details=rec["details"],
                        prev_hash=prev_hash,
                        hash=h,
                    )
                )
                db.flush()
                if update_anchor and self._anchor_path is not None:
                    write_anchor_atomic(self._anchor_path, self._hmac_key, new_id, h)
        full = dict(rec, prev_hash=prev_hash, hash=h)
        line = json.dumps(full, ensure_ascii=False, sort_keys=True)
        with self._file_lock:
            if self._jsonl:
                with self._jsonl.open("a", encoding="utf-8") as f:
                    f.write(line + "\n")
            if self._stdout:
                print(line, file=sys.stdout, flush=True)
        return full


def _validate_anchor(
    anchor_path: Path | str | None,
    hmac_key: bytes | None,
    last_id: int,
    hashes_by_id: dict[int, str],
) -> tuple[bool | None, int | None, str | None]:
    if anchor_path is None:
        return None, None, None
    ap = Path(anchor_path)
    raw = read_anchor(ap)
    if raw is None:
        if last_id == 0:
            return True, None, None
        return False, 1, "anchor_missing"
    if raw.get("_malformed"):
        return False, None, "anchor_forged"
    aid = raw.get("id")
    ahash = raw.get("hash")
    amac = raw.get("mac")
    if (
        not isinstance(aid, int)
        or isinstance(aid, bool)
        or not isinstance(ahash, str)
        or not isinstance(amac, str)
    ):
        aid_val = aid if isinstance(aid, int) and not isinstance(aid, bool) else None
        return False, aid_val, "anchor_forged"
    expected_mac = compute_anchor_mac(hmac_key or b"", aid, ahash)
    if not hmac.compare_digest(amac, expected_mac):
        return False, aid, "anchor_forged"
    if last_id < aid:
        return False, last_id + 1, "truncated"
    if hashes_by_id.get(aid) != ahash:
        return False, aid, "anchor_mismatch"
    return True, None, None


def verify_chain(
    db: DbSession,
    anchor_path: Path | str | None = None,
    hmac_key: bytes | None = None,
) -> dict[str, Any]:
    """Recompute hash chain and validate the HMAC head anchor against truncation or recomputation."""
    prev = GENESIS
    expected_id = 1
    checked = 0
    last_id = 0
    hashes_by_id: dict[int, str] = {}
    db_bad_id: int | None = None
    db_reason: str | None = None

    for row in db.execute(select(AuditLog).order_by(AuditLog.id)).scalars():
        checked += 1
        if row.id != expected_id:
            db_bad_id = expected_id
            db_reason = "gap"
            break
        if row.prev_hash != prev:
            db_bad_id = row.id
            db_reason = "prev_hash"
            break
        if compute_hash(prev, hashable_record(row)) != row.hash:
            db_bad_id = row.id
            db_reason = "hash"
            break
        prev = row.hash
        last_id = row.id
        hashes_by_id[row.id] = row.hash
        expected_id += 1

    a_ok, a_bad_id, a_reason = _validate_anchor(anchor_path, hmac_key, last_id, hashes_by_id)
    if db_bad_id is not None:
        return {
            "ok": False,
            "checked": checked,
            "first_bad_id": db_bad_id,
            "reason": db_reason,
            "anchor_ok": a_ok,
        }
    if a_ok is False:
        return {
            "ok": False,
            "checked": checked,
            "first_bad_id": a_bad_id,
            "reason": a_reason,
            "anchor_ok": False,
        }
    return {
        "ok": True,
        "checked": checked,
        "first_bad_id": None,
        "reason": None,
        "anchor_ok": a_ok,
    }
