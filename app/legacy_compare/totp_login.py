"""Isolated password + RFC 6238 TOTP login endpoint for TC-14 comparison (compare profile only)."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import struct
from datetime import datetime
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from app.audit.chain import AuditLogger
from app.core.clock import Clock
from app.core.session import client_ip
from app.db.models import TotpSecret

router = APIRouter(prefix="/compare", tags=["compare"])


class TotpLoginReq(BaseModel):
    username: str = Field(min_length=1)
    password: str
    totp: str


def totp_step(ts: datetime, period: int = 30) -> int:
    """Return the RFC 6238 30-second time step index."""
    return int(ts.timestamp()) // period


def totp_code(secret: bytes, step: int, digits: int = 6) -> str:
    """Compute an RFC 6238 / RFC 4226 HMAC-SHA1 OTP code for the given time step."""
    msg = struct.pack(">Q", step)
    digest = hmac.new(secret, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10**digits)
    return f"{code_int:0{digits}d}"


def hash_password(password: str, salt: bytes) -> bytes:
    """Derive a password verifier using scrypt."""
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)


def create_totp_user(
    db: DbSession,
    *,
    username: str,
    password: str,
    secret: bytes | None = None,
) -> TotpSecret:
    """Create or replace a password + TOTP comparison account in totp_secrets."""
    salt = secrets.token_bytes(16)
    totp_key = secret if secret is not None else secrets.token_bytes(20)
    row = db.get(TotpSecret, username)
    if row is None:
        row = TotpSecret(
            username=username,
            password_hash=hash_password(password, salt),
            password_salt=salt,
            secret=totp_key,
            last_used_step=-1,
        )
        db.add(row)
    else:
        row.password_hash = hash_password(password, salt)
        row.password_salt = salt
        row.secret = totp_key
        row.last_used_step = -1
    db.flush()
    return row


@router.post("/login")
def compare_login(body: TotpLoginReq, request: Request) -> dict[str, Any]:
    """Authenticate password + RFC 6238 TOTP (no reverse-proxying; lab comparison only)."""
    clock: Clock = request.app.state.clock
    audit: AuditLogger = request.app.state.audit
    src_ip = client_ip(request)
    now = clock.now()

    def _fail(reason: str) -> None:
        audit.log(
            "compare.totp.fail",
            result="fail",
            src_ip=src_ip,
            reason=reason,
            details={"username": body.username},
        )
        raise HTTPException(status_code=401, detail={"error": "auth_failed"})

    with request.app.state.sm() as db:
        row = db.execute(select(TotpSecret).where(TotpSecret.username == body.username)).scalar_one_or_none()
        if row is None:
            _fail("unknown user")
            raise AssertionError  # unreachable

        expected_pw = hash_password(body.password, row.password_salt)
        if not hmac.compare_digest(expected_pw, row.password_hash):
            _fail("bad password")
            raise AssertionError

        step = totp_step(now)
        expected_code = totp_code(row.secret, step)
        if step <= row.last_used_step or not hmac.compare_digest(body.totp.strip(), expected_code):
            _fail("invalid or expired totp")
            raise AssertionError

        row.last_used_step = step
        db.commit()

    audit.log(
        "compare.totp.success",
        result="ok",
        src_ip=src_ip,
        details={"username": body.username, "step": step},
    )
    return {"status": "ok", "username": body.username}
