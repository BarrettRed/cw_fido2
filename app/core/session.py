"""Session management, cookies, revocation and step-up checks."""

from __future__ import annotations

import hashlib
import secrets
import uuid
from dataclasses import dataclass
from datetime import timedelta

from fastapi import HTTPException, Request, Response
from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from app.core.clock import Clock
from app.core.config import Settings
from app.db.models import Credential, Session, User

COOKIE_NAME = "__Host-sid"


def client_ip(request: Request) -> str:
    """Return the client IP address from the request context."""
    return request.client.host if request.client else ""


def new_token() -> tuple[str, bytes]:
    """Generate a 32-byte URL-safe opaque token and its SHA-256 digest."""
    token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(token.encode("ascii")).digest()
    return token, token_hash


def create_session(
    db: DbSession,
    clock: Clock,
    settings: Settings,
    *,
    user: User,
    credential: Credential,
    src_ip: str,
    user_agent: str,
) -> tuple[Session, str]:
    """Create and flush a new session row, returning (Session, raw_token)."""
    token, token_hash = new_token()
    now = clock.now()
    ua_hash = hashlib.sha256(user_agent.encode("utf-8")).hexdigest()
    row = Session(
        id=uuid.uuid4(),
        token_hash=token_hash,
        user_id=user.id,
        credential_id=credential.id,
        created_at=now,
        last_seen_at=now,
        idle_expires_at=now + timedelta(seconds=settings.session_idle_s),
        abs_expires_at=now + timedelta(seconds=settings.session_abs_s),
        src_ip=src_ip,
        user_agent_hash=ua_hash,
    )
    db.add(row)
    db.flush()
    return row, token


def set_cookie(response: Response, token: str, settings: Settings) -> None:
    """Attach the __Host-sid session cookie with strict security flags."""
    response.set_cookie(
        key=COOKIE_NAME,
        value=token,
        max_age=settings.session_abs_s,
        path="/",
        secure=True,
        httponly=True,
        samesite="strict",
    )


def clear_cookie(response: Response) -> None:
    """Expire the __Host-sid session cookie."""
    response.delete_cookie(
        key=COOKIE_NAME,
        path="/",
        secure=True,
        httponly=True,
        samesite="strict",
    )


@dataclass
class SessionContext:
    """Authenticated session bound to active user and credential."""

    session: Session
    user: User
    credential: Credential


def require_session(request: Request) -> SessionContext:
    """Validate session cookie, enforce timeouts and revocation, and slide idle expiration."""
    token = request.cookies.get(COOKIE_NAME)
    if not token:
        raise HTTPException(status_code=401, detail={"error": "unauthenticated"})

    token_hash = hashlib.sha256(token.encode("utf-8")).digest()
    clock: Clock = request.app.state.clock
    settings: Settings = request.app.state.settings
    now = clock.now()

    with request.app.state.sm() as db:
        sess = db.execute(select(Session).where(Session.token_hash == token_hash)).scalar_one_or_none()
        if sess is None:
            raise HTTPException(status_code=401, detail={"error": "unauthenticated"})
        if sess.revoked_at is not None:
            raise HTTPException(status_code=401, detail={"error": "session_revoked"})

        user = db.get(User, sess.user_id)
        cred = db.get(Credential, sess.credential_id)

        revoke_reason: str | None = None
        if now >= sess.idle_expires_at or now >= sess.abs_expires_at:
            revoke_reason = "expired"
        elif user is None or user.status != "active" or (user.valid_until is not None and now >= user.valid_until):
            revoke_reason = "user_disabled"
        elif cred is None or cred.revoked_at is not None:
            revoke_reason = "credential_revoked"

        if revoke_reason is not None:
            sess.revoked_at = now
            db.commit()
            request.app.state.audit.log(
                "session.revoked",
                result="ok",
                user_id=sess.user_id,
                credential_id=cred.credential_id if cred is not None else None,
                reason=revoke_reason,
                src_ip=client_ip(request),
            )
            raise HTTPException(status_code=401, detail={"error": "session_revoked"})

        assert user is not None and cred is not None
        sess.last_seen_at = now
        sess.idle_expires_at = min(now + timedelta(seconds=settings.session_idle_s), sess.abs_expires_at)
        db.commit()
        return SessionContext(session=sess, user=user, credential=cred)


def require_stepup(ctx: SessionContext, clock: Clock) -> None:
    """Require an active step-up verification window."""
    now = clock.now()
    if ctx.session.stepup_until is None or ctx.session.stepup_until <= now:
        raise HTTPException(status_code=403, detail={"error": "stepup_required"})


def require_role(ctx: SessionContext, *roles: str) -> None:
    """Require that the session user holds one of the allowed roles."""
    if ctx.user.role not in roles:
        raise HTTPException(status_code=403, detail={"error": "forbidden"})
