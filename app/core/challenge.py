"""One-time challenges (requirement B5): 32 random bytes, TTL 120 s, atomic consumption."""

from __future__ import annotations

import secrets
import uuid
from datetime import timedelta

from sqlalchemy import update
from sqlalchemy.orm import Session as DbSession

from app.core.clock import Clock
from app.core.config import Settings
from app.db.models import Challenge


def issue(
    db: DbSession,
    clock: Clock,
    settings: Settings,
    purpose: str,
    *,
    user_id: uuid.UUID | None = None,
    session_id: uuid.UUID | None = None,
    invite_id: uuid.UUID | None = None,
) -> Challenge:
    now = clock.now()
    ch = Challenge(
        id=uuid.uuid4(),
        challenge=secrets.token_bytes(settings.challenge_bytes),
        purpose=purpose,
        user_id=user_id,
        session_id=session_id,
        invite_id=invite_id,
        created_at=now,
        expires_at=now + timedelta(seconds=settings.challenge_ttl_s),
    )
    db.add(ch)
    db.flush()
    return ch


def consume(db: DbSession, clock: Clock, challenge_id: str | uuid.UUID, purpose: str) -> Challenge | None:
    """Atomically marks the challenge as used. Returns None if it is unknown, used or expired.

    UPDATE ... WHERE used_at IS NULL AND expires_at > now RETURNING — so two concurrent
    requests with the same challenge cannot both succeed.
    """
    try:
        cid = uuid.UUID(str(challenge_id))
    except ValueError:
        return None
    now = clock.now()
    stmt = (
        update(Challenge)
        .where(
            Challenge.id == cid,
            Challenge.purpose == purpose,
            Challenge.used_at.is_(None),
            Challenge.expires_at > now,
        )
        .values(used_at=now)
        .returning(Challenge)
    )
    row = db.execute(stmt).scalar_one_or_none()
    return row


def peek_user(db: DbSession, challenge_id: str) -> uuid.UUID | None:
    """Reads the user bound to a challenge without consuming it (used by the rate limiter only)."""
    try:
        cid = uuid.UUID(str(challenge_id))
    except ValueError:
        return None
    ch = db.get(Challenge, cid)
    return ch.user_id if ch else None
