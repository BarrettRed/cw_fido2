"""Step-up re-authentication endpoints for critical operations."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel
from sqlalchemy import select

from app.api.authenticate import verify_assertion
from app.audit.chain import AuditLogger, format_ts
from app.core import challenge
from app.core.clock import Clock
from app.core.config import Settings
from app.core.policy import b64url_encode
from app.core.session import SessionContext, client_ip, require_session
from app.db.models import Credential, Session

router = APIRouter(prefix="/api/step-up", tags=["step-up"])


class StepUpVerifyReq(BaseModel):
    challenge_id: str
    credential: dict[str, Any]


@router.post("/options")
def stepup_options(
    request: Request,
    ctx: SessionContext = Depends(require_session),
) -> dict[str, Any]:
    """Issue a session-bound WebAuthn step-up challenge for the current user."""
    settings: Settings = request.app.state.settings
    clock: Clock = request.app.state.clock

    with request.app.state.sm() as db:
        active_creds = (
            db.execute(
                select(Credential).where(
                    Credential.user_id == ctx.user.id,
                    Credential.revoked_at.is_(None),
                )
            )
            .scalars()
            .all()
        )
        allow_creds: list[dict[str, Any]] = []
        for c in active_creds:
            transports = [t for t in c.transports if t in ("usb", "nfc")] or ["usb", "nfc"]
            allow_creds.append(
                {
                    "type": "public-key",
                    "id": b64url_encode(c.credential_id),
                    "transports": transports,
                }
            )

        ch = challenge.issue(
            db,
            clock,
            settings,
            "stepup",
            user_id=ctx.user.id,
            session_id=ctx.session.id,
        )
        db.commit()

        return {
            "publicKey": {
                "challenge": b64url_encode(ch.challenge),
                "rpId": settings.rp_id,
                "allowCredentials": allow_creds,
                "userVerification": "required",
                "timeout": settings.webauthn_timeout_ms,
            },
            "challenge_id": str(ch.id),
        }


@router.post("/verify")
def stepup_verify(
    body: StepUpVerifyReq,
    request: Request,
    ctx: SessionContext = Depends(require_session),
) -> dict[str, Any]:
    """Verify WebAuthn step-up assertion and open the stepup_until window."""
    settings: Settings = request.app.state.settings
    clock: Clock = request.app.state.clock
    audit: AuditLogger = request.app.state.audit
    src_ip = client_ip(request)
    now = clock.now()

    with request.app.state.sm() as db:
        user, cred, new_sign_count, cd_origin = verify_assertion(
            db,
            clock=clock,
            settings=settings,
            audit=audit,
            src_ip=src_ip,
            challenge_id=body.challenge_id,
            purpose="stepup",
            credential_payload=body.credential,
            event_prefix="stepup.fail",
            expected_user_id=ctx.user.id,
            expected_session_id=ctx.session.id,
        )

        cred.sign_count = new_sign_count
        cred.last_used_at = now
        stepup_until = now + timedelta(seconds=settings.stepup_ttl_s)
        sess = db.get(Session, ctx.session.id)
        if sess is not None:
            sess.stepup_until = stepup_until
        db.commit()

    audit.log(
        "stepup.success",
        result="ok",
        user_id=user.id,
        credential_id=cred.credential_id,
        aaguid=cred.aaguid,
        origin=cd_origin,
        src_ip=src_ip,
    )
    return {"stepup_until": format_ts(stepup_until)}
