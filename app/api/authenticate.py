"""WebAuthn authentication, logout and session introspection endpoints."""

from __future__ import annotations

import hashlib
import hmac
import uuid
from typing import Any, NoReturn

import webauthn
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession

from app.audit.chain import AuditLogger, format_ts
from app.core import challenge
from app.core.clock import Clock
from app.core.config import Settings
from app.core.policy import (
    PolicyError,
    b64url_decode,
    b64url_encode,
    check_auth_data,
    check_client_data,
    counter_ok,
    parse_auth_data,
    parse_client_data,
)
from app.core.session import (
    SessionContext,
    clear_cookie,
    client_ip,
    create_session,
    require_session,
    set_cookie,
)
from app.db.models import BreakglassRequest, Credential, Session, User

router = APIRouter(prefix="/api", tags=["auth"])


class AuthOptionsReq(BaseModel):
    username: str = Field(min_length=1)


class AuthVerifyReq(BaseModel):
    challenge_id: str
    credential: dict[str, Any]


def modal_credential_id_length(db: DbSession) -> int:
    """Return the most common credential_id byte length in credentials (32 if empty)."""
    row = db.execute(
        select(func.octet_length(Credential.credential_id).label("len"))
        .group_by("len")
        .order_by(func.count().desc(), func.octet_length(Credential.credential_id).asc())
        .limit(1)
    ).first()
    return int(row[0]) if row is not None else 32


def _derive_decoy_bytes(username: str, secret: str, idx: int, length: int) -> bytes:
    key = secret.encode("utf-8")
    out = bytearray()
    block = 0
    while len(out) < length:
        out.extend(hmac.new(key, f"decoy:{username}:{idx}:{block}".encode("utf-8"), hashlib.sha256).digest())
        block += 1
    return bytes(out[:length])


def decoy_allow_credentials(
    username: str,
    secret: str,
    *,
    count: int = 2,
    cred_len: int = 32,
) -> list[dict[str, Any]]:
    """Return deterministic HMAC-derived decoy credentials matching active user shape."""
    return [
        {
            "type": "public-key",
            "id": b64url_encode(_derive_decoy_bytes(username, secret, i, cred_len)),
            "transports": ["usb", "nfc"],
        }
        for i in range(count)
    ]


def verify_assertion(
    db: DbSession,
    *,
    clock: Clock,
    settings: Settings,
    audit: AuditLogger,
    src_ip: str,
    challenge_id: str,
    purpose: str,
    credential_payload: dict[str, Any],
    event_prefix: str,
    expected_user_id: uuid.UUID | None = None,
    expected_session_id: uuid.UUID | None = None,
) -> tuple[User, Credential, int, str]:
    """Run WebAuthn assertion verification steps for auth or step-up assertions."""

    def _fail(
        suffix: str,
        *,
        reason: str,
        user_id: uuid.UUID | None = None,
        credential_id: bytes | None = None,
        aaguid: str | None = None,
        origin: str | None = None,
    ) -> NoReturn:
        audit.log(
            f"{event_prefix}.{suffix}",
            result="fail",
            user_id=user_id,
            credential_id=credential_id,
            aaguid=aaguid,
            origin=origin,
            src_ip=src_ip,
            reason=reason,
        )
        raise HTTPException(status_code=401, detail={"error": "auth_failed"})

    # 2. Atomically consume challenge before remaining checks.
    ch = challenge.consume(db, clock, challenge_id, purpose)
    db.commit()
    if ch is None or (expected_session_id is not None and ch.session_id != expected_session_id):
        _fail(
            "challenge",
            reason="challenge not found, used or expired",
            user_id=expected_user_id,
        )

    target_uid = expected_user_id or ch.user_id

    # 3. Validate clientDataJSON.
    resp = credential_payload.get("response")
    if not isinstance(resp, dict):
        _fail("origin", reason="missing credential response", user_id=target_uid)

    cd_origin: str | None = None
    try:
        raw_cd = b64url_decode(str(resp["clientDataJSON"]))
        cd = parse_client_data(raw_cd)
        cd_origin = cd.origin
        check_client_data(
            cd,
            expected_type="webauthn.get",
            expected_challenge=ch.challenge,
            allowed_origins=settings.allowed_origins,
        )
    except PolicyError as exc:
        _fail(exc.reason, reason=exc.message, user_id=target_uid, origin=cd_origin)
    except (KeyError, ValueError, TypeError) as exc:
        _fail("origin", reason=f"malformed clientDataJSON: {exc}", user_id=target_uid, origin=cd_origin)

    # 4. Validate authenticatorData flags and rpIdHash.
    try:
        raw_ad = b64url_decode(str(resp["authenticatorData"]))
        ad = parse_auth_data(raw_ad)
        check_auth_data(ad, rp_id=settings.rp_id)
    except PolicyError as exc:
        _fail(exc.reason, reason=exc.message, user_id=target_uid, origin=cd_origin)
    except (KeyError, ValueError, TypeError) as exc:
        _fail("origin", reason=f"malformed authenticatorData: {exc}", user_id=target_uid, origin=cd_origin)

    # 5. Resolve credential and verify active user / valid_until.
    try:
        raw_id = b64url_decode(str(credential_payload.get("rawId") or credential_payload.get("id") or ""))
    except Exception:
        raw_id = b""
    if not raw_id or target_uid is None:
        _fail("credential", reason="unknown user or credential", user_id=target_uid, origin=cd_origin)

    user = db.get(User, target_uid)
    if user is None:
        _fail("credential", reason="user not found", user_id=target_uid, credential_id=raw_id, origin=cd_origin)

    now = clock.now()
    if user.status != "active" or (user.valid_until is not None and user.valid_until <= now):
        _fail(
            "user_disabled",
            reason="user is disabled or expired",
            user_id=user.id,
            credential_id=raw_id,
            origin=cd_origin,
        )

    cred = db.execute(
        select(Credential).where(
            Credential.credential_id == raw_id,
            Credential.user_id == user.id,
        )
    ).scalar_one_or_none()
    if cred is None or cred.revoked_at is not None or cred.suspect:
        _fail(
            "credential",
            reason="credential unknown, revoked or suspect",
            user_id=user.id,
            credential_id=raw_id,
            aaguid=cred.aaguid if cred is not None else None,
            origin=cd_origin,
        )

    # 6. Verify signature (pass credential_current_sign_count=0 so step 7 owns counter checks).
    try:
        verified = webauthn.verify_authentication_response(
            credential=credential_payload,
            expected_challenge=ch.challenge,
            expected_rp_id=settings.rp_id,
            expected_origin=settings.allowed_origins,
            credential_public_key=cred.public_key,
            credential_current_sign_count=0,
            require_user_verification=True,
        )
    except Exception as exc:
        _fail(
            "signature",
            reason=str(exc),
            user_id=user.id,
            credential_id=cred.credential_id,
            aaguid=cred.aaguid,
            origin=cd_origin,
        )

    # 7. Sign-count monotonicity check; flag suspect on regression.
    if not counter_ok(cred.sign_count, verified.new_sign_count):
        cred.suspect = True
        db.commit()
        _fail(
            "counter",
            reason=f"sign_count regression: new={verified.new_sign_count} <= stored={cred.sign_count}",
            user_id=user.id,
            credential_id=cred.credential_id,
            aaguid=cred.aaguid,
            origin=cd_origin,
        )

    assert cd_origin is not None
    return user, cred, verified.new_sign_count, cd_origin


@router.post("/auth/options")
def auth_options(body: AuthOptionsReq, request: Request) -> dict[str, Any]:
    """Issue WebAuthn authentication options, returning HMAC decoys for unknown users."""
    settings: Settings = request.app.state.settings
    clock: Clock = request.app.state.clock
    now = clock.now()

    with request.app.state.sm() as db:
        user = db.execute(select(User).where(User.username == body.username)).scalar_one_or_none()
        target_uid: uuid.UUID | None = None
        allow_creds: list[dict[str, Any]] | None = None

        if user is not None and user.status == "active" and (user.valid_until is None or user.valid_until > now):
            active_creds = (
                db.execute(
                    select(Credential).where(
                        Credential.user_id == user.id,
                        Credential.revoked_at.is_(None),
                    )
                )
                .scalars()
                .all()
            )
            if active_creds:
                target_uid = user.id
                allow_creds = []
                for c in active_creds:
                    transports = [t for t in c.transports if t in ("usb", "nfc")] or ["usb", "nfc"]
                    allow_creds.append(
                        {
                            "type": "public-key",
                            "id": b64url_encode(c.credential_id),
                            "transports": transports,
                        }
                    )

        if allow_creds is None:
            allow_creds = decoy_allow_credentials(
                body.username,
                settings.server_secret,
                count=2,
                cred_len=modal_credential_id_length(db),
            )

        ch = challenge.issue(db, clock, settings, "auth", user_id=target_uid)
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


@router.post("/auth/verify")
def auth_verify(body: AuthVerifyReq, request: Request, response: Response) -> dict[str, Any]:
    """Verify WebAuthn assertion and create an authenticated session."""
    settings: Settings = request.app.state.settings
    clock: Clock = request.app.state.clock
    audit: AuditLogger = request.app.state.audit
    src_ip = client_ip(request)
    now = clock.now()

    with request.app.state.sm() as db:
        # 1. Rate limiting per IP and per user.
        peeked_uid = challenge.peek_user(db, body.challenge_id)
        ip_allowed = request.app.state.rl_ip.hit(src_ip)
        user_allowed = True if peeked_uid is None else request.app.state.rl_user.hit(str(peeked_uid))
        if not ip_allowed or not user_allowed:
            audit.log(
                "auth.fail.rate_limited",
                result="fail",
                user_id=peeked_uid,
                src_ip=src_ip,
                reason="rate limit exceeded",
            )
            raise HTTPException(status_code=429, detail={"error": "rate_limited", "message": "Превышена частота"})

        # 2-7. Core WebAuthn assertion verification.
        user, cred, new_sign_count, cd_origin = verify_assertion(
            db,
            clock=clock,
            settings=settings,
            audit=audit,
            src_ip=src_ip,
            challenge_id=body.challenge_id,
            purpose="auth",
            credential_payload=body.credential,
            event_prefix="auth.fail",
        )

        # 8. Breakglass dual-control window enforcement.
        bg: BreakglassRequest | None = None
        if user.role == "breakglass":
            bg = db.execute(
                select(BreakglassRequest)
                .where(
                    BreakglassRequest.opened_at.is_not(None),
                    BreakglassRequest.consumed_at.is_(None),
                    BreakglassRequest.expires_at > now,
                )
                .order_by(BreakglassRequest.opened_at.desc())
                .limit(1)
                .with_for_update()
            ).scalar_one_or_none()
            if bg is None:
                audit.log(
                    "auth.fail.breakglass_closed",
                    result="fail",
                    user_id=user.id,
                    credential_id=cred.credential_id,
                    aaguid=cred.aaguid,
                    origin=cd_origin,
                    src_ip=src_ip,
                    reason="breakglass window is closed",
                )
                raise HTTPException(status_code=401, detail={"error": "auth_failed"})
            bg.consumed_at = now

        # 9. Update credential counter, issue session, log audit events.
        cred.sign_count = new_sign_count
        cred.last_used_at = now
        sess, token = create_session(
            db,
            clock,
            settings,
            user=user,
            credential=cred,
            src_ip=src_ip,
            user_agent=request.headers.get("user-agent", ""),
        )
        db.commit()

    audit.log(
        "auth.success",
        result="ok",
        user_id=user.id,
        credential_id=cred.credential_id,
        aaguid=cred.aaguid,
        origin=cd_origin,
        src_ip=src_ip,
    )
    audit.log(
        "session.created",
        result="ok",
        user_id=user.id,
        credential_id=cred.credential_id,
        src_ip=src_ip,
        details={"session_id": str(sess.id)},
    )
    if bg is not None:
        audit.log(
            "breakglass.use",
            level="critical",
            result="ok",
            user_id=user.id,
            credential_id=cred.credential_id,
            aaguid=cred.aaguid,
            origin=cd_origin,
            src_ip=src_ip,
            details={"breakglass_id": str(bg.id)},
        )

    set_cookie(response, token, settings)
    return {
        "user": {"id": str(user.id), "username": user.username, "role": user.role},
        "expires_in": settings.session_idle_s,
    }


@router.post("/logout", status_code=204)
def logout(request: Request, ctx: SessionContext = Depends(require_session)) -> Response:
    """Revoke current session immediately and clear the session cookie."""
    clock: Clock = request.app.state.clock
    audit: AuditLogger = request.app.state.audit
    now = clock.now()

    with request.app.state.sm() as db:
        sess = db.get(Session, ctx.session.id)
        if sess is not None and sess.revoked_at is None:
            sess.revoked_at = now
            db.commit()

    audit.log(
        "session.revoked",
        result="ok",
        user_id=ctx.user.id,
        credential_id=ctx.credential.credential_id,
        reason="logout",
        src_ip=client_ip(request),
    )
    resp = Response(status_code=204)
    clear_cookie(resp)
    return resp


@router.get("/me")
def me(ctx: SessionContext = Depends(require_session)) -> dict[str, Any]:
    """Return the authenticated user's profile and step-up window expiry."""
    return {
        "id": str(ctx.user.id),
        "username": ctx.user.username,
        "display_name": ctx.user.display_name,
        "role": ctx.user.role,
        "stepup_until": format_ts(ctx.session.stepup_until) if ctx.session.stepup_until else None,
    }
