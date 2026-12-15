"""Administrative lifecycle, AAGUID allowlist, breakglass and audit endpoints."""

from __future__ import annotations

import hashlib
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import or_, select

from app.audit.chain import AuditLogger, cred_hash, format_ts, verify_chain
from app.core.clock import Clock
from app.core.config import Settings
from app.core.session import (
    SessionContext,
    client_ip,
    require_role,
    require_session,
    require_stepup,
)
from app.db.models import (
    AaguidAllow,
    AuditLog,
    BreakglassRequest,
    Credential,
    Invite,
    Session,
    User,
)

router = APIRouter(prefix="/admin", tags=["admin"])

VALID_ROLES = {"admin", "dispatcher", "engineer", "contractor", "breakglass"}


class CreateUserReq(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    role: str
    display_name: str = Field(default="", max_length=128)
    valid_until: datetime | None = None


class ReasonReq(BaseModel):
    reason: str = ""


class AaguidReq(BaseModel):
    aaguid: str
    vendor: str = Field(default="", max_length=128)
    model: str = Field(default="", max_length=128)
    roots: list[str] = Field(default_factory=list)
    enabled: bool = True


def _require_admin_stepup(ctx: SessionContext, clock: Clock) -> None:
    require_role(ctx, "admin")
    require_stepup(ctx, clock)


@router.get("/users")
def list_users(request: Request, ctx: SessionContext = Depends(require_session)) -> dict[str, Any]:
    """List users and their registered credentials for the admin console."""
    require_role(ctx, "admin")
    with request.app.state.sm() as db:
        users = db.execute(select(User).order_by(User.created_at)).scalars().all()
        creds = db.execute(select(Credential).order_by(Credential.created_at)).scalars().all()
        creds_by_user: dict[uuid.UUID, list[dict[str, Any]]] = {}
        for c in creds:
            creds_by_user.setdefault(c.user_id, []).append(
                {
                    "id": str(c.id),
                    "cred_id_hash": cred_hash(c.credential_id),
                    "aaguid": c.aaguid,
                    "label": c.label,
                    "sign_count": c.sign_count,
                    "suspect": c.suspect,
                    "revoked_at": format_ts(c.revoked_at) if c.revoked_at else None,
                    "created_at": format_ts(c.created_at),
                }
            )
        items = [
            {
                "id": str(u.id),
                "username": u.username,
                "display_name": u.display_name,
                "role": u.role,
                "status": u.status,
                "valid_until": format_ts(u.valid_until) if u.valid_until else None,
                "tokens": creds_by_user.get(u.id, []),
            }
            for u in users
        ]
        return {"items": items}


@router.post("/users", status_code=201)
def create_user(
    body: CreateUserReq,
    request: Request,
    ctx: SessionContext = Depends(require_session),
) -> dict[str, Any]:
    """Create a user account (requires admin + fresh step-up)."""
    clock: Clock = request.app.state.clock
    audit: AuditLogger = request.app.state.audit
    _require_admin_stepup(ctx, clock)

    if body.role not in VALID_ROLES:
        raise HTTPException(status_code=400, detail={"error": "invalid_role", "message": "Недопустимая роль"})

    valid_until = body.valid_until
    if valid_until is not None and valid_until.tzinfo is None:
        valid_until = valid_until.replace(tzinfo=timezone.utc)

    now = clock.now()
    with request.app.state.sm() as db:
        existing = db.execute(select(User.id).where(User.username == body.username)).scalar_one_or_none()
        if existing is not None:
            raise HTTPException(
                status_code=409,
                detail={"error": "user_exists", "message": "Пользователь уже существует"},
            )

        user = User(
            id=uuid.uuid4(),
            username=body.username,
            display_name=body.display_name or body.username,
            role=body.role,
            status="active",
            user_handle=secrets.token_bytes(32),
            valid_until=valid_until,
            created_at=now,
        )
        db.add(user)
        db.commit()

    audit.log(
        "user.create",
        result="ok",
        user_id=user.id,
        actor_id=ctx.user.id,
        src_ip=client_ip(request),
        details={"username": user.username, "role": user.role},
    )
    return {
        "id": str(user.id),
        "username": user.username,
        "display_name": user.display_name,
        "role": user.role,
        "status": user.status,
        "valid_until": format_ts(user.valid_until) if user.valid_until else None,
    }


@router.post("/users/{user_id}/invites", status_code=201)
def create_invite(
    user_id: uuid.UUID,
    request: Request,
    ctx: SessionContext = Depends(require_session),
) -> dict[str, Any]:
    """Issue a one-time registration invite code for a user (requires admin + step-up)."""
    settings: Settings = request.app.state.settings
    clock: Clock = request.app.state.clock
    audit: AuditLogger = request.app.state.audit
    _require_admin_stepup(ctx, clock)
    now = clock.now()

    code = secrets.token_urlsafe(24)
    code_hash = hashlib.sha256(code.encode("utf-8")).digest()

    with request.app.state.sm() as db:
        user = db.get(User, user_id)
        if user is None:
            raise HTTPException(
                status_code=404,
                detail={"error": "user_not_found", "message": "Пользователь не найден"},
            )

        inv = Invite(
            id=uuid.uuid4(),
            user_id=user.id,
            code_hash=code_hash,
            created_by=ctx.user.id,
            created_at=now,
            expires_at=now + timedelta(seconds=settings.invite_ttl_s),
        )
        db.add(inv)
        db.commit()

    audit.log(
        "invite.create",
        result="ok",
        user_id=user_id,
        actor_id=ctx.user.id,
        src_ip=client_ip(request),
        details={"invite_id": str(inv.id)},
    )
    return {
        "id": str(inv.id),
        "invite_code": code,
        "expires_at": format_ts(inv.expires_at),
    }


@router.post("/users/{user_id}/disable", status_code=204)
def disable_user(
    user_id: uuid.UUID,
    request: Request,
    body: ReasonReq | None = None,
    ctx: SessionContext = Depends(require_session),
) -> Response:
    """Disable a user and immediately revoke all active sessions."""
    clock: Clock = request.app.state.clock
    audit: AuditLogger = request.app.state.audit
    _require_admin_stepup(ctx, clock)
    reason = body.reason if body else ""
    now = clock.now()

    with request.app.state.sm() as db:
        user = db.get(User, user_id)
        if user is None:
            raise HTTPException(
                status_code=404,
                detail={"error": "user_not_found", "message": "Пользователь не найден"},
            )
        user.status = "disabled"
        active_sessions = (
            db.execute(
                select(Session).where(Session.user_id == user.id, Session.revoked_at.is_(None))
            )
            .scalars()
            .all()
        )
        for s in active_sessions:
            s.revoked_at = now
        db.commit()

    src_ip = client_ip(request)
    audit.log(
        "user.disable",
        result="ok",
        user_id=user_id,
        actor_id=ctx.user.id,
        src_ip=src_ip,
        reason=reason,
    )
    for s in active_sessions:
        audit.log(
            "session.revoked",
            result="ok",
            user_id=user_id,
            actor_id=ctx.user.id,
            src_ip=src_ip,
            reason="user_disabled",
            details={"session_id": str(s.id)},
        )
    return Response(status_code=204)


@router.post("/tokens/{token_id}/revoke", status_code=204)
def revoke_token(
    token_id: uuid.UUID,
    request: Request,
    body: ReasonReq | None = None,
    ctx: SessionContext = Depends(require_session),
) -> Response:
    """Revoke a FIDO2 credential and terminate all sessions created with it."""
    clock: Clock = request.app.state.clock
    audit: AuditLogger = request.app.state.audit
    _require_admin_stepup(ctx, clock)
    reason = body.reason if body else ""
    now = clock.now()

    with request.app.state.sm() as db:
        cred = db.get(Credential, token_id)
        if cred is None:
            raise HTTPException(status_code=404, detail={"error": "token_not_found", "message": "Ключ не найден"})
        cred.revoked_at = now
        cred.revoked_reason = reason
        active_sessions = (
            db.execute(
                select(Session).where(Session.credential_id == cred.id, Session.revoked_at.is_(None))
            )
            .scalars()
            .all()
        )
        for s in active_sessions:
            s.revoked_at = now
        db.commit()

    src_ip = client_ip(request)
    audit.log(
        "token.revoke",
        result="ok",
        user_id=cred.user_id,
        actor_id=ctx.user.id,
        credential_id=cred.credential_id,
        aaguid=cred.aaguid,
        src_ip=src_ip,
        reason=reason,
    )
    for s in active_sessions:
        audit.log(
            "session.revoked",
            result="ok",
            user_id=cred.user_id,
            actor_id=ctx.user.id,
            credential_id=cred.credential_id,
            src_ip=src_ip,
            reason="credential_revoked",
            details={"session_id": str(s.id)},
        )
    return Response(status_code=204)


@router.post("/tokens/{token_id}/clear-suspect", status_code=204)
def clear_suspect(
    token_id: uuid.UUID,
    request: Request,
    body: ReasonReq | None = None,
    ctx: SessionContext = Depends(require_session),
) -> Response:
    """Clear suspect flag on a credential after administrator investigation."""
    clock: Clock = request.app.state.clock
    audit: AuditLogger = request.app.state.audit
    _require_admin_stepup(ctx, clock)
    reason = body.reason if body else ""

    with request.app.state.sm() as db:
        cred = db.get(Credential, token_id)
        if cred is None:
            raise HTTPException(status_code=404, detail={"error": "token_not_found", "message": "Ключ не найден"})
        cred.suspect = False
        db.commit()

    audit.log(
        "token.clear_suspect",
        result="ok",
        user_id=cred.user_id,
        actor_id=ctx.user.id,
        credential_id=cred.credential_id,
        aaguid=cred.aaguid,
        src_ip=client_ip(request),
        reason=reason,
    )
    return Response(status_code=204)


@router.get("/aaguid")
def list_aaguid(request: Request, ctx: SessionContext = Depends(require_session)) -> dict[str, Any]:
    """List allowlisted AAGUID entries."""
    require_role(ctx, "admin")
    with request.app.state.sm() as db:
        rows = db.execute(select(AaguidAllow).order_by(AaguidAllow.aaguid)).scalars().all()
        return {
            "items": [
                {
                    "aaguid": r.aaguid,
                    "vendor": r.vendor,
                    "model": r.model,
                    "roots_count": len(r.attestation_roots_pem),
                    "enabled": r.enabled,
                }
                for r in rows
            ]
        }


@router.post("/aaguid", status_code=201)
def upsert_aaguid(
    body: AaguidReq,
    request: Request,
    ctx: SessionContext = Depends(require_session),
) -> dict[str, Any]:
    """Create or update an AAGUID entry in the allowlist."""
    clock: Clock = request.app.state.clock
    audit: AuditLogger = request.app.state.audit
    _require_admin_stepup(ctx, clock)

    try:
        norm = str(uuid.UUID(body.aaguid))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail={"error": "invalid_aaguid", "message": str(exc)}) from exc

    with request.app.state.sm() as db:
        row = db.get(AaguidAllow, norm)
        if row is None:
            row = AaguidAllow(
                aaguid=norm,
                vendor=body.vendor,
                model=body.model,
                attestation_roots_pem=list(body.roots),
                enabled=body.enabled,
            )
            db.add(row)
        else:
            row.vendor = body.vendor
            row.model = body.model
            row.attestation_roots_pem = list(body.roots)
            row.enabled = body.enabled
        db.commit()

    audit.log(
        "aaguid.change",
        result="ok",
        actor_id=ctx.user.id,
        aaguid=norm,
        src_ip=client_ip(request),
        details={
            "vendor": body.vendor,
            "model": body.model,
            "enabled": body.enabled,
            "roots_count": len(body.roots),
        },
    )
    return {
        "aaguid": row.aaguid,
        "vendor": row.vendor,
        "model": row.model,
        "enabled": row.enabled,
        "roots_count": len(row.attestation_roots_pem),
    }


@router.post("/breakglass/issue")
def breakglass_issue(
    request: Request,
    ctx: SessionContext = Depends(require_session),
) -> JSONResponse:
    """Dual-control approval for emergency breakglass access (two distinct admins with step-up)."""
    settings: Settings = request.app.state.settings
    clock: Clock = request.app.state.clock
    audit: AuditLogger = request.app.state.audit
    _require_admin_stepup(ctx, clock)

    now = clock.now()
    src_ip = client_ip(request)
    entry = {"admin_id": str(ctx.user.id), "username": ctx.user.username, "ts": format_ts(now)}

    expired_ids: list[str] = []
    with request.app.state.sm() as db:
        expired_rows = (
            db.execute(
                select(BreakglassRequest)
                .where(
                    BreakglassRequest.opened_at.is_(None),
                    BreakglassRequest.consumed_at.is_(None),
                    BreakglassRequest.pending_expires_at.is_not(None),
                    BreakglassRequest.pending_expires_at <= now,
                )
                .with_for_update()
            )
            .scalars()
            .all()
        )
        for erow in expired_rows:
            erow.consumed_at = now
            expired_ids.append(str(erow.id))
        if expired_ids:
            db.flush()

        bg = db.execute(
            select(BreakglassRequest)
            .where(
                BreakglassRequest.opened_at.is_(None),
                BreakglassRequest.consumed_at.is_(None),
                or_(
                    BreakglassRequest.pending_expires_at.is_(None),
                    BreakglassRequest.pending_expires_at > now,
                ),
            )
            .order_by(BreakglassRequest.created_at.desc())
            .limit(1)
            .with_for_update()
        ).scalar_one_or_none()

        if bg is None:
            pending_exp = now + timedelta(seconds=settings.breakglass_pending_ttl_s)
            bg = BreakglassRequest(
                id=uuid.uuid4(),
                approvals=[entry],
                created_at=now,
                pending_expires_at=pending_exp,
            )
            db.add(bg)
            if settings.breakglass_approvals <= 1:
                bg.opened_at = now
                bg.expires_at = now + timedelta(seconds=settings.breakglass_window_s)
                db.commit()
                for eid in expired_ids:
                    audit.log(
                        "breakglass.expired",
                        level="warn",
                        result="ok",
                        actor_id=ctx.user.id,
                        src_ip=src_ip,
                        details={"breakglass_id": eid},
                    )
                audit.log(
                    "breakglass.approve",
                    level="critical",
                    result="ok",
                    actor_id=ctx.user.id,
                    src_ip=src_ip,
                    details={"breakglass_id": str(bg.id), "approvals": 1},
                )
                assert bg.expires_at is not None
                return JSONResponse(
                    {
                        "id": str(bg.id),
                        "state": "opened",
                        "approvals": 1,
                        "expires_at": format_ts(bg.expires_at),
                    },
                    status_code=200,
                )
            db.commit()
            for eid in expired_ids:
                audit.log(
                    "breakglass.expired",
                    level="warn",
                    result="ok",
                    actor_id=ctx.user.id,
                    src_ip=src_ip,
                    details={"breakglass_id": eid},
                )
            audit.log(
                "breakglass.request",
                level="critical",
                result="ok",
                actor_id=ctx.user.id,
                src_ip=src_ip,
                details={
                    "breakglass_id": str(bg.id),
                    "approvals": 1,
                    "pending_expires_at": format_ts(pending_exp),
                },
            )
            return JSONResponse(
                {
                    "id": str(bg.id),
                    "state": "pending",
                    "approvals": 1,
                    "pending_expires_at": format_ts(pending_exp),
                },
                status_code=202,
            )

        if any(a.get("admin_id") == str(ctx.user.id) for a in bg.approvals):
            if expired_ids:
                db.commit()
                for eid in expired_ids:
                    audit.log(
                        "breakglass.expired",
                        level="warn",
                        result="ok",
                        actor_id=ctx.user.id,
                        src_ip=src_ip,
                        details={"breakglass_id": eid},
                    )
            raise HTTPException(
                status_code=409,
                detail={
                    "error": "already_approved",
                    "message": "Повторное подтверждение тем же администратором запрещено",
                },
            )

        new_approvals = [*bg.approvals, entry]
        bg.approvals = new_approvals
        if len(new_approvals) >= settings.breakglass_approvals:
            bg.opened_at = now
            bg.expires_at = now + timedelta(seconds=settings.breakglass_window_s)
            db.commit()
            for eid in expired_ids:
                audit.log(
                    "breakglass.expired",
                    level="warn",
                    result="ok",
                    actor_id=ctx.user.id,
                    src_ip=src_ip,
                    details={"breakglass_id": eid},
                )
            audit.log(
                "breakglass.approve",
                level="critical",
                result="ok",
                actor_id=ctx.user.id,
                src_ip=src_ip,
                details={"breakglass_id": str(bg.id), "approvals": len(new_approvals)},
            )
            assert bg.expires_at is not None
            return JSONResponse(
                {
                    "id": str(bg.id),
                    "state": "opened",
                    "approvals": len(new_approvals),
                    "expires_at": format_ts(bg.expires_at),
                },
                status_code=200,
            )

        db.commit()
        for eid in expired_ids:
            audit.log(
                "breakglass.expired",
                level="warn",
                result="ok",
                actor_id=ctx.user.id,
                src_ip=src_ip,
                details={"breakglass_id": eid},
            )
        audit.log(
            "breakglass.request",
            level="critical",
            result="ok",
            actor_id=ctx.user.id,
            src_ip=src_ip,
            details={"breakglass_id": str(bg.id), "approvals": len(new_approvals)},
        )
        return JSONResponse(
            {"id": str(bg.id), "state": "pending", "approvals": len(new_approvals)},
            status_code=202,
        )


@router.get("/audit")
def list_audit(
    request: Request,
    event: str | None = Query(default=None),
    since: datetime | None = Query(default=None),
    until: datetime | None = Query(default=None),
    limit: int = Query(default=200, ge=1, le=1000),
    ctx: SessionContext = Depends(require_session),
) -> dict[str, Any]:
    """Query audit log records with optional event and time filters."""
    require_role(ctx, "admin")
    stmt = select(AuditLog)
    if event:
        stmt = stmt.where(AuditLog.event == event)
    if since is not None:
        if since.tzinfo is None:
            since = since.replace(tzinfo=timezone.utc)
        stmt = stmt.where(AuditLog.ts >= since)
    if until is not None:
        if until.tzinfo is None:
            until = until.replace(tzinfo=timezone.utc)
        stmt = stmt.where(AuditLog.ts <= until)
    stmt = stmt.order_by(AuditLog.id.desc()).limit(limit)

    with request.app.state.sm() as db:
        rows = db.execute(stmt).scalars().all()
        items = [
            {
                "id": r.id,
                "ts": format_ts(r.ts),
                "level": r.level,
                "event": r.event,
                "user_id": r.user_id,
                "actor_id": r.actor_id,
                "cred_id_hash": r.cred_id_hash,
                "aaguid": r.aaguid,
                "origin": r.origin,
                "src_ip": r.src_ip,
                "result": r.result,
                "reason": r.reason,
                "details": r.details,
                "prev_hash": r.prev_hash,
                "hash": r.hash,
            }
            for r in rows
        ]
        return {"items": items}


@router.get("/audit/verify")
def verify_audit(request: Request, ctx: SessionContext = Depends(require_session)) -> dict[str, Any]:
    """Verify integrity of the entire audit hash chain."""
    require_role(ctx, "admin")
    audit: AuditLogger = request.app.state.audit
    with request.app.state.sm() as db:
        res = verify_chain(db, anchor_path=audit.anchor_path, hmac_key=audit.hmac_key)

    audit.log(
        "audit.verify",
        result="ok" if res["ok"] else "fail",
        actor_id=ctx.user.id,
        src_ip=client_ip(request),
        details=res,
        update_anchor=bool(res["ok"]),
    )
    return res
