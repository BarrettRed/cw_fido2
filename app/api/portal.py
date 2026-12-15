"""Minimal stub CII portal endpoints."""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field

from app.audit.chain import AuditLogger, format_ts
from app.core.clock import Clock
from app.core.session import (
    SessionContext,
    client_ip,
    require_role,
    require_session,
    require_stepup,
)

router = APIRouter(prefix="/portal", tags=["portal"])


class SwitchingOrderReq(BaseModel):
    order: str = Field(min_length=1, max_length=1000)


@router.get("/overview")
def portal_overview(ctx: SessionContext = Depends(require_session)) -> dict[str, Any]:
    """Return operational portal overview for any authenticated user."""
    return {
        "object": "ИС ОДУ АО «Региональная сетевая компания»",
        "user": ctx.user.username,
        "role": ctx.user.role,
        "status": "nominal",
        "stepup_until": format_ts(ctx.session.stepup_until) if ctx.session.stepup_until else None,
    }


@router.post("/switching-orders", status_code=201)
def create_switching_order(
    body: SwitchingOrderReq,
    request: Request,
    ctx: SessionContext = Depends(require_session),
) -> dict[str, Any]:
    """Issue a switching order (critical action: dispatcher/admin + fresh step-up)."""
    clock: Clock = request.app.state.clock
    audit: AuditLogger = request.app.state.audit

    require_role(ctx, "dispatcher", "admin")
    require_stepup(ctx, clock)

    order_id = str(uuid.uuid4())
    now = clock.now()
    audit.log(
        "portal.switching_order",
        result="ok",
        user_id=ctx.user.id,
        actor_id=ctx.user.id,
        credential_id=ctx.credential.credential_id,
        src_ip=client_ip(request),
        details={"order_id": order_id, "order": body.order},
    )
    return {
        "id": order_id,
        "status": "accepted",
        "order": body.order,
        "issued_by": ctx.user.username,
        "ts": format_ts(now),
    }
