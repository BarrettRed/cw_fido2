"""Shared helper routines for unit/integration tests."""

from __future__ import annotations

import hashlib
import os
import uuid
from datetime import timedelta

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.core.clock import FakeClock
from app.db.models import AaguidAllow, AuditLog, Invite, User
from tests.support.soft_authenticator import SoftAuthenticator
from tests.support.test_ca import TestCA

ORIGIN = "https://auth.rsk.test"
HEADERS = {"Origin": ORIGIN}
ALLOW_AAGUID = uuid.UUID("11111111-2222-3333-4444-555555555555")
UNKNOWN_AAGUID = uuid.UUID("99999999-2222-3333-4444-555555555555")


def add_aaguid(app: FastAPI, aaguid: uuid.UUID, ca: TestCA, *, enabled: bool = True) -> None:
    """Register an AAGUID and trusted attestation root CA in aaguid_allowlist."""
    with app.state.sm() as db:
        db.add(
            AaguidAllow(
                aaguid=str(aaguid),
                vendor="TestVendor",
                model="Token-1",
                attestation_roots_pem=[ca.root_pem],
                enabled=enabled,
            )
        )
        db.commit()


def create_user_with_invite(
    app: FastAPI,
    clock: FakeClock,
    username: str,
    role: str = "dispatcher",
    *,
    invite_code: str = "inv-1",
) -> tuple[User, str]:
    """Insert an active user and an unused invite code into the database."""
    with app.state.sm() as db:
        user = User(
            id=uuid.uuid4(),
            username=username,
            display_name=username,
            role=role,
            status="active",
            user_handle=os.urandom(32),
            created_at=clock.now(),
        )
        db.add(user)
        db.flush()
        db.add(
            Invite(
                id=uuid.uuid4(),
                user_id=user.id,
                code_hash=hashlib.sha256(invite_code.encode("utf-8")).digest(),
                created_at=clock.now(),
                expires_at=clock.now() + timedelta(seconds=600),
            )
        )
        db.commit()
        return user, invite_code


def make_soft_auth(
    ca: TestCA | None,
    *,
    aaguid: uuid.UUID = ALLOW_AAGUID,
    attestation: str = "packed",
    seed: int = 1,
    **kwargs: object,
) -> SoftAuthenticator:
    """Create a SoftAuthenticator configured for packed, self or none attestation."""
    att_key = None
    att_cert = None
    if attestation == "packed" and ca is not None:
        att_key, att_cert = ca.issue_attestation(aaguid)
    return SoftAuthenticator(
        aaguid=aaguid,
        attestation=attestation,
        attestation_key=att_key,
        attestation_cert_der=att_cert,
        seed=seed,
        **kwargs,  # type: ignore[arg-type]
    )


def register_token(
    client: TestClient,
    auth: SoftAuthenticator,
    invite_code: str,
    *,
    label: str = "main",
) -> tuple[int, str | None]:
    """Run /api/register/options + /api/register/verify and return (status_code, cred_uuid)."""
    opt = client.post("/api/register/options", json={"invite_code": invite_code}, headers=HEADERS)
    assert opt.status_code == 200, opt.text
    opt_data = opt.json()
    cred_payload = auth.make_credential(opt_data, ORIGIN)
    ver = client.post(
        "/api/register/verify",
        json={"challenge_id": opt_data["challenge_id"], "credential": cred_payload, "label": label},
        headers=HEADERS,
    )
    cred_uuid = ver.json().get("id") if ver.status_code == 201 else None
    return ver.status_code, cred_uuid


def login_token(
    client: TestClient,
    auth: SoftAuthenticator,
    username: str,
) -> tuple[int, str, dict]:
    """Run /api/auth/options + /api/auth/verify, returning (status, challenge_id, assertion_payload)."""
    opt = client.post("/api/auth/options", json={"username": username}, headers=HEADERS)
    assert opt.status_code == 200, opt.text
    opt_data = opt.json()
    assertion = auth.get_assertion(opt_data, ORIGIN)
    ver = client.post(
        "/api/auth/verify",
        json={"challenge_id": opt_data["challenge_id"], "credential": assertion},
        headers=HEADERS,
    )
    return ver.status_code, opt_data["challenge_id"], assertion


def do_stepup(client: TestClient, auth: SoftAuthenticator) -> int:
    """Perform step-up re-verification for the client's current session."""
    opt = client.post("/api/step-up/options", headers=HEADERS)
    assert opt.status_code == 200, opt.text
    opt_data = opt.json()
    ver = client.post(
        "/api/step-up/verify",
        json={"challenge_id": opt_data["challenge_id"], "credential": auth.get_assertion(opt_data, ORIGIN)},
        headers=HEADERS,
    )
    return ver.status_code


def audit_rows(app: FastAPI) -> list[AuditLog]:
    """Fetch all AuditLog rows ordered chronologically by id."""
    with app.state.sm() as db:
        return list(db.execute(select(AuditLog).order_by(AuditLog.id)).scalars().all())
