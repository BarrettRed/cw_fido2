"""WebAuthn token registration endpoints (requirements B1-B4, B6)."""

from __future__ import annotations

import hashlib
import uuid
from typing import Any, NoReturn

import cbor2
import webauthn
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from webauthn.helpers.cose import COSEAlgorithmIdentifier
from webauthn.helpers.structs import AttestationFormat

from app.audit.chain import AuditLogger, cred_hash
from app.core import challenge
from app.core.clock import Clock
from app.core.config import Settings
from app.core.policy import (
    AuthData,
    PolicyError,
    b64url_decode,
    b64url_encode,
    cert_aaguid,
    check_auth_data,
    check_client_data,
    parse_attestation_object,
    parse_auth_data,
    parse_client_data,
)
from app.core.session import client_ip
from app.db.models import AaguidAllow, Credential, Invite, User

router = APIRouter(prefix="/api/register", tags=["register"])


class RegisterOptionsReq(BaseModel):
    invite_code: str = Field(min_length=1)


class RegisterVerifyReq(BaseModel):
    challenge_id: str
    credential: dict[str, Any]
    label: str = ""


def _reject(
    audit: AuditLogger,
    src_ip: str,
    event: str,
    *,
    reason: str,
    status: int = 400,
    error: str = "reg_failed",
    user_id: uuid.UUID | None = None,
    credential_id: bytes | None = None,
    aaguid: str | None = None,
    origin: str | None = None,
) -> NoReturn:
    audit.log(
        event,
        result="fail",
        user_id=user_id,
        credential_id=credential_id,
        aaguid=aaguid,
        origin=origin,
        src_ip=src_ip,
        reason=reason,
    )
    raise HTTPException(status_code=status, detail={"error": error, "message": reason})


@router.post("/options")
def register_options(body: RegisterOptionsReq, request: Request) -> dict[str, Any]:
    """Issue WebAuthn registration options for a valid one-time invite code."""
    settings: Settings = request.app.state.settings
    clock: Clock = request.app.state.clock
    audit: AuditLogger = request.app.state.audit
    src_ip = client_ip(request)
    now = clock.now()

    code_hash = hashlib.sha256(body.invite_code.encode("utf-8")).digest()

    with request.app.state.sm() as db:
        invite = db.execute(select(Invite).where(Invite.code_hash == code_hash)).scalar_one_or_none()
        if invite is None or invite.used_at is not None or invite.expires_at <= now:
            _reject(
                audit,
                src_ip,
                "reg.reject.invite",
                reason="Приглашение недействительно или истекло",
                error="invalid_invite",
            )

        user = db.get(User, invite.user_id)
        if user is None or user.status != "active" or (user.valid_until is not None and user.valid_until <= now):
            _reject(
                audit,
                src_ip,
                "reg.reject.invite",
                reason="Приглашение недействительно или истекло",
                error="invalid_invite",
                user_id=invite.user_id,
            )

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

        ch = challenge.issue(
            db,
            clock,
            settings,
            "register",
            user_id=user.id,
            invite_id=invite.id,
        )
        db.commit()

        return {
            "publicKey": {
                "rp": {"id": settings.rp_id, "name": settings.rp_name},
                "user": {
                    "id": b64url_encode(user.user_handle),
                    "name": user.username,
                    "displayName": user.display_name or user.username,
                },
                "challenge": b64url_encode(ch.challenge),
                "pubKeyCredParams": [{"type": "public-key", "alg": alg} for alg in settings.allowed_algs],
                "timeout": settings.webauthn_timeout_ms,
                "excludeCredentials": [
                    {"type": "public-key", "id": b64url_encode(c.credential_id)} for c in active_creds
                ],
                "authenticatorSelection": {
                    "authenticatorAttachment": "cross-platform",
                    "residentKey": "discouraged",
                    "userVerification": "required",
                },
                "attestation": "direct",
            },
            "challenge_id": str(ch.id),
        }


@router.post("/verify", status_code=201)
def register_verify(body: RegisterVerifyReq, request: Request) -> dict[str, Any]:
    """Verify WebAuthn registration response against security policy requirements."""
    settings: Settings = request.app.state.settings
    clock: Clock = request.app.state.clock
    audit: AuditLogger = request.app.state.audit
    src_ip = client_ip(request)
    now = clock.now()

    with request.app.state.sm() as db:
        # 1. Atomically consume challenge before any other check.
        ch = challenge.consume(db, clock, body.challenge_id, "register")
        db.commit()
        if ch is None:
            _reject(
                audit,
                src_ip,
                "reg.reject.challenge",
                reason="challenge not found, used or expired",
            )

        # 2. Validate invite and user status.
        if ch.invite_id is None or ch.user_id is None:
            _reject(
                audit,
                src_ip,
                "reg.reject.invite",
                reason="challenge missing invite binding",
                user_id=ch.user_id,
            )
        invite = db.get(Invite, ch.invite_id)
        user = db.get(User, ch.user_id)
        if (
            invite is None
            or user is None
            or invite.user_id != ch.user_id
            or invite.used_at is not None
            or invite.expires_at <= now
            or user.status != "active"
            or (user.valid_until is not None and user.valid_until <= now)
        ):
            _reject(
                audit,
                src_ip,
                "reg.reject.invite",
                reason="invite invalid or user inactive",
                user_id=ch.user_id,
            )

        # 3. Parse and check clientDataJSON (type, origin, crossOrigin, challenge).
        resp = body.credential.get("response")
        if not isinstance(resp, dict):
            _reject(audit, src_ip, "reg.reject.origin", reason="missing credential response", user_id=user.id)

        cd_origin: str | None = None
        try:
            raw_cd = b64url_decode(str(resp["clientDataJSON"]))
            cd = parse_client_data(raw_cd)
            cd_origin = cd.origin
            check_client_data(
                cd,
                expected_type="webauthn.create",
                expected_challenge=ch.challenge,
                allowed_origins=settings.allowed_origins,
            )
        except PolicyError as exc:
            _reject(
                audit,
                src_ip,
                f"reg.reject.{exc.reason}",
                reason=exc.message,
                user_id=user.id,
                origin=cd_origin,
            )
        except (KeyError, ValueError, TypeError) as exc:
            _reject(
                audit,
                src_ip,
                "reg.reject.origin",
                reason=f"malformed clientDataJSON: {exc}",
                user_id=user.id,
                origin=cd_origin,
            )

        # 4. Parse attestationObject & authenticatorData (rpIdHash, UP, UV, BE).
        ad: AuthData | None = None
        fmt = ""
        att_stmt: dict[Any, Any] = {}
        try:
            raw_att = b64url_decode(str(resp["attestationObject"]))
            fmt, att_stmt, auth_data_raw = parse_attestation_object(raw_att)
            ad = parse_auth_data(auth_data_raw)
            check_auth_data(ad, rp_id=settings.rp_id)
            if ad.aaguid is None or ad.credential_id is None or ad.credential_public_key is None:
                raise PolicyError("attestation", "missing attested credential data")
        except PolicyError as exc:
            _reject(
                audit,
                src_ip,
                f"reg.reject.{exc.reason}",
                reason=exc.message,
                user_id=user.id,
                origin=cd_origin,
                aaguid=ad.aaguid if ad else None,
                credential_id=ad.credential_id if ad else None,
            )
        except (KeyError, ValueError, TypeError) as exc:
            _reject(
                audit,
                src_ip,
                "reg.reject.attestation",
                reason=f"malformed attestationObject: {exc}",
                user_id=user.id,
                origin=cd_origin,
            )

        assert ad is not None and ad.aaguid is not None and ad.credential_id is not None

        # 5-6. AAGUID allowlist + strict/lab attestation verification.
        allow = db.get(AaguidAllow, ad.aaguid)
        if allow is None or not allow.enabled:
            _reject(
                audit,
                src_ip,
                "reg.reject.aaguid",
                reason=f"AAGUID {ad.aaguid} is not allowlisted",
                user_id=user.id,
                origin=cd_origin,
                aaguid=ad.aaguid,
                credential_id=ad.credential_id,
            )

        if settings.attestation_mode == "strict":
            if fmt == "none":
                _reject(
                    audit,
                    src_ip,
                    "reg.reject.attestation",
                    reason="attestation fmt 'none' forbidden in strict mode",
                    user_id=user.id,
                    origin=cd_origin,
                    aaguid=ad.aaguid,
                    credential_id=ad.credential_id,
                )
            x5c = att_stmt.get("x5c")
            if not isinstance(x5c, list) or not x5c:
                _reject(
                    audit,
                    src_ip,
                    "reg.reject.attestation",
                    reason="missing x5c attestation chain in strict mode",
                    user_id=user.id,
                    origin=cd_origin,
                    aaguid=ad.aaguid,
                    credential_id=ad.credential_id,
                )
            if not allow.attestation_roots_pem:
                _reject(
                    audit,
                    src_ip,
                    "reg.reject.attestation",
                    reason="no trusted roots configured for AAGUID",
                    user_id=user.id,
                    origin=cd_origin,
                    aaguid=ad.aaguid,
                    credential_id=ad.credential_id,
                )
            try:
                leaf_aaguid = cert_aaguid(bytes(x5c[0]))
            except Exception as exc:
                _reject(
                    audit,
                    src_ip,
                    "reg.reject.attestation",
                    reason=f"invalid leaf attestation certificate: {exc}",
                    user_id=user.id,
                    origin=cd_origin,
                    aaguid=ad.aaguid,
                    credential_id=ad.credential_id,
                )
            if leaf_aaguid is not None and leaf_aaguid != ad.aaguid:
                _reject(
                    audit,
                    src_ip,
                    "reg.reject.attestation",
                    reason="certificate AAGUID extension mismatch",
                    user_id=user.id,
                    origin=cd_origin,
                    aaguid=ad.aaguid,
                    credential_id=ad.credential_id,
                )
            roots_bytes = [p.encode("ascii") for p in allow.attestation_roots_pem]
            roots_by_fmt: dict[AttestationFormat, list[bytes]] | None = {
                af: roots_bytes for af in AttestationFormat if af != AttestationFormat.NONE
            }
        else:
            roots_by_fmt = None

        try:
            verified = webauthn.verify_registration_response(
                credential=body.credential,
                expected_challenge=ch.challenge,
                expected_rp_id=settings.rp_id,
                expected_origin=settings.allowed_origins,
                require_user_presence=True,
                require_user_verification=True,
                supported_pub_key_algs=[COSEAlgorithmIdentifier(a) for a in settings.allowed_algs],
                pem_root_certs_bytes_by_fmt=roots_by_fmt,
            )
            alg = int(cbor2.loads(verified.credential_public_key)[3])
        except Exception as exc:
            _reject(
                audit,
                src_ip,
                "reg.reject.attestation",
                reason=str(exc),
                user_id=user.id,
                origin=cd_origin,
                aaguid=ad.aaguid,
                credential_id=ad.credential_id,
            )

        # 7. Uniqueness and per-user credential limit.
        existing = db.execute(
            select(Credential.id).where(Credential.credential_id == verified.credential_id)
        ).scalar_one_or_none()
        if existing is not None:
            _reject(
                audit,
                src_ip,
                "reg.reject.duplicate",
                reason="credential already registered",
                status=409,
                user_id=user.id,
                origin=cd_origin,
                aaguid=ad.aaguid,
                credential_id=verified.credential_id,
            )

        active_count = db.execute(
            select(func.count(Credential.id)).where(
                Credential.user_id == user.id,
                Credential.revoked_at.is_(None),
            )
        ).scalar_one()
        if active_count >= settings.max_credentials_per_user:
            _reject(
                audit,
                src_ip,
                "reg.reject.limit",
                reason="max credentials per user reached",
                user_id=user.id,
                origin=cd_origin,
                aaguid=ad.aaguid,
                credential_id=verified.credential_id,
            )

        # 8. Save credential, mark invite used, emit audit event.
        transports = [str(t) for t in (resp.get("transports") or ["usb"])]
        cred_row = Credential(
            id=uuid.uuid4(),
            user_id=user.id,
            credential_id=verified.credential_id,
            public_key=verified.credential_public_key,
            alg=alg,
            aaguid=ad.aaguid,
            sign_count=verified.sign_count,
            transports=transports,
            label=body.label.strip()[:64],
            attestation_fmt=fmt,
            backup_eligible=False,
            created_at=now,
        )
        db.add(cred_row)
        invite.used_at = now
        db.commit()

        audit.log(
            "reg.success",
            result="ok",
            user_id=user.id,
            credential_id=verified.credential_id,
            aaguid=ad.aaguid,
            origin=cd_origin,
            src_ip=src_ip,
            details={"fmt": fmt, "label": cred_row.label},
        )
        return {
            "cred_id_hash": cred_hash(verified.credential_id),
            "aaguid": ad.aaguid,
            "id": str(cred_row.id),
        }
