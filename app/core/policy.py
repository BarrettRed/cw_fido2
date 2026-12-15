"""Pure policy checks for requirements B1–B5 (no I/O).

Every check raises PolicyError(reason); the reason is mapped to an audit event
(auth.fail.<reason>, reg.reject.<reason>, stepup.fail.<reason>).
"""

from __future__ import annotations

import base64
import hashlib
import json
import uuid
from dataclasses import dataclass

import cbor2
from webauthn.helpers import parse_authenticator_data

AAGUID_EXT_OID = "1.3.6.1.4.1.45724.1.1.4"


class PolicyError(Exception):
    def __init__(self, reason: str, message: str = "") -> None:
        super().__init__(message or reason)
        self.reason = reason
        self.message = message or reason


def b64url_decode(value: str) -> bytes:
    value = value.strip()
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def b64url_encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


@dataclass(frozen=True)
class ClientData:
    type: str
    challenge: bytes
    origin: str
    cross_origin: bool
    raw: bytes


@dataclass(frozen=True)
class AuthData:
    rp_id_hash: bytes
    up: bool
    uv: bool
    be: bool
    bs: bool
    sign_count: int
    aaguid: str | None
    credential_id: bytes | None
    credential_public_key: bytes | None
    raw: bytes


def parse_client_data(raw: bytes) -> ClientData:
    try:
        obj = json.loads(raw.decode("utf-8"))
        return ClientData(
            type=str(obj["type"]),
            challenge=b64url_decode(str(obj["challenge"])),
            origin=str(obj["origin"]),
            cross_origin=bool(obj.get("crossOrigin", False)),
            raw=raw,
        )
    except Exception as exc:  # malformed clientDataJSON is treated as a foreign client
        raise PolicyError("origin", f"malformed clientDataJSON: {exc}") from exc


def parse_auth_data(raw: bytes) -> AuthData:
    try:
        ad = parse_authenticator_data(raw)
    except Exception as exc:
        raise PolicyError("origin", f"malformed authenticatorData: {exc}") from exc
    acd = ad.attested_credential_data
    return AuthData(
        rp_id_hash=ad.rp_id_hash,
        up=ad.flags.up,
        uv=ad.flags.uv,
        be=ad.flags.be,
        bs=ad.flags.bs,
        sign_count=ad.sign_count,
        aaguid=str(uuid.UUID(bytes=acd.aaguid)) if acd else None,
        credential_id=acd.credential_id if acd else None,
        credential_public_key=acd.credential_public_key if acd else None,
        raw=raw,
    )


def parse_attestation_object(raw: bytes) -> tuple[str, dict, bytes]:
    """Returns (fmt, attStmt, authData)."""
    try:
        obj = cbor2.loads(raw)
        return str(obj["fmt"]), dict(obj["attStmt"]), bytes(obj["authData"])
    except Exception as exc:
        raise PolicyError("attestation", f"malformed attestationObject: {exc}") from exc


def check_client_data(
    cd: ClientData, *, expected_type: str, expected_challenge: bytes, allowed_origins: list[str]
) -> None:
    """B1: operation type and origin (exact match), crossOrigin must not be true."""
    if cd.type != expected_type:
        raise PolicyError("origin", f"unexpected type {cd.type!r}")
    if cd.origin not in allowed_origins:
        raise PolicyError("origin", f"origin {cd.origin!r} is not allowed")
    if cd.cross_origin:
        raise PolicyError("origin", "crossOrigin=true")
    if cd.challenge != expected_challenge:
        # Classified as a challenge failure
        raise PolicyError("challenge", "challenge in clientDataJSON does not match")


def rp_id_hash(rp_id: str) -> bytes:
    return hashlib.sha256(rp_id.encode("utf-8")).digest()


def check_auth_data(ad: AuthData, *, rp_id: str) -> None:
    """B1 (rpIdHash), UP, B2 (UV = 1), B3 (BE = 0) — in this order."""
    if ad.rp_id_hash != rp_id_hash(rp_id):
        raise PolicyError("origin", "rpIdHash mismatch")
    if not ad.up:
        raise PolicyError("up", "user presence flag is 0")
    if not ad.uv:
        raise PolicyError("uv", "user verification flag is 0")
    if ad.be:
        raise PolicyError("be", "backup-eligible (synced) credential")


def counter_ok(stored: int, new: int) -> bool:
    """Counter rule: both zero — the token does not keep a counter; otherwise strictly increasing."""
    if stored == 0 and new == 0:
        return True
    return new > stored


def cert_aaguid(cert_der: bytes) -> str | None:
    """AAGUID from the id-fido-gen-ce-aaguid extension of an attestation certificate, if present."""
    from cryptography import x509

    cert = x509.load_der_x509_certificate(cert_der)
    for ext in cert.extensions:
        if ext.oid.dotted_string == AAGUID_EXT_OID:
            value = ext.value.value  # type: ignore[attr-defined]
            # DER OCTET STRING (0x04 0x10 || 16 bytes)
            if len(value) == 18 and value[0] == 0x04 and value[1] == 0x10:
                value = value[2:]
            return str(uuid.UUID(bytes=bytes(value)))
    return None
