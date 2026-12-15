"""Software FIDO2 authenticator for tests.

It reproduces what a browser cannot: foreign origin, flags, counter modes, AAGUID,
attestation formats and signature tampering. It produces the same JSON that a browser
would send to /api/register/verify and /api/auth/verify.
"""

from __future__ import annotations

import hashlib
import json
import random
import struct
import uuid
from dataclasses import dataclass, field
from typing import Any

import cbor2
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from app.core.policy import b64url_decode, b64url_encode

FLAG_UP, FLAG_UV, FLAG_BE, FLAG_BS, FLAG_AT = 0x01, 0x04, 0x08, 0x10, 0x40
P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


@dataclass
class SoftCredential:
    credential_id: bytes
    rp_id: str
    alg: int
    private_key: Any
    user_handle: bytes | None = None
    counter: int = 0

    def cose_public_key(self) -> bytes:
        pub = self.private_key.public_key()
        if self.alg == -7:
            nums = pub.public_numbers()
            return cbor2.dumps({1: 2, 3: -7, -1: 1, -2: nums.x.to_bytes(32, "big"), -3: nums.y.to_bytes(32, "big")})
        raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return cbor2.dumps({1: 1, 3: -8, -1: 6, -2: raw})

    def sign(self, data: bytes) -> bytes:
        if self.alg == -7:
            return self.private_key.sign(data, ec.ECDSA(hashes.SHA256()))
        return self.private_key.sign(data)

    def export(self) -> dict[str, Any]:
        der = self.private_key.private_bytes(
            serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
        return {
            "credential_id": b64url_encode(self.credential_id),
            "rp_id": self.rp_id,
            "alg": self.alg,
            "private_key_pkcs8": b64url_encode(der),
            "counter": self.counter,
        }

    @classmethod
    def load(cls, d: dict[str, Any]) -> "SoftCredential":
        key = serialization.load_der_private_key(b64url_decode(d["private_key_pkcs8"]), password=None)
        return cls(b64url_decode(d["credential_id"]), d["rp_id"], int(d["alg"]), key, counter=int(d["counter"]))


@dataclass
class SoftAuthenticator:
    aaguid: uuid.UUID = field(default_factory=lambda: uuid.UUID("00000000-0000-0000-0000-000000000000"))
    alg: int = -7
    attestation: str = "none"  # none | self | packed (x5c from attestation_cert)
    attestation_key: Any = None
    attestation_cert_der: bytes | None = None
    seed: int | None = None
    # behaviour switches
    up: bool = True
    uv: bool = True
    be: bool = False
    bs: bool = False
    counter_mode: str = "increment"  # increment | zero | fixed | set
    counter_set_value: int = 0
    tamper_signature: bool = False
    origin_override: str | None = None
    rp_id_override: str | None = None
    credentials: list[SoftCredential] = field(default_factory=list)

    def __post_init__(self) -> None:
        self._rng = random.Random(self.seed)

    # ---- key material -------------------------------------------------------------------------
    def _new_key(self) -> Any:
        if self.alg == -7:
            if self.seed is None:
                return ec.generate_private_key(ec.SECP256R1())
            d = self._rng.randrange(1, P256_ORDER)
            return ec.derive_private_key(d, ec.SECP256R1())
        if self.seed is None:
            return ed25519.Ed25519PrivateKey.generate()
        return ed25519.Ed25519PrivateKey.from_private_bytes(self._rng.randbytes(32))

    def _flags(self, attested: bool) -> int:
        f = 0
        if self.up:
            f |= FLAG_UP
        if self.uv:
            f |= FLAG_UV
        if self.be:
            f |= FLAG_BE
        if self.bs:
            f |= FLAG_BS
        if attested:
            f |= FLAG_AT
        return f

    def _next_counter(self, cred: SoftCredential) -> int:
        if self.counter_mode == "increment":
            cred.counter += 1
        elif self.counter_mode == "zero":
            cred.counter = 0
        elif self.counter_mode == "set":
            cred.counter = self.counter_set_value
        # "fixed": unchanged
        return cred.counter

    # ---- ceremonies ---------------------------------------------------------------------------
    def make_credential(self, options: dict[str, Any], origin: str) -> dict[str, Any]:
        pk = options.get("publicKey", options)
        rp_id = self.rp_id_override or pk["rp"]["id"]
        client_data = json.dumps(
            {
                "type": "webauthn.create",
                "challenge": pk["challenge"],
                "origin": self.origin_override or origin,
                "crossOrigin": False,
            },
            separators=(",", ":"),
        ).encode()
        cred = SoftCredential(
            credential_id=self._rng.randbytes(32) if self.seed is not None else random.SystemRandom().randbytes(32),
            rp_id=rp_id,
            alg=self.alg,
            private_key=self._new_key(),
            user_handle=b64url_decode(pk["user"]["id"]),
        )
        counter = self._next_counter(cred) if self.counter_mode != "increment" else 0
        cred.counter = counter
        cose = cred.cose_public_key()
        auth_data = (
            hashlib.sha256(rp_id.encode()).digest()
            + bytes([self._flags(True)])
            + struct.pack(">I", counter)
            + self.aaguid.bytes
            + struct.pack(">H", len(cred.credential_id))
            + cred.credential_id
            + cose
        )
        to_sign = auth_data + hashlib.sha256(client_data).digest()
        if self.attestation == "none":
            fmt, att_stmt = "none", {}
        elif self.attestation == "self":
            fmt, att_stmt = "packed", {"alg": self.alg, "sig": cred.sign(to_sign)}
        elif self.attestation == "packed":
            assert self.attestation_key is not None and self.attestation_cert_der is not None
            sig = self.attestation_key.sign(to_sign, ec.ECDSA(hashes.SHA256()))
            fmt, att_stmt = "packed", {"alg": -7, "sig": sig, "x5c": [self.attestation_cert_der]}
        else:
            raise ValueError(self.attestation)
        att_obj = cbor2.dumps({"fmt": fmt, "attStmt": att_stmt, "authData": auth_data})
        self.credentials.append(cred)
        cid = b64url_encode(cred.credential_id)
        return {
            "id": cid,
            "rawId": cid,
            "type": "public-key",
            "response": {
                "clientDataJSON": b64url_encode(client_data),
                "attestationObject": b64url_encode(att_obj),
                "transports": ["usb"],
            },
            "clientExtensionResults": {},
            "authenticatorAttachment": "cross-platform",
        }

    def pick(self, pk: dict[str, Any]) -> SoftCredential:
        allowed = [b64url_decode(c["id"]) for c in pk.get("allowCredentials", [])]
        for c in self.credentials:
            if not allowed or c.credential_id in allowed:
                return c
        if not self.credentials:
            raise LookupError("authenticator has no credentials")
        return self.credentials[0]

    def get_assertion(
        self, options: dict[str, Any], origin: str, credential: SoftCredential | None = None
    ) -> dict[str, Any]:
        pk = options.get("publicKey", options)
        cred = credential or self.pick(pk)
        rp_id = self.rp_id_override or pk.get("rpId") or cred.rp_id
        client_data = json.dumps(
            {
                "type": "webauthn.get",
                "challenge": pk["challenge"],
                "origin": self.origin_override or origin,
                "crossOrigin": False,
            },
            separators=(",", ":"),
        ).encode()
        counter = self._next_counter(cred)
        auth_data = hashlib.sha256(rp_id.encode()).digest() + bytes([self._flags(False)]) + struct.pack(">I", counter)
        sig = cred.sign(auth_data + hashlib.sha256(client_data).digest())
        if self.tamper_signature:
            sig = sig[:-1] + bytes([sig[-1] ^ 0x01])
        cid = b64url_encode(cred.credential_id)
        return {
            "id": cid,
            "rawId": cid,
            "type": "public-key",
            "response": {
                "clientDataJSON": b64url_encode(client_data),
                "authenticatorData": b64url_encode(auth_data),
                "signature": b64url_encode(sig),
                "userHandle": b64url_encode(cred.user_handle) if cred.user_handle else None,
            },
            "clientExtensionResults": {},
            "authenticatorAttachment": "cross-platform",
        }
