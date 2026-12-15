"""Administrative CLI: bootstrap-admin and seed for load testing."""

from __future__ import annotations

import argparse
import hashlib
import json
import secrets
import sys
import uuid
from datetime import timedelta
from pathlib import Path

import cbor2
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from sqlalchemy import select

from app.audit.chain import AuditLogger, format_ts
from app.core.clock import SystemClock
from app.core.config import Settings
from app.core.policy import b64url_encode
from app.db.engine import make_engine, make_sessionmaker
from app.db.models import AaguidAllow, Credential, Invite, User

SEED_AAGUID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"


def cmd_bootstrap_admin(
    username: str, display_name: str, aaguid: uuid.UUID | None = None, root: str | None = None
) -> int:
    settings = Settings.from_env()
    clock = SystemClock()
    engine = make_engine(settings.db_url)
    sm = make_sessionmaker(engine)
    audit = AuditLogger(
        sm,
        clock,
        settings.audit_jsonl_path,
        settings.audit_stdout,
        anchor_path=settings.audit_anchor_path,
        hmac_key=settings.audit_hmac_key,
    )
    now = clock.now()

    code = secrets.token_urlsafe(24)
    code_hash = hashlib.sha256(code.encode("utf-8")).digest()

    with sm() as db:
        existing = db.execute(select(User.id).where(User.username == username)).scalar_one_or_none()
        if existing is not None:
            print(f"Error: user {username!r} already exists", file=sys.stderr)
            return 1

        if aaguid is not None and root is not None:
            if db.scalar(select(User.id).limit(1)) is not None or db.get(AaguidAllow, str(aaguid)) is not None:
                print("Initial token setup requires a new installation", file=sys.stderr)
                return 1
            db.add(AaguidAllow(aaguid=str(aaguid), attestation_roots_pem=[root], enabled=True))

        user = User(
            id=uuid.uuid4(),
            username=username,
            display_name=display_name or username,
            role="admin",
            status="active",
            user_handle=secrets.token_bytes(32),
            created_at=now,
        )
        db.add(user)
        db.flush()
        inv = Invite(
            id=uuid.uuid4(),
            user_id=user.id,
            code_hash=code_hash,
            created_by=None,
            created_at=now,
            expires_at=now + timedelta(seconds=settings.invite_ttl_s),
        )
        db.add(inv)
        db.commit()

    if aaguid is not None and root is not None:
        audit.log("aaguid.change", result="ok", aaguid=str(aaguid), details={"via": "cli", "roots_count": 1})
    audit.log(
        "user.create",
        result="ok",
        user_id=user.id,
        details={"username": user.username, "role": "admin", "via": "cli"},
    )
    audit.log(
        "invite.create",
        result="ok",
        user_id=user.id,
        details={"invite_id": str(inv.id), "via": "cli"},
    )
    print(
        json.dumps(
            {
                "user_id": str(user.id),
                "username": user.username,
                "invite_code": code,
                "expires_at": format_ts(inv.expires_at),
            },
            ensure_ascii=False,
        )
    )
    return 0


def cmd_seed(output: str) -> int:
    settings = Settings.from_env()
    clock = SystemClock()
    engine = make_engine(settings.db_url)
    sm = make_sessionmaker(engine)
    now = clock.now()

    plan: list[tuple[str, str, int, bool]] = [
        ("admin", "admin", 20, False),
        ("disp", "dispatcher", 70, False),
        ("eng", "engineer", 150, False),
        ("contr", "contractor", 60, True),
    ]

    out_path = Path(output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    exported: dict[str, dict[str, object]] = {}
    if out_path.exists():
        try:
            loaded = json.loads(out_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                exported = loaded
        except Exception:
            exported = {}

    created_count = 0
    with sm() as db:
        allow = db.get(AaguidAllow, SEED_AAGUID)
        if allow is None:
            db.add(
                AaguidAllow(
                    aaguid=SEED_AAGUID,
                    vendor="Seed",
                    model="SoftAuth",
                    attestation_roots_pem=[],
                    enabled=True,
                )
            )
            db.flush()

        for prefix, role, count, is_contractor in plan:
            for idx in range(1, count + 1):
                username = f"{prefix}{idx:03d}"
                existing = db.execute(select(User.id).where(User.username == username)).scalar_one_or_none()
                if existing is not None:
                    continue

                priv = ec.generate_private_key(ec.SECP256R1())
                nums = priv.public_key().public_numbers()
                cose_pub = cbor2.dumps(
                    {
                        1: 2,
                        3: -7,
                        -1: 1,
                        -2: nums.x.to_bytes(32, "big"),
                        -3: nums.y.to_bytes(32, "big"),
                    }
                )
                pkcs8_der = priv.private_bytes(
                    serialization.Encoding.DER,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                )
                cred_id = secrets.token_bytes(32)

                uid = uuid.uuid4()
                user = User(
                    id=uid,
                    username=username,
                    display_name=username,
                    role=role,
                    status="active",
                    user_handle=secrets.token_bytes(32),
                    valid_until=(now + timedelta(days=90)) if is_contractor else None,
                    created_at=now,
                )
                cred = Credential(
                    id=uuid.uuid4(),
                    user_id=uid,
                    credential_id=cred_id,
                    public_key=cose_pub,
                    alg=-7,
                    aaguid=SEED_AAGUID,
                    sign_count=0,
                    transports=["usb"],
                    label="seed-key",
                    attestation_fmt="packed",
                    backup_eligible=False,
                    created_at=now,
                )
                db.add(user)
                db.flush()
                db.add(cred)
                exported[username] = {
                    "credential_id": b64url_encode(cred_id),
                    "rp_id": settings.rp_id,
                    "alg": -7,
                    "private_key_pkcs8": b64url_encode(pkcs8_der),
                    "counter": 0,
                }
                created_count += 1

        db.commit()

    out_path.write_text(json.dumps(exported, indent=2), encoding="utf-8")
    print(f"Seeded {created_count} users (total keys: {len(exported)}) -> {out_path}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="app.cli")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_boot = sub.add_parser("bootstrap-admin", help="Create initial admin user and print one-time invite")
    p_boot.add_argument("username")
    p_boot.add_argument("--display-name", default="")

    p_boot.add_argument("--aaguid", type=uuid.UUID, help="First authenticator model UUID")
    p_boot.add_argument("--root-stdin", action="store_true", help="Read the attestation CA certificate from stdin")

    p_seed = sub.add_parser("seed", help="Seed 300 CII users and export SoftCredential keys")
    p_seed.add_argument("--output", default="artifacts/seed_keys.json")

    args = parser.parse_args(argv)
    if args.cmd == "bootstrap-admin":
        if (args.aaguid is not None) != args.root_stdin:
            parser.error("--aaguid and --root-stdin must be supplied together")
        root = None
        if args.root_stdin:
            try:
                cert = x509.load_pem_x509_certificate(sys.stdin.buffer.read())
                if not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
                    parser.error("Expected a CA certificate")
                root = cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
            except (ValueError, x509.ExtensionNotFound):
                parser.error("Invalid attestation CA certificate")
        return cmd_bootstrap_admin(args.username, args.display_name, args.aaguid, root)
    if args.cmd == "seed":
        return cmd_seed(args.output)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
