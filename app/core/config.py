"""Configuration of the prototype."""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field


def _int(name: str, default: int) -> int:
    return int(os.environ.get(name, str(default)))


def _bool(name: str, default: bool) -> bool:
    return os.environ.get(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


def _list(name: str, default: str) -> list[str]:
    return [x.strip() for x in os.environ.get(name, default).split(",") if x.strip()]


@dataclass
class Settings:
    rp_id: str = "auth.rsk.test"
    rp_name: str = "ИС ОДУ"
    allowed_origins: list[str] = field(default_factory=lambda: ["https://auth.rsk.test"])
    challenge_bytes: int = 32
    challenge_ttl_s: int = 120
    webauthn_timeout_ms: int = 60000
    session_idle_s: int = 900
    session_abs_s: int = 43200
    stepup_ttl_s: int = 300
    allowed_algs: list[int] = field(default_factory=lambda: [-7, -8])
    attestation_mode: str = "strict"
    invite_ttl_s: int = 600
    max_credentials_per_user: int = 4
    breakglass_approvals: int = 2
    breakglass_window_s: int = 900
    breakglass_pending_ttl_s: int = 900
    rate_limit_per_min: int = 10
    # Per-address limit. Equal to RATE_LIMIT_PER_MIN by default.
    rate_limit_ip_per_min: int = 10
    compare_mode_enabled: bool = False
    db_url: str = "postgresql+psycopg://fido2:fido2@localhost:55432/fido2"
    audit_jsonl_path: str = "artifacts/audit.jsonl"
    audit_stdout: bool = True
    audit_anchor_path: str = "artifacts/audit_head.json"
    audit_hmac_key: str = ""
    server_secret: str = ""
    timings_path: str = ""

    @classmethod
    def from_env(cls) -> "Settings":
        s = cls(
            rp_id=os.environ.get("RP_ID", "auth.rsk.test"),
            rp_name=os.environ.get("RP_NAME", "ИС ОДУ"),
            allowed_origins=_list("ALLOWED_ORIGINS", "https://auth.rsk.test"),
            challenge_bytes=_int("CHALLENGE_BYTES", 32),
            challenge_ttl_s=_int("CHALLENGE_TTL_S", 120),
            webauthn_timeout_ms=_int("WEBAUTHN_TIMEOUT_MS", 60000),
            session_idle_s=_int("SESSION_IDLE_S", 900),
            session_abs_s=_int("SESSION_ABS_S", 43200),
            stepup_ttl_s=_int("STEPUP_TTL_S", 300),
            allowed_algs=[int(x) for x in _list("ALLOWED_ALGS", "-7,-8")],
            attestation_mode=os.environ.get("ATTESTATION_MODE", "strict").strip().lower(),
            invite_ttl_s=_int("INVITE_TTL_S", 600),
            max_credentials_per_user=_int("MAX_CREDENTIALS_PER_USER", 4),
            breakglass_approvals=_int("BREAKGLASS_APPROVALS", 2),
            breakglass_window_s=_int("BREAKGLASS_WINDOW_S", 900),
            breakglass_pending_ttl_s=_int("BREAKGLASS_PENDING_TTL_S", 900),
            rate_limit_per_min=_int("RATE_LIMIT_PER_MIN", 10),
            rate_limit_ip_per_min=_int("RATE_LIMIT_IP_PER_MIN", _int("RATE_LIMIT_PER_MIN", 10)),
            compare_mode_enabled=_bool("COMPARE_MODE_ENABLED", False),
            db_url=os.environ.get("DB_URL", "postgresql+psycopg://fido2:fido2@localhost:55432/fido2"),
            audit_jsonl_path=os.environ.get("AUDIT_JSONL_PATH", "artifacts/audit.jsonl"),
            audit_stdout=_bool("AUDIT_STDOUT", True),
            audit_anchor_path=os.environ.get("AUDIT_ANCHOR_PATH", "artifacts/audit_head.json"),
            audit_hmac_key=os.environ.get("AUDIT_HMAC_KEY", ""),
            server_secret=os.environ.get("SERVER_SECRET", ""),
            timings_path=os.environ.get("TIMINGS_PATH", ""),
        )
        s.validate()
        return s

    def validate(self) -> None:
        if self.attestation_mode not in {"strict", "lab"}:
            raise ValueError("ATTESTATION_MODE must be strict or lab")
        if self.attestation_mode == "lab":
            if os.environ.get("LAB_MODE_ACK") != "i-understand-lab-mode-is-insecure":
                raise RuntimeError(
                    "ATTESTATION_MODE=lab is disabled by default; set "
                    "LAB_MODE_ACK=i-understand-lab-mode-is-insecure to enable it on the lab stand"
                )
            print(
                "WARNING: ATTESTATION_MODE=lab — attestation 'none'/self is accepted, "
                "AAGUID allowlist is still enforced. Never use outside the lab.",
                file=sys.stderr,
            )
        if self.challenge_bytes < 32:
            raise ValueError("CHALLENGE_BYTES must be >= 32 (requirement B5)")
        if self.challenge_ttl_s > 120:
            raise ValueError("CHALLENGE_TTL_S must be <= 120 (requirement B5)")
        for a in self.allowed_algs:
            if a not in (-7, -8):
                raise ValueError("ALLOWED_ALGS may contain only -7 (ES256) and -8 (EdDSA)")
        if not self.server_secret:
            # Generated per process: unknown-user decoys are stable only within a process lifetime.
            self.server_secret = os.urandom(32).hex()
