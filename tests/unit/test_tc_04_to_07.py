"""Unit/integration security tests TC-04..TC-07."""

from __future__ import annotations

import hashlib
import uuid
from datetime import timedelta

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from app.core.clock import FakeClock
from app.db.models import Credential, Invite, Session
from tests.support.evidence import utc_now_iso, write_evidence
from tests.support.test_ca import TestCA
from tests.unit.helpers import (
    ALLOW_AAGUID,
    HEADERS,
    ORIGIN,
    UNKNOWN_AAGUID,
    add_aaguid,
    audit_rows,
    create_user_with_invite,
    login_token,
    make_soft_auth,
    register_token,
)


@pytest.mark.unit
def test_tc_04_foreign_origin(
    app: FastAPI,
    client: TestClient,
    clock: FakeClock,
    trusted_ca: TestCA,
) -> None:
    started = utc_now_iso()
    add_aaguid(app, ALLOW_AAGUID, trusted_ca)
    _, inv = create_user_with_invite(app, clock, "ivanov.ii", role="dispatcher", invite_code="inv-tc04")
    auth = make_soft_auth(trusted_ca, seed=40)
    reg_st, _ = register_token(client, auth, inv)
    assert reg_st == 201

    auth.origin_override = "https://auth.rsk-phish.test"
    opt = client.post("/api/auth/options", json={"username": "ivanov.ii"}, headers=HEADERS).json()
    ver = client.post(
        "/api/auth/verify",
        json={"challenge_id": opt["challenge_id"], "credential": auth.get_assertion(opt, ORIGIN)},
        headers=HEADERS,
    )
    assert ver.status_code == 401
    assert ver.json() == {"error": "auth_failed"}
    assert "__Host-sid" not in ver.cookies

    with app.state.sm() as db:
        sess_cnt = db.execute(select(func.count(Session.id))).scalar_one()
        assert sess_cnt == 0

    rows = audit_rows(app)
    origin_events = [r for r in rows if r.event == "auth.fail.origin"]
    assert len(origin_events) == 1 and origin_events[0].level == "high"

    write_evidence(
        "TC-04",
        result="PASS",
        started=started,
        finished=utc_now_iso(),
        http_statuses=[reg_st, ver.status_code],
        audit_events=[r.event for r in rows],
        notes=(
            "Valid rpIdHash with foreign origin https://auth.rsk-phish.test rejected with 401 "
            "and auth.fail.origin (high)"
        ),
    )


@pytest.mark.unit
def test_tc_05_replay(
    app: FastAPI,
    client: TestClient,
    clock: FakeClock,
    trusted_ca: TestCA,
) -> None:
    started = utc_now_iso()
    add_aaguid(app, ALLOW_AAGUID, trusted_ca)
    _, inv = create_user_with_invite(app, clock, "ivanov.ii", invite_code="inv-tc05")
    auth = make_soft_auth(trusted_ca, seed=50)
    reg_st, _ = register_token(client, auth, inv)
    assert reg_st == 201

    login_st, challenge_id, assertion = login_token(client, auth, "ivanov.ii")
    assert login_st == 200

    replay = client.post(
        "/api/auth/verify",
        json={"challenge_id": challenge_id, "credential": assertion},
        headers=HEADERS,
    )
    assert replay.status_code == 401
    assert replay.json() == {"error": "auth_failed"}

    rows = audit_rows(app)
    assert any(r.event == "auth.fail.challenge" for r in rows)

    write_evidence(
        "TC-05",
        result="PASS",
        started=started,
        finished=utc_now_iso(),
        http_statuses=[reg_st, login_st, replay.status_code],
        audit_events=[r.event for r in rows],
        notes="Replay of previously accepted assertion rejected with 401 and auth.fail.challenge",
    )


@pytest.mark.unit
def test_tc_06_expired_challenge(
    app: FastAPI,
    client: TestClient,
    clock: FakeClock,
    trusted_ca: TestCA,
) -> None:
    started = utc_now_iso()
    add_aaguid(app, ALLOW_AAGUID, trusted_ca)
    _, inv = create_user_with_invite(app, clock, "ivanov.ii", invite_code="inv-tc06")
    auth = make_soft_auth(trusted_ca, seed=60)
    reg_st, _ = register_token(client, auth, inv)
    assert reg_st == 201

    # Expired: +121 s
    opt_exp = client.post("/api/auth/options", json={"username": "ivanov.ii"}, headers=HEADERS).json()
    clock.advance(121)
    ver_exp = client.post(
        "/api/auth/verify",
        json={"challenge_id": opt_exp["challenge_id"], "credential": auth.get_assertion(opt_exp, ORIGIN)},
        headers=HEADERS,
    )
    assert ver_exp.status_code == 401
    assert ver_exp.json() == {"error": "auth_failed"}

    # Control: +119 s
    opt_ok = client.post("/api/auth/options", json={"username": "ivanov.ii"}, headers=HEADERS).json()
    clock.advance(119)
    ver_ok = client.post(
        "/api/auth/verify",
        json={"challenge_id": opt_ok["challenge_id"], "credential": auth.get_assertion(opt_ok, ORIGIN)},
        headers=HEADERS,
    )
    assert ver_ok.status_code == 200

    rows = audit_rows(app)
    assert any(r.event == "auth.fail.challenge" for r in rows)
    assert any(r.event == "auth.success" for r in rows)

    write_evidence(
        "TC-06",
        result="PASS",
        started=started,
        finished=utc_now_iso(),
        http_statuses=[reg_st, ver_exp.status_code, ver_ok.status_code],
        audit_events=[r.event for r in rows],
        notes="Challenge rejected at +121s (401, auth.fail.challenge) and accepted at +119s (200, auth.success)",
    )


@pytest.mark.unit
def test_tc_07_aaguid_and_attestation(
    app: FastAPI,
    client: TestClient,
    clock: FakeClock,
    trusted_ca: TestCA,
    untrusted_ca: TestCA,
) -> None:
    started = utc_now_iso()
    add_aaguid(app, ALLOW_AAGUID, trusted_ca)

    # Create user and 3 single-use invites
    u, inv_a = create_user_with_invite(app, clock, "ivanov.ii", invite_code="inv-7a")

    with app.state.sm() as db:
        for code in ("inv-7b", "inv-7c"):
            db.add(
                Invite(
                    id=uuid.uuid4(),
                    user_id=u.id,
                    code_hash=hashlib.sha256(code.encode("utf-8")).digest(),
                    created_at=clock.now(),
                    expires_at=clock.now() + timedelta(seconds=600),
                )
            )
        db.commit()

    # (a) Unknown AAGUID even signed by trusted CA
    auth_a = make_soft_auth(trusted_ca, aaguid=UNKNOWN_AAGUID, attestation="packed", seed=71)
    st_a, _ = register_token(client, auth_a, inv_a)
    assert st_a == 400

    # (b) Allowlisted AAGUID signed by untrusted CA in strict mode
    auth_b = make_soft_auth(untrusted_ca, aaguid=ALLOW_AAGUID, attestation="packed", seed=72)
    st_b, _ = register_token(client, auth_b, "inv-7b")
    assert st_b == 400

    # (c) Allowlisted AAGUID with attestation fmt='none' in strict mode
    auth_c = make_soft_auth(None, aaguid=ALLOW_AAGUID, attestation="none", seed=73)
    st_c, _ = register_token(client, auth_c, "inv-7c")
    assert st_c == 400

    with app.state.sm() as db:
        cred_cnt = db.execute(select(func.count(Credential.id))).scalar_one()
        assert cred_cnt == 0

    rows = audit_rows(app)
    assert [r.event for r in rows] == [
        "reg.reject.aaguid",
        "reg.reject.attestation",
        "reg.reject.attestation",
    ]

    write_evidence(
        "TC-07",
        result="PASS",
        started=started,
        finished=utc_now_iso(),
        http_statuses=[st_a, st_b, st_c],
        audit_events=[r.event for r in rows],
        notes=(
            "Strict mode rejected unknown AAGUID (reg.reject.aaguid), untrusted CA root "
            "and none attestation (reg.reject.attestation)"
        ),
    )
