"""Unit/integration security tests TC-13 (breakglass) and TC-14 (TOTP compare)."""

from __future__ import annotations

from collections.abc import Callable

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.core.clock import FakeClock
from app.legacy_compare.totp_login import create_totp_user, totp_code, totp_step
from tests.support.evidence import utc_now_iso, write_evidence
from tests.support.test_ca import TestCA
from tests.unit.helpers import (
    ALLOW_AAGUID,
    HEADERS,
    ORIGIN,
    add_aaguid,
    audit_rows,
    create_user_with_invite,
    do_stepup,
    login_token,
    make_soft_auth,
    register_token,
)


@pytest.mark.unit
def test_tc_13_breakglass(
    app: FastAPI,
    clock: FakeClock,
    trusted_ca: TestCA,
) -> None:
    started = utc_now_iso()
    add_aaguid(app, ALLOW_AAGUID, trusted_ca)

    _, inv_a = create_user_with_invite(app, clock, "admin.13a", role="admin", invite_code="inv-13a")
    _, inv_b = create_user_with_invite(app, clock, "admin.13b", role="admin", invite_code="inv-13b")
    _, inv_bg = create_user_with_invite(app, clock, "breakglass.1", role="breakglass", invite_code="inv-13bg")

    c_a = TestClient(app, base_url=ORIGIN)
    auth_a = make_soft_auth(trusted_ca, seed=131)
    assert register_token(c_a, auth_a, inv_a)[0] == 201
    assert login_token(c_a, auth_a, "admin.13a")[0] == 200
    assert do_stepup(c_a, auth_a) == 200

    c_b = TestClient(app, base_url=ORIGIN)
    auth_b = make_soft_auth(trusted_ca, seed=132)
    assert register_token(c_b, auth_b, inv_b)[0] == 201
    assert login_token(c_b, auth_b, "admin.13b")[0] == 200
    assert do_stepup(c_b, auth_b) == 200

    c_bg = TestClient(app, base_url=ORIGIN)
    auth_bg = make_soft_auth(trusted_ca, seed=133)
    assert register_token(c_bg, auth_bg, inv_bg)[0] == 201

    # (a) Login before window is opened -> 401
    st_a = login_token(c_bg, auth_bg, "breakglass.1")[0]
    assert st_a == 401

    # (b) Admin A issues request -> 202 pending, login still fails
    r_b = c_a.post("/admin/breakglass/issue", headers=HEADERS)
    assert r_b.status_code == 202 and r_b.json()["state"] == "pending"
    st_b = login_token(c_bg, auth_bg, "breakglass.1")[0]
    assert st_b == 401

    # (c) Admin A repeats approval -> 409 conflict
    r_c = c_a.post("/admin/breakglass/issue", headers=HEADERS)
    assert r_c.status_code == 409

    # (d) Admin B approves -> 200 opened, breakglass login succeeds once
    r_d = c_b.post("/admin/breakglass/issue", headers=HEADERS)
    assert r_d.status_code == 200 and r_d.json()["state"] == "opened"
    st_d = login_token(c_bg, auth_bg, "breakglass.1")[0]
    assert st_d == 200

    # (e) Immediate second login fails (window consumed)
    st_e = login_token(c_bg, auth_bg, "breakglass.1")[0]
    assert st_e == 401

    # (f) Open another window, advance FakeClock +901s -> expired, login fails
    assert c_a.post("/admin/breakglass/issue", headers=HEADERS).status_code == 202
    assert c_b.post("/admin/breakglass/issue", headers=HEADERS).status_code == 200
    clock.advance(901)
    st_f = login_token(c_bg, auth_bg, "breakglass.1")[0]
    assert st_f == 401

    # (ж) Pending request expiry: Admin A issues pending, +901s, Admin B gets 202 pending (not opened)
    assert login_token(c_a, auth_a, "admin.13a")[0] == 200
    assert do_stepup(c_a, auth_a) == 200
    r_g1 = c_a.post("/admin/breakglass/issue", headers=HEADERS)
    assert r_g1.status_code == 202 and r_g1.json()["state"] == "pending"

    clock.advance(901)
    assert login_token(c_b, auth_b, "admin.13b")[0] == 200
    assert do_stepup(c_b, auth_b) == 200
    r_g2 = c_b.post("/admin/breakglass/issue", headers=HEADERS)
    assert r_g2.status_code == 202
    assert r_g2.json()["state"] == "pending" and r_g2.json()["approvals"] == 1
    st_g = login_token(c_bg, auth_bg, "breakglass.1")[0]
    assert st_g == 401

    rows = audit_rows(app)
    by_event = {r.event: r for r in rows}
    for req_ev in (
        "auth.fail.breakglass_closed",
        "breakglass.request",
        "breakglass.approve",
        "breakglass.use",
        "breakglass.expired",
    ):
        assert req_ev in by_event, req_ev
    assert by_event["breakglass.request"].level == "critical"
    assert by_event["breakglass.approve"].level == "critical"
    assert by_event["breakglass.use"].level == "critical"
    assert by_event["breakglass.expired"].level == "warn"

    write_evidence(
        "TC-13",
        result="PASS",
        started=started,
        finished=utc_now_iso(),
        http_statuses=[
            st_a,
            r_b.status_code,
            st_b,
            r_c.status_code,
            r_d.status_code,
            st_d,
            st_e,
            st_f,
            r_g1.status_code,
            r_g2.status_code,
            st_g,
        ],
        audit_events=[r.event for r in rows],
        notes=(
            "Verified dual-control breakglass (a-ж): closed->pending->409 same-admin->opened->"
            "single use->900s window expiry->900s pending TTL expiry (breakglass.expired)"
        ),
    )


@pytest.mark.unit
def test_tc_14_totp_compare(
    app_factory: Callable[..., FastAPI],
    clock: FakeClock,
) -> None:
    started = utc_now_iso()

    # Default profile must NOT expose /compare/login
    default_app = app_factory(compare_mode=False)
    c_def = TestClient(default_app, base_url=ORIGIN)
    r_def = c_def.post(
        "/compare/login",
        json={"username": "totp.ivanov", "password": "TestPassword123!", "totp": "000000"},
        headers=HEADERS,
    )
    assert r_def.status_code == 404

    # Compare profile: TOTP works within 30s window, fails after expiry
    cmp_app = app_factory(compare_mode=True)
    secret = b"12345678901234567890"
    with cmp_app.state.sm() as db:
        create_totp_user(
            db,
            username="totp.ivanov",
            password="TestPassword123!",
            secret=secret,
        )
        db.commit()

    c_cmp = TestClient(cmp_app, base_url=ORIGIN)
    code = totp_code(secret, totp_step(clock.now()))

    r_ok = c_cmp.post(
        "/compare/login",
        json={"username": "totp.ivanov", "password": "TestPassword123!", "totp": code},
        headers=HEADERS,
    )
    assert r_ok.status_code == 200

    clock.advance(31)
    r_exp = c_cmp.post(
        "/compare/login",
        json={"username": "totp.ivanov", "password": "TestPassword123!", "totp": code},
        headers=HEADERS,
    )
    assert r_exp.status_code == 401

    rows = audit_rows(cmp_app)
    assert [r.event for r in rows] == ["compare.totp.success", "compare.totp.fail"]

    write_evidence(
        "TC-14",
        result="PASS",
        started=started,
        finished=utc_now_iso(),
        http_statuses=[r_def.status_code, r_ok.status_code, r_exp.status_code],
        audit_events=[r.event for r in rows],
        notes=(
            "Direct call to /compare/login (no reverse proxy): TOTP accepted within 30s window "
            "and rejected at +31s; FIDO2 phishing resistance verified in TC-03 and TC-04"
        ),
    )
