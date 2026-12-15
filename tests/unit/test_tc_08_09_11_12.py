"""Unit/integration security tests TC-08, TC-09, TC-11 and TC-12."""

from __future__ import annotations

import json
import uuid
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select, text

from app.audit.chain import compute_hash, hashable_record
from app.core.clock import FakeClock
from app.db.models import AuditLog, Credential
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
def test_tc_08_backup_eligible(
    app: FastAPI,
    client: TestClient,
    clock: FakeClock,
    trusted_ca: TestCA,
) -> None:
    started = utc_now_iso()
    add_aaguid(app, ALLOW_AAGUID, trusted_ca)
    _, inv_a = create_user_with_invite(app, clock, "user.8a", invite_code="inv-8a")
    _, inv_b = create_user_with_invite(app, clock, "user.8b", invite_code="inv-8b")

    # (a) Registration with BE=1 must fail
    auth_bad = make_soft_auth(trusted_ca, be=True, seed=81)
    st_reg_bad, _ = register_token(client, auth_bad, inv_a)
    assert st_reg_bad == 400

    # (b) Valid registration (BE=0), then login assertion flips BE=1 -> must fail
    auth_good = make_soft_auth(trusted_ca, be=False, seed=82)
    st_reg_ok, _ = register_token(client, auth_good, inv_b)
    assert st_reg_ok == 201

    auth_good.be = True
    st_auth_bad, _, _ = login_token(client, auth_good, "user.8b")
    assert st_auth_bad == 401

    rows = audit_rows(app)
    assert any(r.event == "reg.reject.be" for r in rows)
    be_auth = [r for r in rows if r.event == "auth.fail.be"]
    assert len(be_auth) == 1 and be_auth[0].level == "high"

    write_evidence(
        "TC-08",
        result="PASS",
        started=started,
        finished=utc_now_iso(),
        http_statuses=[st_reg_bad, st_reg_ok, st_auth_bad],
        audit_events=[r.event for r in rows],
        notes="Rejected BE=1 during registration (reg.reject.be) and authentication (auth.fail.be, high)",
    )


@pytest.mark.unit
def test_tc_09_user_verification(
    app: FastAPI,
    client: TestClient,
    clock: FakeClock,
    trusted_ca: TestCA,
) -> None:
    started = utc_now_iso()
    add_aaguid(app, ALLOW_AAGUID, trusted_ca)
    _, inv_a = create_user_with_invite(app, clock, "user.9a", invite_code="inv-9a")
    _, inv_b = create_user_with_invite(app, clock, "user.9b", invite_code="inv-9b")

    # (a) Valid registration, then login with UV=0 -> rejected
    auth_a = make_soft_auth(trusted_ca, uv=True, seed=91)
    st_reg_ok, _ = register_token(client, auth_a, inv_a)
    assert st_reg_ok == 201
    auth_a.uv = False
    st_auth_bad, _, _ = login_token(client, auth_a, "user.9a")
    assert st_auth_bad == 401

    # (b) Registration with UV=0 -> rejected
    auth_b = make_soft_auth(trusted_ca, uv=False, seed=92)
    st_reg_bad, _ = register_token(client, auth_b, inv_b)
    assert st_reg_bad == 400

    rows = audit_rows(app)
    assert any(r.event == "auth.fail.uv" for r in rows)
    assert any(r.event == "reg.reject.uv" for r in rows)

    write_evidence(
        "TC-09",
        result="PASS",
        started=started,
        finished=utc_now_iso(),
        http_statuses=[st_reg_ok, st_auth_bad, st_reg_bad],
        audit_events=[r.event for r in rows],
        notes="Rejected UV=0 during authentication (auth.fail.uv) and registration (reg.reject.uv)",
    )


@pytest.mark.unit
def test_tc_11_sign_count(
    app: FastAPI,
    clock: FakeClock,
    trusted_ca: TestCA,
) -> None:
    started = utc_now_iso()
    add_aaguid(app, ALLOW_AAGUID, trusted_ca)

    _, inv_admin = create_user_with_invite(app, clock, "admin.11", role="admin", invite_code="inv-11-adm")
    _, inv_u1 = create_user_with_invite(app, clock, "u1.11", role="engineer", invite_code="inv-11-u1")
    _, inv_u0 = create_user_with_invite(app, clock, "u0.11", role="engineer", invite_code="inv-11-u0")

    c_admin = TestClient(app, base_url=ORIGIN)
    auth_admin = make_soft_auth(trusted_ca, seed=110)
    assert register_token(c_admin, auth_admin, inv_admin)[0] == 201
    assert login_token(c_admin, auth_admin, "admin.11")[0] == 200
    assert do_stepup(c_admin, auth_admin) == 200

    # Countered token u1
    c_u1 = TestClient(app, base_url=ORIGIN)
    auth_u1 = make_soft_auth(trusted_ca, counter_mode="set", counter_set_value=0, seed=111)
    st_reg_u1, u1_cred_id = register_token(c_u1, auth_u1, inv_u1)
    assert st_reg_u1 == 201 and u1_cred_id is not None

    auth_u1.counter_set_value = 5
    st_5, _, _ = login_token(c_u1, auth_u1, "u1.11")
    assert st_5 == 200
    with app.state.sm() as db:
        cred_row = db.get(Credential, uuid.UUID(u1_cred_id))
        assert cred_row is not None and cred_row.sign_count == 5

    # Regression: 5 -> 3 rejected, suspect=True
    auth_u1.counter_set_value = 3
    st_3, _, _ = login_token(c_u1, auth_u1, "u1.11")
    assert st_3 == 401
    with app.state.sm() as db:
        cred_row = db.get(Credential, uuid.UUID(u1_cred_id))
        assert cred_row is not None and cred_row.suspect is True

    # Subsequent login with counter=6 must still fail while suspect=True
    auth_u1.counter_set_value = 6
    st_6, _, _ = login_token(c_u1, auth_u1, "u1.11")
    assert st_6 == 401

    # Admin clears suspect -> counter=7 succeeds
    st_clr = c_admin.post(
        f"/admin/tokens/{u1_cred_id}/clear-suspect",
        json={"reason": "investigated"},
        headers=HEADERS,
    ).status_code
    assert st_clr == 204
    auth_u1.counter_set_value = 7
    st_7, _, _ = login_token(c_u1, auth_u1, "u1.11")
    assert st_7 == 200

    # Zero-counter token u0 (0 -> 0 -> 0) always succeeds
    c_u0 = TestClient(app, base_url=ORIGIN)
    auth_u0 = make_soft_auth(trusted_ca, counter_mode="zero", seed=112)
    assert register_token(c_u0, auth_u0, inv_u0)[0] == 201
    zero_statuses = [login_token(c_u0, auth_u0, "u0.11")[0] for _ in range(3)]
    assert zero_statuses == [200, 200, 200]

    rows = audit_rows(app)
    cnt_fails = [r for r in rows if r.event == "auth.fail.counter"]
    assert len(cnt_fails) == 1 and cnt_fails[0].level == "high"
    assert any(r.event == "token.clear_suspect" for r in rows)

    write_evidence(
        "TC-11",
        result="PASS",
        started=started,
        finished=utc_now_iso(),
        http_statuses=[st_5, st_3, st_6, st_clr, st_7, *zero_statuses],
        audit_events=[r.event for r in rows],
        notes=(
            "Counter regression (5->3) marked suspect=True, blocked 6 until clear-suspect, "
            "allowed 7; zero-counter 0->0 passed 3/3"
        ),
    )


@pytest.mark.unit
def test_tc_12_audit_chain(
    app: FastAPI,
    client: TestClient,
    clock: FakeClock,
    trusted_ca: TestCA,
) -> None:
    started = utc_now_iso()
    add_aaguid(app, ALLOW_AAGUID, trusted_ca)
    _, inv = create_user_with_invite(app, clock, "admin.12", role="admin", invite_code="inv-12")
    auth = make_soft_auth(trusted_ca, seed=120)
    assert register_token(client, auth, inv)[0] == 201
    assert login_token(client, auth, "admin.12")[0] == 200

    for i in range(55):
        app.state.audit.log("test.event", result="ok", details={"seq": i})

    # Baseline verify
    r0 = client.get("/admin/audit/verify")
    assert r0.status_code == 200
    d0 = r0.json()
    assert d0["ok"] is True and d0["checked"] >= 55

    # Tamper row 25 via raw SQL
    with app.state.sm() as db:
        orig_result_25 = db.execute(text("SELECT result FROM audit_log WHERE id = 25")).scalar_one()
        db.execute(text("UPDATE audit_log SET result = 'tampered' WHERE id = 25"))
        db.commit()

    r1 = client.get("/admin/audit/verify")
    assert r1.status_code == 200
    d1 = r1.json()
    assert d1["ok"] is False and d1["first_bad_id"] == 25 and d1["reason"] == "hash"

    # Restore row 25
    with app.state.sm() as db:
        db.execute(
            text("UPDATE audit_log SET result = :orig WHERE id = 25"),
            {"orig": orig_result_25},
        )
        db.commit()

    r2 = client.get("/admin/audit/verify")
    assert r2.status_code == 200 and r2.json()["ok"] is True

    # Snapshot and delete row 30 (gap)
    with app.state.sm() as db:
        row30 = db.execute(select(AuditLog).where(AuditLog.id == 30)).scalar_one()
        saved_30 = {
            "id": row30.id,
            "ts": row30.ts,
            "level": row30.level,
            "event": row30.event,
            "user_id": row30.user_id,
            "actor_id": row30.actor_id,
            "cred_id_hash": row30.cred_id_hash,
            "aaguid": row30.aaguid,
            "origin": row30.origin,
            "src_ip": row30.src_ip,
            "result": row30.result,
            "reason": row30.reason,
            "details": row30.details,
            "prev_hash": row30.prev_hash,
            "hash": row30.hash,
        }
        db.execute(text("DELETE FROM audit_log WHERE id = 30"))
        db.commit()

    r3 = client.get("/admin/audit/verify")
    assert r3.status_code == 200
    d3 = r3.json()
    assert d3["ok"] is False and d3["first_bad_id"] == 30 and d3["reason"] == "gap"

    # Restore row 30 and verify again
    with app.state.sm() as db:
        db.add(AuditLog(**saved_30))
        db.commit()

    r4 = client.get("/admin/audit/verify")
    assert r4.status_code == 200 and r4.json()["ok"] is True and r4.json()["anchor_ok"] is True

    def _row_dict(row: AuditLog) -> dict[str, Any]:
        return {
            "id": row.id,
            "ts": row.ts,
            "level": row.level,
            "event": row.event,
            "user_id": row.user_id,
            "actor_id": row.actor_id,
            "cred_id_hash": row.cred_id_hash,
            "aaguid": row.aaguid,
            "origin": row.origin,
            "src_ip": row.src_ip,
            "result": row.result,
            "reason": row.reason,
            "details": row.details,
            "prev_hash": row.prev_hash,
            "hash": row.hash,
        }

    # (в) Truncation: delete last 3 rows from audit_log -> reason='truncated', anchor_ok=False
    with app.state.sm() as db:
        tail = db.execute(select(AuditLog).order_by(AuditLog.id.desc()).limit(3)).scalars().all()
        tail_saved = [_row_dict(x) for x in reversed(tail)]
        tail_min_id = tail_saved[0]["id"]
        db.execute(text("DELETE FROM audit_log WHERE id >= :mid"), {"mid": tail_min_id})
        db.commit()

    r5 = client.get("/admin/audit/verify")
    assert r5.status_code == 200
    d5 = r5.json()
    assert d5["ok"] is False and d5["reason"] == "truncated" and d5["anchor_ok"] is False

    # Restore truncated rows (removing audit.verify written at truncated id)
    with app.state.sm() as db:
        db.execute(text("DELETE FROM audit_log WHERE id >= :mid"), {"mid": tail_min_id})
        for item in tail_saved:
            db.add(AuditLog(**item))
        db.commit()

    r6 = client.get("/admin/audit/verify")
    assert r6.status_code == 200 and r6.json()["ok"] is True and r6.json()["anchor_ok"] is True

    # (г) Full chain recomputation: tamper row 25 and recompute all hashes 25..max -> anchor_mismatch
    with app.state.sm() as db:
        all_rows = db.execute(select(AuditLog).where(AuditLog.id >= 24).order_by(AuditLog.id)).scalars().all()
        saved_from_25 = [_row_dict(x) for x in all_rows if x.id >= 25]
        max_id_before_recomp = saved_from_25[-1]["id"]
        prev_h = all_rows[0].hash  # row 24 hash
        for r in all_rows[1:]:
            if r.id == 25:
                r.result = "recomputed"
            r.prev_hash = prev_h
            r.hash = compute_hash(prev_h, hashable_record(r))
            prev_h = r.hash
        db.commit()

    r7 = client.get("/admin/audit/verify")
    assert r7.status_code == 200
    d7 = r7.json()
    assert d7["ok"] is False and d7["reason"] == "anchor_mismatch" and d7["anchor_ok"] is False

    # Restore original hashes and remove failed verify row added on recomputed tail
    with app.state.sm() as db:
        db.execute(text("DELETE FROM audit_log WHERE id > :mx"), {"mx": max_id_before_recomp})
        for item in saved_from_25:
            row_obj = db.get(AuditLog, item["id"])
            assert row_obj is not None
            row_obj.result = item["result"]
            row_obj.prev_hash = item["prev_hash"]
            row_obj.hash = item["hash"]
        db.commit()

    r8 = client.get("/admin/audit/verify")
    assert r8.status_code == 200 and r8.json()["ok"] is True and r8.json()["anchor_ok"] is True

    # (д) Anchor forgery: alter anchor hash without recomputing HMAC -> anchor_forged
    anchor_file = app.state.audit.anchor_path
    assert anchor_file is not None
    orig_anchor_bytes = anchor_file.read_bytes()
    forged_payload = json.loads(orig_anchor_bytes.decode("utf-8"))
    forged_payload["hash"] = "f" * 64
    anchor_file.write_text(json.dumps(forged_payload) + "\n", encoding="utf-8")

    r9 = client.get("/admin/audit/verify")
    assert r9.status_code == 200
    d9 = r9.json()
    assert d9["ok"] is False and d9["reason"] == "anchor_forged" and d9["anchor_ok"] is False

    anchor_file.write_bytes(orig_anchor_bytes)
    r10 = client.get("/admin/audit/verify")
    assert r10.status_code == 200 and r10.json()["ok"] is True and r10.json()["anchor_ok"] is True

    rows = audit_rows(app)
    verify_events = [r for r in rows if r.event == "audit.verify"]
    assert len(verify_events) >= 8

    write_evidence(
        "TC-12",
        result="PASS",
        started=started,
        finished=utc_now_iso(),
        http_statuses=[r.status_code for r in (r0, r1, r2, r3, r4, r5, r6, r7, r8, r9, r10)],
        audit_events=["audit.verify"],
        notes=(
            "Verified all 5 subcases: (a) row 25 hash tamper, (b) row 30 gap, (c) tail truncation (-3 rows), "
            "(d) full chain recomputation -> anchor_mismatch, (e) anchor forgery -> anchor_forged; "
            "restored to ok=True, anchor_ok=True after each"
        ),
    )
