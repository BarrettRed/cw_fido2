"""Playwright + Chromium Virtual Authenticator E2E tests (TC-01..03, TC-10, m2, m4)."""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
import uuid
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
import pytest
from playwright.sync_api import Browser, BrowserContext, CDPSession, Page, sync_playwright
from sqlalchemy import create_engine, func, select, text
from sqlalchemy.orm import sessionmaker

from app.db.models import AaguidAllow, AuditLog, Credential, Invite, User
from tests.support.evidence import utc_now_iso, write_evidence

BASE_URL = "https://auth.rsk.test"
PHISH_URL = "https://auth.rsk-phish.test"
DB_URL = os.environ.get("E2E_DB_URL", "postgresql+psycopg://fido2:fido2@localhost:55432/fido2")
ROOT_DIR = Path(__file__).resolve().parents[2]
SPKI_FILE = ROOT_DIR / "nginx" / "certs" / "spki.txt"
NGINX_ACCESS_LOG = ROOT_DIR / "artifacts" / "nginx" / "access.log"
PHISH_SCREENSHOT = ROOT_DIR / "artifacts" / "tc03_phish_lab.png"
PHISH_NGINX_SNIPPET = ROOT_DIR / "artifacts" / "tc03_nginx_access.log"
E2E_METRICS_FILE = ROOT_DIR / "artifacts" / "e2e_metrics.json"
CHROMIUM_AAGUID = "01020304-0506-0708-0102-030405060708"


PHISH_STATIC_PATHS = {"/", "/style.css", "/phish.js", "/favicon.ico"}
_NGINX_LINE_RE = re.compile(r'host=(\S+)\s+.*?"([A-Z]+)\s+(\S+)\s+HTTP/[^"]+"\s+status=(\d+)')


def validate_tc03_nginx_log(lines: list[str]) -> dict[str, int]:
    """Ensure TC-3 nginx access log contains only phish-lab static assets and at most one 404 well-known probe."""
    phish_requests = 0
    wellknown_requests = 0
    for raw in lines:
        line = raw.strip()
        if not line:
            continue
        m = _NGINX_LINE_RE.search(line)
        assert m is not None, f"Unparseable nginx access log line: {line}"
        host, method, path, status_s = m.group(1), m.group(2), m.group(3), m.group(4)
        status = int(status_s)

        if host == "auth.rsk-phish.test":
            assert method == "GET" and path in PHISH_STATIC_PATHS, f"Unexpected phish-lab request: {line}"
            phish_requests += 1
        elif host == "auth.rsk.test":
            assert method == "GET" and path == "/.well-known/webauthn" and status == 404, (
                f"Forbidden request to legitimate host during TC-03: {line}"
            )
            wellknown_requests += 1
            assert wellknown_requests <= 1, f"Expected at most 1 /.well-known/webauthn probe: {line}"
        else:
            raise AssertionError(f"Unexpected host in TC-03 nginx access log: {line}")

    assert phish_requests >= 1, "No requests recorded on auth.rsk-phish.test"
    return {"phish_requests": phish_requests, "wellknown_requests": wellknown_requests}


def _add_virtual_auth(context: BrowserContext, page: Page) -> tuple[CDPSession, str]:
    cdp = context.new_cdp_session(page)
    cdp.send("WebAuthn.enable")
    res = cdp.send(
        "WebAuthn.addVirtualAuthenticator",
        {
            "options": {
                "protocol": "ctap2",
                "transport": "usb",
                "hasResidentKey": False,
                "hasUserVerification": True,
                "isUserVerified": True,
                "automaticPresenceSimulation": True,
            }
        },
    )
    return cdp, str(res["authenticatorId"])


def _remove_virtual_auth(cdp: CDPSession, auth_id: str) -> None:
    try:
        cdp.send("WebAuthn.removeVirtualAuthenticator", {"authenticatorId": auth_id})
    except Exception:
        pass


def _api(page: Page, url: str, method: str = "GET", body: Any = None) -> dict[str, Any]:
    return dict(
        page.evaluate(
            """async ([u, m, b]) => {
                if (window.FidoLab && typeof window.FidoLab.apiJson === "function") {
                    return await window.FidoLab.apiJson(u, m, b === null ? undefined : b);
                }
                const opts = { method: m, credentials: "same-origin", headers: {} };
                if (b !== null) {
                    opts.headers["Content-Type"] = "application/json";
                    opts.body = JSON.stringify(b);
                }
                const resp = await fetch(u, opts);
                let data = null;
                if (resp.status !== 204) {
                    try { data = await resp.json(); } catch (_) {}
                }
                return { status: resp.status, ok: resp.ok, data };
            }""",
            [url, method, body],
        )
    )


def _register_in_browser(page: Page, invite_code: str, label: str) -> str:
    page.goto(f"{BASE_URL}/register")
    page.fill("#invite-code", invite_code)
    page.fill("#label", label)
    page.click("#btn-register")
    page.wait_for_selector("#status.ok", timeout=15_000)
    txt = page.locator("#status").inner_text()
    assert "Токен зарегистрирован" in txt, txt
    return txt


def _login_in_browser(page: Page, username: str) -> None:
    page.goto(f"{BASE_URL}/login")
    page.fill("#username", username)
    page.click("#btn-login")
    page.wait_for_url("**/portal", timeout=15_000)
    page.wait_for_selector("#user-info.ok", timeout=15_000)


def _stepup_admin_in_browser(page: Page) -> None:
    page.goto(f"{BASE_URL}/admin")
    page.click("#btn-stepup")
    page.wait_for_selector("#status.ok", timeout=15_000)


@pytest.fixture(scope="module")
def e2e_env() -> Iterator[dict[str, Any]]:
    spki = SPKI_FILE.read_text(encoding="ascii").strip()
    engine = create_engine(DB_URL, future=True)
    sm = sessionmaker(bind=engine, expire_on_commit=False, future=True)

    # Clean DB before E2E suite, allowlist Chromium virtual authenticator AAGUID, bootstrap admin
    now = datetime.now(timezone.utc)
    admin_invite = "e2e-admin-invite"
    with sm() as db:
        db.execute(
            text(
                "TRUNCATE TABLE sessions, challenges, invites, credentials, "
                "breakglass_requests, audit_log, aaguid_allowlist, users RESTART IDENTITY CASCADE"
            )
        )
        db.add(
            AaguidAllow(
                aaguid=CHROMIUM_AAGUID,
                vendor="Chromium",
                model="VirtualAuthenticator",
                attestation_roots_pem=[],
                enabled=True,
            )
        )
        admin_user = User(
            id=uuid.uuid4(),
            username="admin.e2e",
            display_name="E2E Admin",
            role="admin",
            status="active",
            user_handle=os.urandom(32),
            created_at=now,
        )
        db.add(admin_user)
        db.flush()
        db.add(
            Invite(
                id=uuid.uuid4(),
                user_id=admin_user.id,
                code_hash=hashlib.sha256(admin_invite.encode("utf-8")).digest(),
                created_at=now,
                expires_at=now.replace(year=now.year + 1),
            )
        )
        db.commit()

    with sync_playwright() as pw:
        browser: Browser = pw.chromium.launch(
            headless=True,
            args=[
                "--host-resolver-rules=MAP auth.rsk.test 127.0.0.1, MAP auth.rsk-phish.test 127.0.0.1",
                f"--ignore-certificate-errors-spki-list={spki}",
            ],
        )
        admin_ctx = browser.new_context(ignore_https_errors=True)
        admin_page = admin_ctx.new_page()
        admin_cdp, admin_auth_id = _add_virtual_auth(admin_ctx, admin_page)
        _register_in_browser(admin_page, admin_invite, "admin-tok")
        _login_in_browser(admin_page, "admin.e2e")
        _stepup_admin_in_browser(admin_page)

        user_ctx = browser.new_context(ignore_https_errors=True)
        user_page = user_ctx.new_page()

        state: dict[str, Any] = {
            "sm": sm,
            "browser": browser,
            "admin_page": admin_page,
            "user_ctx": user_ctx,
            "user_page": user_page,
            "user_cdp": None,
            "user_auth_id": None,
            "token2_id": None,
            "ivanov_id": None,
            "m4_ms": None,
            "emulator_aaguid": CHROMIUM_AAGUID,
            "emulator_attestation_fmt": "",
        }
        yield state

        if state["user_cdp"] and state["user_auth_id"]:
            _remove_virtual_auth(state["user_cdp"], state["user_auth_id"])
        _remove_virtual_auth(admin_cdp, admin_auth_id)
        user_ctx.close()
        admin_ctx.close()
        browser.close()
    engine.dispose()


@pytest.mark.e2e
def test_tc_01_register_two_tokens(e2e_env: dict[str, Any]) -> None:
    started = utc_now_iso()
    admin_page: Page = e2e_env["admin_page"]
    user_ctx: BrowserContext = e2e_env["user_ctx"]
    user_page: Page = e2e_env["user_page"]
    sm: sessionmaker = e2e_env["sm"]

    _stepup_admin_in_browser(admin_page)
    u_res = _api(admin_page, "/admin/users", "POST", {"username": "ivanov.ii", "role": "dispatcher"})
    assert u_res["status"] == 201, u_res
    user_uuid = u_res["data"]["id"]
    e2e_env["ivanov_id"] = user_uuid

    inv1 = _api(admin_page, f"/admin/users/{user_uuid}/invites", "POST", {})
    inv2 = _api(admin_page, f"/admin/users/{user_uuid}/invites", "POST", {})
    assert inv1["status"] == 201 and inv2["status"] == 201

    # Register token 1 on virtual authenticator #1, then remove it
    cdp1, auth1_id = _add_virtual_auth(user_ctx, user_page)
    _register_in_browser(user_page, inv1["data"]["invite_code"], "token-1")
    _remove_virtual_auth(cdp1, auth1_id)

    # Register token 2 on virtual authenticator #2 and keep it attached for TC-02..TC-10
    cdp2, auth2_id = _add_virtual_auth(user_ctx, user_page)
    _register_in_browser(user_page, inv2["data"]["invite_code"], "token-2")
    e2e_env["user_cdp"] = cdp2
    e2e_env["user_auth_id"] = auth2_id

    with sm() as db:
        creds = (
            db.execute(
                select(Credential)
                .where(Credential.user_id == uuid.UUID(user_uuid))
                .order_by(Credential.created_at)
            )
            .scalars()
            .all()
        )
        assert len(creds) == 2
        assert all(c.backup_eligible is False for c in creds)
        e2e_env["token2_id"] = str(creds[1].id)
        e2e_env["emulator_aaguid"] = creds[1].aaguid
        e2e_env["emulator_attestation_fmt"] = creds[1].attestation_fmt

        invs = (
            db.execute(select(Invite).where(Invite.user_id == uuid.UUID(user_uuid)))
            .scalars()
            .all()
        )
        assert len(invs) == 2 and all(i.used_at is not None for i in invs)

        evs = [
            r.event
            for r in db.execute(select(AuditLog).order_by(AuditLog.id)).scalars().all()
            if r.user_id == user_uuid
        ]
    assert evs.count("invite.create") == 2
    assert evs.count("reg.success") == 2

    write_evidence(
        "TC-01",
        result="PASS",
        started=started,
        finished=utc_now_iso(),
        http_statuses=[201, 201, 201, 201, 201],
        audit_events=evs,
        notes=(
            f"эмулятор Chromium Virtual Authenticator (AAGUID={e2e_env['emulator_aaguid']}, "
            f"fmt={e2e_env['emulator_attestation_fmt']}); registered 2 tokens with backup_eligible=false"
        ),
    )


@pytest.mark.e2e
def test_tc_02_login(e2e_env: dict[str, Any]) -> None:
    started = utc_now_iso()
    user_ctx: BrowserContext = e2e_env["user_ctx"]
    user_page: Page = e2e_env["user_page"]
    sm: sessionmaker = e2e_env["sm"]

    _login_in_browser(user_page, "ivanov.ii")
    me_res = _api(user_page, "/api/me", "GET")
    assert me_res["status"] == 200 and me_res["data"]["role"] == "dispatcher", me_res

    cookies = {c["name"]: c for c in user_ctx.cookies(BASE_URL)}
    assert "__Host-sid" in cookies, cookies
    sid_cookie = cookies["__Host-sid"]
    assert sid_cookie["httpOnly"] is True
    assert sid_cookie["secure"] is True
    assert sid_cookie["sameSite"] == "Strict"

    with sm() as db:
        evs = [
            r.event
            for r in db.execute(select(AuditLog).order_by(AuditLog.id)).scalars().all()
            if r.user_id == e2e_env["ivanov_id"]
        ]
    assert "auth.success" in evs and "session.created" in evs

    write_evidence(
        "TC-02",
        result="PASS",
        started=started,
        finished=utc_now_iso(),
        http_statuses=[200, 200],
        audit_events=["auth.success", "session.created"],
        notes=(
            "эмулятор Chromium: login via https://auth.rsk.test/login, "
            "__Host-sid HttpOnly/Secure/SameSite=Strict, /api/me role=dispatcher"
        ),
    )


@pytest.mark.e2e
def test_tc_03_phish_lab(e2e_env: dict[str, Any]) -> None:
    started = utc_now_iso()
    user_ctx: BrowserContext = e2e_env["user_ctx"]
    sm: sessionmaker = e2e_env["sm"]

    with sm() as db:
        max_audit_before = db.execute(select(func.coalesce(func.max(AuditLog.id), 0))).scalar_one()

    log_offset = NGINX_ACCESS_LOG.stat().st_size if NGINX_ACCESS_LOG.exists() else 0

    phish_page = user_ctx.new_page()
    requests_seen: list[str] = []
    console_lines: list[str] = []
    phish_page.on("request", lambda req: requests_seen.append(req.url))
    phish_page.on("console", lambda msg: console_lines.append(msg.text))

    phish_page.goto(f"{PHISH_URL}/")
    assert "ЛАБОРАТОРНАЯ СТРАНИЦА" in phish_page.locator(".banner").inner_text()

    phish_page.click("#btn-phish-rpid")
    phish_page.wait_for_function(
        "() => document.getElementById('result-a').textContent.includes('errorName')",
        timeout=10_000,
    )
    res_a = json.loads(phish_page.locator("#result-a").inner_text())
    assert res_a["ok"] is False and res_a["errorName"] == "SecurityError", res_a

    phish_page.click("#btn-phish-own")
    phish_page.wait_for_function(
        "() => document.getElementById('result-b').textContent.includes('errorName')",
        timeout=10_000,
    )
    res_b = json.loads(phish_page.locator("#result-b").inner_text())
    assert res_b["ok"] is False and res_b["errorName"], res_b

    phish_page.screenshot(path=str(PHISH_SCREENSHOT), full_page=True)
    phish_page.close()

    assert not any("auth.rsk.test" in u or "/api/" in u for u in requests_seen), requests_seen
    assert len(console_lines) >= 2

    with sm() as db:
        max_audit_after = db.execute(select(func.coalesce(func.max(AuditLog.id), 0))).scalar_one()
    assert max_audit_after == max_audit_before

    time.sleep(0.25)
    log_counts = {"phish_requests": 0, "wellknown_requests": 0}
    if NGINX_ACCESS_LOG.exists():
        raw_bytes = NGINX_ACCESS_LOG.read_bytes()[log_offset:]
        PHISH_NGINX_SNIPPET.write_bytes(raw_bytes)
        captured_lines = raw_bytes.decode("utf-8", errors="replace").splitlines()
        log_counts = validate_tc03_nginx_log(captured_lines)

    write_evidence(
        "TC-03",
        result="PASS",
        started=started,
        finished=utc_now_iso(),
        http_statuses=[200],
        audit_events=[],
        notes=(
            f"эмулятор Chromium on {PHISH_URL}: к /api/* запросов нет; браузер выполнил служебный "
            f"GET /.well-known/webauthn (404, count={log_counts['wellknown_requests']}), "
            f"после чего вернул {res_a['errorName']}; (б) {res_b['errorName']}"
        ),
    )


@pytest.mark.e2e
def test_tc_10_revoke_latency(e2e_env: dict[str, Any]) -> None:
    started = utc_now_iso()
    admin_page: Page = e2e_env["admin_page"]
    user_page: Page = e2e_env["user_page"]
    sm: sessionmaker = e2e_env["sm"]
    token2_id = e2e_env["token2_id"]

    # Confirm user session is active before revocation
    assert _api(user_page, "/api/me", "GET")["status"] == 200

    # Prepare a valid signed assertion for token-2 just before revocation to test auth.fail.credential
    pre_opt = _api(user_page, "/api/auth/options", "POST", {"username": "ivanov.ii"})
    assert pre_opt["status"] == 200
    signed_assertion = user_page.evaluate(
        """async (pkRaw) => {
            const pk = window.FidoLab.prepareRequestOptions(pkRaw);
            const cred = await navigator.credentials.get({ publicKey: pk });
            return window.FidoLab.serializeAssertion(cred);
        }""",
        pre_opt["data"]["publicKey"],
    )

    _stepup_admin_in_browser(admin_page)
    rev_res = _api(admin_page, f"/admin/tokens/{token2_id}/revoke", "POST", {"reason": "lost-in-tc10"})
    t0 = time.perf_counter()
    assert rev_res["status"] == 204, rev_res

    me_after = _api(user_page, "/api/me", "GET")
    m4_ms = (time.perf_counter() - t0) * 1000.0
    assert me_after["status"] == 401 and me_after["data"]["error"] == "session_revoked", me_after
    assert m4_ms < 60_000.0

    # Attempt login with revoked token-2 assertion -> 401 and auth.fail.credential
    ver_revoked = _api(
        user_page,
        "/api/auth/verify",
        "POST",
        {"challenge_id": pre_opt["data"]["challenge_id"], "credential": signed_assertion},
    )
    assert ver_revoked["status"] == 401 and ver_revoked["data"] == {"error": "auth_failed"}

    # Remove virtual auth #2 so token-2 is gone on client side too
    _remove_virtual_auth(e2e_env["user_cdp"], e2e_env["user_auth_id"])
    e2e_env["user_cdp"] = None
    e2e_env["user_auth_id"] = None

    with sm() as db:
        evs = [
            r.event
            for r in db.execute(select(AuditLog).order_by(AuditLog.id)).scalars().all()
            if r.user_id == e2e_env["ivanov_id"]
        ]
    for req_ev in ("token.revoke", "session.revoked", "auth.fail.credential"):
        assert req_ev in evs, (req_ev, evs)

    e2e_env["m4_ms"] = round(m4_ms, 3)

    write_evidence(
        "TC-10",
        result="PASS",
        started=started,
        finished=utc_now_iso(),
        http_statuses=[200, 204, 401, 401],
        audit_events=["token.revoke", "session.revoked", "auth.fail.credential"],
        notes=f"эмулятор Chromium: m4 revocation-to-401 latency = {m4_ms:.2f} ms (< 60000 ms)",
    )


@pytest.mark.e2e
def test_m2_browser_login_latency(e2e_env: dict[str, Any]) -> None:
    admin_page: Page = e2e_env["admin_page"]
    user_ctx: BrowserContext = e2e_env["user_ctx"]
    user_page: Page = e2e_env["user_page"]
    user_uuid = e2e_env["ivanov_id"]

    _stepup_admin_in_browser(admin_page)
    inv3 = _api(admin_page, f"/admin/users/{user_uuid}/invites", "POST", {})
    assert inv3["status"] == 201

    cdp3, auth3_id = _add_virtual_auth(user_ctx, user_page)
    e2e_env["user_cdp"] = cdp3
    e2e_env["user_auth_id"] = auth3_id
    _register_in_browser(user_page, inv3["data"]["invite_code"], "token-m2")

    samples_ms: list[float] = []
    for _ in range(30):
        user_page.goto(f"{BASE_URL}/login")
        user_page.fill("#username", "ivanov.ii")
        t0 = time.perf_counter()
        user_page.click("#btn-login")
        user_page.wait_for_url("**/portal", timeout=15_000)
        user_page.wait_for_selector("#user-info.ok", timeout=15_000)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        samples_ms.append(round(elapsed_ms, 2))
        _api(user_page, "/api/logout", "POST", {})

    p50 = float(np.percentile(samples_ms, 50.0))
    p95 = float(np.percentile(samples_ms, 95.0))
    metrics = {
        "m2_count": len(samples_ms),
        "m2_p50_ms": round(p50, 2),
        "m2_p95_ms": round(p95, 2),
        "m2_samples_ms": samples_ms,
        "m4_ms": e2e_env["m4_ms"],
        "emulator_aaguid": e2e_env["emulator_aaguid"],
        "emulator_attestation_fmt": e2e_env["emulator_attestation_fmt"],
    }
    E2E_METRICS_FILE.write_text(json.dumps(metrics, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
