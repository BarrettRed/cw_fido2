"""Unit tests for /.well-known/webauthn 404 and TC-03 nginx access.log validation."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from tests.e2e.test_e2e_fido2 import validate_tc03_nginx_log


@pytest.mark.unit
def test_wellknown_webauthn_returns_404(client: TestClient) -> None:
    resp = client.get("/.well-known/webauthn")
    assert resp.status_code == 404


@pytest.mark.unit
def test_tc03_nginx_log_validator() -> None:
    valid_lines = [
        '2026-12-10T11:47:48+00:00 host=auth.rsk-phish.test remote=172.24.0.1 "GET / HTTP/2.0" status=200 bytes=1296',
        (
            '2026-12-10T11:47:48+00:00 host=auth.rsk-phish.test remote=172.24.0.1 '
            '"GET /style.css HTTP/2.0" status=200 bytes=910'
        ),
        (
            '2026-12-10T11:47:48+00:00 host=auth.rsk-phish.test remote=172.24.0.1 '
            '"GET /phish.js HTTP/2.0" status=200 bytes=1296'
        ),
        (
            '2026-12-10T11:47:48+00:00 host=auth.rsk.test remote=172.24.0.1 '
            '"GET /.well-known/webauthn HTTP/2.0" status=404 bytes=21'
        ),
    ]
    counts = validate_tc03_nginx_log(valid_lines)
    assert counts == {"phish_requests": 3, "wellknown_requests": 1}

    with pytest.raises(AssertionError):
        validate_tc03_nginx_log(
            [
                *valid_lines,
                (
                    '2026-12-10T11:47:49+00:00 host=auth.rsk.test remote=172.24.0.1 '
                    '"POST /api/auth/options HTTP/2.0" status=200 bytes=100'
                ),
            ]
        )

    with pytest.raises(AssertionError):
        validate_tc03_nginx_log(
            [
                valid_lines[0],
                (
                    '2026-12-10T11:47:48+00:00 host=auth.rsk.test remote=172.24.0.1 '
                    '"GET /.well-known/webauthn HTTP/2.0" status=200 bytes=50'
                ),
            ]
        )
