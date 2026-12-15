"""Pytest fixtures for unit/integration tests against PostgreSQL fido2_test."""

from __future__ import annotations

import os
from collections.abc import Callable, Iterator
from datetime import datetime, timezone
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.core.clock import FakeClock
from app.core.config import Settings
from app.db.models import Base
from app.main import create_app
from tests.support.test_ca import TestCA
from tests.unit.helpers import ORIGIN

TEST_DB_URL = os.environ.get(
    "TEST_DB_URL",
    "postgresql+psycopg://fido2:fido2@localhost:55432/fido2_test",
)


@pytest.fixture(scope="session")
def trusted_ca() -> TestCA:
    return TestCA("Trusted CA")


@pytest.fixture(scope="session")
def untrusted_ca() -> TestCA:
    return TestCA("Untrusted CA")


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock(datetime(2026, 12, 10, 12, 0, 0, tzinfo=timezone.utc))


@pytest.fixture
def app_factory(clock: FakeClock, tmp_path: Path) -> Iterator[Callable[..., FastAPI]]:
    created: list[FastAPI] = []

    def _make(*, compare_mode: bool = False, attestation_mode: str = "strict") -> FastAPI:
        idx = len(created)
        settings = Settings(
            db_url=TEST_DB_URL,
            audit_jsonl_path=str(tmp_path / f"audit_{idx}.jsonl"),
            audit_stdout=False,
            audit_anchor_path=str(tmp_path / f"audit_head_{idx}.json"),
            audit_hmac_key=f"test-hmac-key-{idx}",
            compare_mode_enabled=compare_mode,
            attestation_mode=attestation_mode,
            server_secret=f"test-secret-{idx}",
        )
        instance = create_app(settings=settings, clock=clock)
        Base.metadata.drop_all(instance.state.engine)
        Base.metadata.create_all(instance.state.engine)
        created.append(instance)
        return instance

    yield _make

    for instance in created:
        instance.state.engine.dispose()


@pytest.fixture
def app(app_factory: Callable[..., FastAPI]) -> FastAPI:
    return app_factory()


@pytest.fixture
def client(app: FastAPI) -> TestClient:
    return TestClient(app, base_url=ORIGIN)
