"""Pytest hooks for evidence hygiene (cleanup stale TC-NN.json, record FAIL / NOT RUN)."""

from __future__ import annotations

import pytest

from tests.support.evidence import (
    extract_tc_id,
    get_evidence_dir,
    utc_now_iso,
    write_evidence,
)


@pytest.hookimpl(trylast=True)
def pytest_collection_modifyitems(
    session: pytest.Session,
    config: pytest.Config,
    items: list[pytest.Item],
) -> None:
    """Remove stale TC-NN.json evidence artifacts for collected TC tests prior to execution."""
    del session, config
    ev_dir = get_evidence_dir()
    seen: set[str] = set()
    for item in items:
        tc = extract_tc_id(item.name)
        if tc and tc not in seen:
            seen.add(tc)
            (ev_dir / f"{tc}.json").unlink(missing_ok=True)


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item: pytest.Item, call: pytest.CallInfo[object]):
    """Write FAIL or NOT RUN evidence when a collected TC test fails or skips."""
    outcome = yield
    rep = outcome.get_result()
    tc = extract_tc_id(item.name)
    if tc is None or call.when not in ("setup", "call"):
        return

    now = utc_now_iso()
    if rep.failed:
        notes = str(rep.longreprtext)[-1000:]
        write_evidence(
            tc,
            result="FAIL",
            started=now,
            finished=now,
            http_statuses=[],
            audit_events=[],
            notes=notes,
        )
    elif rep.skipped:
        write_evidence(
            tc,
            result="NOT RUN",
            started=now,
            finished=now,
            http_statuses=[],
            audit_events=[],
            notes=str(rep.longrepr)[-1000:],
        )
