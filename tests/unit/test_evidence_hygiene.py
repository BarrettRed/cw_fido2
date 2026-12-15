"""Unit tests for evidence hygiene, pytest hooks, and protocol generator."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from tests.support.evidence import ROOT_DIR
from tests.support.make_protocol import build_protocol


@pytest.mark.unit
def test_evidence_failed_skipped_and_stale_cleanup(tmp_path: Path) -> None:
    """Verify FAIL/NOT RUN hook outputs, stale cleanup on re-run, and protocol generation."""
    ev_dir = tmp_path / "evidence"
    suite_dir = tmp_path / "suite"
    suite_dir.mkdir(parents=True, exist_ok=True)

    # Seed a stale PASS file for TC-04 to confirm collection hook clears it.
    ev_dir.mkdir(parents=True, exist_ok=True)
    (ev_dir / "TC-04.json").write_text(json.dumps({"tc": "TC-04", "result": "PASS"}), encoding="utf-8")

    (suite_dir / "conftest.py").write_text(
        "from tests.conftest import pytest_collection_modifyitems, pytest_runtest_makereport\n"
        "__all__ = ['pytest_collection_modifyitems', 'pytest_runtest_makereport']\n",
        encoding="utf-8",
    )
    test_file = suite_dir / "test_dummy_tc.py"
    test_file.write_text(
        "import pytest\n\n"
        "def test_tc_04_broken() -> None:\n"
        "    assert False, 'intentional tc04 failure'\n\n"
        "@pytest.mark.skip(reason='skipped tc05 check')\n"
        "def test_tc_05_skipped() -> None:\n"
        "    pass\n",
        encoding="utf-8",
    )

    env = os.environ.copy()
    env.pop("EVIDENCE_RUN_ID", None)
    env["EVIDENCE_DIR"] = str(ev_dir)
    env["PYTHONPATH"] = str(ROOT_DIR)

    res1 = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-c", str(ROOT_DIR / "pyproject.toml"), str(suite_dir)],
        cwd=str(ROOT_DIR),
        env=env,
        capture_output=True,
        text=True,
    )
    assert res1.returncode != 0

    tc04 = json.loads((ev_dir / "TC-04.json").read_text(encoding="utf-8"))
    assert tc04["result"] == "FAIL"
    assert tc04["commit"]
    assert tc04["run_id"]

    tc05 = json.loads((ev_dir / "TC-05.json").read_text(encoding="utf-8"))
    assert tc05["result"] == "NOT RUN"
    assert tc05["commit"]
    assert tc05["run_id"]

    proto1 = build_protocol(ev_dir)
    assert "TC-04" in proto1
    assert "**FAIL**" in proto1
    assert "✗ FAIL" in proto1
    assert "**NOT RUN**" in proto1

    # Second run: fix TC-04 to write PASS and confirm stale FAIL is unlinked & replaced.
    test_file.write_text(
        "from tests.support.evidence import utc_now_iso, write_evidence\n\n"
        "def test_tc_04_fixed() -> None:\n"
        "    now = utc_now_iso()\n"
        "    write_evidence(\n"
        "        'TC-04',\n"
        "        result='PASS',\n"
        "        started=now,\n"
        "        finished=now,\n"
        "        http_statuses=[403],\n"
        "        audit_events=['auth.origin'],\n"
        "        notes='fixed run',\n"
        "    )\n",
        encoding="utf-8",
    )

    res2 = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-c", str(ROOT_DIR / "pyproject.toml"), str(suite_dir)],
        cwd=str(ROOT_DIR),
        env=env,
        capture_output=True,
        text=True,
    )
    assert res2.returncode == 0, res2.stdout + res2.stderr

    tc04_fixed = json.loads((ev_dir / "TC-04.json").read_text(encoding="utf-8"))
    assert tc04_fixed["result"] == "PASS"
    assert tc04_fixed["commit"]
    assert tc04_fixed["run_id"] != tc04["run_id"]

    proto2 = build_protocol(ev_dir)
    assert "**PASS**" in proto2
    assert "✗ FAIL" not in proto2
