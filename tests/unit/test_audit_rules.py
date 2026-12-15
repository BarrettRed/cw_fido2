"""Unit tests for SIEM correlation rules R1-R4 (app/audit/rules.py)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.audit.rules import evaluate_events, evaluate_file


def _ev(eid: int, hhmmss: str, event: str, user_id: str, src_ip: str) -> dict[str, object]:
    return {
        "id": eid,
        "ts": f"2026-12-10T{hhmmss}.000000Z",
        "event": event,
        "user_id": user_id,
        "src_ip": src_ip,
    }


@pytest.mark.unit
def test_rule_r1_single_and_multi_user() -> None:
    records = [
        # Spread over >10 min -> should NOT trigger
        _ev(1, "10:00:00", "auth.fail.origin", "slow", "1.1.1.1"),
        _ev(2, "10:06:00", "auth.fail.origin", "slow", "1.1.1.1"),
        _ev(3, "10:12:00", "auth.fail.origin", "slow", "1.1.1.1"),
        # 3 times for user u1 within 10 min -> R1
        _ev(4, "10:20:00", "auth.fail.origin", "u1", "1.1.1.2"),
        _ev(5, "10:21:00", "auth.fail.origin", "u1", "1.1.1.2"),
        _ev(6, "10:22:00", "auth.fail.origin", "u1", "1.1.1.2"),
        # 5 distinct accounts in 10 min -> R1
        _ev(7, "10:25:00", "auth.fail.origin", "u2", "1.1.1.3"),
        _ev(8, "10:26:00", "auth.fail.origin", "u3", "1.1.1.4"),
        _ev(9, "10:27:00", "auth.fail.origin", "u4", "1.1.1.5"),
        _ev(10, "10:28:00", "auth.fail.origin", "u5", "1.1.1.6"),
    ]
    alerts = evaluate_events(records)
    assert len(alerts) == 2
    assert all(a.rule == "R1" and a.severity == "high" for a in alerts)
    assert alerts[0].event_ids == [4, 5, 6]


@pytest.mark.unit
def test_rule_r2_breakglass_use() -> None:
    alerts = evaluate_events([_ev(11, "11:00:00", "breakglass.use", "bg", "10.0.0.5")])
    assert len(alerts) == 1
    assert alerts[0].rule == "R2" and alerts[0].severity == "critical" and alerts[0].event_ids == [11]


@pytest.mark.unit
def test_rule_r3_counter_regression() -> None:
    alerts = evaluate_events([_ev(12, "11:05:00", "auth.fail.counter", "u1", "10.0.0.6")])
    assert len(alerts) == 1
    assert alerts[0].rule == "R3" and alerts[0].severity == "high" and alerts[0].event_ids == [12]


@pytest.mark.unit
def test_rule_r4_new_ip_after_registration() -> None:
    alerts = evaluate_events(
        [
            _ev(20, "11:10:00", "reg.success", "same", "10.0.0.1"),
            _ev(21, "11:10:30", "auth.success", "same", "10.0.0.1"),
            _ev(22, "11:11:00", "reg.success", "diff", "10.0.0.2"),
            _ev(23, "11:11:20", "auth.success", "diff", "10.0.0.99"),
        ]
    )
    assert len(alerts) == 1
    assert alerts[0].rule == "R4" and alerts[0].severity == "high" and alerts[0].event_ids == [22, 23]


@pytest.mark.unit
def test_evaluate_file_jsonl(tmp_path: Path) -> None:
    jsonl = tmp_path / "audit.jsonl"
    lines = [
        _ev(1, "12:00:00", "breakglass.use", "bg", "10.0.0.1"),
        _ev(2, "12:01:00", "auth.fail.counter", "u1", "10.0.0.2"),
    ]
    jsonl.write_text("\n".join(json.dumps(x) for x in lines) + "\n", encoding="utf-8")
    alerts = evaluate_file(jsonl)
    assert [a.rule for a in alerts] == ["R2", "R3"]
