"""SIEM correlation rules R1-R4 over the JSONL audit stream."""

from __future__ import annotations

import json
import sys
from collections import deque
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class Alert:
    """Correlation alert generated from audit log events."""

    rule: str
    severity: str
    ts: str
    summary: str
    event_ids: list[int]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _parse_ts(value: str) -> datetime:
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def evaluate_events(records: Iterable[dict[str, Any]]) -> list[Alert]:
    """Evaluate SIEM correlation rules R1-R4 on a chronological stream of audit records."""
    alerts: list[Alert] = []
    window = timedelta(minutes=10)

    r1_by_user: dict[str, deque[tuple[datetime, int]]] = {}
    r1_global: deque[tuple[datetime, int, str]] = deque()
    pending_reg: dict[str, tuple[int, str]] = {}

    for rec in records:
        event = str(rec.get("event", ""))
        ts_str = str(rec.get("ts", ""))
        eid = int(rec.get("id", 0))
        uid = rec.get("user_id")
        src_ip = str(rec.get("src_ip") or "")

        if event == "auth.fail.origin" and ts_str:
            ts = _parse_ts(ts_str)
            cutoff = ts - window

            if uid:
                uid_str = str(uid)
                uq = r1_by_user.setdefault(uid_str, deque())
                uq.append((ts, eid))
                while uq and uq[0][0] < cutoff:
                    uq.popleft()
                if len(uq) >= 3:
                    ids = [item[1] for item in uq]
                    alerts.append(
                        Alert(
                            rule="R1",
                            severity="high",
                            ts=ts_str,
                            summary=f"Repeated foreign-origin auth failures for user {uid_str} ({len(ids)} in 10m)",
                            event_ids=ids,
                        )
                    )
                    uq.clear()

            actor_key = str(uid) if uid else f"anon:{src_ip}"
            r1_global.append((ts, eid, actor_key))
            while r1_global and r1_global[0][0] < cutoff:
                r1_global.popleft()
            distinct_actors = {item[2] for item in r1_global}
            if len(distinct_actors) >= 5:
                ids = [item[1] for item in r1_global]
                alerts.append(
                    Alert(
                        rule="R1",
                        severity="high",
                        ts=ts_str,
                        summary=f"Distributed foreign-origin auth failures across {len(distinct_actors)} accounts",
                        event_ids=ids,
                    )
                )
                r1_global.clear()

        elif event == "breakglass.use":
            alerts.append(
                Alert(
                    rule="R2",
                    severity="critical",
                    ts=ts_str,
                    summary=f"Breakglass emergency login used (user={uid}, ip={src_ip})",
                    event_ids=[eid],
                )
            )

        elif event == "auth.fail.counter":
            alerts.append(
                Alert(
                    rule="R3",
                    severity="high",
                    ts=ts_str,
                    summary=f"Token sign-count regression detected (user={uid}, ip={src_ip})",
                    event_ids=[eid],
                )
            )

        elif event == "reg.success" and uid:
            if src_ip:
                pending_reg[str(uid)] = (eid, src_ip)

        elif event == "auth.success" and uid:
            reg_info = pending_reg.pop(str(uid), None)
            if reg_info is not None and src_ip and src_ip != reg_info[1]:
                alerts.append(
                    Alert(
                        rule="R4",
                        severity="high",
                        ts=ts_str,
                        summary=(
                            f"Login from new IP {src_ip} immediately after registration from {reg_info[1]} "
                            f"(user={uid})"
                        ),
                        event_ids=[reg_info[0], eid],
                    )
                )

    return alerts


def evaluate_file(path: str | Path) -> list[Alert]:
    """Load a JSONL audit file and return triggered SIEM alerts."""
    records: list[dict[str, Any]] = []
    with Path(path).open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            records.append(json.loads(line))
    return evaluate_events(records)


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    path = Path(args[0]) if args else Path("artifacts/audit.jsonl")
    if not path.exists():
        print(f"Audit file not found: {path}", file=sys.stderr)
        return 1
    for alert in evaluate_file(path):
        print(json.dumps(alert.to_dict(), ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
