"""Generate artifacts/test_protocol.md strictly from artifacts/evidence/TC-*.json."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from tests.support.evidence import ROOT_DIR, get_evidence_dir


@dataclass(frozen=True)
class TcSpec:
    """Reference metadata for a test case in Table 14."""

    tc_id: str
    ru_id: str
    title: str
    test_kind: str
    emulator: bool
    expected: str


TC_SPECS: tuple[TcSpec, ...] = (
    TcSpec("TC-01", "ТС-1", "Регистрация двух токенов", "e2e (эмулятор)", True, "Два ключа, sign_count, AAGUID"),
    TcSpec("TC-02", "ТС-2", "Штатный вход по WebAuthn", "e2e (эмулятор)", True, "HTTP 200, сессия, m2 < 3 с"),
    TcSpec("TC-03", "ТС-3", "Фишинговый домен (RP ID)", "e2e (эмулятор)", True, "Блокировка браузером, 0 к /api/*"),
    TcSpec("TC-04", "ТС-4", "Подмена origin на сервере", "unit", False, "HTTP 403/400, аудит *.origin"),
    TcSpec("TC-05", "ТС-5", "Повторный challenge (replay)", "unit", False, "HTTP 403, аудит *.challenge"),
    TcSpec("TC-06", "ТС-6", "Просроченный challenge", "unit", False, "HTTP 403, аудит *.expired"),
    TcSpec("TC-07", "ТС-7", "Запрещённый AAGUID / none", "unit", False, "HTTP 403 в strict"),
    TcSpec("TC-08", "ТС-8", "backup_eligible=true", "unit", False, "HTTP 403, аудит backup_rejected"),
    TcSpec("TC-09", "ТС-9", "Отсутствие UV (uv=false)", "unit", False, "HTTP 403, аудит auth.uv_missing"),
    TcSpec("TC-10", "ТС-10", "Отзыв токена и задержка", "e2e (эмулятор)", True, "HTTP 200 -> 401/403, t <= 1 с"),
    TcSpec("TC-11", "ТС-11", "Откат sign_count (клон)", "unit", False, "HTTP 403, аудит clone_suspected"),
    TcSpec("TC-12", "ТС-12", "Целостность журнала и якорь", "unit", False, "Обнаружение разрыва/усечения/подделки"),
    TcSpec("TC-13", "ТС-13", "Аварийный доступ break-glass", "unit", False, "2-из-3, одноразовость, TTL"),
    TcSpec("TC-14", "ТС-14", "Сравнение с TOTP (RFC 6238)", "unit", False, "Фишинг/подбор TOTP vs WebAuthn"),
    TcSpec("TC-15", "ТС-15", "Нагрузочный тест (300 польз.)", "load", False, "0 ошибок 5xx, p95 в норме"),
)


def _load_evidence(ev_dir: Path, tc_id: str) -> dict[str, Any]:
    path = ev_dir / f"{tc_id}.json"
    if not path.exists():
        return {
            "tc": tc_id,
            "result": "NOT RUN",
            "finished": "",
            "commit": "",
            "http_statuses": [],
            "audit_events": [],
            "notes": "Артефакт не найден",
        }
    return json.loads(path.read_text(encoding="utf-8"))


def _compact_notes(notes: str) -> str:
    clean = " ".join(notes.splitlines()).replace("|", "/").strip()
    if len(clean) > 120:
        return clean[:117] + "..."
    return clean


def _result_badge(result: str, emulator: bool) -> str:
    if result == "PASS":
        return "✓ (эмулятор)" if emulator else "✓"
    if result == "FAIL":
        return "✗ FAIL"
    return "NOT RUN"


def build_protocol(evidence_dir: Path | None = None) -> str:
    """Render artifacts/test_protocol.md strictly from TC-*.json artifacts."""
    ev_dir = evidence_dir or get_evidence_dir()
    records = [(spec, _load_evidence(ev_dir, spec.tc_id)) for spec in TC_SPECS]

    commits = sorted({str(rec.get("commit", "")) for _, rec in records if rec.get("commit")})
    timestamps = sorted(str(rec.get("finished", "")) for _, rec in records if rec.get("finished"))
    latest_ts = timestamps[-1] if timestamps else "—"
    commit_str = ", ".join(commits) if commits else "—"

    passed = sum(1 for _, rec in records if rec.get("result") == "PASS")
    failed = sum(1 for _, rec in records if rec.get("result") == "FAIL")
    not_run = sum(1 for _, rec in records if rec.get("result") not in ("PASS", "FAIL"))

    lines: list[str] = [
        "# Протокол испытаний прототипа cw-fido2",
        "",
        "- Источник: `TC-01.json`…`TC-15.json` (сформировано автоматически из evidence)",
        f"- Последняя отметка времени: `{latest_ts}`",
        f"- Коммиты прогона: `{commit_str}`",
        f"- Итого: PASS = {passed}, FAIL = {failed}, NOT RUN = {not_run}",
        "",
        "## Сводка тест-кейсов (ТС-1…ТС-15)",
        "",
        "| Код | Тест-кейс | Вид | Результат | HTTP | Аудит / примечание |",
        "| --- | --- | --- | --- | --- | --- |",
    ]

    for spec, rec in records:
        res = str(rec.get("result", "NOT RUN"))
        statuses = rec.get("http_statuses") or []
        status_str = ", ".join(str(s) for s in statuses) if statuses else "—"
        events = rec.get("audit_events") or []
        note = _compact_notes(str(rec.get("notes") or ""))
        details_parts = []
        if events:
            details_parts.append("`" + ", ".join(str(e) for e in events) + "`")
        if note:
            details_parts.append(note)
        details = "; ".join(details_parts) if details_parts else spec.expected
        lines.append(
            f"| {spec.ru_id} (`{spec.tc_id}`) | {spec.title} | {spec.test_kind} "
            f"| **{res}** | `{status_str}` | {details} |"
        )

    lines.extend(
        [
            "",
            "## Результаты по требованиям",
            "",
            "| Тест-кейс | Проверяемое требование | Статус | Фактический результат |",
            "| --- | --- | --- | --- |",
        ]
    )
    for spec, rec in records:
        res = str(rec.get("result", "NOT RUN"))
        badge = _result_badge(res, spec.emulator)
        note = _compact_notes(str(rec.get("notes") or "")) or spec.expected
        lines.append(f"| {spec.ru_id} | {spec.title} | {badge} | {note} |")

    lines.append("")
    return "\n".join(lines)


def main() -> None:
    """Write artifacts/test_protocol.md from the current evidence directory."""
    out_path = ROOT_DIR / "artifacts" / "test_protocol.md"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(build_protocol(), encoding="utf-8")


if __name__ == "__main__":
    main()
