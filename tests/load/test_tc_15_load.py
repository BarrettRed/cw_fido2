"""Load and latency test TC-15: 300 users, 5 logins/s for 10 min + 30s warmup."""

from __future__ import annotations

import asyncio
import csv
import json
import os
import random
import re
import ssl
import subprocess
import time
from pathlib import Path
from typing import Any

import httpx
import numpy as np
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.audit.chain import resolve_hmac_key, verify_chain
from tests.support.evidence import utc_now_iso, write_evidence
from tests.support.soft_authenticator import SoftAuthenticator, SoftCredential

ROOT_DIR = Path(__file__).resolve().parents[2]
ORIGIN = "https://auth.rsk.test"
HEADERS = {"Host": "auth.rsk.test", "Origin": ORIGIN}
SNI_EXT = {"sni_hostname": "auth.rsk.test"}
SEED_KEYS_FILE = ROOT_DIR / "artifacts" / "seed_keys.json"
CA_PEM = ROOT_DIR / "nginx" / "certs" / "ca.pem"
TIMINGS_CSV = ROOT_DIR / "artifacts" / "server_timings.csv"
LOAD_METRICS_FILE = ROOT_DIR / "artifacts" / "load_metrics.json"
DB_URL = os.environ.get("LOAD_DB_URL", "postgresql+psycopg://fido2:fido2@localhost:55432/fido2")

_CONTAINERS = [
    "cw-fido2-app-1",
    "cw-fido2-db-1",
    "cw-fido2-nginx-1",
]


def _parse_mem_mib(usage: str) -> float:
    first = usage.split("/")[0].strip()
    m = re.match(r"([0-9.]+)\s*(GiB|MiB|KiB|GB|MB|KB|B)", first)
    if not m:
        return 0.0
    val = float(m.group(1))
    unit = m.group(2)
    if unit in ("GiB", "GB"):
        return val * 1024.0
    if unit in ("MiB", "MB"):
        return val
    if unit in ("KiB", "KB"):
        return val / 1024.0
    return val / (1024.0 * 1024.0)


def _sample_docker_stats() -> list[dict[str, Any]]:
    proc = subprocess.run(
        ["docker", "stats", "--no-stream", "--format", "{{.Name}}|{{.CPUPerc}}|{{.MemUsage}}", *_CONTAINERS],
        capture_output=True,
        text=True,
        check=False,
    )
    samples: list[dict[str, Any]] = []
    if proc.returncode != 0:
        return samples
    for line in proc.stdout.splitlines():
        parts = line.strip().split("|")
        if len(parts) != 3:
            continue
        name, cpu_s, mem_s = parts
        cpu = float(cpu_s.rstrip("%").strip() or 0.0)
        samples.append({"name": name, "cpu_pct": cpu, "mem_mib": round(_parse_mem_mib(mem_s), 2)})
    return samples


def _count_csv_rows(path: Path) -> int:
    if not path.exists():
        return 0
    with path.open("r", encoding="utf-8") as f:
        return sum(1 for _ in f)


@pytest.mark.load
async def test_tc_15_load() -> None:
    started = utc_now_iso()
    assert SEED_KEYS_FILE.exists(), f"Missing {SEED_KEYS_FILE}; run seed first"

    raw_keys: dict[str, dict[str, Any]] = json.loads(SEED_KEYS_FILE.read_text(encoding="utf-8"))
    assert len(raw_keys) == 300, f"Expected 300 seeded users, got {len(raw_keys)}"

    creds: dict[str, SoftCredential] = {}
    auths: dict[str, SoftAuthenticator] = {}
    user_locks: dict[str, asyncio.Lock] = {}
    for uname, data in raw_keys.items():
        creds[uname] = SoftCredential.load(data)
        auths[uname] = SoftAuthenticator(counter_mode="increment")
        user_locks[uname] = asyncio.Lock()
    usernames = list(raw_keys.keys())

    warmup_s = float(os.environ.get("LOAD_WARMUP_S", "30"))
    duration_s = float(os.environ.get("LOAD_DURATION_S", "600"))
    target_rps = float(os.environ.get("LOAD_RPS", "5.0"))
    schedule_rps = target_rps * 1.03  # slight margin above 5.0/s for open-loop jitter

    ssl_ctx = ssl.create_default_context(cafile=str(CA_PEM))

    e2e_latencies_ms: list[float] = []
    attempts = 0
    successes = 0
    warmup_successes = 0
    failures: list[str] = []
    container_samples: dict[str, list[dict[str, float]]] = {c: [] for c in _CONTAINERS}
    stop_stats = asyncio.Event()
    rng = random.Random(20261210)

    async def do_login(client: httpx.AsyncClient, uname: str, *, record: bool) -> None:
        nonlocal attempts, successes, warmup_successes
        async with user_locks[uname]:
            if record:
                attempts += 1
            t0 = time.perf_counter()
            try:
                r1 = await client.post(
                    "/api/auth/options",
                    json={"username": uname},
                    headers=HEADERS,
                    extensions=SNI_EXT,
                )
                if r1.status_code != 200:
                    if record:
                        failures.append(f"options {uname}: {r1.status_code}")
                    return
                opt = r1.json()
                assertion = auths[uname].get_assertion(opt, ORIGIN, creds[uname])
                r2 = await client.post(
                    "/api/auth/verify",
                    json={"challenge_id": opt["challenge_id"], "credential": assertion},
                    headers=HEADERS,
                    extensions=SNI_EXT,
                )
                dt_ms = (time.perf_counter() - t0) * 1000.0
                if r2.status_code == 200:
                    if record:
                        successes += 1
                        e2e_latencies_ms.append(dt_ms)
                    else:
                        warmup_successes += 1
                else:
                    if record:
                        failures.append(f"verify {uname}: {r2.status_code} {r2.text}")
            except Exception as exc:
                if record:
                    failures.append(f"exc {uname}: {exc}")

    async def stats_poller() -> None:
        while not stop_stats.is_set():
            rows = await asyncio.to_thread(_sample_docker_stats)
            for row in rows:
                container_samples.setdefault(row["name"], []).append(
                    {"cpu_pct": float(row["cpu_pct"]), "mem_mib": float(row["mem_mib"])}
                )
            try:
                await asyncio.wait_for(stop_stats.wait(), timeout=30.0)
            except TimeoutError:
                pass

    limits = httpx.Limits(max_connections=80, max_keepalive_connections=40)
    async with httpx.AsyncClient(
        base_url="https://127.0.0.1",
        verify=ssl_ctx,
        timeout=15.0,
        limits=limits,
    ) as client:
        preflight = await client.get("/healthz", headers={"Host": "auth.rsk.test"}, extensions=SNI_EXT)
        assert preflight.status_code == 200, preflight.text

        mean_dt = 1.0 / schedule_rps

        # Warmup phase (not counted in m1/m3)
        if warmup_s > 0:
            t_w_start = time.perf_counter()
            w_end = t_w_start + warmup_s
            next_t = t_w_start
            warmup_tasks: list[asyncio.Task[None]] = []
            while next_t < w_end:
                jitter = rng.uniform(-0.20, 0.20) * mean_dt
                wait = max(0.0, (next_t + jitter) - time.perf_counter())
                if wait > 0:
                    await asyncio.sleep(wait)
                uname = rng.choice(usernames)
                warmup_tasks.append(asyncio.create_task(do_login(client, uname, record=False)))
                next_t += mean_dt
            if warmup_tasks:
                await asyncio.gather(*warmup_tasks)
            assert warmup_successes > 0, "Warmup produced zero successful logins"

        timings_offset = _count_csv_rows(TIMINGS_CSV)

        # Measured load phase (600s default)
        poller_task = asyncio.create_task(stats_poller())
        t_m_start = time.perf_counter()
        m_end = t_m_start + duration_s
        next_t = t_m_start
        load_tasks: list[asyncio.Task[None]] = []
        while next_t < m_end:
            jitter = rng.uniform(-0.20, 0.20) * mean_dt
            wait = max(0.0, (next_t + jitter) - time.perf_counter())
            if wait > 0:
                await asyncio.sleep(wait)
            uname = rng.choice(usernames)
            load_tasks.append(asyncio.create_task(do_login(client, uname, record=True)))
            next_t += mean_dt
        if load_tasks:
            await asyncio.gather(*load_tasks)
        measured_elapsed_s = time.perf_counter() - t_m_start
        stop_stats.set()
        await poller_task

    assert attempts > 0
    achieved_rps = successes / measured_elapsed_s
    success_rate = successes / attempts

    # Read server-side m1 timings collected strictly after warmup
    server_ms: list[float] = []
    assert TIMINGS_CSV.exists(), f"Missing {TIMINGS_CSV}"
    with TIMINGS_CSV.open("r", encoding="utf-8") as f:
        reader = csv.reader(f)
        for idx, row in enumerate(reader):
            if idx < max(1, timings_offset):
                continue
            if len(row) == 4 and row[2] == "200":
                server_ms.append(float(row[3]))

    assert server_ms, "No post-warmup server timing rows recorded"
    m1_p50 = float(np.percentile(server_ms, 50.0))
    m1_p95 = float(np.percentile(server_ms, 95.0))
    m1_p99 = float(np.percentile(server_ms, 99.0))

    m3_e2e_p50 = float(np.percentile(e2e_latencies_ms, 50.0))
    m3_e2e_p95 = float(np.percentile(e2e_latencies_ms, 95.0))
    m3_e2e_p99 = float(np.percentile(e2e_latencies_ms, 99.0))

    container_summary: dict[str, dict[str, float]] = {}
    for cname, s_list in container_samples.items():
        if not s_list:
            continue
        cpus = [s["cpu_pct"] for s in s_list]
        mems = [s["mem_mib"] for s in s_list]
        container_summary[cname] = {
            "cpu_avg_pct": round(float(np.mean(cpus)), 2),
            "cpu_max_pct": round(float(np.max(cpus)), 2),
            "mem_avg_mib": round(float(np.mean(mems)), 2),
            "mem_max_mib": round(float(np.max(mems)), 2),
        }

    # Verify PostgreSQL audit hash-chain + HMAC anchor integrity after load test
    anchor_file = ROOT_DIR / "artifacts" / "audit_head.json"
    hmac_key = resolve_hmac_key(os.environ.get("AUDIT_HMAC_KEY", ""), anchor_file)
    engine = create_engine(DB_URL, future=True)
    sm = sessionmaker(bind=engine, expire_on_commit=False, future=True)
    try:
        with sm() as db:
            chain_res = verify_chain(db, anchor_path=anchor_file, hmac_key=hmac_key)
    finally:
        engine.dispose()

    metrics_out = {
        "warmup_s": warmup_s,
        "duration_s": round(measured_elapsed_s, 2),
        "target_rps": target_rps,
        "attempts": attempts,
        "successes": successes,
        "failures_count": len(failures),
        "achieved_rps": round(achieved_rps, 3),
        "success_rate": round(success_rate, 6),
        "m1_samples": len(server_ms),
        "m1_p50_ms": round(m1_p50, 2),
        "m1_p95_ms": round(m1_p95, 2),
        "m1_p99_ms": round(m1_p99, 2),
        "m3_e2e_p50_ms": round(m3_e2e_p50, 2),
        "m3_e2e_p95_ms": round(m3_e2e_p95, 2),
        "m3_e2e_p99_ms": round(m3_e2e_p99, 2),
        "containers": container_summary,
        "audit_verify": chain_res,
    }
    LOAD_METRICS_FILE.write_text(json.dumps(metrics_out, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    assert achieved_rps >= target_rps, metrics_out
    assert success_rate >= 0.999, (metrics_out, failures[:5])
    assert m1_p95 <= 100.0, metrics_out
    assert chain_res["ok"] is True, chain_res

    write_evidence(
        "TC-15",
        result="PASS",
        started=started,
        finished=utc_now_iso(),
        http_statuses=[200],
        audit_events=["auth.success", "session.created"],
        notes=(
            f"attempts={attempts}, successes={successes}, achieved_rps={achieved_rps:.3f}/s, "
            f"success_rate={success_rate * 100:.3f}%, m1_p95={m1_p95:.2f}ms, "
            f"m3_e2e_p95={m3_e2e_p95:.2f}ms, audit_checked={chain_res['checked']} (ok=True)"
        ),
    )
