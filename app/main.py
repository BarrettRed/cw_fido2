"""Application factory and core HTTP middleware (guards, timings, error formatting)."""

from __future__ import annotations

import os
import threading
import time
from collections.abc import Awaitable, Callable
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.admin.lifecycle import router as admin_router
from app.api.authenticate import router as auth_router
from app.api.portal import router as portal_router
from app.api.register import router as register_router
from app.api.stepup import router as stepup_router
from app.audit.chain import AuditLogger, format_ts
from app.core.clock import Clock, SystemClock
from app.core.config import Settings
from app.core.ratelimit import RateLimiter
from app.db.engine import make_engine, make_sessionmaker

_MUTATING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
STATIC_DIR = Path(__file__).resolve().parent / "static"


def create_app(settings: Settings | None = None, clock: Clock | None = None) -> FastAPI:
    """Create and configure the FastAPI application instance."""
    settings = settings or Settings.from_env()
    if not settings.server_secret:
        settings.server_secret = os.urandom(32).hex()
    clock = clock or SystemClock()

    app = FastAPI(title="cw-fido2", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.settings = settings
    app.state.clock = clock
    app.state.engine = make_engine(settings.db_url)
    app.state.sm = make_sessionmaker(app.state.engine)
    app.state.audit = AuditLogger(
        app.state.sm,
        clock,
        settings.audit_jsonl_path,
        settings.audit_stdout,
        anchor_path=settings.audit_anchor_path,
        hmac_key=settings.audit_hmac_key,
    )
    app.state.rl_user = RateLimiter(settings.rate_limit_per_min, clock)
    app.state.rl_ip = RateLimiter(settings.rate_limit_ip_per_min, clock)

    timing_lock = threading.Lock()
    timings_file = Path(settings.timings_path) if settings.timings_path else None

    @app.exception_handler(StarletteHTTPException)
    def http_exception_handler(_request: Request, exc: StarletteHTTPException) -> JSONResponse:
        body = exc.detail if isinstance(exc.detail, dict) else {"error": str(exc.detail)}
        return JSONResponse(body, status_code=exc.status_code, headers=exc.headers)

    @app.middleware("http")
    async def timing(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        if request.method != "POST" or request.url.path != "/api/auth/verify":
            return await call_next(request)
        start = time.perf_counter()
        response = await call_next(request)
        duration_ms = (time.perf_counter() - start) * 1000.0
        if timings_file is not None:
            line = f"{format_ts(clock.now())},{request.url.path},{response.status_code},{duration_ms:.3f}\n"
            with timing_lock:
                timings_file.parent.mkdir(parents=True, exist_ok=True)
                write_header = not timings_file.exists() or timings_file.stat().st_size == 0
                with timings_file.open("a", encoding="utf-8") as f:
                    if write_header:
                        f.write("ts,path,status,duration_ms\n")
                    f.write(line)
        return response

    @app.middleware("http")
    async def origin_guard(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        if request.method in _MUTATING_METHODS:
            origin = request.headers.get("origin")
            if origin not in settings.allowed_origins:
                return JSONResponse({"error": "origin_forbidden"}, status_code=403)
        return await call_next(request)

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    app.include_router(register_router)
    app.include_router(auth_router)
    app.include_router(stepup_router)
    app.include_router(portal_router)
    app.include_router(admin_router)
    if settings.compare_mode_enabled:
        from app.legacy_compare.totp_login import router as compare_router

        app.include_router(compare_router)

    @app.get("/")
    def root_redirect() -> RedirectResponse:
        return RedirectResponse("/login", status_code=302)

    @app.get("/login")
    def login_page() -> FileResponse:
        return FileResponse(STATIC_DIR / "login.html")

    @app.get("/register")
    def register_page() -> FileResponse:
        return FileResponse(STATIC_DIR / "register.html")

    @app.get("/portal")
    def portal_page() -> FileResponse:
        return FileResponse(STATIC_DIR / "portal.html")

    @app.get("/admin")
    def admin_page() -> FileResponse:
        return FileResponse(STATIC_DIR / "admin.html")

    @app.get("/static/phish-lab/{path:path}")
    def hide_phish_lab(path: str) -> Response:
        raise HTTPException(status_code=404, detail={"error": "not_found"})

    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    return app


app = create_app()
