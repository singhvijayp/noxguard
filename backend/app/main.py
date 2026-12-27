"""FastAPI application factory."""
import asyncio
import logging
import mimetypes
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from app.api import (
    admin, agents, alerts, auth, dashboard, events, health, incidents, intel, live, rules,
)
from app.core.config import REPO_DIR, Settings
from app.core.middleware import BodyLimitMiddleware
from app.core.rate_limit import RateLimiter
from app.db.session import build_engine
from app.detection.service import Detector


def quiet_resets(loop, context) -> None:
    """Browsers dropping TLS connections cause noisy tracebacks on Windows."""
    if not isinstance(context.get("exception"), ConnectionResetError):
        loop.default_exception_handler(context)


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings()
    logging.basicConfig(
        level=settings.log_level,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    engine = build_engine(settings.database_url)

    detector = Detector(engine, settings.rules_dir)

    async def watch_agents():
        # Wait one timeout first, so a server restart does not raise false alerts.
        await asyncio.sleep(settings.agent_timeout_seconds)
        while True:
            await asyncio.to_thread(detector.heartbeats, settings.agent_timeout_seconds)
            await asyncio.sleep(settings.detection_interval_seconds)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        asyncio.get_running_loop().set_exception_handler(quiet_resets)
        detector.sync()
        task = (asyncio.create_task(watch_agents())
                if settings.detection_interval_seconds > 0 else None)
        yield
        if task:
            task.cancel()
        engine.dispose()

    dev = settings.environment == "development"
    app = FastAPI(
        title="NOXGUARD",
        version="0.6.0",
        lifespan=lifespan,
        docs_url="/docs" if dev else None,
        redoc_url=None,
        openapi_url="/openapi.json" if dev else None,
    )
    app.state.engine = engine
    app.state.detector = detector
    app.state.settings = settings
    app.state.intel_cache = {}
    app.state.limiter = RateLimiter()
    app.add_middleware(BodyLimitMiddleware, max_bytes=5 * 1024 * 1024)

    @app.exception_handler(RequestValidationError)
    async def invalid_request(_request: Request, error: RequestValidationError):
        # The default response echoes input, which may contain secrets.
        details = [{"type": e["type"], "loc": [str(p)[:64].encode("ascii", "replace").decode() for p in e["loc"]]}
                   for e in error.errors()]
        return JSONResponse({"detail": details}, status_code=422)

    for module in (health, agents, events, auth, alerts, incidents, rules, dashboard, live, intel, admin):
        app.include_router(module.router)
    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        if request.url.path != "/docs":  # Swagger needs its own external scripts
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; connect-src 'self'; object-src 'none'; "
                "base-uri 'none'; frame-ancestors 'none'")
        return response

    frontend = REPO_DIR / "frontend"
    if frontend.is_dir():
        # Some Windows registries map .js to text/plain, which blocks scripts.
        mimetypes.add_type("text/javascript", ".js")
        app.mount("/", StaticFiles(directory=frontend, html=True), name="dashboard")
    return app
