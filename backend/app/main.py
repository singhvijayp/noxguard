"""FastAPI application factory."""
import asyncio
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from app.api import agents, alerts, auth, events, health, incidents, rules
from app.core.config import Settings
from app.core.middleware import BodyLimitMiddleware
from app.core.rate_limit import RateLimiter
from app.db.session import build_engine
from app.detection.service import Detector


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
        version="0.4.0",
        lifespan=lifespan,
        docs_url="/docs" if dev else None,
        redoc_url=None,
        openapi_url="/openapi.json" if dev else None,
    )
    app.state.engine = engine
    app.state.detector = detector
    app.state.settings = settings
    app.state.limiter = RateLimiter()
    app.add_middleware(BodyLimitMiddleware, max_bytes=5 * 1024 * 1024)

    @app.exception_handler(RequestValidationError)
    async def invalid_request(_request: Request, error: RequestValidationError):
        # The default response echoes input, which may contain secrets.
        details = [{"type": e["type"], "loc": [str(p)[:64].encode("ascii", "replace").decode() for p in e["loc"]]}
                   for e in error.errors()]
        return JSONResponse({"detail": details}, status_code=422)

    for module in (health, agents, events, auth, alerts, incidents, rules):
        app.include_router(module.router)
    return app
