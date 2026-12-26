"""FastAPI application factory."""
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from app.api import agents, events, health
from app.core.config import Settings
from app.core.middleware import BodyLimitMiddleware
from app.core.rate_limit import RateLimiter
from app.db.session import build_engine


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings()
    logging.basicConfig(
        level=settings.log_level,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    engine = build_engine(settings.database_url)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        yield
        engine.dispose()

    dev = settings.environment == "development"
    app = FastAPI(
        title="NOXGUARD",
        version="0.2.0",
        lifespan=lifespan,
        docs_url="/docs" if dev else None,
        redoc_url=None,
        openapi_url="/openapi.json" if dev else None,
    )
    app.state.engine = engine
    app.state.limiter = RateLimiter()
    app.add_middleware(BodyLimitMiddleware, max_bytes=5 * 1024 * 1024)

    @app.exception_handler(RequestValidationError)
    async def invalid_request(_request: Request, error: RequestValidationError):
        # The default response echoes input, which may contain secrets.
        details = [{"type": e["type"], "loc": [str(p)[:64].encode("ascii", "replace").decode() for p in e["loc"]]}
                   for e in error.errors()]
        return JSONResponse({"detail": details}, status_code=422)

    for module in (health, agents, events):
        app.include_router(module.router)
    return app
