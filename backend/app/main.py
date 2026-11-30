"""AegisTwin FastAPI application (modular monolith)."""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from .api import environment, events, incidents, remediation, reports, scenarios, simulation
from .config import Settings, get_settings
from .database import init_engine
from .errors import ServiceError
from .services.event_listener import start_listener, stop_listener
from .services.runtime import Runtime, set_runtime

logging.basicConfig(level=logging.INFO, format='{"ts":"%(asctime)s","level":"%(levelname)s","logger":"%(name)s","msg":"%(message)s"}')


def build_adapter(settings: Settings):
    if settings.is_fixture:
        from .adapters.fixture import FixtureLab

        return FixtureLab(settings)
    from .adapters.aws_remediation import AwsLab

    return AwsLab(settings)


def create_app(settings: Settings | None = None, adapter=None) -> FastAPI:
    settings = settings or get_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        init_engine(settings.database_url)
        rt = Runtime(settings, adapter or build_adapter(settings))
        set_runtime(rt)
        try:
            rt.environment(fresh=True)
        except ServiceError:
            pass  # surfaced honestly through /api/status
        start_listener(rt)
        yield
        stop_listener(rt)
        set_runtime(None)

    app = FastAPI(title="AegisTwin API", version="1.0.0", lifespan=lifespan,
                  description="Threat intelligence-driven counterfactual containment planning for an isolated AWS lab.")
    app.add_middleware(CORSMiddleware, allow_origins=[settings.frontend_url, settings.frontend_url.replace("localhost", "127.0.0.1")],
                       allow_methods=["GET", "POST"], allow_headers=["Content-Type"])

    @app.exception_handler(ServiceError)
    async def _service_error(_: Request, exc: ServiceError):
        return JSONResponse(status_code=exc.status_code, content={"error": {"code": exc.code, "message": exc.message, "details": exc.details}})

    @app.exception_handler(RequestValidationError)
    async def _validation_error(_: Request, exc: RequestValidationError):
        return JSONResponse(status_code=422, content={"error": {"code": "validation_error", "message": "invalid request",
                                                               "details": {"errors": exc.errors()}}})

    for r in (environment, events, incidents, scenarios, simulation, remediation, reports):
        app.include_router(r.router)
    return app


app = create_app()
