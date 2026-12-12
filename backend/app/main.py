"""AegisTwin FastAPI application (modular monolith)."""
from __future__ import annotations

import hmac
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

log = logging.getLogger("aegistwin")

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
        from .core.scenario_registry import get_registry
        from .services.scenario_workspace import migrate_legacy, reconcile_unfinished
        from .services.scenario_executor import reconcile_interrupted
        from .services.live_evidence_observation import reconcile_interrupted as reconcile_evidence_observations

        get_registry(settings.fixture_dir)  # validates the 4 canonical scenarios at startup (fails fast)
        migrate_legacy(rt)
        reconcile_unfinished(rt)  # interrupted operations -> FAILED + recovery required (never retried automatically)
        reconcile_interrupted()
        reconcile_evidence_observations()
        try:
            rt.environment(fresh=True)
        except ServiceError:
            pass  # surfaced honestly through /api/status
        if hasattr(rt.adapter, "validate_operator"):
            try:  # read-only STS check; the result (never credentials) is shown in /api/status and gates live mutations
                result = rt.adapter.validate_operator()
                if result["status"] != "PASS":
                    log.warning("operator identity validation %s: %s", result["status"], result["detail"])
            except Exception as exc:  # noqa: BLE001
                log.warning("operator identity validation failed: %s", type(exc).__name__)
        start_listener(rt)
        yield
        stop_listener(rt)
        set_runtime(None)

    app = FastAPI(title="AegisTwin API", version="1.0.0", lifespan=lifespan,
                  description="Threat intelligence-driven counterfactual containment planning for an isolated AWS lab.")
    app.add_middleware(CORSMiddleware, allow_origins=[settings.frontend_url, settings.frontend_url.replace("localhost", "127.0.0.1")],
                       allow_methods=["GET", "POST"], allow_headers=["Content-Type", "X-AegisTwin-Client", "Authorization"])

    @app.middleware("http")
    async def _api_guard(request: Request, call_next):
        """Local-API protection.

        * State-changing calls must carry the X-AegisTwin-Client header. Browsers cannot add a custom header to a
          cross-site request without a CORS preflight, which the CORS policy refuses for foreign origins - this blocks
          drive-by requests from other websites to 127.0.0.1.
        * If AEGIS_API_TOKEN is set, every /api call (except /api/health) also needs a matching bearer token.
        """
        path = request.url.path
        if path.startswith("/api/") and path != "/api/health" and request.method != "OPTIONS":
            if request.method not in ("GET", "HEAD") and not request.headers.get("x-aegistwin-client"):
                return JSONResponse(status_code=403, content={"error": {"code": "client_header_required",
                                    "message": "missing X-AegisTwin-Client header", "details": {}}})
            if settings.api_token:
                supplied = request.headers.get("authorization", "")
                if not hmac.compare_digest(supplied, f"Bearer {settings.api_token}"):
                    return JSONResponse(status_code=401, content={"error": {"code": "unauthorized",
                                        "message": "valid bearer token required", "details": {}}})
        return await call_next(request)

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
