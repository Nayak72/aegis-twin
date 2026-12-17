"""AegisTwin FastAPI application (modular monolith)."""
from __future__ import annotations

import hmac
import logging
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from .api import auth, environment, events, incidents, remediation, reports, scenarios, simulation
from .config import Settings, get_settings
from .database import init_engine
from .errors import ServiceError
from .services import auth_service, lab_controller
from .services.event_listener import start_listener, stop_listener
from .services.runtime import Runtime, set_runtime

log = logging.getLogger("aegistwin")

logging.basicConfig(level=logging.INFO, format='{"ts":"%(asctime)s","level":"%(levelname)s","logger":"%(name)s","msg":"%(message)s"}')


def build_adapter(settings: Settings):
    if settings.is_fixture:
        from .adapters.fixture import FixtureLab

        return FixtureLab(settings)
    from .adapters.firebase_remediation import FirebaseLab

    return FirebaseLab(settings)


def create_app(settings: Settings | None = None, adapter=None) -> FastAPI:
    settings = settings or get_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        web_conc = os.environ.get("WEB_CONCURRENCY", "1").strip()
        if web_conc.isdigit() and int(web_conc) > 1:
            raise RuntimeError(f"AegisTwin enforces single-worker execution (WEB_CONCURRENCY={web_conc} > 1 unsupported)")
        init_engine(
            settings.database_url,
            environment_id=settings.environment_id,
            mode=settings.mode,
            region=settings.region,
            legacy_database_path=settings.legacy_database_path,
        )
        rt = Runtime(settings, adapter or build_adapter(settings))
        set_runtime(rt)
        from .core.scenario_registry import get_registry
        from .services.scenario_executor import reset_worker_shutdown, shutdown_workers
        from .services.scenario_workspace import migrate_legacy, reconcile_unfinished
        from .services.live_evidence_observation import reconcile_interrupted as reconcile_evidence_observations

        # Reset worker shutdown BEFORE startup reconciliation or background resumption (Bug 3).
        reset_worker_shutdown()
        get_registry(settings.fixture_dir)  # validates the 4 canonical scenarios at startup (fails fast)
        migrate_legacy(rt)
        reconcile_unfinished(rt)  # interrupted operations -> FAILED + recovery required (never retried automatically)
        lab_controller.reconcile_on_startup(rt)
        lab_controller.ensure_fixture_baseline_verified(rt)
        reconcile_evidence_observations()
        try:
            rt.environment(fresh=True)
        except ServiceError:
            pass  # surfaced honestly through /api/status
        if not settings.is_fixture:
            import threading

            def _post_bind_baseline_check():
                try:
                    from .services.runtime import get_runtime
                    try:
                        if get_runtime() is not rt:
                            return
                    except RuntimeError:
                        return
                    lab_controller.ensure_startup_baseline_verified(rt)
                except Exception as exc:  # noqa: BLE001
                    log.debug("post-startup baseline check skipped: %s", exc)

            timer = threading.Timer(1.0, _post_bind_baseline_check)
            timer.daemon = True
            timer.start()
        if hasattr(rt.adapter, "validate_operator"):
            try:  # read-only Firebase Spark project & ADC identity check; result surfaced via /api/status
                import time

                result = rt.adapter.validate_operator()
                rt.adapter._operator_check = (time.monotonic(), result)
                if result["status"] != "PASS":
                    log.warning("operator identity validation %s: %s", result["status"], result["detail"])
            except Exception as exc:  # noqa: BLE001
                log.warning("operator identity validation failed: %s", type(exc).__name__)
        start_listener(rt)
        yield
        shutdown_workers(timeout=3.0)
        stop_listener(rt)
        set_runtime(None)

    app = FastAPI(title="AegisTwin API", version="2.0.0", lifespan=lifespan,
                  description="Threat intelligence-driven counterfactual containment planning for AegisTwin Firebase Spark.")
    cors_origins = sorted(auth_service.allowed_origins(settings))
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type", "X-AegisTwin-Client", "X-AegisTwin-CSRF", "Authorization"],
    )

    @app.middleware("http")
    async def _api_guard(request: Request, call_next):
        """Local-API protection: origin check, X-AegisTwin-Client header, and optional bearer token."""
        path = request.url.path
        if path.startswith("/api/") and path != "/api/health" and request.method != "OPTIONS":
            if request.method not in ("GET", "HEAD"):
                try:
                    auth_service.validate_origin(request, settings)
                except ServiceError as exc:
                    return JSONResponse(status_code=exc.status_code, content={"error": {"code": exc.code, "message": exc.message, "details": exc.details}})
                if not request.headers.get("x-aegistwin-client"):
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

    for r in (auth, environment, events, incidents, scenarios, simulation, remediation, reports):
        app.include_router(r.router)
    app.include_router(scenarios.workflows_router)
    from lab.document_service.main import create_document_service_router

    app.include_router(create_document_service_router(settings), prefix="/document-service")
    return app


app = create_app()
