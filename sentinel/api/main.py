"""Aplicación principal FastAPI de SENTINEL SIEM."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from sentinel.api.dependencies import get_client_ip
from sentinel.api.routes import alerts, analytics, auth, dashboard, events, incidents, lab, rules, threat_intel
from sentinel.config import Settings, get_settings
from sentinel.database.mongodb import configure_event_store
from sentinel.database.postgres import get_session_factory, init_db
from sentinel.database.seed import seed_initial_data
from sentinel.logging_config import configure_logging
from sentinel.security.rate_limit import SlidingWindowRateLimiter

logger = logging.getLogger(__name__)


def create_app(custom_settings: Settings | None = None) -> FastAPI:
    """Fábrica de la aplicación FastAPI (facilita pruebas aisladas y despliegue Docker)."""
    settings = custom_settings or get_settings()
    configure_logging(settings.log_level)

    rate_limiter = SlidingWindowRateLimiter(
        max_requests=settings.rate_limit_requests,
        window_seconds=settings.rate_limit_window_seconds,
    )

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        init_db(settings)
        configure_event_store(settings)
        db = get_session_factory()()
        try:
            seed_initial_data(db)
        finally:
            db.close()
        logger.info("SENTINEL SIEM iniciado correctamente (env=%s)", settings.env)
        yield

    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description=(
            "Plataforma Inteligente de Monitoreo de Ciberseguridad (SIEM / SOC) con motor de "
            "reglas configurable, inteligencia de amenazas, detección de anomalías explicable "
            "(Isolation Forest + K-Means) y gestión de incidentes. Uso estrictamente defensivo y autorizado."
        ),
        docs_url="/api/docs",
        redoc_url="/api/redoc",
        openapi_url="/api/openapi.json",
        lifespan=lifespan,
    )
    app.state.rate_limiter = rate_limiter
    app.state.settings = settings

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.middleware("http")
    async def rate_limit_and_security_headers(request: Request, call_next):
        path = request.url.path
        if path.startswith("/api/v1/"):
            client_ip = get_client_ip(request)
            allowed, remaining, retry_after = rate_limiter.allow(client_ip)
            if not allowed:
                return JSONResponse(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    content={
                        "detail": "Límite de solicitudes excedido. Intente nuevamente más tarde.",
                        "retry_after_seconds": retry_after,
                    },
                    headers={"Retry-After": str(retry_after)},
                )
            response = await call_next(request)
            response.headers["X-RateLimit-Limit"] = str(settings.rate_limit_requests)
            response.headers["X-RateLimit-Remaining"] = str(remaining)
        else:
            response = await call_next(request)

        # Cabeceras defensivas básicas
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        return response

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception):
        logger.exception("Error no controlado en %s %s: %s", request.method, request.url.path, exc)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "Error interno del servidor. El incidente técnico ha sido registrado."},
        )

    @app.get("/api/v1/health", tags=["Salud"])
    def health_check() -> dict[str, str]:
        return {
            "status": "ok",
            "service": settings.app_name,
            "version": settings.app_version,
            "mode": settings.env,
        }

    # Registro de routers API v1
    api_prefix = "/api/v1"
    app.include_router(auth.router, prefix=api_prefix)
    app.include_router(events.router, prefix=api_prefix)
    app.include_router(rules.router, prefix=api_prefix)
    app.include_router(alerts.router, prefix=api_prefix)
    app.include_router(incidents.router, prefix=api_prefix)
    app.include_router(threat_intel.router, prefix=api_prefix)
    app.include_router(analytics.router, prefix=api_prefix)
    app.include_router(dashboard.router, prefix=api_prefix)
    app.include_router(lab.router, prefix=api_prefix)

    # Servir el Dashboard SOC en la raíz
    dashboard_dir = Path(__file__).resolve().parent.parent / "dashboard"
    if dashboard_dir.exists():
        app.mount("/", StaticFiles(directory=str(dashboard_dir), html=True), name="dashboard")

    return app


app = create_app()
