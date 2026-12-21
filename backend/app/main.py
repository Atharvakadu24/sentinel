"""Sentinel FastAPI application entrypoint.

Configures application lifespan startup validation, structured request logging,
CORS for the configured frontend origin, request ID propagation, global error
handlers, and versioned API routers.
"""

from __future__ import annotations

import logging
import re
import time
import uuid
from collections.abc import AsyncGenerator, Awaitable, Callable
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Request, Response, status
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.trustedhost import TrustedHostMiddleware

from app.api.auth import router as auth_router
from app.api.dashboard import router as dashboard_router
from app.api.findings import router as findings_router
from app.api.github import router as github_router
from app.api.health import router as health_router
from app.api.projects import router as projects_router
from app.api.scans import router as scans_router
from app.api.webhooks import router as webhooks_router
from app.core.config import Settings, get_settings

logger = logging.getLogger("sentinel.api")

_REQUEST_ID_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def _configure_logging(settings: Settings) -> None:
    """Configure application logging level without exposing sensitive data."""
    level_name = settings.LOG_LEVEL.upper().strip()
    level = getattr(logging, level_name, logging.INFO)
    root_logger = logging.getLogger()
    if not root_logger.handlers:
        logging.basicConfig(
            level=level,
            format="%(asctime)s %(levelname)s %(name)s %(message)s",
        )
    logging.getLogger("sentinel").setLevel(level)


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncGenerator[None, None]:
    """Validate configuration invariants on startup."""
    settings = get_settings()
    _configure_logging(settings)
    logger.info(
        "Sentinel API starting (env=%s, scanner_mode=%s)",
        settings.APP_ENV,
        settings.SCANNER_EXECUTION_MODE,
    )
    yield
    logger.info("Sentinel API shutting down")


def _resolve_request_id(request: Request) -> str:
    """Return validated incoming X-Request-ID or generate a fresh UUID."""
    raw = request.headers.get("X-Request-ID")
    if raw is not None:
        candidate = raw.strip()
        if _REQUEST_ID_PATTERN.fullmatch(candidate):
            return candidate
    return str(uuid.uuid4())


def _get_request_id(request: Request) -> str:
    req_id = getattr(request.state, "request_id", None)
    if isinstance(req_id, str) and req_id:
        return req_id
    return _resolve_request_id(request)


def create_app() -> FastAPI:
    """Construct and configure the FastAPI application instance."""
    settings = get_settings()

    expose_docs = settings.APP_ENV != "production"
    application = FastAPI(
        title="Sentinel API",
        version="0.1.0",
        description="Sentinel — AI-Powered Code Review & Security Platform Backend",
        docs_url="/docs" if expose_docs else None,
        redoc_url="/redoc" if expose_docs else None,
        openapi_url="/openapi.json" if expose_docs else None,
        lifespan=lifespan,
    )

    allowed_origins = settings.get_cors_allowed_origins()

    application.add_middleware(
        CORSMiddleware,
        allow_origins=allowed_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
        expose_headers=["X-Request-ID"],
    )

    allowed_hosts = list(settings.get_allowed_hosts())
    if allowed_hosts:
        application.add_middleware(TrustedHostMiddleware, allowed_hosts=allowed_hosts)

    @application.middleware("http")
    async def request_context_middleware(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        request_id = _resolve_request_id(request)
        request.state.request_id = request_id
        start = time.monotonic()

        response = await call_next(request)

        duration_ms = round((time.monotonic() - start) * 1000.0, 2)
        response.headers["X-Request-ID"] = request_id
        logger.info(
            "http_request method=%s path=%s status=%s duration_ms=%.2f request_id=%s",
            request.method,
            request.url.path,
            response.status_code,
            duration_ms,
            request_id,
        )
        return response

    @application.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        request: Request,
        exc: RequestValidationError,
    ) -> JSONResponse:
        request_id = _get_request_id(request)
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            content={
                "detail": jsonable_encoder(exc.errors()),
                "error_code": "VALIDATION_ERROR",
                "request_id": request_id,
            },
            headers={"X-Request-ID": request_id},
        )

    @application.exception_handler(StarletteHTTPException)
    async def http_exception_handler(
        request: Request,
        exc: StarletteHTTPException,
    ) -> JSONResponse:
        request_id = _get_request_id(request)
        headers: dict[str, str] = {"X-Request-ID": request_id}
        if exc.headers:
            for k, v in exc.headers.items():
                headers[str(k)] = str(v)
        content: dict[str, Any] = {
            "detail": exc.detail,
            "request_id": request_id,
        }
        return JSONResponse(
            status_code=exc.status_code,
            content=content,
            headers=headers,
        )

    @application.exception_handler(Exception)
    async def unhandled_exception_handler(
        request: Request,
        exc: Exception,
    ) -> JSONResponse:
        request_id = _get_request_id(request)
        logger.exception(
            "Unhandled API exception method=%s path=%s request_id=%s (%s)",
            request.method,
            request.url.path,
            request_id,
            type(exc).__name__,
        )
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "detail": "An internal server error occurred.",
                "error_code": "INTERNAL_ERROR",
                "request_id": request_id,
            },
            headers={"X-Request-ID": request_id},
        )

    # Root-level routes for probes and direct access
    application.include_router(health_router)
    application.include_router(auth_router)
    application.include_router(dashboard_router)
    application.include_router(projects_router)
    application.include_router(scans_router)
    application.include_router(findings_router)
    application.include_router(github_router)
    application.include_router(webhooks_router)

    # Versioned API routes
    application.include_router(health_router, prefix="/api/v1")
    application.include_router(auth_router, prefix="/api/v1")
    application.include_router(dashboard_router, prefix="/api/v1")
    application.include_router(projects_router, prefix="/api/v1")
    application.include_router(scans_router, prefix="/api/v1")
    application.include_router(findings_router, prefix="/api/v1")
    application.include_router(github_router, prefix="/api/v1")
    application.include_router(webhooks_router, prefix="/api/v1")

    return application


app = create_app()
