"""FastAPI application factory for IronGate Agent."""

from __future__ import annotations

import uuid
from typing import Callable

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes_auth import router as auth_router
from app.api.routes_stream import router as stream_router
from app.auth.rbac import build_demo_users
from app.config import Settings
from app.storage.database import AuditDatabase
from app.storage.session_store import InMemorySessionStore, RedisSessionStore, SessionStore


def _build_session_store(settings: Settings) -> SessionStore:
    if settings.redis_url.strip():
        return RedisSessionStore(settings.redis_url.strip())
    return InMemorySessionStore()


def create_app(
    settings: Settings | None = None,
    session_store: SessionStore | None = None,
) -> FastAPI:
    cfg = settings or Settings()
    app = FastAPI(
        title=cfg.app_name,
        version=cfg.app_version,
        description="Code-Level Guardrailed AI Agent Platform (v0.1.0 Foundation)",
    )

    app.state.settings = cfg
    app.state.demo_users = build_demo_users()
    app.state.audit_db = AuditDatabase(cfg.database_path)
    app.state.session_store = session_store or _build_session_store(cfg)

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.middleware("http")
    async def attach_request_id(request: Request, call_next: Callable) -> Response:
        request_id = request.headers.get("X-Request-ID") or uuid.uuid4().hex[:16]
        request.state.request_id = request_id
        response = await call_next(request)
        response.headers["X-Request-ID"] = request_id
        return response

    @app.get("/health", tags=["system"])
    def health_check() -> dict[str, str]:
        return {
            "status": "ok",
            "service": cfg.app_name,
            "version": cfg.app_version,
            "session_backend": type(app.state.session_store).__name__,
        }

    app.include_router(auth_router)
    app.include_router(stream_router)
    return app


app = create_app()
