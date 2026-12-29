"""FastAPI application factory for IronGate Agent."""

from __future__ import annotations

import sys
import uuid
from pathlib import Path
from typing import Callable

# Ensure repository root is importable when uvicorn is launched directly from backend/
_REPO_ROOT_STR = str(Path(__file__).resolve().parents[2])
if _REPO_ROOT_STR not in sys.path:
    sys.path.insert(0, _REPO_ROOT_STR)

from fastapi import FastAPI, Request, Response  # noqa: E402
from fastapi.middleware.cors import CORSMiddleware  # noqa: E402
from fastapi.responses import FileResponse  # noqa: E402
from fastapi.staticfiles import StaticFiles  # noqa: E402
from mcp_servers.manifest_guard import ManifestGuard, ManifestPinStore  # noqa: E402
from mcp_servers.upstream_config import load_upstream_configs  # noqa: E402
from mcp_servers.upstream_gateway import run_coroutine_sync  # noqa: E402

from app.api.routes_approval import router as approval_router  # noqa: E402
from app.api.routes_auth import router as auth_router  # noqa: E402
from app.api.routes_knowledge import router as knowledge_router  # noqa: E402
from app.api.routes_mcp import router as mcp_router  # noqa: E402
from app.api.routes_policy import router as policy_router  # noqa: E402
from app.api.routes_sandbox import router as sandbox_router  # noqa: E402
from app.api.routes_stream import router as stream_router  # noqa: E402
from app.api.routes_traces import router as traces_router  # noqa: E402
from app.auth.rbac import build_demo_users  # noqa: E402
from app.config import Settings  # noqa: E402
from app.core.graph_agent import LangGraphAgentEngine  # noqa: E402
from app.core.llm_client import (  # noqa: E402
    BaseLLMClient,
    OpenAICompatibleLLMClient,
    RuleBasedMockLLMClient,
)
from app.core.mcp_adapter import MCPGuardedToolRegistry  # noqa: E402
from app.core.react_loop import ReActAgentEngine  # noqa: E402
from app.core.skill_loader import SkillLoader  # noqa: E402
from app.guard.approval_store import ApprovalStore  # noqa: E402
from app.guard.policy_dsl import PolicyStore  # noqa: E402
from app.guard.policy_engine import PolicyEngine  # noqa: E402
from app.guard.sql_ast_guard import SQLASTGuard  # noqa: E402
from app.observability.otel_tracer import TraceStore  # noqa: E402
from app.storage.database import AuditDatabase  # noqa: E402
from app.storage.session_store import (  # noqa: E402
    InMemorySessionStore,
    RedisSessionStore,
    SessionStore,
)


def _build_session_store(settings: Settings) -> SessionStore:
    if settings.redis_url.strip():
        return RedisSessionStore(settings.redis_url.strip())
    return InMemorySessionStore()


def _build_llm_client(settings: Settings) -> BaseLLMClient:
    if settings.llm_api_key.strip():
        return OpenAICompatibleLLMClient(
            api_key=settings.llm_api_key.strip(),
            base_url=settings.llm_base_url,
            model=settings.llm_model,
        )
    return RuleBasedMockLLMClient()


def create_app(
    settings: Settings | None = None,
    session_store: SessionStore | None = None,
    llm_client: BaseLLMClient | None = None,
    skills_dir: Path | None = None,
    policy_path: Path | None = None,
    mcp_upstream_config_path: Path | None = None,
) -> FastAPI:
    cfg = settings or Settings()
    app = FastAPI(
        title=cfg.app_name,
        version=cfg.app_version,
        description=(
            "Code-Level Guardrailed AI Agent Platform "
            "(v2.1.0 MCP Security Gateway 2.0, TOFU Manifest Pinning, Spotlighting & Eval 2.0)"
        ),
    )

    repo_root = Path(__file__).resolve().parents[2]
    audit_db = AuditDatabase(cfg.database_path)
    trace_store = TraceStore(cfg.database_path, service_version=cfg.app_version)
    active_session_store = session_store or _build_session_store(cfg)
    sql_guard = SQLASTGuard()
    approval_store = ApprovalStore(
        secret_key=cfg.secret_key,
        default_ttl_seconds=cfg.approval_ttl_seconds,
        db_path=cfg.database_path,
    )
    policy_store = PolicyStore(policy_path or (repo_root / "policies" / "default_policy.yaml"))
    policy_engine = PolicyEngine(
        sql_guard=sql_guard,
        approval_store=approval_store,
        audit_db=audit_db,
        policy_store=policy_store,
    )
    manifest_store = ManifestPinStore(cfg.database_path)
    manifest_guard = ManifestGuard(manifest_store, audit_db=audit_db)
    resolved_upstream_path = mcp_upstream_config_path
    if resolved_upstream_path is None and cfg.mcp_upstream_config_path.strip():
        resolved_upstream_path = Path(cfg.mcp_upstream_config_path.strip())
    upstream_configs = (
        load_upstream_configs(resolved_upstream_path) if resolved_upstream_path else []
    )
    tool_registry = MCPGuardedToolRegistry(
        manifest_guard=manifest_guard,
        upstream_configs=upstream_configs,
    )
    if upstream_configs:
        run_coroutine_sync(tool_registry.initialize_all_manifests(actor="system:startup"))
    else:
        tool_registry.initialize_builtin_manifests(actor="system:startup")
    skill_loader = SkillLoader(skills_dir or (repo_root / "skills"))
    active_llm = llm_client or _build_llm_client(cfg)
    native_agent_engine = ReActAgentEngine(
        llm_client=active_llm,
        tool_registry=tool_registry,
        policy_engine=policy_engine,
        skill_loader=skill_loader,
        max_steps=cfg.agent_max_steps,
    )
    graph_agent_engine = LangGraphAgentEngine(
        llm_client=active_llm,
        tool_registry=tool_registry,
        policy_engine=policy_engine,
        skill_loader=skill_loader,
        max_steps=cfg.agent_max_steps,
    )

    app.state.settings = cfg
    app.state.demo_users = build_demo_users()
    app.state.audit_db = audit_db
    app.state.trace_store = trace_store
    app.state.manifest_guard = manifest_guard
    app.state.manifest_store = manifest_store
    app.state.session_store = active_session_store
    app.state.sql_guard = sql_guard
    app.state.approval_store = approval_store
    app.state.policy_store = policy_store
    app.state.policy_engine = policy_engine
    app.state.tool_registry = tool_registry
    app.state.skill_loader = skill_loader
    app.state.native_agent_engine = native_agent_engine
    app.state.graph_agent_engine = graph_agent_engine
    app.state.agent_engine = graph_agent_engine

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
    def health_check() -> dict[str, object]:
        return {
            "status": "ok",
            "service": cfg.app_name,
            "version": cfg.app_version,
            "session_backend": type(app.state.session_store).__name__,
            "llm_backend": type(active_llm).__name__,
            "default_engine": "langgraph",
            "mcp_servers": tool_registry.list_servers(),
            "mcp_manifest_guard": True,
            "mcp_frozen_tools": tool_registry.frozen_tools(),
            "policy_rules_loaded": len(policy_store.list_rules(auto_reload=False)),
            "otel_genai_tracing": True,
        }

    app.include_router(auth_router)
    app.include_router(approval_router)
    app.include_router(policy_router)
    app.include_router(mcp_router)
    app.include_router(sandbox_router)
    app.include_router(knowledge_router)
    app.include_router(stream_router)
    app.include_router(traces_router)

    frontend_dir = repo_root / "frontend"
    if frontend_dir.exists():
        app.mount("/static", StaticFiles(directory=str(frontend_dir)), name="static")

        @app.get("/", include_in_schema=False)
        def serve_console() -> FileResponse:
            return FileResponse(frontend_dir / "index.html")

    return app


app = create_app()
