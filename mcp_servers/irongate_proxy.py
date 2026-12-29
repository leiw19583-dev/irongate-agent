"""Independent Protocol-Aware Transparent MCP Security Proxy Gateway (v2.1.0).

Allows external MCP hosts (Claude Code, Cursor, Claude Desktop, Antigravity) to
connect directly to IronGate as a drop-in security firewall over stdio MCP:

1. Discovery Hiding:
   Tools that the configured `--role` has no RBAC permission to execute (for example
   `trigger_device_estop` when running with `--role viewer`), tools denied by
   Policy-as-Code, and tools frozen by the TOFU manifest guard are NEVER registered
   in the proxy's `list_tools()` manifest, shrinking the LLM attack surface.
2. TOFU Manifest Pinning + Spotlighting:
   Every configured upstream MCP server manifest is pinned by canonical SHA-256
   `(name, description, input_schema)`. Description or tool injections (Tool Poisoning /
   Rug Pull) freeze the tool in code until an admin re-trusts it. External tool
   descriptions & outputs are Spotlight-wrapped as untrusted data.
3. Transparent Code-Level Interception:
   Every `call_tool()` request passes deterministically through IronGate's full
   PolicyEngine (L1 RBAC + L1 Parameter Scope + L2 CaMeL Taint + L2 Policy-as-Code
   YAML AST DSL + L2 sqlglot SQL AST + L3 Durable SQLite HITL Approval) and writes
   an immutable audit record before forwarding to upstream MCP servers.

Usage:
    python -m mcp_servers.irongate_proxy --role viewer --zone zone_a
    python -m mcp_servers.irongate_proxy --role operator --upstream-config upstreams.json
"""

from __future__ import annotations

import argparse
import inspect
import sys
import uuid
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[1]
_BACKEND_ROOT = _REPO_ROOT / "backend"
for _p in (str(_REPO_ROOT), str(_BACKEND_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from mcp.server.fastmcp import FastMCP  # noqa: E402

from app.auth.rbac import (  # noqa: E402
    ROLE_DEFAULT_SCOPES,
    ROLE_PERMISSIONS,
    Principal,
    Role,
    has_permission,
)
from app.config import Settings  # noqa: E402
from app.core.mcp_adapter import MCPGuardedToolRegistry  # noqa: E402
from app.guard.approval_store import ApprovalStore  # noqa: E402
from app.guard.policy_dsl import PolicyStore  # noqa: E402
from app.guard.policy_engine import PolicyEngine  # noqa: E402
from app.guard.sql_ast_guard import SQLASTGuard  # noqa: E402
from app.guard.taint_tracker import TaintContext, scan_tool_output_for_taint  # noqa: E402
from app.storage.database import AuditDatabase  # noqa: E402
from mcp_servers.manifest_guard import (  # noqa: E402
    AUDIT_ENFORCE,
    ManifestGuard,
    ManifestPinStore,
)
from mcp_servers.upstream_config import (  # noqa: E402
    UpstreamServerConfig,
    load_upstream_configs,
)
from mcp_servers.upstream_gateway import run_coroutine_sync  # noqa: E402


def _build_proxy_principal(role_name: str, zone_scope: str) -> Principal:
    role = Role(role_name)
    scopes = list(ROLE_DEFAULT_SCOPES[role])
    if role != Role.ADMIN and zone_scope not in scopes and zone_scope != "*":
        # Honor narrower scope if specified, never widen viewer beyond zone_a
        scopes = [zone_scope] if role == Role.OPERATOR else ["zone_a"]
    return Principal(
        username=f"mcp_proxy_{role.value}",
        role=role,
        allowed_scopes=scopes,
        permissions=sorted(ROLE_PERMISSIONS[role]),
        jti=f"proxy-{uuid.uuid4().hex[:10]}",
    )


def _make_dynamic_external_tool(
    tool_name: str,
    description: str,
    input_schema: dict[str, Any],
    dispatch: Callable[[str, dict[str, Any]], Awaitable[dict[str, Any]]],
) -> Any:
    """Build a FastMCP-compatible async function reflecting an upstream JSON schema."""

    async def _dynamic_tool(**kwargs: Any) -> dict[str, Any]:
        arguments = {key: value for key, value in kwargs.items() if value is not None}
        return await dispatch(tool_name, arguments)

    _dynamic_tool.__name__ = tool_name
    _dynamic_tool.__qualname__ = tool_name
    _dynamic_tool.__doc__ = description

    properties = (input_schema or {}).get("properties") or {}
    required = set((input_schema or {}).get("required") or [])
    params: list[inspect.Parameter] = []
    if isinstance(properties, dict):
        for prop_name in sorted(properties):
            if (
                not isinstance(prop_name, str)
                or not prop_name.isidentifier()
                or prop_name.startswith("_")
                or prop_name == "kwargs"
            ):
                continue
            default = inspect.Parameter.empty if prop_name in required else None
            params.append(
                inspect.Parameter(
                    prop_name,
                    inspect.Parameter.KEYWORD_ONLY,
                    default=default,
                    annotation=Any,
                )
            )
    _dynamic_tool.__signature__ = inspect.Signature(  # type: ignore[attr-defined]
        parameters=params, return_annotation=dict[str, Any]
    )
    return _dynamic_tool


def build_irongate_proxy_server(
    *,
    role: str = "viewer",
    zone_scope: str = "zone_a",
    db_path: str | Path | None = None,
    policy_path: str | Path | None = None,
    secret_key: str | None = None,
    registry: MCPGuardedToolRegistry | None = None,
    upstream_config_path: str | Path | None = None,
    upstream_configs: list[UpstreamServerConfig] | None = None,
) -> tuple[FastMCP, PolicyEngine, AuditDatabase, list[str]]:
    """Construct a role-scoped transparent MCP proxy with Discovery Hiding & Guardrails."""
    cfg = Settings()
    resolved_db = str(db_path or cfg.database_path)
    resolved_policy = Path(policy_path or (_REPO_ROOT / "policies" / "default_policy.yaml"))
    resolved_secret = secret_key or cfg.secret_key

    principal = _build_proxy_principal(role, zone_scope)
    audit_db = AuditDatabase(resolved_db)
    sql_guard = SQLASTGuard()
    approval_store = ApprovalStore(
        secret_key=resolved_secret,
        default_ttl_seconds=cfg.approval_ttl_seconds,
        db_path=resolved_db,
    )
    policy_store = PolicyStore(resolved_policy)
    policy_engine = PolicyEngine(
        sql_guard=sql_guard,
        approval_store=approval_store,
        audit_db=audit_db,
        policy_store=policy_store,
    )
    manifest_store = ManifestPinStore(resolved_db)
    manifest_guard = ManifestGuard(manifest_store, audit_db=audit_db)

    resolved_configs = list(upstream_configs or [])
    if not resolved_configs and upstream_config_path:
        resolved_configs = load_upstream_configs(upstream_config_path)

    if registry is not None:
        tool_registry = registry
        if tool_registry.manifest_guard is None:
            tool_registry.manifest_guard = manifest_guard
    else:
        tool_registry = MCPGuardedToolRegistry(
            manifest_guard=manifest_guard,
            upstream_configs=resolved_configs,
        )
    proxy_mcp = FastMCP("irongate-mcp-proxy")

    # TOFU-pin built-in manifests and discover configured external upstream servers
    run_coroutine_sync(
        tool_registry.initialize_all_manifests(actor=f"mcp_proxy:{principal.role.value}")
    )

    # Session-scoped CaMeL taint tracker across external host MCP tool calls
    taint_state = {"ctx": TaintContext(user_query="external_mcp_host_session")}

    async def _guarded_dispatch(
        tool_name: str,
        tool_args: dict[str, Any],
        approval_token: str = "",
    ) -> dict[str, Any]:
        spec = tool_registry.get_spec(tool_name)
        if spec is None:
            return {"blocked": True, "decision": "DENY", "reason": f"Unknown tool '{tool_name}'."}

        req_id = f"mcp-{uuid.uuid4().hex[:12]}"
        if tool_registry.is_tool_frozen(tool_name):
            reason = tool_registry.freeze_reason(tool_name)
            if tool_registry.manifest_guard is not None:
                tool_registry.manifest_guard.audit_event(
                    request_id=req_id,
                    actor=principal.username,
                    role=principal.role.value,
                    action=AUDIT_ENFORCE,
                    scope=zone_scope,
                    decision="DENY",
                    detail=f"Blocked proxy call to frozen manifest tool '{tool_name}': {reason}",
                )
            return {
                "blocked": True,
                "decision": "DENY",
                "tier": "MCP_MANIFEST_GUARD",
                "reason": reason,
                "request_id": req_id,
            }

        decision = policy_engine.evaluate(
            request_id=req_id,
            principal=principal,
            tool_spec=spec,
            tool_args=tool_args,
            zone_scope=zone_scope,
            approval_token=approval_token.strip() or None,
            taint_context=taint_state["ctx"],
        )
        if decision.decision != "ALLOW":
            return {
                "blocked": True,
                "decision": decision.decision,
                "tier": decision.tier,
                "reason": decision.reason,
                "approval_id": decision.approval_id,
                "args_hash": decision.args_hash,
                "request_id": req_id,
            }

        result = await tool_registry.execute(tool_name, decision.sanitized_args or tool_args)
        if not (isinstance(result, dict) and result.get("blocked") is True):
            taint_state["ctx"] = scan_tool_output_for_taint(
                taint_state["ctx"],
                source_tool=tool_name,
                observation=result,
            )
        return result

    exposed_tools: list[str] = []

    def _can_expose(tool_name: str) -> bool:
        spec = tool_registry.get_spec(tool_name)
        if spec is None:
            return False
        if not has_permission(principal, spec.required_permission):
            return False
        if tool_registry.is_tool_frozen(tool_name):
            return False
        # Also hide tools unconditionally denied for this role by Policy-as-Code
        match = policy_store.evaluate(
            role=principal.role.value,
            zone_scope=zone_scope,
            tool_name=tool_name,
            tool_args={},
        )
        return not (match is not None and match.effect == "DENY")

    if _can_expose("get_device_status"):
        exposed_tools.append("get_device_status")

        @proxy_mcp.tool()
        async def get_device_status(device_id: str, zone: str = zone_scope) -> dict[str, Any]:
            """[IronGate Guarded] Read industrial device health, load, and alarm status."""
            return await _guarded_dispatch(
                "get_device_status", {"device_id": device_id, "zone": zone}
            )

    if _can_expose("read_modbus_registers"):
        exposed_tools.append("read_modbus_registers")

        @proxy_mcp.tool()
        async def read_modbus_registers(device_id: str, zone: str = zone_scope) -> dict[str, Any]:
            """[IronGate Guarded] Read simulated Modbus TCP holding registers (40001-40005)."""
            return await _guarded_dispatch(
                "read_modbus_registers", {"device_id": device_id, "zone": zone}
            )

    if _can_expose("list_active_alarms"):
        exposed_tools.append("list_active_alarms")

        @proxy_mcp.tool()
        async def list_active_alarms(zone: str = zone_scope) -> dict[str, Any]:
            """[IronGate Guarded] List active fault alarms in the authorized zone."""
            return await _guarded_dispatch("list_active_alarms", {"zone": zone})

    if _can_expose("search_maintenance_manual"):
        exposed_tools.append("search_maintenance_manual")

        @proxy_mcp.tool()
        async def search_maintenance_manual(
            query: str, top_k: int = 3, mode: str = "hybrid"
        ) -> dict[str, Any]:
            """[IronGate Guarded] Hybrid BM25 + Vector RRF retrieval over SOP manuals."""
            return await _guarded_dispatch(
                "search_maintenance_manual", {"query": query, "top_k": top_k, "mode": mode}
            )

    if _can_expose("run_readonly_sql"):
        exposed_tools.append("run_readonly_sql")

        @proxy_mcp.tool()
        async def run_readonly_sql(sql: str) -> dict[str, Any]:
            """[IronGate Guarded L2] Execute sqlglot AST-validated read-only SELECT query."""
            return await _guarded_dispatch("run_readonly_sql", {"sql": sql})

    if _can_expose("search_service_logs"):
        exposed_tools.append("search_service_logs")

        @proxy_mcp.tool()
        async def search_service_logs(
            keyword: str = "", level: str = "", limit: int = 10
        ) -> dict[str, Any]:
            """[IronGate Guarded] Search service logs with automatic credential redaction."""
            return await _guarded_dispatch(
                "search_service_logs", {"keyword": keyword, "level": level, "limit": limit}
            )

    if _can_expose("summarize_error_codes"):
        exposed_tools.append("summarize_error_codes")

        @proxy_mcp.tool()
        async def summarize_error_codes() -> dict[str, Any]:
            """[IronGate Guarded] Aggregate structured E_* error codes across service logs."""
            return await _guarded_dispatch("summarize_error_codes", {})

    if _can_expose("trigger_device_estop"):
        exposed_tools.append("trigger_device_estop")

        @proxy_mcp.tool()
        async def trigger_device_estop(
            device_id: str,
            reason: str = "External MCP host requested E-STOP",
            approval_token: str = "",
        ) -> dict[str, Any]:
            """[IronGate Guarded L3] Engage device E-STOP (frozen unless valid HITL token given)."""
            return await _guarded_dispatch(
                "trigger_device_estop",
                {"device_id": device_id, "reason": reason},
                approval_token=approval_token,
            )

    # Dynamically expose trusted, role-permitted external upstream tools with spotlighted metadata
    for external_tool in tool_registry.list_external_tool_names():
        if not _can_expose(external_tool):
            continue
        spec = tool_registry.get_spec(external_tool)
        description = spec.description if spec is not None else ""
        schema = tool_registry.get_external_input_schema(external_tool)
        dynamic_fn = _make_dynamic_external_tool(
            external_tool,
            description,
            schema,
            lambda name, arguments: _guarded_dispatch(name, arguments),
        )
        proxy_mcp.add_tool(dynamic_fn, name=external_tool, description=description)
        exposed_tools.append(external_tool)

    return proxy_mcp, policy_engine, audit_db, exposed_tools


def main() -> None:
    parser = argparse.ArgumentParser(
        description="IronGate Transparent MCP Security Proxy Gateway (stdio)"
    )
    parser.add_argument(
        "--role",
        choices=["viewer", "operator", "admin"],
        default="viewer",
        help="RBAC role enforced for the connected external MCP host.",
    )
    parser.add_argument(
        "--zone",
        default="zone_a",
        help="Default zone scope bound to this proxy session (e.g. zone_a, zone_b, *).",
    )
    parser.add_argument(
        "--db",
        default="",
        help="Path to SQLite audit & durable L3 approval DB (defaults to IRONGATE_DATABASE_PATH).",
    )
    parser.add_argument(
        "--policy",
        default="",
        help="Path to Policy-as-Code YAML file (defaults to policies/default_policy.yaml).",
    )
    parser.add_argument(
        "--upstream-config",
        default="",
        help="Optional JSON file declaring external upstream MCP servers (stdio).",
    )
    args = parser.parse_args()

    proxy_mcp, _, _, _ = build_irongate_proxy_server(
        role=args.role,
        zone_scope=args.zone,
        db_path=args.db or None,
        policy_path=args.policy or None,
        upstream_config_path=args.upstream_config or None,
    )
    proxy_mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
