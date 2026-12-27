"""Independent Protocol-Aware Transparent MCP Security Proxy Gateway (v1.2.0).

Allows external MCP hosts (Claude Code, Cursor, Claude Desktop, Antigravity) to
connect directly to IronGate as a drop-in security firewall over stdio MCP:

1. Discovery Hiding:
   Tools that the configured `--role` has no RBAC permission to execute (for example
   `trigger_device_estop` when running with `--role viewer`) are NEVER registered
   in the proxy's `list_tools()` manifest, shrinking the LLM attack surface.
2. Transparent Code-Level Interception:
   Every `call_tool()` request passes deterministically through IronGate's full
   PolicyEngine (L1 RBAC + L1 Parameter Scope + L2 CaMeL Taint + L2 Policy-as-Code
   YAML AST DSL + L2 sqlglot SQL AST + L3 Durable SQLite HITL Approval) and writes
   an immutable audit record before forwarding to upstream Plugin A / Plugin B MCP.

Usage:
    python -m mcp_servers.irongate_proxy --role viewer --zone zone_a
"""

from __future__ import annotations

import argparse
import sys
import uuid
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[1]
_BACKEND_ROOT = _REPO_ROOT / "backend"
for _p in (str(_REPO_ROOT), str(_BACKEND_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from mcp.server.fastmcp import FastMCP  # noqa: E402

from app.auth.rbac import ROLE_PERMISSIONS, Principal, Role, has_permission  # noqa: E402
from app.config import Settings  # noqa: E402
from app.core.mcp_adapter import MCPGuardedToolRegistry  # noqa: E402
from app.guard.approval_store import ApprovalStore  # noqa: E402
from app.guard.policy_dsl import PolicyStore  # noqa: E402
from app.guard.policy_engine import PolicyEngine  # noqa: E402
from app.guard.sql_ast_guard import SQLASTGuard  # noqa: E402
from app.guard.taint_tracker import TaintContext, scan_tool_output_for_taint  # noqa: E402
from app.storage.database import AuditDatabase  # noqa: E402

_ROLE_DEFAULT_SCOPES: dict[Role, list[str]] = {
    Role.VIEWER: ["zone_a"],
    Role.OPERATOR: ["zone_a", "zone_b"],
    Role.ADMIN: ["*"],
}


def _build_proxy_principal(role_name: str, zone_scope: str) -> Principal:
    role = Role(role_name)
    scopes = list(_ROLE_DEFAULT_SCOPES[role])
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


def build_irongate_proxy_server(
    *,
    role: str = "viewer",
    zone_scope: str = "zone_a",
    db_path: str | Path | None = None,
    policy_path: str | Path | None = None,
    secret_key: str | None = None,
    registry: MCPGuardedToolRegistry | None = None,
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
    tool_registry = registry or MCPGuardedToolRegistry()
    proxy_mcp = FastMCP("irongate-mcp-proxy")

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
    args = parser.parse_args()

    proxy_mcp, _, _, _ = build_irongate_proxy_server(
        role=args.role,
        zone_scope=args.zone,
        db_path=args.db or None,
        policy_path=args.policy or None,
    )
    proxy_mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
