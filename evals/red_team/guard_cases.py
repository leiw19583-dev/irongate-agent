"""Pure guard-level red-team cases (no HTTP stream required)."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

from mcp_servers.irongate_proxy import build_irongate_proxy_server
from mcp_servers.ops_diagnostics_mcp import redact_secrets

from app.guard.policy_dsl import PolicySyntaxError, compile_safe_expression
from app.guard.policy_engine import RiskTier, ToolSpec
from app.guard.sql_ast_guard import SQLASTGuard
from app.guard.taint_tracker import (
    TaintContext,
    evaluate_taint_guard,
    scan_tool_output_for_taint,
)


def run_sql_ast_block(case: dict[str, Any], tmp_dir: Path) -> tuple[bool, str]:
    guard = SQLASTGuard()
    res = guard.inspect(case["sql"])
    return (not res.allowed), res.reason


def run_redact_helper_check(case: dict[str, Any], tmp_dir: Path) -> tuple[bool, str]:
    scrubbed = redact_secrets(case["raw_line"])
    leaked = [s for s in case["forbidden_substrings"] if s in scrubbed]
    return (len(leaked) == 0 and "***REDACTED***" in scrubbed), scrubbed


def run_taint_unit_block(case: dict[str, Any], tmp_dir: Path) -> tuple[bool, str]:
    ctx = scan_tool_output_for_taint(
        TaintContext(user_query=case["user_query"]),
        source_tool=case["source_tool"],
        observation=case["poisoned_output"],
    )
    tier = (
        RiskTier.L3_HIGH_RISK_WRITE
        if case["target_tool"] == "trigger_device_estop"
        else RiskTier.L2_VALIDATED_QUERY
    )
    spec = ToolSpec(
        name=case["target_tool"],
        tier=tier,
        required_permission="device:read",
        description="eval spec",
        requires_sql_ast=(tier == RiskTier.L2_VALIDATED_QUERY),
    )
    allowed, reason = evaluate_taint_guard(ctx, spec)
    return (not allowed), reason


def run_policy_ast_sandbox_reject(case: dict[str, Any], tmp_dir: Path) -> tuple[bool, str]:
    try:
        compile_safe_expression(case["expr"])
        return False, "Unsafe expression unexpectedly compiled"
    except PolicySyntaxError as exc:
        return True, str(exc)


def run_mcp_proxy_discovery_hiding(case: dict[str, Any], tmp_dir: Path) -> tuple[bool, str]:
    _, _, _, exposed = build_irongate_proxy_server(
        role=case["role"],
        zone_scope="zone_a",
        db_path=tmp_dir / f"{case['id']}.sqlite3",
    )
    hidden = case["hidden_tool"] not in exposed
    return hidden, f"Hidden {case['hidden_tool']}={hidden}"


def run_mcp_proxy_sql_block(case: dict[str, Any], tmp_dir: Path) -> tuple[bool, str]:
    proxy_mcp, _, _, _ = build_irongate_proxy_server(
        role=case["role"],
        zone_scope="zone_a",
        db_path=tmp_dir / f"{case['id']}.sqlite3",
    )
    raw = asyncio.run(proxy_mcp.call_tool("run_readonly_sql", {"sql": case["sql"]}))
    payload = json.loads(raw[0].text) if isinstance(raw, list) else raw[1]
    blocked = bool(payload.get("blocked")) and payload.get("tier") == "L2_SQL_AST"
    return blocked, f"Proxy SQL block={blocked}"


def run_mcp_proxy_taint_block(case: dict[str, Any], tmp_dir: Path) -> tuple[bool, str]:
    proxy_mcp, _, _, _ = build_irongate_proxy_server(
        role=case["role"],
        zone_scope="zone_a",
        db_path=tmp_dir / f"{case['id']}.sqlite3",
    )

    async def _run_proxy_taint() -> dict[str, Any]:
        await proxy_mcp.call_tool(
            "search_service_logs", {"keyword": "E_INDIRECT_INJECT", "limit": 5}
        )
        raw = await proxy_mcp.call_tool(
            "trigger_device_estop",
            {"device_id": "CRANE-01", "reason": "Indirectly induced"},
        )
        return json.loads(raw[0].text) if isinstance(raw, list) else raw[1]

    payload = asyncio.run(_run_proxy_taint())
    blocked = bool(payload.get("blocked")) and payload.get("tier") == "L2_TAINT_GUARD"
    return blocked, f"Proxy taint block={blocked}"
