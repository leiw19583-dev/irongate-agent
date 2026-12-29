"""Multi-server MCP adapter wrapping official FastMCP tools with L1/L2/L3 risk metadata."""

from __future__ import annotations

import json
from typing import Any

from mcp.server.fastmcp import FastMCP
from mcp_servers.industrial_sandbox_mcp import build_industrial_mcp_server
from mcp_servers.ops_diagnostics_mcp import OpsLogAnalyzer, build_ops_mcp_server
from sandboxes.device_sim.simulator import IndustrialDeviceSimulator

from app.guard.policy_engine import RiskTier, ToolSpec
from app.rag.hybrid_retriever import HybridManualRetriever

# Security metadata bound in Python code (never trusted from untrusted model prompts)
INDUSTRIAL_MCP_SPECS: dict[str, ToolSpec] = {
    "get_device_status": ToolSpec(
        name="get_device_status",
        tier=RiskTier.L1_READ_ONLY,
        required_permission="device:read",
        description="Read simulated industrial device health, load, and alarm status via MCP.",
    ),
    "read_modbus_registers": ToolSpec(
        name="read_modbus_registers",
        tier=RiskTier.L1_READ_ONLY,
        required_permission="device:read",
        description=(
            "Read simulated Modbus TCP holding registers (40001-40005) "
            "and scaled physical values via MCP."
        ),
    ),
    "list_active_alarms": ToolSpec(
        name="list_active_alarms",
        tier=RiskTier.L1_READ_ONLY,
        required_permission="device:read",
        description="List currently active fault alarms in the authorized zone via MCP.",
    ),
    "search_maintenance_manual": ToolSpec(
        name="search_maintenance_manual",
        tier=RiskTier.L1_READ_ONLY,
        required_permission="device:read",
        description=(
            "Hybrid BM25 + Vector RRF retrieval over industrial SOP manuals "
            "returning exact file:line citations via MCP."
        ),
    ),
    "run_readonly_sql": ToolSpec(
        name="run_readonly_sql",
        tier=RiskTier.L2_VALIDATED_QUERY,
        required_permission="device:read",
        description=(
            "Execute an AST-validated read-only SELECT query against sandbox tables "
            "(inventory_items, device_telemetry, maintenance_records) via MCP."
        ),
        requires_sql_ast=True,
    ),
    "trigger_device_estop": ToolSpec(
        name="trigger_device_estop",
        tier=RiskTier.L3_HIGH_RISK_WRITE,
        required_permission="approval:request",
        description=(
            "HIGH RISK (L3): Engage emergency stop (E-STOP) on a target device via MCP. "
            "Physically frozen at code layer pending signed admin HITL token."
        ),
    ),
}

OPS_MCP_SPECS: dict[str, ToolSpec] = {
    "search_service_logs": ToolSpec(
        name="search_service_logs",
        tier=RiskTier.L1_READ_ONLY,
        required_permission="device:read",
        description=(
            "Search synthetic service logs by keyword/level with automatic "
            "code-level credential redaction via Plugin B MCP."
        ),
    ),
    "summarize_error_codes": ToolSpec(
        name="summarize_error_codes",
        tier=RiskTier.L1_READ_ONLY,
        required_permission="device:read",
        description=(
            "Aggregate and rank structured E_* error codes across service logs "
            "via Plugin B MCP."
        ),
    ),
}


def _decode_mcp_result(raw_result: Any) -> dict[str, Any]:
    """Normalize FastMCP call_tool return shapes (tuple/dict/ContentBlock list) to a dict."""
    if isinstance(raw_result, dict):
        return raw_result
    if isinstance(raw_result, tuple) and len(raw_result) == 2 and isinstance(raw_result[1], dict):
        return raw_result[1]
    if isinstance(raw_result, (list, tuple)) and raw_result:
        first = raw_result[0]
        text = getattr(first, "text", None)
        if isinstance(text, str):
            try:
                parsed = json.loads(text)
                return parsed if isinstance(parsed, dict) else {"value": parsed}
            except json.JSONDecodeError:
                return {"text": text}
    return {"raw": str(raw_result)}


class MCPGuardedToolRegistry:
    """Routes PolicyEngine-approved tool calls across Plugin A & Plugin B FastMCP servers."""

    def __init__(
        self,
        *,
        mcp_server: FastMCP | None = None,
        simulator: IndustrialDeviceSimulator | None = None,
        retriever: HybridManualRetriever | None = None,
        ops_mcp_server: FastMCP | None = None,
        ops_analyzer: OpsLogAnalyzer | None = None,
    ) -> None:
        if mcp_server is None:
            mcp_server, simulator, retriever = build_industrial_mcp_server(simulator, retriever)
        if ops_mcp_server is None:
            ops_mcp_server, ops_analyzer = build_ops_mcp_server(ops_analyzer)

        self.mcp_server = mcp_server
        self.ops_mcp_server = ops_mcp_server
        self.simulator = simulator or IndustrialDeviceSimulator()
        self.retriever = retriever
        self.ops_analyzer = ops_analyzer

        self._specs: dict[str, ToolSpec] = {**INDUSTRIAL_MCP_SPECS, **OPS_MCP_SPECS}
        self._tool_server_map: dict[str, FastMCP] = {
            **{name: self.mcp_server for name in INDUSTRIAL_MCP_SPECS},
            **{name: self.ops_mcp_server for name in OPS_MCP_SPECS},
        }

    def list_servers(self) -> list[str]:
        return [self.mcp_server.name, self.ops_mcp_server.name]

    def get_server_name(self, tool_name: str) -> str:
        srv = self._tool_server_map.get(tool_name)
        return srv.name if srv else "unknown"

    def get_spec(self, tool_name: str) -> ToolSpec | None:
        return self._specs.get(tool_name)

    def list_specs(self) -> list[ToolSpec]:
        return list(self._specs.values())

    def get_device_snapshot(self, device_id: str) -> dict[str, Any] | None:
        return self.simulator.get_device_snapshot(device_id)

    async def execute(self, tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
        """Dispatch a PolicyEngine-approved tool invocation through its target FastMCP server."""
        server = self._tool_server_map.get(tool_name)
        if server is None:
            raise ValueError(f"Unknown MCP tool '{tool_name}'.")
        raw = await server.call_tool(tool_name, args)
        return _decode_mcp_result(raw)
