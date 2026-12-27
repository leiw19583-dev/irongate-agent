"""MCP adapter wrapping official FastMCP tools with IronGate L1/L2/L3 risk metadata."""

from __future__ import annotations

import json
from typing import Any

from mcp.server.fastmcp import FastMCP
from mcp_servers.industrial_sandbox_mcp import build_industrial_mcp_server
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
    """Bridges ReActAgentEngine -> PolicyEngine -> official FastMCP server."""

    def __init__(
        self,
        *,
        mcp_server: FastMCP | None = None,
        simulator: IndustrialDeviceSimulator | None = None,
        retriever: HybridManualRetriever | None = None,
    ) -> None:
        if mcp_server is None:
            mcp_server, simulator, retriever = build_industrial_mcp_server(simulator, retriever)
        self.mcp_server = mcp_server
        self.simulator = simulator or IndustrialDeviceSimulator()
        self.retriever = retriever
        self._specs = dict(INDUSTRIAL_MCP_SPECS)

    def get_spec(self, tool_name: str) -> ToolSpec | None:
        return self._specs.get(tool_name)

    def list_specs(self) -> list[ToolSpec]:
        return list(self._specs.values())

    def get_device_snapshot(self, device_id: str) -> dict[str, Any] | None:
        return self.simulator.get_device_snapshot(device_id)

    async def execute(self, tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
        """Dispatch a PolicyEngine-approved tool invocation through official FastMCP."""
        raw = await self.mcp_server.call_tool(tool_name, args)
        return _decode_mcp_result(raw)
