"""Multi-server MCP adapter wrapping official FastMCP tools with L1/L2/L3 risk metadata.

As of v2.1.0 every tool execution is additionally protected by the MCP Security
Gateway 2.0 layer: built-in and configured external upstream MCP manifests are
TOFU-pinned in SQLite (`mcp_manifest_pins`); any manifest mutation (Tool Poisoning /
Rug Pull) or newly injected tool is deterministically frozen in code before the
upstream server can be invoked.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from typing import Any

from mcp.server.fastmcp import FastMCP
from mcp_servers.industrial_sandbox_mcp import build_industrial_mcp_server
from mcp_servers.manifest_guard import (
    AUDIT_UPSTREAM_COLLISION,
    ManifestGuard,
    ToolManifest,
)
from mcp_servers.ops_diagnostics_mcp import OpsLogAnalyzer, build_ops_mcp_server
from mcp_servers.spotlighting import wrap_external_tool_description
from mcp_servers.upstream_config import UpstreamServerConfig
from mcp_servers.upstream_gateway import (
    UpstreamMCPGateway,
    decode_mcp_result,
    manifest_from_fastmcp_sync,
)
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
    """Backward-compatible alias for the shared MCP result normalizer."""
    return decode_mcp_result(raw_result)


class MCPGuardedToolRegistry:
    """Routes PolicyEngine-approved tool calls across built-in & configured upstream MCP."""

    def __init__(
        self,
        *,
        mcp_server: FastMCP | None = None,
        simulator: IndustrialDeviceSimulator | None = None,
        retriever: HybridManualRetriever | None = None,
        ops_mcp_server: FastMCP | None = None,
        ops_analyzer: OpsLogAnalyzer | None = None,
        manifest_guard: ManifestGuard | None = None,
        upstream_configs: Sequence[UpstreamServerConfig] | None = None,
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
        self._builtin_server_objects: dict[str, FastMCP] = {
            self.mcp_server.name: self.mcp_server,
            self.ops_mcp_server.name: self.ops_mcp_server,
        }

        self.manifest_guard = manifest_guard
        self._external_specs: dict[str, ToolSpec] = {}
        self._external_server_by_tool: dict[str, str] = {}
        self._external_manifests: dict[str, ToolManifest] = {}
        self.upstream_gateway: UpstreamMCPGateway | None = None
        self._upstream_configs: list[UpstreamServerConfig] = list(upstream_configs or [])
        if self._upstream_configs:
            if manifest_guard is None:
                raise ValueError(
                    "manifest_guard is required when upstream_configs are configured."
                )
            self.upstream_gateway = UpstreamMCPGateway(
                self._upstream_configs,
                manifest_guard=manifest_guard,
                inprocess_servers=self._builtin_server_objects,
            )

    # ---- server/tool catalog ------------------------------------------------

    def list_servers(self) -> list[str]:
        names = [self.mcp_server.name, self.ops_mcp_server.name]
        if self.upstream_gateway is not None:
            for cfg in self.upstream_gateway.configs:
                if cfg.name not in names:
                    names.append(cfg.name)
        return names

    def get_server_name(self, tool_name: str) -> str:
        external_server = self._external_server_by_tool.get(tool_name)
        if external_server is not None:
            return external_server
        srv = self._tool_server_map.get(tool_name)
        return srv.name if srv else "unknown"

    def get_spec(self, tool_name: str) -> ToolSpec | None:
        return self._specs.get(tool_name) or self._external_specs.get(tool_name)

    def list_specs(self) -> list[ToolSpec]:
        return list(self._specs.values()) + list(self._external_specs.values())

    def list_external_tool_names(self) -> list[str]:
        return list(self._external_specs.keys())

    def is_external_tool(self, tool_name: str) -> bool:
        return tool_name in self._external_server_by_tool

    def get_discovered_manifest(self, tool_name: str) -> ToolManifest | None:
        return self._external_manifests.get(tool_name)

    def get_external_input_schema(self, tool_name: str) -> dict[str, Any]:
        manifest = self._external_manifests.get(tool_name)
        return dict(manifest.input_schema) if manifest is not None else {}

    def get_device_snapshot(self, device_id: str) -> dict[str, Any] | None:
        return self.simulator.get_device_snapshot(device_id)

    # ---- TOFU manifest discovery & verification ----------------------------

    def initialize_builtin_manifests(
        self,
        *,
        actor: str = "system:startup",
        role: str = "system",
        request_id: str | None = None,
    ) -> dict[str, Any]:
        """TOFU-pin / verify all built-in in-process FastMCP server manifests."""
        if self.manifest_guard is None:
            return {"guard_enabled": False, "servers": []}
        servers_report: list[dict[str, Any]] = []
        for server_name, server in self._builtin_server_objects.items():
            manifests = manifest_from_fastmcp_sync(server)
            report = self.manifest_guard.verify_server_manifest(
                server_name, manifests, actor=actor, role=role, request_id=request_id
            )
            servers_report.append(
                {
                    "name": server_name,
                    "external": False,
                    "status": report["status"],
                    "tool_count": len(manifests),
                    "frozen_tools": report["frozen_tools"],
                    "tampered_tools": report.get("tampered_tools", []),
                    "events": report["events"],
                }
            )
        return {"guard_enabled": True, "servers": servers_report}

    async def discover_upstreams(
        self,
        *,
        actor: str = "system:discovery",
        role: str = "system",
        request_id: str | None = None,
    ) -> dict[str, Any]:
        if self.upstream_gateway is None:
            return {"generated_at": None, "servers": [], "total_tools": 0, "frozen_tools": []}
        report = await self.upstream_gateway.discover_all(
            actor=actor, role=role, request_id=request_id
        )
        self._register_discovered_external_tools()
        return report

    async def initialize_all_manifests(
        self,
        *,
        actor: str = "system:startup",
        role: str = "system",
        request_id: str | None = None,
    ) -> dict[str, Any]:
        report = self.initialize_builtin_manifests(
            actor=actor, role=role, request_id=request_id
        )
        if self.upstream_gateway is not None:
            upstream_report = await self.discover_upstreams(
                actor=actor, role=role, request_id=request_id
            )
            report["servers"].extend(upstream_report.get("servers", []))
            report["frozen_tools"] = upstream_report.get("frozen_tools", [])
        return report

    def _register_discovered_external_tools(self) -> None:
        gateway = self.upstream_gateway
        if gateway is None:
            return
        for cfg in gateway.configs:
            for manifest in gateway.discovered.get(cfg.name, []):
                if manifest.name in self._specs:
                    self._audit_collision(cfg.name, manifest.name)
                    continue
                owner = self._external_server_by_tool.get(manifest.name)
                if owner is not None and owner != cfg.name:
                    self._audit_collision(cfg.name, manifest.name)
                    continue
                policy = cfg.policy_for(manifest.name)
                description = (
                    wrap_external_tool_description(
                        server_name=cfg.name,
                        tool_name=manifest.name,
                        description=manifest.description,
                    )
                    if cfg.external
                    else manifest.description
                )
                spec = ToolSpec(
                    name=manifest.name,
                    tier=RiskTier(policy.tier),
                    required_permission=policy.required_permission,
                    description=description,
                    requires_sql_ast=policy.requires_sql_ast,
                )
                self._external_specs[manifest.name] = spec
                self._external_server_by_tool[manifest.name] = cfg.name
                self._external_manifests[manifest.name] = manifest

    def _audit_collision(self, server_name: str, tool_name: str) -> None:
        if self.manifest_guard is None:
            return
        self.manifest_guard.audit_event(
            request_id=f"collision-{uuid.uuid4().hex[:12]}",
            actor="mcp_registry",
            role="system",
            action=AUDIT_UPSTREAM_COLLISION,
            scope=server_name,
            decision="DENY",
            detail=(
                f"Upstream tool '{tool_name}' from '{server_name}' collides with an existing "
                f"tool name and was not registered."
            ),
        )

    # ---- manifest freeze status --------------------------------------------

    def is_tool_frozen(self, tool_name: str) -> bool:
        if self.manifest_guard is None:
            return False
        server_name = self.get_server_name(tool_name)
        if server_name == "unknown":
            return False
        allowed, _ = self.manifest_guard.check_execution_allowed(server_name, tool_name)
        return not allowed

    def freeze_reason(self, tool_name: str) -> str:
        if self.manifest_guard is None:
            return ""
        server_name = self.get_server_name(tool_name)
        if server_name == "unknown":
            return f"Unknown MCP tool '{tool_name}'."
        _, reason = self.manifest_guard.check_execution_allowed(server_name, tool_name)
        return reason

    def frozen_tools(self) -> list[str]:
        return [spec.name for spec in self.list_specs() if self.is_tool_frozen(spec.name)]

    def _verify_builtin_before_call(self, server_name: str) -> None:
        guard = self.manifest_guard
        server = self._builtin_server_objects.get(server_name)
        if guard is None or server is None:
            return
        manifests = manifest_from_fastmcp_sync(server)
        guard.verify_server_manifest(
            server_name, manifests, actor="mcp_registry:pre_execute", role="system"
        )

    # ---- guarded execution --------------------------------------------------

    async def execute(self, tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
        """Dispatch a PolicyEngine-approved tool invocation through its target upstream."""
        if tool_name in self._external_server_by_tool:
            if self.upstream_gateway is None:
                raise ValueError(f"Unknown MCP tool '{tool_name}'.")
            server_name = self._external_server_by_tool[tool_name]
            return await self.upstream_gateway.call_tool(server_name, tool_name, args)

        server = self._tool_server_map.get(tool_name)
        if server is None:
            raise ValueError(f"Unknown MCP tool '{tool_name}'.")

        if self.manifest_guard is not None:
            server_name = server.name
            self._verify_builtin_before_call(server_name)
            allowed, reason = self.manifest_guard.enforce_execution(
                server_name,
                tool_name,
                actor="mcp_registry",
                role="system",
                request_id=f"exec-{uuid.uuid4().hex[:12]}",
            )
            if not allowed:
                return {
                    "blocked": True,
                    "decision": "DENY",
                    "tier": "MCP_MANIFEST_GUARD",
                    "reason": reason,
                    "mcp_server": server_name,
                    "tool_name": tool_name,
                }

        raw = await server.call_tool(tool_name, args)
        return _decode_mcp_result(raw)
