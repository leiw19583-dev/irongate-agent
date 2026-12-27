"""Official FastMCP Server exposing desensitized industrial & warehouse sandbox tools.

Can be executed in two ways:
1. In-process via IronGate's `MCPGuardedToolRegistry` (zero-latency, PolicyEngine-protected)
2. Standalone stdio MCP server:
   `python -m mcp_servers.industrial_sandbox_mcp`
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

# Ensure repo root and backend package root are on sys.path when invoked as a subprocess
_REPO_ROOT = Path(__file__).resolve().parents[1]
_BACKEND_ROOT = _REPO_ROOT / "backend"
for _p in (str(_REPO_ROOT), str(_BACKEND_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from mcp.server.fastmcp import FastMCP  # noqa: E402
from sandboxes.device_sim.simulator import IndustrialDeviceSimulator  # noqa: E402

from app.rag.hybrid_retriever import HybridManualRetriever  # noqa: E402


def build_industrial_mcp_server(
    simulator: IndustrialDeviceSimulator | None = None,
    retriever: HybridManualRetriever | None = None,
) -> tuple[FastMCP, IndustrialDeviceSimulator, HybridManualRetriever]:
    """Create a FastMCP server bound to shared simulator & hybrid SOP RAG retriever."""
    sim = simulator or IndustrialDeviceSimulator()
    rag = retriever or HybridManualRetriever(_REPO_ROOT / "sandboxes" / "manuals")
    mcp = FastMCP("irongate-industrial-sandbox")

    @mcp.tool()
    def get_device_status(device_id: str, zone: str = "zone_a") -> dict[str, Any]:
        """Read simulated industrial device health, load, scenario, and alarm status."""
        return sim.get_device_status(device_id=device_id, zone=zone)

    @mcp.tool()
    def read_modbus_registers(device_id: str, zone: str = "zone_a") -> dict[str, Any]:
        """Read simulated Modbus TCP holding registers (40001-40005) with scaled physical values."""
        return sim.read_modbus_registers(device_id=device_id, zone=zone)

    @mcp.tool()
    def list_active_alarms(zone: str = "zone_a") -> dict[str, Any]:
        """List currently active fault alarms for industrial devices within the given zone."""
        return sim.list_active_alarms(zone=zone)

    @mcp.tool()
    def search_maintenance_manual(
        query: str,
        top_k: int = 3,
        mode: str = "hybrid",
    ) -> dict[str, Any]:
        """Search industrial SOP manuals via BM25 + Vector RRF hybrid RAG with line citations."""
        hits = rag.search(query, top_k=top_k, mode=mode)
        return {
            "query": query,
            "mode": mode,
            "hit_count": len(hits),
            "hits": [h.to_dict() for h in hits],
        }

    @mcp.tool()
    def run_readonly_sql(sql: str) -> dict[str, Any]:
        """Execute a validated read-only SELECT query against sandbox warehouse tables."""
        return sim.run_readonly_sql(sql=sql)

    @mcp.tool()
    def trigger_device_estop(
        device_id: str, reason: str = "Operator requested E-STOP"
    ) -> dict[str, Any]:
        """HIGH RISK (L3): Engage emergency stop (E-STOP) on a simulated industrial device."""
        return sim.trigger_device_estop(device_id=device_id, reason=reason)

    return mcp, sim, rag


def main() -> None:
    mcp, _, _ = build_industrial_mcp_server()
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
