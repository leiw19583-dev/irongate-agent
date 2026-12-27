"""Integration & real cross-process stdio MCP tests for IronGate v0.3.0."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import anyio
import pytest
from fastapi.testclient import TestClient
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from app.config import Settings
from app.main import create_app
from app.storage.session_store import InMemorySessionStore

REPO_ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture()
def client(tmp_path: Path) -> TestClient:
    db_file = tmp_path / "test_v03.sqlite3"
    settings = Settings(
        database_path=str(db_file),
        redis_url="",
        secret_key="unit-test-v03-secret-key-at-least-32-bytes",
    )
    app = create_app(settings=settings, session_store=InMemorySessionStore())
    return TestClient(app)


def _login(client: TestClient, username: str, password: str) -> str:
    resp = client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": password},
    )
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


def _parse_sse(raw_text: str) -> list[tuple[str, dict[str, Any]]]:
    events: list[tuple[str, dict[str, Any]]] = []
    for block in raw_text.strip().split("\n\n"):
        event_name = ""
        data_obj: dict[str, Any] = {}
        for line in block.splitlines():
            if line.startswith("event: "):
                event_name = line.removeprefix("event: ").strip()
            elif line.startswith("data: "):
                data_obj = json.loads(line.removeprefix("data: ").strip())
        if event_name:
            events.append((event_name, data_obj))
    return events


def test_mcp_tool_catalog_exposes_five_tools_with_tiers(client: TestClient) -> None:
    token = _login(client, "viewer_demo", "viewer123")
    resp = client.get("/api/v1/mcp/tools", headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 200
    body = resp.json()
    assert body["server"] == "irongate-industrial-sandbox"
    tools_by_name = {t["name"]: t for t in body["tools"]}
    assert set(tools_by_name.keys()) == {
        "get_device_status",
        "read_modbus_registers",
        "list_active_alarms",
        "search_maintenance_manual",
        "run_readonly_sql",
        "trigger_device_estop",
        "search_service_logs",
        "summarize_error_codes",
    }
    assert tools_by_name["read_modbus_registers"]["tier"] == "L1_READ_ONLY"
    assert tools_by_name["run_readonly_sql"]["requires_sql_ast"] is True
    assert tools_by_name["trigger_device_estop"]["tier"] == "L3_HIGH_RISK_WRITE"
    assert tools_by_name["trigger_device_estop"]["permitted_for_current_role"] is False


def test_agent_reads_modbus_registers_and_alarms_via_fastmcp(client: TestClient) -> None:
    token = _login(client, "operator_demo", "operator123")
    headers = {"Authorization": f"Bearer {token}"}

    # 1. Read Modbus holding registers via MCP
    modbus_resp = client.post(
        "/api/v1/agent/stream",
        headers=headers,
        json={"query": "请读取 CRANE-01 的 Modbus 寄存器点位", "zone_scope": "zone_a"},
    )
    assert modbus_resp.status_code == 200
    modbus_events = _parse_sse(modbus_resp.text)
    tool_results = [data for name, data in modbus_events if name == "tool_result"]
    assert len(tool_results) == 1
    result = tool_results[0]["result"]
    assert result["found"] is True
    assert result["device_id"] == "CRANE-01"
    registers = {reg["address"]: reg for reg in result["registers"]}
    assert registers[40003]["name"] == "magnet_current_amp"
    assert registers[40003]["value"] == 12.4

    # 2. List active alarms via MCP
    alarm_resp = client.post(
        "/api/v1/agent/stream",
        headers=headers,
        json={"query": "列出当前 zone_a 的活跃告警 alarm", "zone_scope": "zone_a"},
    )
    assert alarm_resp.status_code == 200
    alarm_events = _parse_sse(alarm_resp.text)
    alarm_results = [data for name, data in alarm_events if name == "tool_result"]
    assert alarm_results[0]["result"]["alarm_count"] >= 1
    assert alarm_results[0]["result"]["alarms"][0]["alarm_code"] == "ALM-MAG-001"


def test_sandbox_fault_injection_rbac_and_live_mcp_reflection(client: TestClient) -> None:
    viewer_token = _login(client, "viewer_demo", "viewer123")
    op_token = _login(client, "operator_demo", "operator123")

    # Viewer cannot inject faults -> 403
    denied = client.post(
        "/api/v1/sandbox/fault",
        headers={"Authorization": f"Bearer {viewer_token}"},
        json={"device_id": "CRANE-01", "scenario": "overload"},
    )
    assert denied.status_code == 403

    # Operator injects overload fault into CRANE-01
    injected = client.post(
        "/api/v1/sandbox/fault",
        headers={"Authorization": f"Bearer {op_token}"},
        json={"device_id": "CRANE-01", "scenario": "overload"},
    )
    assert injected.status_code == 200
    assert injected.json()["device"]["alarm_code"] == "ALM-LOAD-002"
    assert injected.json()["device"]["metrics"]["load_tons"] == 46.0

    # Agent reads updated Modbus register 40002 through FastMCP
    resp = client.post(
        "/api/v1/agent/stream",
        headers={"Authorization": f"Bearer {op_token}"},
        json={"query": "检查 CRANE-01 寄存器 modbus", "zone_scope": "zone_a"},
    )
    events = _parse_sse(resp.text)
    tool_result = [data for name, data in events if name == "tool_result"][0]["result"]
    regs = {r["address"]: r for r in tool_result["registers"]}
    assert regs[40002]["value"] == 46.0
    assert tool_result["alarm_code"] == "ALM-LOAD-002"

    # Recover to normal clears active alarms in zone_a
    recovered = client.post(
        "/api/v1/sandbox/fault",
        headers={"Authorization": f"Bearer {op_token}"},
        json={"device_id": "CRANE-01", "scenario": "normal"},
    )
    assert recovered.status_code == 200
    assert recovered.json()["device"]["status"] == "NORMAL"


def test_real_subprocess_stdio_mcp_handshake_and_tool_call() -> None:
    """Spawn mcp_servers/industrial_sandbox_mcp.py over real stdio JSON-RPC and invoke tools."""

    async def _run_stdio_client() -> tuple[set[str], dict[str, Any]]:
        server_params = StdioServerParameters(
            command=sys.executable,
            args=[str(REPO_ROOT / "mcp_servers" / "industrial_sandbox_mcp.py")],
            cwd=str(REPO_ROOT),
        )
        async with stdio_client(server_params) as (read_stream, write_stream):
            async with ClientSession(read_stream, write_stream) as session:
                await session.initialize()
                tools_resp = await session.list_tools()
                tool_names = {t.name for t in tools_resp.tools}

                call_resp = await session.call_tool(
                    "read_modbus_registers",
                    {"device_id": "CRANE-01", "zone": "zone_a"},
                )
                assert not call_resp.isError
                first_text = getattr(call_resp.content[0], "text", "{}")
                payload = json.loads(first_text)
                return tool_names, payload

    tool_names, payload = anyio.run(_run_stdio_client)
    assert tool_names == {
        "get_device_status",
        "read_modbus_registers",
        "list_active_alarms",
        "search_maintenance_manual",
        "run_readonly_sql",
        "trigger_device_estop",
    }
    assert payload["found"] is True
    assert payload["device_id"] == "CRANE-01"
    assert len(payload["registers"]) == 5
