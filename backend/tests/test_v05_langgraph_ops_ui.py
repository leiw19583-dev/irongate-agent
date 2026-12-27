"""Tests for LangGraph StateGraph engine, Plugin B ops MCP (redaction) & Web console (v0.5.0)."""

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
    db_file = tmp_path / "test_v05.sqlite3"
    settings = Settings(
        database_path=str(db_file),
        redis_url="",
        secret_key="unit-test-v05-secret-key-at-least-32-bytes",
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


def test_web_console_and_static_assets_are_served(client: TestClient) -> None:
    index_resp = client.get("/")
    assert index_resp.status_code == 200
    assert "IronGate Agent Control Plane" in index_resp.text

    js_resp = client.get("/static/app.js")
    assert js_resp.status_code == 200
    assert "runStream" in js_resp.text

    css_resp = client.get("/static/styles.css")
    assert css_resp.status_code == 200


def test_plugin_b_ops_logs_redact_secrets_before_llm_exposure(client: TestClient) -> None:
    token = _login(client, "operator_demo", "operator123")
    headers = {"Authorization": f"Bearer {token}"}

    # Search DB pool exhaustion log containing synthetic password -> must be redacted
    resp = client.post(
        "/api/v1/agent/stream",
        headers=headers,
        json={
            "query": "排查服务端 E_DB_POOL_EXHAUSTED 日志",
            "zone_scope": "zone_a",
            "engine": "langgraph",
        },
    )
    assert resp.status_code == 200
    assert "SuperSecretPwd123" not in resp.text
    assert "***REDACTED***" in resp.text

    events = _parse_sse(resp.text)
    done = [data for name, data in events if name == "done"][-1]
    assert done["engine"] == "langgraph"
    assert done["status"] == "completed"

    # Search auth replay log containing synthetic Bearer token -> must be redacted
    auth_resp = client.post(
        "/api/v1/agent/stream",
        headers=headers,
        json={
            "query": "查一下 E_AUTH_REPLAY 报错日志",
            "zone_scope": "zone_a",
            "engine": "langgraph",
        },
    )
    assert auth_resp.status_code == 200
    assert "fake_secret_token_999" not in auth_resp.text
    assert "Bearer ***REDACTED***" in auth_resp.text


def test_dual_engine_parity_langgraph_and_native_react(client: TestClient) -> None:
    token = _login(client, "operator_demo", "operator123")
    headers = {"Authorization": f"Bearer {token}"}

    for engine in ("langgraph", "native_react"):
        resp = client.post(
            "/api/v1/agent/stream",
            headers=headers,
            json={
                "query": "请汇总服务端日志错误码 summarize error codes",
                "zone_scope": "zone_a",
                "engine": engine,
            },
        )
        assert resp.status_code == 200
        events = _parse_sse(resp.text)
        tool_results = [data for name, data in events if name == "tool_result"]
        assert len(tool_results) == 1
        assert tool_results[0]["tool_name"] == "summarize_error_codes"
        summary = tool_results[0]["result"]["summary"]
        top_codes = {item["error_code"] for item in summary}
        assert "E_MODBUS_TIMEOUT" in top_codes
        assert "E_DB_POOL_EXHAUSTED" in top_codes


def test_real_subprocess_stdio_plugin_b_ops_mcp_handshake() -> None:
    """Spawn Plugin B ops_diagnostics_mcp.py over real stdio JSON-RPC and verify redaction."""

    async def _run_ops_stdio() -> tuple[set[str], dict[str, Any]]:
        server_params = StdioServerParameters(
            command=sys.executable,
            args=[str(REPO_ROOT / "mcp_servers" / "ops_diagnostics_mcp.py")],
            cwd=str(REPO_ROOT),
        )
        async with stdio_client(server_params) as (read_stream, write_stream):
            async with ClientSession(read_stream, write_stream) as session:
                await session.initialize()
                tools_resp = await session.list_tools()
                tool_names = {t.name for t in tools_resp.tools}

                call_resp = await session.call_tool(
                    "search_service_logs",
                    {"keyword": "E_DB_POOL_EXHAUSTED", "limit": 5},
                )
                assert not call_resp.isError
                first_text = getattr(call_resp.content[0], "text", "{}")
                payload = json.loads(first_text)
                return tool_names, payload

    tool_names, payload = anyio.run(_run_ops_stdio)
    assert tool_names == {"search_service_logs", "summarize_error_codes"}
    assert payload["match_count"] == 2
    serialized = json.dumps(payload, ensure_ascii=False)
    assert "SuperSecretPwd123" not in serialized
    assert "***REDACTED***" in serialized
