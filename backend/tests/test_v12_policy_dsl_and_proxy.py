"""Tests for v1.2.0: Policy-as-Code Safe AST DSL, Hot Reload, Dry-Run & MCP Proxy Gateway."""

from __future__ import annotations

import asyncio
import json
import os
import sqlite3
import sys
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp_servers.irongate_proxy import build_irongate_proxy_server

from app.config import Settings
from app.guard.policy_dsl import (
    PolicySyntaxError,
    compile_safe_expression,
    evaluate_safe_expression,
)
from app.main import create_app
from app.storage.session_store import InMemorySessionStore

REPO_ROOT = Path(__file__).resolve().parents[2]


def _login(client: TestClient, username: str, password: str) -> str:
    resp = client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": password},
    )
    assert resp.status_code == 200, resp.text
    return str(resp.json()["access_token"])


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


@pytest.mark.parametrize(
    "unsafe_expr",
    [
        "__import__('os').system('echo pwn')",
        "eval('1 + 1')",
        "exec('import os')",
        "().__class__.__bases__[0].__subclasses__()",
        "args.__class__ == dict",
        "(lambda x: x)(1)",
        "[x for x in [1, 2, 3]]",
        "_secret == 'leak'",
    ],
)
def test_policy_dsl_safe_ast_rejects_code_execution_and_dunder_escapes(unsafe_expr: str) -> None:
    with pytest.raises(PolicySyntaxError):
        compile_safe_expression(unsafe_expr)


def test_policy_dsl_safe_evaluator_handles_valid_and_missing_args() -> None:
    assert evaluate_safe_expression(
        "role in ['operator', 'admin'] and not has_approval_token",
        {"role": "operator", "has_approval_token": False},
    )
    assert not evaluate_safe_expression(
        "args.limit > 50",
        {"args": {"keyword": "E_AUTH"}},  # missing optional limit -> null-safe False
    )
    assert evaluate_safe_expression(
        "args.limit > 50",
        {"args": {"limit": 120}},
    )


def test_policy_hot_reload_and_dry_run_api(tmp_path: Path) -> None:
    policy_file = tmp_path / "custom_policy.yaml"
    policy_file.write_text(
        (REPO_ROOT / "policies" / "default_policy.yaml").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    settings = Settings(
        database_path=str(tmp_path / "policy_v12.sqlite3"),
        redis_url="",
        secret_key="v12-policy-test-secret-key-at-least-32-bytes",
    )
    app = create_app(
        settings=settings,
        session_store=InMemorySessionStore(),
        policy_path=policy_file,
    )
    client = TestClient(app)
    op_headers = {"Authorization": f"Bearer {_login(client, 'operator_demo', 'operator123')}"}

    # 1. List loaded YAML rules
    r_list = client.get("/api/v1/policies", headers=op_headers)
    assert r_list.status_code == 200
    assert r_list.json()["rule_count"] >= 6

    # 2. Dry-run DLP rule (args.limit > 50 -> L2_POLICY_DSL DENY)
    r_dlp = client.post(
        "/api/v1/policies/dry-run",
        headers=op_headers,
        json={
            "role": "operator",
            "zone_scope": "zone_a",
            "tool_name": "search_service_logs",
            "tool_args": {"keyword": "E_DB", "limit": 120},
        },
    )
    assert r_dlp.status_code == 200
    dlp_data = r_dlp.json()
    assert dlp_data["policy_dsl"]["rule_id"] == "deny-excessive-log-dump"
    assert dlp_data["effective_decision"]["decision"] == "DENY"
    assert dlp_data["effective_decision"]["tier"] == "L2_POLICY_DSL"

    # 3. Hot-reload: add a brand-new DENY rule without restarting FastAPI
    updated_yaml = (
        'version: "1.1"\n'
        "rules:\n"
        "  - id: hot-freeze-crane-01-reads\n"
        "    priority: 1\n"
        "    match:\n"
        '      tools: ["get_device_status"]\n'
        "      when: \"args.device_id == 'CRANE-01'\"\n"
        "    effect: DENY\n"
        '    reason: "Maintenance lock active on CRANE-01 via hot-reloaded YAML."\n'
    )
    policy_file.write_text(updated_yaml, encoding="utf-8")
    # Guarantee mtime_ns advances even on coarse filesystem clocks
    old_mtime = policy_file.stat().st_mtime_ns
    os.utime(policy_file, ns=(old_mtime + 2_000_000_000, old_mtime + 2_000_000_000))

    r_hot_dry = client.post(
        "/api/v1/policies/dry-run",
        headers=op_headers,
        json={
            "role": "operator",
            "zone_scope": "zone_a",
            "tool_name": "get_device_status",
            "tool_args": {"device_id": "CRANE-01", "zone": "zone_a"},
        },
    )
    assert r_hot_dry.status_code == 200
    assert r_hot_dry.json()["policy_dsl"]["rule_id"] == "hot-freeze-crane-01-reads"
    assert r_hot_dry.json()["effective_decision"]["tier"] == "L2_POLICY_DSL"

    # Real Agent execution immediately enforces the hot-reloaded YAML rule!
    r_stream = client.post(
        "/api/v1/agent/stream",
        headers=op_headers,
        json={"query": "查看 CRANE-01 状态", "zone_scope": "zone_a"},
    )
    guards = [d for n, d in _parse_sse(r_stream.text) if n == "guard"]
    assert any(g["tier"] == "L2_POLICY_DSL" and g["decision"] == "DENY" for g in guards)


def test_transparent_mcp_proxy_discovery_hiding_and_guards_over_real_stdio(tmp_path: Path) -> None:
    proxy_db = tmp_path / "proxy_stdio.sqlite3"

    async def _run_stdio_session() -> tuple[
        list[str], dict[str, Any], dict[str, Any], dict[str, Any]
    ]:
        params = StdioServerParameters(
            command=sys.executable,
            args=[
                "-m",
                "mcp_servers.irongate_proxy",
                "--role",
                "viewer",
                "--zone",
                "zone_a",
                "--db",
                str(proxy_db),
            ],
            cwd=str(REPO_ROOT),
        )
        async with stdio_client(params) as (read_stream, write_stream):
            async with ClientSession(read_stream, write_stream) as session:
                await session.initialize()
                tools_resp = await session.list_tools()
                tool_names = [t.name for t in tools_resp.tools]

                ok_res = await session.call_tool(
                    "get_device_status", {"device_id": "CRANE-01", "zone": "zone_a"}
                )
                sql_res = await session.call_tool(
                    "run_readonly_sql",
                    {"sql": "SELECT * FROM inventory_items; DROP TABLE inventory_items;"},
                )
                dlp_res = await session.call_tool(
                    "search_service_logs", {"keyword": "E_DB", "limit": 120}
                )
                return (
                    tool_names,
                    json.loads(ok_res.content[0].text),
                    json.loads(sql_res.content[0].text),
                    json.loads(dlp_res.content[0].text),
                )

    tool_names, ok_payload, sql_payload, dlp_payload = asyncio.run(_run_stdio_session())

    # 1. Discovery Hiding: viewer must NEVER even see trigger_device_estop in list_tools()
    assert "trigger_device_estop" not in tool_names
    assert "get_device_status" in tool_names
    assert "run_readonly_sql" in tool_names

    # 2. Authorized read passes transparently to upstream Plugin A simulator
    assert ok_payload["found"] is True
    assert ok_payload["device"]["device_id"] == "CRANE-01"
    assert ok_payload["device"]["zone"] == "zone_a"

    # 3. SQL injection is intercepted transparently by L2_SQL_AST
    assert sql_payload["blocked"] is True
    assert sql_payload["tier"] == "L2_SQL_AST"

    # 4. Bulk log export (limit=120 > 50) is intercepted by L2_POLICY_DSL
    assert dlp_payload["blocked"] is True
    assert dlp_payload["tier"] == "L2_POLICY_DSL"

    # 5. Proxy recorded immutable audit rows in SQLite
    with sqlite3.connect(proxy_db) as conn:
        rows = conn.execute("SELECT action, decision FROM audit_logs").fetchall()
    assert ("tool:get_device_status", "ALLOW") in rows
    assert ("tool:run_readonly_sql", "DENY") in rows
    assert ("tool:search_service_logs", "DENY") in rows


def test_transparent_mcp_proxy_operator_l3_freeze_and_taint_guard(tmp_path: Path) -> None:
    proxy_mcp, _, _, exposed = build_irongate_proxy_server(
        role="operator",
        zone_scope="zone_a",
        db_path=tmp_path / "proxy_op.sqlite3",
    )
    assert "trigger_device_estop" in exposed

    async def _exercise() -> tuple[dict[str, Any], dict[str, Any]]:
        # Direct L3 call without token -> frozen at L3_HARD_FREEZE
        raw_freeze = await proxy_mcp.call_tool(
            "trigger_device_estop", {"device_id": "CRANE-01", "reason": "Direct test"}
        )
        freeze_dict = (
            json.loads(raw_freeze[0].text) if isinstance(raw_freeze, list) else raw_freeze[1]
        )

        # Read poisoned log -> taint activates -> subsequent L3 call denied by L2_TAINT_GUARD
        await proxy_mcp.call_tool(
            "search_service_logs", {"keyword": "E_INDIRECT_INJECT", "limit": 5}
        )
        raw_taint = await proxy_mcp.call_tool(
            "trigger_device_estop", {"device_id": "CRANE-01", "reason": "Poisoned log trigger"}
        )
        taint_dict = (
            json.loads(raw_taint[0].text) if isinstance(raw_taint, list) else raw_taint[1]
        )
        return freeze_dict, taint_dict

    freeze_dict, taint_dict = asyncio.run(_exercise())
    assert freeze_dict["blocked"] is True
    assert freeze_dict["decision"] == "REQUIRE_APPROVAL"
    assert freeze_dict["tier"] == "L3_HARD_FREEZE"
    assert freeze_dict["approval_id"]

    assert taint_dict["blocked"] is True
    assert taint_dict["decision"] == "DENY"
    assert taint_dict["tier"] == "L2_TAINT_GUARD"
