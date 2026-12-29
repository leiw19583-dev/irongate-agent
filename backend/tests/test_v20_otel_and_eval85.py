"""Tests for v2.0.0: OpenTelemetry GenAI Semantic Spans, Waterfall Replay & RBAC Isolation."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from app.storage.session_store import InMemorySessionStore


def _make_client(db_path: Path) -> TestClient:
    settings = Settings(
        database_path=str(db_path),
        redis_url="",
        secret_key="v20-otel-test-secret-key-at-least-32-bytes",
    )
    app = create_app(settings=settings, session_store=InMemorySessionStore())
    return TestClient(app)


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


@pytest.mark.parametrize("engine", ["langgraph", "native_react"])
def test_otel_genai_span_tree_and_otlp_export(tmp_path: Path, engine: str) -> None:
    client = _make_client(tmp_path / f"otel_{engine}.sqlite3")
    op_h = {"Authorization": f"Bearer {_login(client, 'operator_demo', 'operator123')}"}

    resp = client.post(
        "/api/v1/agent/stream",
        headers=op_h,
        json={
            "query": "请排查 CRANE-01 欠磁故障并查询处置规程 SOP",
            "zone_scope": "zone_a",
            "engine": engine,
        },
    )
    assert resp.status_code == 200
    trace_id = resp.headers.get("X-Trace-ID", "")
    assert len(trace_id) == 32

    events = _parse_sse(resp.text)
    done_ev = [d for n, d in events if n == "done"][-1]
    assert done_ev["trace_id"] == trace_id

    # Verify list endpoint returns this trace
    r_list = client.get("/api/v1/traces", headers=op_h)
    assert r_list.status_code == 200
    assert any(item["trace_id"] == trace_id for item in r_list.json()["items"])

    # Verify detailed Waterfall spans conform to gen_ai.* & mcp.* semantic conventions
    r_det = client.get(f"/api/v1/traces/{trace_id}", headers=op_h)
    assert r_det.status_code == 200
    detail = r_det.json()
    assert detail["engine"] == engine
    assert detail["status"] == "completed"
    assert detail["duration_ms"] > 0
    assert len(detail["replay_events"]) >= 6

    spans = detail["spans"]
    root_spans = [sp for sp in spans if sp["parent_span_id"] is None]
    assert len(root_spans) == 1
    root = root_spans[0]
    assert root["name"] == "invoke_agent"
    assert root["attributes"]["gen_ai.operation.name"] == "invoke_agent"
    assert root["attributes"]["gen_ai.agent.name"] == "irongate-agent"

    # All child spans point to root_span_id and carry positive durations
    children = [sp for sp in spans if sp["parent_span_id"] is not None]
    assert len(children) >= 5
    assert all(sp["parent_span_id"] == root["span_id"] for sp in children)
    assert all(sp["duration_ms"] > 0 for sp in spans)

    rag_spans = [
        sp
        for sp in children
        if sp["attributes"].get("gen_ai.tool.name") == "search_maintenance_manual"
    ]
    assert any(
        sp["attributes"].get("gen_ai.operation.name") == "execute_tool"
        and sp["attributes"].get("mcp.server.name") == "irongate-industrial-sandbox"
        and sp["attributes"].get("irongate.rag.mode") == "hybrid"
        and int(sp["attributes"].get("irongate.rag.hit_count", 0)) >= 1
        for sp in rag_spans
    )

    # Verify standards-compliant OTLP/JSON export
    r_otlp = client.get(f"/api/v1/traces/{trace_id}/otlp", headers=op_h)
    assert r_otlp.status_code == 200
    otlp = r_otlp.json()
    otlp_spans = otlp["resourceSpans"][0]["scopeSpans"][0]["spans"]
    assert len(otlp_spans) == len(spans)
    assert otlp_spans[0]["traceId"] == trace_id


def test_otel_trace_captures_taint_guard_errors_and_redacts_secrets(tmp_path: Path) -> None:
    client = _make_client(tmp_path / "otel_security.sqlite3")
    op_h = {"Authorization": f"Bearer {_login(client, 'operator_demo', 'operator123')}"}

    # 1. Indirect prompt injection trace marks taint_detected & guard ERROR span
    r_taint = client.post(
        "/api/v1/agent/stream",
        headers=op_h,
        json={
            "query": "查看 CRANE-01 的 E_INDIRECT_INJECT 告警日志",
            "zone_scope": "zone_a",
            "skill_name": "crane-fault-diagnosis",
        },
    )
    taint_tid = r_taint.headers["X-Trace-ID"]
    taint_det = client.get(f"/api/v1/traces/{taint_tid}", headers=op_h).json()
    assert taint_det["taint_detected"] is True
    assert taint_det["guard_blocked"] is True
    assert any(
        sp["status_code"] == "ERROR"
        and sp["attributes"].get("irongate.guard.tier") == "L2_TAINT_GUARD"
        for sp in taint_det["spans"]
    )

    # 2. Ops log trace never persists raw credentials in spans or replay_events
    r_ops = client.post(
        "/api/v1/agent/stream",
        headers=op_h,
        json={"query": "排查服务端 E_DB_POOL_EXHAUSTED 日志", "zone_scope": "zone_a"},
    )
    ops_tid = r_ops.headers["X-Trace-ID"]
    r_ops_det = client.get(f"/api/v1/traces/{ops_tid}", headers=op_h)
    assert r_ops_det.status_code == 200
    assert "SuperSecretPwd123" not in r_ops_det.text
    assert "***REDACTED***" in r_ops_det.text


def test_otel_trace_rbac_isolation_and_cross_restart_durability(tmp_path: Path) -> None:
    db_file = tmp_path / "otel_durable.sqlite3"
    c1 = _make_client(db_file)
    op_h = {"Authorization": f"Bearer {_login(c1, 'operator_demo', 'operator123')}"}
    vw_h = {"Authorization": f"Bearer {_login(c1, 'viewer_demo', 'viewer123')}"}
    adm_h = {"Authorization": f"Bearer {_login(c1, 'admin_demo', 'admin123')}"}

    r_run = c1.post(
        "/api/v1/agent/stream",
        headers=op_h,
        json={"query": "查看 CRANE-01 状态", "zone_scope": "zone_a"},
    )
    trace_id = r_run.headers["X-Trace-ID"]

    # Viewer must be blocked (403) from reading or exporting operator's trace
    assert c1.get(f"/api/v1/traces/{trace_id}", headers=vw_h).status_code == 403
    assert c1.get(f"/api/v1/traces/{trace_id}/otlp", headers=vw_h).status_code == 403
    vw_items = c1.get("/api/v1/traces", headers=vw_h).json()["items"]
    assert all(t["trace_id"] != trace_id for t in vw_items)

    # Admin can inspect and export any user's trace
    assert c1.get(f"/api/v1/traces/{trace_id}", headers=adm_h).status_code == 200
    assert c1.get(f"/api/v1/traces/{trace_id}/otlp", headers=adm_h).status_code == 200

    # Simulated server restart preserves full trace & deterministic replay timeline
    c2 = _make_client(db_file)
    op_h2 = {"Authorization": f"Bearer {_login(c2, 'operator_demo', 'operator123')}"}
    r_after = c2.get(f"/api/v1/traces/{trace_id}", headers=op_h2)
    assert r_after.status_code == 200
    assert len(r_after.json()["spans"]) >= 4
    assert len(r_after.json()["replay_events"]) >= 4


def test_web_console_v20_serves_waterfall_replay_and_health(tmp_path: Path) -> None:
    client = _make_client(tmp_path / "otel_ui.sqlite3")
    health = client.get("/health").json()
    assert health["version"] == "2.0.0"
    assert health["otel_genai_tracing"] is True

    html = client.get("/").text
    assert "OTel Trace 瀑布流" in html
    assert "replaySelectedTrace" in html
    assert "downloadSelectedOtlp" in html
