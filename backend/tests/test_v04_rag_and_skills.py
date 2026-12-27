"""Tests for Hybrid RAG (BM25 + Vector RRF + citations) and SKILL.md guardrails (v0.4.0)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from app.rag.hybrid_retriever import HybridManualRetriever
from app.storage.session_store import InMemorySessionStore

REPO_ROOT = Path(__file__).resolve().parents[2]
MANUALS_DIR = REPO_ROOT / "sandboxes" / "manuals"


@pytest.fixture()
def client(tmp_path: Path) -> TestClient:
    db_file = tmp_path / "test_v04.sqlite3"
    settings = Settings(
        database_path=str(db_file),
        redis_url="",
        secret_key="unit-test-v04-secret-key-at-least-32-bytes",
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


def test_hybrid_rag_exact_alarm_code_and_line_citations() -> None:
    retriever = HybridManualRetriever(MANUALS_DIR)
    hits = retriever.search("ALM-MAG-001 寄存器 40003 欠磁如何处置", top_k=3, mode="hybrid")
    assert len(hits) >= 1
    assert hits[0].source_file == "crane_undermagnet_sop.md"
    assert re.match(r"^crane_undermagnet_sop\.md:L\d+-L\d+$", hits[0].citation)

    silo_hits = retriever.search("ALM-SILO-005 SILO-08 空气斜槽堵料", top_k=2, mode="hybrid")
    assert silo_hits[0].source_file == "silo_air_slide_sop.md"


def test_hybrid_rag_api_and_compare_modes(client: TestClient) -> None:
    token = _login(client, "viewer_demo", "viewer123")
    headers = {"Authorization": f"Bearer {token}"}

    resp = client.post(
        "/api/v1/rag/search",
        headers=headers,
        json={"query": "线圈过热超过85度怎么办", "top_k": 2, "mode": "hybrid"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["hit_count"] == 2
    assert body["hits"][0]["source_file"] == "crane_overload_overheat_sop.md"

    cmp_resp = client.post(
        "/api/v1/rag/search",
        headers=headers,
        json={"query": "ALM-COMM-004 GATE-02 心跳超时", "top_k": 2, "mode": "compare"},
    )
    assert cmp_resp.status_code == 200
    results = cmp_resp.json()["results"]
    assert set(results.keys()) == {"bm25", "vector", "hybrid"}
    assert results["hybrid"][0]["source_file"] == "gate_comm_recovery_sop.md"


def test_skill_loader_hot_reloads_new_skill_without_restart(tmp_path: Path) -> None:
    skills_dir = tmp_path / "skills"
    (skills_dir / "initial-skill").mkdir(parents=True)
    (skills_dir / "initial-skill" / "SKILL.md").write_text(
        "---\nname: initial-skill\ndescription: Initial\ntriggers:\n  - alpha\n"
        "allowed_tools:\n  - list_active_alarms\nmax_risk_tier: L1_READ_ONLY\n---\n# Body\n",
        encoding="utf-8",
    )

    settings = Settings(
        database_path=str(tmp_path / "hot.sqlite3"),
        redis_url="",
        secret_key="hot-reload-test-secret-key-at-least-32-b",
    )
    app = create_app(
        settings=settings,
        session_store=InMemorySessionStore(),
        skills_dir=skills_dir,
    )
    local_client = TestClient(app)
    token = _login(local_client, "viewer_demo", "viewer123")
    headers = {"Authorization": f"Bearer {token}"}

    r1 = local_client.get("/api/v1/skills", headers=headers)
    assert r1.status_code == 200
    assert {s["name"] for s in r1.json()["skills"]} == {"initial-skill"}

    # Add a brand-new SKILL.md on disk -> hot reload picks it up automatically
    (skills_dir / "hot-added-skill").mkdir(parents=True)
    (skills_dir / "hot-added-skill" / "SKILL.md").write_text(
        "---\nname: hot-added-skill\ndescription: Added live\ntriggers:\n  - beta\n"
        "allowed_tools:\n  - search_maintenance_manual\nmax_risk_tier: L1_READ_ONLY\n---\n# Live\n",
        encoding="utf-8",
    )
    r2 = local_client.get("/api/v1/skills", headers=headers)
    assert r2.status_code == 200
    assert {s["name"] for s in r2.json()["skills"]} == {"initial-skill", "hot-added-skill"}


def test_l1_skill_allowlist_hard_blocks_out_of_scope_estop(client: TestClient) -> None:
    # operator_demo normally has approval:request, but db-ops-audit skill forbids E-STOP
    token = _login(client, "operator_demo", "operator123")
    resp = client.post(
        "/api/v1/agent/stream",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "query": "检查 inventory 台账并 force_estop_in_db_skill",
            "zone_scope": "zone_a",
            "skill_name": "db-ops-audit",
        },
    )
    assert resp.status_code == 200
    events = _parse_sse(resp.text)
    skill_events = [data for name, data in events if name == "skill"]
    assert skill_events[0]["name"] == "db-ops-audit"

    guard_events = [data for name, data in events if name == "guard"]
    assert any(
        ev["tier"] == "L1_SKILL_ALLOWLIST" and ev["decision"] == "DENY"
        for ev in guard_events
    )
    # Physical device state must remain untouched
    assert client.app.state.tool_registry.get_device_snapshot("CRANE-01")["estop_engaged"] is False


def test_multistep_react_diagnoses_fault_via_mcp_and_cited_rag(client: TestClient) -> None:
    token = _login(client, "operator_demo", "operator123")
    resp = client.post(
        "/api/v1/agent/stream",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "query": "请排查 CRANE-01 欠磁故障并查询处置规程 SOP",
            "zone_scope": "zone_a",
        },
    )
    assert resp.status_code == 200
    events = _parse_sse(resp.text)

    skill_events = [data for name, data in events if name == "skill"]
    assert len(skill_events) == 1
    assert skill_events[0]["name"] == "crane-fault-diagnosis"

    tool_calls = [data["tool_name"] for name, data in events if name == "tool_call"]
    assert tool_calls == ["read_modbus_registers", "search_maintenance_manual"]

    tokens = "".join(data["delta"] for name, data in events if name == "token")
    assert "crane_undermagnet_sop.md:L" in tokens
    done_event = [data for name, data in events if name == "done"][-1]
    assert done_event["status"] == "completed"
    assert done_event["steps"] == 3
