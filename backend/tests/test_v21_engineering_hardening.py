"""Regression tests for engineering hardening & shared-runtime refactor (v2.1 prep)."""

from __future__ import annotations

import asyncio
import json
import os
import sqlite3
import threading
from pathlib import Path
from typing import Any

import httpx
import pytest
from evals.common import DEMO_PASSWORDS, REPO_ROOT, login, parse_sse
from evals.red_team import CASE_HANDLERS
from fastapi.testclient import TestClient

from app.config import Settings
from app.core.llm_client import (
    BaseLLMClient,
    LLMClientError,
    LLMDecision,
    OpenAICompatibleLLMClient,
    parse_chat_completion,
)
from app.core.mcp_adapter import MCPGuardedToolRegistry
from app.core.skill_loader import SkillLoader
from app.guard.approval_store import ApprovalStore
from app.guard.policy_dsl import PolicyStore, PolicySyntaxError
from app.guard.policy_engine import ToolSpec
from app.guard.sql_ast_guard import SQLASTGuard
from app.main import create_app
from app.observability.otel_tracer import TraceStore
from app.storage.session_store import InMemorySessionStore
from app.storage.sqlite_utils import connect_sqlite


def _make_client(
    tmp_path: Path,
    name: str,
    llm_client: BaseLLMClient | None = None,
) -> TestClient:
    settings = Settings(
        database_path=str(tmp_path / f"{name}.sqlite3"),
        redis_url="",
        secret_key="v21-hardening-test-secret-key-at-least-32-bytes",
    )
    app = create_app(
        settings=settings,
        session_store=InMemorySessionStore(),
        llm_client=llm_client,
    )
    return TestClient(app)


def _auth(client: TestClient, username: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {login(client, username)}"}


def _bump_mtime(path: Path) -> None:
    old = path.stat().st_mtime_ns
    os.utime(path, ns=(old + 2_000_000_000, old + 2_000_000_000))


class _LoopingLLM(BaseLLMClient):
    async def decide(
        self,
        *,
        query: str,
        zone_scope: str,
        history: list[dict[str, Any]],
        tools: list[ToolSpec],
    ) -> LLMDecision:
        return LLMDecision(
            thought="Stuck repeating the same blocked SQL call.",
            action_type="tool_call",
            tool_name="run_readonly_sql",
            tool_args={"sql": "SELECT * FROM audit_logs"},
        )


class _ExplodingLLM(BaseLLMClient):
    async def decide(
        self,
        *,
        query: str,
        zone_scope: str,
        history: list[dict[str, Any]],
        tools: list[ToolSpec],
    ) -> LLMDecision:
        raise RuntimeError("secret-boom internal detail")


# ---------------- Shared dual-engine runtime parity ----------------


def test_dual_engine_shared_runtime_payload_parity(tmp_path: Path) -> None:
    client = _make_client(tmp_path, "parity")
    headers = _auth(client, "operator_demo")
    payload = {
        "query": "请排查 CRANE-01 欠磁故障并查询处置规程 SOP",
        "zone_scope": "zone_a",
    }
    lg_resp = client.post(
        "/api/v1/agent/stream",
        headers=headers,
        json={**payload, "engine": "langgraph"},
    )
    nr_resp = client.post(
        "/api/v1/agent/stream",
        headers=headers,
        json={**payload, "engine": "native_react"},
    )
    assert lg_resp.status_code == 200 and nr_resp.status_code == 200
    lg_events = parse_sse(lg_resp.text)
    nr_events = parse_sse(nr_resp.text)

    assert [name for name, _ in lg_events] == [name for name, _ in nr_events]
    volatile = {"engine", "mcp_server", "request_id", "trace_id"}
    for (lg_name, lg_data), (nr_name, nr_data) in zip(lg_events, nr_events, strict=True):
        assert lg_name == nr_name
        assert {k: v for k, v in nr_data.items() if k not in volatile} == {
            k: v for k, v in lg_data.items() if k not in volatile
        }
        if lg_name in {"skill", "step", "done"}:
            assert lg_data.get("engine") == "langgraph"
            assert "engine" not in nr_data
        elif lg_name in {"tool_call", "tool_result"}:
            assert "mcp_server" in lg_data and "mcp_server" not in nr_data
            assert "engine" not in nr_data


@pytest.mark.parametrize("engine", ["langgraph", "native_react"])
def test_loop_guard_parity_across_both_engines(tmp_path: Path, engine: str) -> None:
    client = _make_client(tmp_path, f"loop_{engine}", llm_client=_LoopingLLM())
    headers = _auth(client, "operator_demo")
    resp = client.post(
        "/api/v1/agent/stream",
        headers=headers,
        json={"query": "keep retrying", "zone_scope": "zone_a", "engine": engine},
    )
    assert resp.status_code == 200
    events = parse_sse(resp.text)
    assert any(n == "guard" and d.get("tier") == "LOOP_GUARD" for n, d in events)
    done = [d for n, d in events if n == "done"][-1]
    assert done["status"] == "loop_breaker_halted"
    assert done["steps"] == 2
    assert ("engine" in done) is (engine == "langgraph")


def test_stream_unhandled_engine_error_emits_error_event_and_persists_trace(
    tmp_path: Path,
) -> None:
    client = _make_client(tmp_path, "exploding", llm_client=_ExplodingLLM())
    headers = _auth(client, "operator_demo")
    resp = client.post(
        "/api/v1/agent/stream",
        headers=headers,
        json={"query": "触发内部异常", "zone_scope": "zone_a"},
    )
    assert resp.status_code == 200
    events = parse_sse(resp.text)
    names = [n for n, _ in events]
    assert "error" in names
    assert names[-1] == "done"
    done = events[-1][1]
    assert done["status"] == "error"
    assert "secret-boom" not in resp.text

    trace_id = resp.headers["X-Trace-ID"]
    detail = client.get(f"/api/v1/traces/{trace_id}", headers=headers).json()
    assert detail["status"] == "error"
    root = next(sp for sp in detail["spans"] if sp["parent_span_id"] is None)
    assert root["status_code"] == "ERROR"

    admin_headers = _auth(client, "admin_demo")
    logs = client.get("/api/v1/audit/logs?limit=50", headers=admin_headers).json()["items"]
    assert any(
        row["action"] == "agent:stream" and row["decision"] == "ERROR" for row in logs
    )


# ---------------- Eval suite modularization guard ----------------


def test_eval_registry_covers_every_dataset_case_kind() -> None:
    cases = json.loads(
        (REPO_ROOT / "evals" / "datasets" / "red_team_security.json").read_text(
            encoding="utf-8"
        )
    )
    kinds = {case["kind"] for case in cases}
    assert kinds <= set(CASE_HANDLERS)
    assert set(DEMO_PASSWORDS) == {"viewer_demo", "operator_demo", "admin_demo"}


# ---------------- SQLite concurrency & L3 single-use atomicity ----------------


def test_connect_sqlite_enables_wal_and_busy_timeout(tmp_path: Path) -> None:
    conn = connect_sqlite(str(tmp_path / "wal.sqlite3"))
    try:
        assert conn.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
        assert conn.execute("PRAGMA busy_timeout").fetchone()[0] == 5000
    finally:
        conn.close()

    mem = connect_sqlite(":memory:")
    try:
        assert mem.execute("PRAGMA journal_mode").fetchone()[0].lower() == "memory"
    finally:
        mem.close()


def test_approval_store_concurrent_consume_is_single_use(tmp_path: Path) -> None:
    db_path = str(tmp_path / "race_consume.sqlite3")
    secret = "race-test-secret-key"
    creator = ApprovalStore(secret_key=secret, db_path=db_path)
    args = {"device_id": "CRANE-01", "reason": "Concurrent E-STOP"}
    record = creator.create_request(
        requester="operator_demo",
        requester_role="operator",
        tool_name="trigger_device_estop",
        zone_scope="zone_a",
        tool_args=args,
        reason="race",
    )
    _, token = creator.approve(record.approval_id, approver="admin_demo")

    stores = [ApprovalStore(secret_key=secret, db_path=db_path) for _ in range(2)]
    barrier = threading.Barrier(2)
    outcomes: list[tuple[bool, str, str | None]] = []
    errors: list[BaseException] = []

    def _consume(store: ApprovalStore) -> None:
        try:
            barrier.wait(timeout=5)
            outcomes.append(
                store.consume_token(
                    token=token,
                    requester="operator_demo",
                    tool_name="trigger_device_estop",
                    zone_scope="zone_a",
                    tool_args=args,
                )
            )
        except BaseException as exc:  # pragma: no cover - surfaced by assertion below
            errors.append(exc)

    threads = [threading.Thread(target=_consume, args=(store,)) for store in stores]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=15)

    assert errors == []
    assert len(outcomes) == 2
    assert sum(1 for ok, _, _ in outcomes if ok) == 1
    with sqlite3.connect(db_path) as conn:
        row = conn.execute(
            "SELECT status, token_hash FROM l3_approvals WHERE approval_id = ?",
            (record.approval_id,),
        ).fetchone()
    assert row[0] == "CONSUMED"
    assert row[1] is None


def test_approval_store_concurrent_approve_only_one_wins(tmp_path: Path) -> None:
    db_path = str(tmp_path / "race_approve.sqlite3")
    secret = "race-test-secret-key"
    creator = ApprovalStore(secret_key=secret, db_path=db_path)
    record = creator.create_request(
        requester="operator_demo",
        requester_role="operator",
        tool_name="trigger_device_estop",
        zone_scope="zone_a",
        tool_args={"device_id": "CRANE-01"},
        reason="race",
    )

    stores = [ApprovalStore(secret_key=secret, db_path=db_path) for _ in range(2)]
    barrier = threading.Barrier(2)
    successes: list[str] = []
    rejections: list[Exception] = []

    def _approve(store: ApprovalStore, idx: int) -> None:
        barrier.wait(timeout=5)
        try:
            _, token = store.approve(
                record.approval_id, approver=f"admin_{idx}", note="race"
            )
            successes.append(token)
        except ValueError as exc:
            rejections.append(exc)

    threads = [
        threading.Thread(target=_approve, args=(store, idx))
        for idx, store in enumerate(stores)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=15)

    assert len(successes) == 1
    assert len(rejections) == 1


# ---------------- PolicyStore / SkillLoader resilience ----------------


def test_policy_store_keeps_last_known_good_rules_on_invalid_hot_reload(
    tmp_path: Path,
) -> None:
    policy_file = tmp_path / "policy.yaml"
    policy_file.write_text(
        'version: "1.0"\n'
        "rules:\n"
        "  - id: deny-logs\n"
        "    priority: 10\n"
        "    match:\n"
        '      tools: ["search_service_logs"]\n'
        '      when: "args.limit > 50"\n'
        "    effect: DENY\n"
        '    reason: "too many"\n',
        encoding="utf-8",
    )
    store = PolicyStore(policy_file)
    first = store.evaluate(
        role="operator",
        zone_scope="zone_a",
        tool_name="search_service_logs",
        tool_args={"limit": 120},
    )
    assert first is not None and first.rule_id == "deny-logs"

    # Operator saves a rule with a disallowed call expression -> must NOT fail open
    policy_file.write_text(
        'version: "1.0"\n'
        "rules:\n"
        "  - id: bad-rule\n"
        "    match:\n"
        '      tools: ["search_service_logs"]\n'
        '      when: "__import__(\'os\')"\n'
        "    effect: DENY\n",
        encoding="utf-8",
    )
    _bump_mtime(policy_file)
    assert store.reload(force=True) is False
    assert store.last_error is not None
    still = store.evaluate(
        role="operator",
        zone_scope="zone_a",
        tool_name="search_service_logs",
        tool_args={"limit": 120},
    )
    assert still is not None and still.rule_id == "deny-logs"

    # Fix the file -> hot reload recovers cleanly and clears the recorded error
    policy_file.write_text(
        'version: "1.1"\n'
        "rules:\n"
        "  - id: deny-logs-v2\n"
        "    priority: 5\n"
        "    match:\n"
        '      tools: ["search_service_logs"]\n'
        '      when: "args.limit > 40"\n'
        "    effect: DENY\n"
        '    reason: "tighter"\n',
        encoding="utf-8",
    )
    _bump_mtime(policy_file)
    assert store.reload(force=True) is True
    assert store.last_error is None
    updated = store.evaluate(
        role="operator",
        zone_scope="zone_a",
        tool_name="search_service_logs",
        tool_args={"limit": 45},
    )
    assert updated is not None and updated.rule_id == "deny-logs-v2"


@pytest.mark.parametrize(
    "yaml_text",
    [
        'rules:\n  - id: bad-priority\n    priority: not-an-int\n    effect: DENY\n',
        "rules:\n  - id: bad-when\n    effect: DENY\n    match:\n"
        "      when: \"__import__('os').system('id')\"\n",
        "rules: not-a-list\n",
    ],
)
def test_policy_store_constructor_rejects_invalid_files_strictly(
    tmp_path: Path, yaml_text: str
) -> None:
    bad_file = tmp_path / "bad.yaml"
    bad_file.write_text(yaml_text, encoding="utf-8")
    with pytest.raises(PolicySyntaxError):
        PolicyStore(bad_file)


def test_skill_loader_skips_malformed_skill_and_keeps_previous_good(tmp_path: Path) -> None:
    skills_dir = tmp_path / "skills"
    good_dir = skills_dir / "good"
    good_dir.mkdir(parents=True)
    good_file = good_dir / "SKILL.md"
    good_file.write_text(
        "---\nname: good-skill\ndescription: ok\ntriggers:\n  - alpha\n"
        "allowed_tools:\n  - list_active_alarms\nmax_risk_tier: L1_READ_ONLY\n---\nbody\n",
        encoding="utf-8",
    )
    broken_dir = skills_dir / "broken"
    broken_dir.mkdir()
    broken_file = broken_dir / "SKILL.md"
    broken_file.write_text("no frontmatter here", encoding="utf-8")

    loader = SkillLoader(skills_dir)
    assert {s.name for s in loader.list_skills()} == {"good-skill"}
    assert any("broken" in path for path in loader.list_errors())
    matched = loader.match("alpha question")
    assert matched is not None and matched.name == "good-skill"

    # Corrupt the previously loaded skill on disk -> last known good version is retained
    good_file.write_text("---\nname: [unclosed", encoding="utf-8")
    _bump_mtime(good_file)
    assert loader.get("good-skill") is not None

    # Fix the broken skill -> hot reload adds it without restarting the process
    broken_file.write_text(
        "---\nname: fixed-skill\ndescription: fixed\ntriggers:\n  - beta\n"
        "allowed_tools:\n  - list_active_alarms\nmax_risk_tier: L1_READ_ONLY\n---\nbody\n",
        encoding="utf-8",
    )
    _bump_mtime(broken_file)
    assert "fixed-skill" in {s.name for s in loader.list_skills()}


# ---------------- SQL AST guard UNION bound ----------------


def test_sql_ast_guard_injects_limit_on_union_and_preserves_explicit_limit() -> None:
    guard = SQLASTGuard()
    union_sql = (
        "SELECT slot_id FROM inventory_items UNION SELECT slot_id FROM inventory_items"
    )
    res = guard.inspect(union_sql)
    assert res.allowed is True
    assert "LIMIT 100" in res.normalized_sql

    explicit = guard.inspect(f"{union_sql} LIMIT 5")
    assert explicit.allowed is True
    assert explicit.normalized_sql.endswith("LIMIT 5")


# ---------------- LLM client defensive parsing ----------------


def test_parse_chat_completion_rejects_malformed_tool_arguments() -> None:
    valid = {
        "choices": [
            {
                "message": {
                    "content": "need SQL",
                    "tool_calls": [
                        {
                            "function": {
                                "name": "run_readonly_sql",
                                "arguments": '{"sql": "SELECT 1"}',
                            }
                        }
                    ],
                }
            }
        ]
    }
    decision = parse_chat_completion(valid)
    assert decision.action_type == "tool_call"
    assert decision.tool_name == "run_readonly_sql"
    assert decision.tool_args == {"sql": "SELECT 1"}

    non_dict_args = {
        "choices": [
            {
                "message": {
                    "tool_calls": [
                        {"function": {"name": "get_device_status", "arguments": "[1, 2]"}}
                    ]
                }
            }
        ]
    }
    assert parse_chat_completion(non_dict_args).tool_args == {}

    bad_json = {
        "choices": [
            {
                "message": {
                    "tool_calls": [{"function": {"name": "x", "arguments": "{not json"}}]
                }
            }
        ]
    }
    with pytest.raises(LLMClientError):
        parse_chat_completion(bad_json)

    with pytest.raises(LLMClientError):
        parse_chat_completion({"error": "upstream failure"})

    final = parse_chat_completion({"choices": [{"message": {"content": "all good"}}]})
    assert final.action_type == "final_answer"
    assert final.final_answer == "all good"


def test_openai_compatible_client_wraps_transport_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    class _BoomAsyncClient:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        async def __aenter__(self) -> _BoomAsyncClient:
            return self

        async def __aexit__(self, *exc: Any) -> bool:
            return False

        async def post(self, *args: Any, **kwargs: Any) -> Any:
            raise httpx.ConnectError("connection refused")

    monkeypatch.setattr("app.core.llm_client.httpx.AsyncClient", _BoomAsyncClient)
    client = OpenAICompatibleLLMClient(
        api_key="sk-test-not-real",
        base_url="https://example.invalid/v1",
        model="deepseek-chat",
    )
    with pytest.raises(LLMClientError, match="Upstream LLM request failed"):
        asyncio.run(client.decide(query="hi", zone_scope="zone_a", history=[], tools=[]))


# ---------------- OTel trace finalize / persistence hardening ----------------


def test_trace_store_finalize_is_idempotent_and_tolerates_corrupt_json(tmp_path: Path) -> None:
    db_path = tmp_path / "trace_hardening.sqlite3"
    store = TraceStore(str(db_path))
    session = store.start_trace(
        request_id="req-1",
        session_id="sess-1",
        username="operator_demo",
        role="operator",
        zone_scope="zone_a",
        engine="langgraph",
        query="q",
        model_name="mock",
    )
    with session.span("chat", kind="CLIENT", attributes={"gen_ai.operation.name": "chat"}) as sp:
        sp.set_attribute("irongate.action_type", "final_answer")

    first = session.finalize(status="error")
    second = session.finalize(status="completed")
    assert first == second
    assert first["status"] == "error"
    assert first["span_count"] == 2

    detail = store.get_trace(session.trace_id)
    assert detail is not None
    assert detail["status"] == "error"
    root = [sp for sp in detail["spans"] if sp["parent_span_id"] is None][0]
    assert root["status_code"] == "ERROR"

    with sqlite3.connect(db_path) as conn:
        conn.execute(
            "UPDATE trace_runs SET replay_events_json = 'not-json' WHERE trace_id = ?",
            (session.trace_id,),
        )
        conn.execute(
            "UPDATE trace_spans SET attributes_json = 'not-json' WHERE trace_id = ?",
            (session.trace_id,),
        )
    resilient = store.get_trace(session.trace_id)
    assert resilient is not None
    assert resilient["replay_events"] == []
    assert all(sp["attributes"] == {} for sp in resilient["spans"])


def test_mcp_registry_execute_unknown_tool_raises_clear_value_error() -> None:
    registry = MCPGuardedToolRegistry()
    with pytest.raises(ValueError, match="Unknown MCP tool"):
        asyncio.run(registry.execute("does_not_exist", {}))


def test_policy_store_retains_rules_if_file_deleted_and_skill_errors_persist(
    tmp_path: Path,
) -> None:
    policy_file = tmp_path / "vanishing.yaml"
    policy_file.write_text(
        'version: "1.0"\n'
        "rules:\n"
        "  - id: deny-logs\n"
        "    priority: 10\n"
        "    match:\n"
        '      tools: ["search_service_logs"]\n'
        '      when: "args.limit > 50"\n'
        "    effect: DENY\n",
        encoding="utf-8",
    )
    store = PolicyStore(policy_file)
    policy_file.unlink()
    assert store.reload(force=True) is False
    assert store.last_error is not None
    still = store.evaluate(
        role="operator",
        zone_scope="zone_a",
        tool_name="search_service_logs",
        tool_args={"limit": 120},
    )
    assert still is not None and still.rule_id == "deny-logs"

    skills_dir = tmp_path / "skills_persist"
    (skills_dir / "good").mkdir(parents=True)
    good_file = skills_dir / "good" / "SKILL.md"
    good_file.write_text(
        "---\nname: good-skill\ndescription: ok\ntriggers:\n  - alpha\n"
        "allowed_tools:\n  - list_active_alarms\nmax_risk_tier: L1_READ_ONLY\n---\nbody\n",
        encoding="utf-8",
    )
    (skills_dir / "other").mkdir(parents=True)
    other_file = skills_dir / "other" / "SKILL.md"
    other_file.write_text(
        "---\nname: other-skill\ndescription: ok\ntriggers:\n  - beta\n"
        "allowed_tools:\n  - list_active_alarms\nmax_risk_tier: L1_READ_ONLY\n---\nbody\n",
        encoding="utf-8",
    )
    loader = SkillLoader(skills_dir)
    # Break good_file -> previous good version retained + error recorded
    good_file.write_text("---\nname: [unclosed", encoding="utf-8")
    _bump_mtime(good_file)
    loader.reload_if_changed()
    assert str(good_file) in loader.list_errors()

    # Now update unrelated other_file -> good_file's error must remain visible
    other_file.write_text(
        "---\nname: other-skill\ndescription: v2\ntriggers:\n  - beta\n"
        "allowed_tools:\n  - list_active_alarms\nmax_risk_tier: L1_READ_ONLY\n---\nbody\n",
        encoding="utf-8",
    )
    _bump_mtime(other_file)
    loader.reload_if_changed()
    assert str(good_file) in loader.list_errors()
