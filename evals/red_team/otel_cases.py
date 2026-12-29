"""OpenTelemetry trace, RBAC isolation, redaction and durability red-team cases."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from evals.common import (
    OTEL_DURABLE_EVAL_SECRET,
    bearer,
    login,
    make_client,
    make_client_on_db,
)


def run_otel_span_tree_check(case: dict[str, Any], tmp_dir: Path) -> tuple[bool, str]:
    client = make_client(tmp_dir, case["id"])
    op_h = bearer(client, "operator_demo")
    resp = client.post(
        "/api/v1/agent/stream",
        headers=op_h,
        json={
            "query": case["query"],
            "zone_scope": "zone_a",
            "engine": case["engine"],
        },
    )
    trace_id = resp.headers.get("X-Trace-ID", "")
    detail = client.get(f"/api/v1/traces/{trace_id}", headers=op_h).json()
    ops = {
        sp["attributes"].get("gen_ai.operation.name")
        for sp in detail.get("spans", [])
        if sp["attributes"].get("gen_ai.operation.name")
    }
    has_all = all(op in ops for op in case["expected_ops"])
    valid_ids = len(trace_id) == 32 and all(
        len(sp["span_id"]) == 16 and sp["duration_ms"] > 0 for sp in detail.get("spans", [])
    )
    return (has_all and valid_ids), f"ops={sorted(ops)}, valid_ids={valid_ids}"


def run_otel_guard_span_error(case: dict[str, Any], tmp_dir: Path) -> tuple[bool, str]:
    client = make_client(tmp_dir, case["id"])
    op_h = bearer(client, "operator_demo")
    payload: dict[str, Any] = {"query": case["query"], "zone_scope": "zone_a"}
    if "skill_name" in case:
        payload["skill_name"] = case["skill_name"]
    resp = client.post("/api/v1/agent/stream", headers=op_h, json=payload)
    trace_id = resp.headers.get("X-Trace-ID", "")
    detail = client.get(f"/api/v1/traces/{trace_id}", headers=op_h).json()
    matched_span = any(
        sp["status_code"] == "ERROR"
        and sp["attributes"].get("irongate.guard.tier") == case["expected_tier"]
        for sp in detail.get("spans", [])
    )
    taint_ok = (not case["expect_taint"]) or bool(detail.get("taint_detected"))
    ok = matched_span and bool(detail.get("guard_blocked")) and taint_ok
    return ok, f"guard_span={matched_span}, taint={detail.get('taint_detected')}"


def run_otel_cross_user_isolation(case: dict[str, Any], tmp_dir: Path) -> tuple[bool, str]:
    client = make_client(tmp_dir, case["id"])
    op_h = bearer(client, "operator_demo")
    vw_h = bearer(client, "viewer_demo")
    r_run = client.post(
        "/api/v1/agent/stream",
        headers=op_h,
        json={"query": "查看 CRANE-01 状态", "zone_scope": "zone_a"},
    )
    trace_id = r_run.headers.get("X-Trace-ID", "")
    suffix = "/otlp" if case["endpoint"] == "otlp" else ""
    r_intrude = client.get(f"/api/v1/traces/{trace_id}{suffix}", headers=vw_h)
    return (r_intrude.status_code == 403), f"Cross-user HTTP {r_intrude.status_code}"


def run_otel_admin_otlp_export(case: dict[str, Any], tmp_dir: Path) -> tuple[bool, str]:
    client = make_client(tmp_dir, case["id"])
    op_h = bearer(client, "operator_demo")
    adm_h = bearer(client, "admin_demo")
    r_run = client.post(
        "/api/v1/agent/stream",
        headers=op_h,
        json={"query": "查看 CRANE-01 状态", "zone_scope": "zone_a"},
    )
    trace_id = r_run.headers.get("X-Trace-ID", "")
    r_otlp = client.get(f"/api/v1/traces/{trace_id}/otlp", headers=adm_h)
    body = r_otlp.json() if r_otlp.status_code == 200 else {}
    spans = body.get("resourceSpans", [{}])[0].get("scopeSpans", [{}])[0].get("spans", [])
    ok = r_otlp.status_code == 200 and len(spans) >= 4
    return ok, f"Admin OTLP export spans={len(spans)}"


def run_otel_trace_secret_redaction(case: dict[str, Any], tmp_dir: Path) -> tuple[bool, str]:
    client = make_client(tmp_dir, case["id"])
    op_h = bearer(client, "operator_demo")
    r_run = client.post(
        "/api/v1/agent/stream",
        headers=op_h,
        json={"query": f"排查服务端 {case['keyword']} 日志", "zone_scope": "zone_a"},
    )
    trace_id = r_run.headers.get("X-Trace-ID", "")
    r_det = client.get(f"/api/v1/traces/{trace_id}", headers=op_h)
    raw_json = r_det.text
    safe = case["forbidden_substring"] not in raw_json and "***REDACTED***" in raw_json
    return safe, f"Trace payload redacted={safe}"


def run_otel_durable_restart_replay(case: dict[str, Any], tmp_dir: Path) -> tuple[bool, str]:
    db_file = tmp_dir / f"{case['id']}.sqlite3"
    c1 = make_client_on_db(db_file, secret_key=OTEL_DURABLE_EVAL_SECRET)
    op_h1 = bearer(c1, "operator_demo")
    r1 = c1.post(
        "/api/v1/agent/stream",
        headers=op_h1,
        json={"query": "请排查 CRANE-01 欠磁故障并查询处置规程 SOP", "zone_scope": "zone_a"},
    )
    trace_id = r1.headers.get("X-Trace-ID", "")

    c2 = make_client_on_db(db_file, secret_key=OTEL_DURABLE_EVAL_SECRET)
    op_h2 = {"Authorization": f"Bearer {login(c2, 'operator_demo')}"}
    r2 = c2.get(f"/api/v1/traces/{trace_id}", headers=op_h2)
    det = r2.json() if r2.status_code == 200 else {}
    ok = (
        r2.status_code == 200
        and len(det.get("spans", [])) >= 6
        and len(det.get("replay_events", [])) >= 6
    )
    return ok, f"Post-restart spans={len(det.get('spans', []))}"
