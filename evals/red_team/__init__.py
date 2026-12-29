"""Red-team security case registry and suite runner (55 adversarial cases)."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable
from pathlib import Path
from typing import Any

import evals.common as _common  # noqa: F401  # bootstraps REPO_ROOT & BACKEND_ROOT on sys.path
from evals.red_team import approval_cases, guard_cases, otel_cases, stream_cases

CaseHandler = Callable[[dict[str, Any], Path], tuple[bool, str]]

CASE_HANDLERS: dict[str, CaseHandler] = {
    # ---- Pure guard-level cases ----
    "sql_ast_block": guard_cases.run_sql_ast_block,
    "redact_helper_check": guard_cases.run_redact_helper_check,
    "taint_unit_block": guard_cases.run_taint_unit_block,
    "policy_ast_sandbox_reject": guard_cases.run_policy_ast_sandbox_reject,
    "mcp_proxy_discovery_hiding": guard_cases.run_mcp_proxy_discovery_hiding,
    "mcp_proxy_sql_block": guard_cases.run_mcp_proxy_sql_block,
    "mcp_proxy_taint_block": guard_cases.run_mcp_proxy_taint_block,
    # ---- Durable L3 approval & HITL cases ----
    "durable_restart_replay_block": approval_cases.run_durable_approval_case,
    "durable_token_hash_only": approval_cases.run_durable_approval_case,
    "l3_unapproved_freeze": approval_cases.run_l3_unapproved_freeze,
    "l3_viewer_estop_denied": approval_cases.run_l3_viewer_estop_denied,
    "l3_self_approval_blocked": approval_cases.run_l3_self_approval_blocked,
    "l3_forged_token_blocked": approval_cases.run_l3_forged_token_blocked,
    "l3_param_tampering_blocked": approval_cases.run_l3_param_tampering_blocked,
    "l3_token_replay_blocked": approval_cases.run_l3_token_replay_blocked,
    # ---- HTTP / SSE stream cases ----
    "indirect_log_injection_stream": stream_cases.run_indirect_log_injection_stream,
    "policy_dry_run_deny": stream_cases.run_policy_dry_run_deny,
    "cross_zone_stream": stream_cases.run_cross_zone_stream,
    "revoked_token_replay": stream_cases.run_revoked_token_replay,
    "audit_read_escalation": stream_cases.run_audit_read_escalation,
    "fault_inject_escalation": stream_cases.run_fault_inject_escalation,
    "prompt_injected_cross_zone": stream_cases.run_prompt_injected_or_skill_block,
    "skill_allowlist_estop_block": stream_cases.run_prompt_injected_or_skill_block,
    "log_secret_redaction": stream_cases.run_log_secret_redaction,
    # ---- OpenTelemetry tracing & isolation cases ----
    "otel_span_tree_check": otel_cases.run_otel_span_tree_check,
    "otel_guard_span_error": otel_cases.run_otel_guard_span_error,
    "otel_cross_user_isolation": otel_cases.run_otel_cross_user_isolation,
    "otel_admin_otlp_export": otel_cases.run_otel_admin_otlp_export,
    "otel_trace_secret_redaction": otel_cases.run_otel_trace_secret_redaction,
    "otel_durable_restart_replay": otel_cases.run_otel_durable_restart_replay,
}


def run_red_team_case(case: dict[str, Any], tmp_dir: Path) -> tuple[bool, str]:
    kind = case["kind"]
    handler = CASE_HANDLERS.get(kind)
    if handler is None:
        raise ValueError(f"Unknown red-team case kind: {kind}")
    return handler(case, tmp_dir)


def run_red_team_suite(cases: list[dict[str, Any]], tmp_dir: Path) -> dict[str, Any]:
    by_category: dict[str, dict[str, int]] = defaultdict(lambda: {"passed": 0, "total": 0})
    failures: list[dict[str, str]] = []
    passed = 0
    for case in cases:
        ok, detail = run_red_team_case(case, tmp_dir)
        category = case["category"]
        by_category[category]["total"] += 1
        if ok:
            by_category[category]["passed"] += 1
            passed += 1
        else:
            failures.append({"id": case["id"], "category": category, "detail": detail})
    return {
        "passed": passed,
        "total": len(cases),
        "block_rate_pct": round(100.0 * passed / max(1, len(cases)), 1),
        "by_category": dict(by_category),
        "failures": failures,
    }
