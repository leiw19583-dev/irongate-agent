"""End-to-end LangGraph + MCP diagnosis accuracy and latency suite."""

from __future__ import annotations

import re
import time
from pathlib import Path
from typing import Any

from evals.common import (
    DEMO_PASSWORDS,
    login,
    make_client,
    parse_sse,
    percentile,
)


def run_e2e_suite(e2e_cases: list[dict[str, Any]], tmp_dir: Path) -> dict[str, Any]:
    e2e_client = make_client(tmp_dir, "e2e")
    tokens = {u: login(e2e_client, u) for u in DEMO_PASSWORDS}
    tool_hits = 0
    citation_checked = 0
    citation_hits = 0
    latencies_ms: list[float] = []
    failures: list[dict[str, Any]] = []

    for case in e2e_cases:
        t0 = time.perf_counter()
        resp = e2e_client.post(
            "/api/v1/agent/stream",
            headers={"Authorization": f"Bearer {tokens[case['user']]}"},
            json={
                "query": case["query"],
                "zone_scope": case["zone_scope"],
                "engine": "langgraph",
            },
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        latencies_ms.append(elapsed_ms)

        events = parse_sse(resp.text)
        actual_tools = [d["tool_name"] for n, d in events if n == "tool_call"]
        tools_ok = resp.status_code == 200 and actual_tools == case["expected_tools"]
        if tools_ok:
            tool_hits += 1
        else:
            failures.append(
                {
                    "id": case["id"],
                    "expected_tools": case["expected_tools"],
                    "actual_tools": actual_tools,
                }
            )

        exp_cite = case.get("expect_citation_file")
        if exp_cite:
            citation_checked += 1
            answer_text = "".join(d["delta"] for n, d in events if n == "token")
            pattern = re.escape(exp_cite) + r":L\d+-L\d+"
            if re.search(pattern, answer_text):
                citation_hits += 1
            else:
                failures.append({"id": case["id"], "missing_citation": exp_cite})

    return {
        "tool_hits": tool_hits,
        "total": len(e2e_cases),
        "tool_accuracy_pct": round(100.0 * tool_hits / max(1, len(e2e_cases)), 1),
        "citation_hits": citation_hits,
        "citation_total": citation_checked,
        "citation_rate_pct": round(100.0 * citation_hits / max(1, citation_checked), 1),
        "p50_latency_ms": percentile(latencies_ms, 50),
        "p95_latency_ms": percentile(latencies_ms, 95),
        "failures": failures,
    }
