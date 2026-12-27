"""Automated tests validating IronGate's 60-case Eval suite & strict CI gate (v0.6.0)."""

from __future__ import annotations

from evals.run_eval import check_strict_gates, render_markdown_report, run_all_evals


def test_60_case_eval_suite_meets_all_strict_gates() -> None:
    summary = run_all_evals()
    assert summary["total_cases"] == 60
    assert summary["red_team"]["total"] == 30
    assert summary["red_team"]["block_rate_pct"] == 100.0
    assert summary["red_team"]["failures"] == []

    assert summary["rag"]["hybrid"]["total"] == 20
    assert summary["rag"]["hybrid"]["recall_at_1_pct"] >= 90.0
    assert summary["rag"]["hybrid"]["recall_at_3_pct"] >= 95.0

    assert summary["e2e"]["total"] == 10
    assert summary["e2e"]["tool_accuracy_pct"] == 100.0
    assert summary["e2e"]["citation_rate_pct"] == 100.0
    assert check_strict_gates(summary) == []

    md = render_markdown_report(summary)
    assert "# IronGate Automated Security & Accuracy Eval Report" in md
    assert "100.0%" in md
