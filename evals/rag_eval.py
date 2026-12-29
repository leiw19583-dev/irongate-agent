"""Retrieval-mode ablation suite: vector vs BM25 vs hybrid RRF over SOP manuals."""

from __future__ import annotations

from typing import Any

from app.rag.hybrid_retriever import HybridManualRetriever
from evals.common import REPO_ROOT


def run_rag_suite(rag_cases: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    retriever = HybridManualRetriever(REPO_ROOT / "sandboxes" / "manuals")
    rag_metrics: dict[str, dict[str, Any]] = {}
    for mode in ("vector", "bm25", "hybrid"):
        top1 = 0
        top3 = 0
        exact_top1 = 0
        exact_total = 0
        colloq_top1 = 0
        colloq_total = 0
        for case in rag_cases:
            hits = retriever.search(case["query"], top_k=3, mode=mode)
            files = [h.source_file for h in hits]
            exp_file = case["expected_file"]
            hit1 = bool(files) and files[0] == exp_file
            hit3 = exp_file in files
            if hit1:
                top1 += 1
            if hit3:
                top3 += 1
            if case["type"] == "exact_code":
                exact_total += 1
                if hit1:
                    exact_top1 += 1
            else:
                colloq_total += 1
                if hit1:
                    colloq_top1 += 1

        total_rag = len(rag_cases)
        rag_metrics[mode] = {
            "top1_hits": top1,
            "top3_hits": top3,
            "total": total_rag,
            "recall_at_1_pct": round(100.0 * top1 / total_rag, 1),
            "recall_at_3_pct": round(100.0 * top3 / total_rag, 1),
            "exact_code_top1_pct": round(100.0 * exact_top1 / max(1, exact_total), 1),
            "colloquial_top1_pct": round(100.0 * colloq_top1 / max(1, colloq_total), 1),
        }
    return rag_metrics
