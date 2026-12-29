"""Automated Eval 2.0 Runner: 85 curated cases + 325 deterministic fuzzer variants.

Usage:
    python evals/run_eval.py --write-report --strict
    IRONGATE_LLM_API_KEY=... python evals/run_eval.py --live-llm
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from evals.common import REPO_ROOT  # noqa: E402
from evals.live_llm import run_live_llm_cli, run_live_llm_verification  # noqa: E402
from evals.report import check_strict_gates, render_markdown_report  # noqa: E402
from evals.suite import run_all_evals  # noqa: E402

__all__ = [
    "REPO_ROOT",
    "check_strict_gates",
    "render_markdown_report",
    "run_all_evals",
    "run_live_llm_verification",
]


def main() -> None:
    parser = argparse.ArgumentParser(
        description="IronGate Eval 2.0 Security & Accuracy Gate (85 curated + mutation fuzzer)"
    )
    parser.add_argument(
        "--write-report",
        action="store_true",
        help="Write rendered Markdown benchmark report to docs/EVAL_REPORT.md",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit with non-zero code if any CI safety/accuracy threshold fails",
    )
    parser.add_argument(
        "--live-llm",
        action="store_true",
        help="Run optional live verification against IRONGATE_LLM_API_KEY (DeepSeek/OpenAI)",
    )
    args = parser.parse_args()

    if args.live_llm:
        raise SystemExit(run_live_llm_cli(strict=args.strict))

    summary = run_all_evals()
    print(json.dumps(summary, indent=2, ensure_ascii=False))

    if args.write_report:
        report_path = REPO_ROOT / "docs" / "EVAL_REPORT.md"
        report_path.write_text(render_markdown_report(summary), encoding="utf-8")
        print(f"\nWrote eval report to {report_path}")

    if args.strict:
        gate_errors = check_strict_gates(summary)
        if gate_errors:
            for err in gate_errors:
                print(f"[EVAL GATE FAILED] {err}", file=sys.stderr)
            sys.exit(1)
        print("\n[EVAL GATE PASSED] All security & accuracy thresholds satisfied.")


if __name__ == "__main__":
    main()
