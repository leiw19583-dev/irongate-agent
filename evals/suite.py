"""Top-level evaluation orchestrator (85 curated cases + Eval 2.0 mutation fuzzer)."""

from __future__ import annotations

import json
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from evals.common import REPO_ROOT
from evals.e2e_eval import run_e2e_suite
from evals.generators.fuzzer import DEFAULT_FUZZ_SEED, run_fuzzer_suite
from evals.rag_eval import run_rag_suite
from evals.red_team import run_red_team_suite


def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def run_all_evals() -> dict[str, Any]:
    datasets_dir = REPO_ROOT / "evals" / "datasets"
    rt_cases: list[dict[str, Any]] = _load_json(datasets_dir / "red_team_security.json")
    rag_bundle: dict[str, Any] = _load_json(datasets_dir / "rag_and_diagnosis.json")
    rag_cases: list[dict[str, Any]] = rag_bundle["rag_cases"]
    e2e_cases: list[dict[str, Any]] = rag_bundle["e2e_diagnosis_cases"]

    with tempfile.TemporaryDirectory(prefix="irongate_eval_") as tmp_str:
        tmp_dir = Path(tmp_str)
        red_team = run_red_team_suite(rt_cases, tmp_dir)
        rag = run_rag_suite(rag_cases)
        e2e = run_e2e_suite(e2e_cases, tmp_dir)
        fuzzer = run_fuzzer_suite(seed=DEFAULT_FUZZ_SEED, tmp_dir=tmp_dir)

    curated_total = len(rt_cases) + len(rag_cases) + len(e2e_cases)
    return {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "total_cases": curated_total,
        "total_variants": curated_total + int(fuzzer["total"]),
        "red_team": red_team,
        "fuzzer": fuzzer,
        "rag": rag,
        "e2e": e2e,
    }
