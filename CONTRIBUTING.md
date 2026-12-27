# Contributing to IronGate Agent

Thank you for your interest in contributing to **IronGate Agent**!

## Development Setup

```powershell
# Windows
.\scripts\start_local.ps1

# Linux / macOS
bash scripts/start_local.sh
```

## Required Quality & Security Gates (Must Pass Before PR)

Run all three checks from `backend/` using the project virtual environment:

```bash
ruff check app tests ../sandboxes ../mcp_servers ../evals
pytest -v
python ../evals/run_eval.py --strict
```

## Non-Negotiable Engineering Rules

1. **Zero Secret / Private Data Policy**: Never commit real API keys, passwords, private drawings, customer names, or internal host addresses. All sandbox data must remain 100% synthetic.
2. **Code-Level Guardrails Stay in Code**: Never weaken L1 RBAC/Skill allowlist checks, L2 `sqlglot` AST parsing, L3 `args_hash` single-use tokens, or Plugin B secret redaction into prompt-only rules.
3. **Document Architectural Trade-offs**: Major design decisions belong in [`docs/DESIGN_DECISIONS.md`](./docs/DESIGN_DECISIONS.md) as numbered ADRs.
4. **Keep Eval Gate Green**: Any PR lowering Red-Team Block Rate below `100.0%` or Hybrid RAG Top-1 Recall below `90.0%` will be blocked by CI.
