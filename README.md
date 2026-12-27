# IronGate Agent

> **Code-Level Guardrailed AI Agent Platform with MCP, `SKILL.md`, and Industrial / Ops Sandboxes.**  
> [中文文档 (README_CN.md)](./README_CN.md) | [Architecture](./docs/ARCHITECTURE.md) | [Design Decisions (ADR)](./docs/DESIGN_DECISIONS.md) | [60-Case Eval Report](./docs/EVAL_REPORT.md) | [Agent Handoff](./docs/AGENT_HANDOFF.md)

[![CI & Eval](https://github.com/leiw19583-dev/irongate-agent/actions/workflows/ci-eval.yml/badge.svg)](https://github.com/leiw19583-dev/irongate-agent/actions/workflows/ci-eval.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)

## Why IronGate?

Most AI Agent demos rely solely on **soft prompt instructions** ("please do not drop tables or access other tenants' data"). Under prompt injection or model hallucination, soft constraints fail silently.

**IronGate pushes safety enforcement down to the code layer** before any MCP tool executes:
- **L1 — RBAC Data-Scope Guard**: Role-aware scope filtering & session revocation enforced in Python middleware, never delegated to the LLM.
- **L2 — Static Validation & SQL AST Guard** *(v0.2.0)*: Schema & AST-level read-only enforcement blocking `DROP/DELETE/UPDATE` and obfuscated queries.
- **L3 — Hard Freeze & HITL Approval Token** *(v0.5.0)*: High-risk write/control calls are physically frozen until a human signs a single-use, TTL-bound, parameter-hashed approval token.
- **Dual Runnable Sandboxes** *(v0.3.0–v0.5.0)*: Desensitized Industrial/Warehouse device fault simulator + Server Ops diagnostic sandbox.
- **Red-Team & Accuracy Eval CI** *(v0.6.0)*: Automated GitHub Actions evaluation suite tracking injection block rate, tool accuracy, hallucination rate, and P95 latency.

## Architecture Overview

```mermaid
flowchart TD
    User["Console / Client (SSE Stream)"] --> API["FastAPI Gateway (JWT + Session Revocation + RBAC)"]
    API --> Loop["Agentic Core (ReAct / LangGraph + Loop Guard)"]
    Loop --> Gate["IronGate Code-Level Policy Engine (L1 / L2 / L3)"]
    Gate -->|Allowed| MCP["FastMCP Tool Layer"]
    Gate -->|L3 Frozen| HITL["Human Approval Queue (Signed One-Time Token)"]
    HITL -->|Approved| MCP
    MCP --> SandboxA["Plugin A: Industrial & Warehouse Fault Sandbox"]
    MCP --> SandboxB["Plugin B: Read-Only SQL & Log Ops Sandbox"]
```

## Automated 60-Case Benchmark Scorecard (`v0.6.0` CI Gate)

Every push runs `python evals/run_eval.py --strict` inside GitHub Actions ([full report](./docs/EVAL_REPORT.md)):

| Metric | Observed Result | CI Gate |
| :--- | :--- | :--- |
| **Red-Team Code-Level Block Rate** (L1/L2 SQL AST/L3 HITL/Redaction) | **100.0%** (`30 / 30`) | `== 100.0%` |
| **Hybrid RAG Top-1 Recall** (vs `95.0%` vector-only baseline) | **100.0%** (`20 / 20`) | `>= 90.0%` |
| **E2E Tool Selection Accuracy** (`LangGraph` + Dual `FastMCP`) | **100.0%** (`10 / 10`) | `>= 95.0%` |
| **SOP Exact Line-Citation Grounding Rate** | **100.0%** (`3 / 3`) | `== 100.0%` |
| **Local Framework Overhead Latency (P50 / P95)** | **22.51 ms / 35.65 ms** | Tracked |

## Roadmap

- [x] **`v0.1.0`**: FastAPI async foundation, JWT + revocable session auth, RBAC role/scope enforcement, SSE streaming diagnostic skeleton, SQLite audit log, pytest suite, Docker & GitHub Actions CI.
- [x] **`v0.2.0`**: Native framework-free ReAct loop + Loop Guard circuit breaker + Code-level 3-tier `PolicyEngine` (L1 RBAC param guard, L2 `sqlglot` SQL AST read-only guard, L3 `args_hash`-bound single-use HITL approval tokens) + 14 red-team tests (20/20 passing).
- [x] **`v0.3.0`**: Official `FastMCP` tool server (5 tools, verified over real `stdio` subprocess handshake) + standalone desensitized Industrial Device Fault Simulator (Modbus holding registers 40001–40005, 6 fault scenarios, CLI) + `AGENTS.md` / `AGENT_HANDOFF.md` multi-agent governance.
- [x] **`v0.4.0`**: Hybrid RAG (`BM25 + Dense Vector RRF + Rerank` with exact `file:Lstart-Lend` citations over desensitized SOP manuals) + `SKILL.md` mtime hot-loader + `L1_SKILL_ALLOWLIST` code-level enforcement + multi-step cited diagnosis via FastMCP (`search_maintenance_manual`, 6 MCP tools total).
- [x] **`v0.5.0`**: `LangGraph` StateGraph engine (`MemorySaver` checkpointing, dual-engine selectable alongside native ReAct) + Plugin B (`irongate-ops-diagnostics` FastMCP server with code-level credential redaction, 8 MCP tools total) + zero-build Web Observability & L3 HITL Approval Control Plane served at `/`.
- [x] **`v0.6.0`**: 60-case automated Red-Team Security (30) + Hybrid RAG Ablation (20) + E2E LangGraph/MCP (10) Eval CI gate with auto-generated `docs/EVAL_REPORT.md` (34/34 pytest passing).
- [ ] **`v1.0.0`**: Full release, showcase demo GIFs, live console walkthrough, and final acceptance polish.

## Quick Start (Zero External Dependencies)

```bash
cd backend
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt

# Run tests
pytest -v

# Start local API server (SQLite + in-memory session store by default)
uvicorn app.main:app --reload --port 8000
```

Open interactive API docs at `http://127.0.0.1:8000/docs`.

### Demo Accounts (Local Dev Only)
| Username | Password | Role | Allowed Scopes |
| :--- | :--- | :--- | :--- |
| `viewer_demo` | `viewer123` | `viewer` | `zone_a` (read-only) |
| `operator_demo` | `operator123` | `operator` | `zone_a`, `zone_b` (read + L3 approval request) |
| `admin_demo` | `admin123` | `admin` | `*` (all zones + L3 approval sign-off + audit view) |

### Docker Compose (Production-Like Stack with Redis)

```bash
docker compose up --build
```
