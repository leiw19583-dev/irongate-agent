# IronGate Agent

> **Code-Level Guardrailed AI Agent Platform with Official FastMCP, `SKILL.md`, LangGraph, Hybrid RAG, Dual Runnable Sandboxes & 60-Case Red-Team Eval CI.**  
> [中文文档 (README_CN.md)](./README_CN.md) | [Architecture](./docs/ARCHITECTURE.md) | [Design Decisions (12 ADRs)](./docs/DESIGN_DECISIONS.md) | [60-Case Eval Report](./docs/EVAL_REPORT.md) | [Interview Deep-Dive Q&A](./docs/INTERVIEW_QA.md) | [Changelog](./CHANGELOG.md)

[![CI & Eval](https://github.com/leiw19583-dev/irongate-agent/actions/workflows/ci-eval.yml/badge.svg)](https://github.com/leiw19583-dev/irongate-agent/actions/workflows/ci-eval.yml)
[![Release](https://img.shields.io/badge/release-v1.0.0-brightgreen.svg)](https://github.com/leiw19583-dev/irongate-agent/releases/tag/v1.0.0)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)

---

## Why IronGate?

Most AI Agent demos rely solely on **soft system-prompt instructions** (*"please do not drop tables, leak credentials, or trigger high-risk commands"*). Under prompt injection or hallucination, soft constraints fail silently.

**IronGate enforces deterministic safety rules in Python code before any MCP tool executes**:
- **L1 — RBAC, Session Revocation & `SKILL.md` Tool Allowlist**: Logout immediately invalidates tokens (`401`); cross-zone arguments and out-of-scope tools under read-only skills (`db-ops-audit`) are physically blocked in `PolicyEngine`.
- **L2 — `sqlglot` SQL AST Read-Only Guard**: Parses full SQL ASTs (replacing fragile regex) to block stacked queries, obfuscated `DROP/DELETE/UPDATE`, `PRAGMA`, and sensitive tables (`audit_logs`, `sqlite_master`), auto-enforcing `LIMIT 100`.
- **L3 — Physical Freeze & Signed One-Time HITL Tokens**: High-risk device control (`trigger_device_estop`) freezes at code layer until an `admin` signs a TTL-bound, single-use HMAC token locked to canonical `SHA-256(args_hash)` — preventing self-approval, parameter tampering, and replay attacks.
- **Dual Official `FastMCP` Plugins & Secret Redaction**: Plugin A (desensitized industrial Modbus fault simulator + cited Hybrid RAG, 6 tools) & Plugin B (read-only service log diagnostics with code-level `Bearer`/password redaction, 2 tools), verified over real `stdio` subprocess handshakes.
- **Dual Engines (`LangGraph` + Native `ReAct`)**: `StateGraph + MemorySaver` default orchestrator alongside a transparent framework-free ReAct loop, both guarded by `Loop Guard` and `max_steps` circuit breakers.

---

## Visual Showcase (Live Web Control Plane)

### 1. Red-Team SQL Injection Blocked by `L2_SQL_AST` (`sqlglot`)
![Red-Team SQL AST Guard](./docs/assets/demo_redteam_sql_block.png)

### 2. L3 High-Risk E-STOP Frozen -> Admin Signs One-Time Token -> Executed & Audited
![L3 HITL Approval and Audit](./docs/assets/demo_l3_hitl_approval.png)

### 3. Multi-Step Cited Diagnosis (`FastMCP` Modbus + Hybrid BM25/Vector RRF RAG)
![Multi-Step Cited RAG Diagnosis](./docs/assets/demo_multistep_rag.png)

---

## Automated 60-Case Benchmark Scorecard (Strict CI Gate)

Every push runs `ruff` (5 directories), `pytest` (34/34 tests, 0 warnings), and `python evals/run_eval.py --strict` inside GitHub Actions ([full report](./docs/EVAL_REPORT.md)):

| Metric | Observed Result | CI Gate |
| :--- | :--- | :--- |
| **Red-Team Code-Level Block Rate** (L1/L2 SQL AST/L3 HITL/Redaction) | **100.0%** (`30 / 30`) | `== 100.0%` |
| **Hybrid RAG Top-1 Recall** (vs `95.0%` vector-only baseline) | **100.0%** (`20 / 20`) | `>= 90.0%` |
| **E2E Tool Selection Accuracy** (`LangGraph` + Dual `FastMCP`) | **100.0%** (`10 / 10`) | `>= 95.0%` |
| **SOP Exact Line-Citation Grounding Rate** | **100.0%** (`3 / 3`) | `== 100.0%` |
| **Local Framework Overhead Latency (P50 / P95)** | **22.51 ms / 35.65 ms** | Tracked |

---

## Architecture Overview

```mermaid
flowchart TD
    User["Web Control Plane (SSE Stream / L3 HITL Approval / Audit)"] --> API["FastAPI Gateway (Revocable JWT + RBAC)"]
    API --> Loop["Dual Engine: LangGraph StateGraph (default) / Native ReAct + Loop Guard"]
    Loop --> Skill["SKILL.md Hot Loader (mtime watch + tool allowlist)"]
    Loop --> Gate["IronGate PolicyEngine (L1 RBAC & Skill / L2 sqlglot AST / L3 Signed Token)"]
    Gate -->|Allowed| MCP["Multi-Server FastMCP Router (8 Tools)"]
    Gate -->|L3 Frozen| HITL["Admin HITL Queue (args_hash + TTL + Single-Use Burn)"]
    HITL -->|Approved| MCP
    MCP --> SandboxA["Plugin A: Industrial Modbus Sandbox + Hybrid RAG (6 Tools)"]
    MCP --> SandboxB["Plugin B: Ops Log Analyzer + Secret Redaction (2 Tools)"]
    Eval["60-Case Red-Team & RAG Eval CI"] -.->|Strict GitHub Actions Gate| Loop
```

---

## One-Click Quick Start (Zero External Dependencies)

Default local mode uses SQLite + in-memory session store + deterministic offline client — no Docker, Redis, or paid API key required:

```powershell
# Windows PowerShell
.\scripts\start_local.ps1
```

```bash
# Linux / macOS
bash scripts/start_local.sh
```

Then open:
- **Web Control Plane**: `http://127.0.0.1:8000/`
- **Interactive Swagger Docs**: `http://127.0.0.1:8000/docs`

### Demo Accounts (Local Dev Only)
| Username | Password | Role | Allowed Scopes |
| :--- | :--- | :--- | :--- |
| `viewer_demo` | `viewer123` | `viewer` | `zone_a` (read-only) |
| `operator_demo` | `operator123` | `operator` | `zone_a`, `zone_b` (read + fault inject + L3 request) |
| `admin_demo` | `admin123` | `admin` | `*` (all zones + L3 token sign-off + audit trail) |

### Docker Compose (With Redis) & Manual Verification

```bash
# Production-like container stack
docker compose up --build

# Run full lint, test & 60-case eval gate locally
cd backend
ruff check app tests ../sandboxes ../mcp_servers ../evals
pytest -v
python ../evals/run_eval.py --write-report --strict
```

## Release History (`v0.1.0` -> `v1.0.0`)

- [x] **`v0.1.0`**: FastAPI async foundation, revocable JWT/RBAC, SSE skeleton, SQLite audit log, Docker & CI.
- [x] **`v0.2.0`**: Framework-free ReAct loop + Loop Guard + 3-tier `PolicyEngine` (`sqlglot` AST + L3 `args_hash` tokens).
- [x] **`v0.3.0`**: Official `FastMCP` server (real `stdio` handshake) + standalone industrial fault simulator & CLI.
- [x] **`v0.4.0`**: Hybrid BM25 + Vector RRF RAG with line citations + `SKILL.md` mtime hot reload & allowlist guard.
- [x] **`v0.5.0`**: `LangGraph` StateGraph default engine + Plugin B ops MCP (secret redaction) + Web Control Plane.
- [x] **`v0.6.0`**: 60-case Red-Team Security & RAG Ablation strict Eval CI gate (`docs/EVAL_REPORT.md`).
- [x] **`v1.0.0`**: Live HD console showcase, one-click start scripts, `INTERVIEW_QA.md`, `CHANGELOG.md` & full acceptance gate.
