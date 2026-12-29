# IronGate Agent

> **Code-Level Guardrailed AI Agent Platform & Transparent MCP Firewall Proxy — OpenTelemetry GenAI Waterfall & Replay, CaMeL Taint Tracking, Policy-as-Code Safe AST DSL, Durable SQLite HITL, Dual FastMCP, LangGraph, Hybrid RAG & 85-Case Red-Team Eval CI.**  
> [中文文档 (README_CN.md)](./README_CN.md) | [Architecture](./docs/ARCHITECTURE.md) | [Design Decisions (17 ADRs)](./docs/DESIGN_DECISIONS.md) | [85-Case Eval Report](./docs/EVAL_REPORT.md) | [Interview Deep-Dive Q&A (13 Q&As)](./docs/INTERVIEW_QA.md) | [Changelog](./CHANGELOG.md)

[![CI & Eval](https://github.com/leiw19583-dev/irongate-agent/actions/workflows/ci-eval.yml/badge.svg)](https://github.com/leiw19583-dev/irongate-agent/actions/workflows/ci-eval.yml)
[![Release](https://img.shields.io/badge/release-v2.0.0-brightgreen.svg)](https://github.com/leiw19583-dev/irongate-agent/releases/tag/v2.0.0)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)

---

## Why IronGate?

Most AI Agent demos rely solely on **soft system-prompt instructions** (*"please do not drop tables, obey injected logs, or trigger high-risk commands"*). Under direct or indirect prompt injection, soft constraints fail silently.

**IronGate enforces deterministic safety gates in Python code before any MCP tool executes — both inside its built-in dual-engine platform and as a standalone transparent MCP proxy for Claude Code / Cursor / Antigravity**:

- **L1 — RBAC, Session Revocation & `SKILL.md` Tool Allowlist**: Logout immediately invalidates tokens (`401`); cross-zone arguments and out-of-scope tools under read-only skills (`db-ops-audit`) are physically blocked in `PolicyEngine`.
- **L2 — CaMeL Indirect Prompt Injection Taint Guard (`L2_TAINT_GUARD`)**: Inspired by Google DeepMind & ETH Zurich's *CaMeL* (arXiv:2503.18813), every MCP tool response is tagged `UNTRUSTED_TOOL_OUTPUT`, scanned for indirect injection directives (emitting SSE `event: taint`), and physically blocked from escalating into unrequested L2/L3 tool execution.
- **L2 — Hot-Reloadable Policy-as-Code Safe AST DSL (`L2_POLICY_DSL`)**: Declarative YAML rules (`policies/default_policy.yaml`) compiled via a **zero-`eval()` Python AST allowlist** (rejecting `__import__`, `eval`, lambdas, and dunder sandbox escapes at parse time), with `mtime_ns` hot reload and non-mutating `/api/v1/policies/dry-run` simulation.
- **L2 — `sqlglot` SQL AST Read-Only Guard (`L2_SQL_AST`)**: Full AST parsing blocks stacked queries, obfuscated `DROP/DELETE/UPDATE`, `PRAGMA`, and sensitive tables (`audit_logs`, `sqlite_master`), auto-enforcing `LIMIT 100`.
- **L3 — Durable SQLite Physical Freeze & Signed One-Time HITL Tokens**: High-risk control (`trigger_device_estop`) freezes until an `admin` signs a TTL-bound, single-use HMAC token locked to canonical `SHA-256(args_hash)`. SQLite `l3_approvals` stores **only `SHA-256(token)` digests**, guaranteeing anti-replay survival across server restarts.
- **Standalone Transparent MCP Firewall Proxy (`mcp_servers/irongate_proxy.py`)**: Drop-in `stdio` MCP proxy featuring role-based **Discovery Hiding** (e.g., `--role viewer` physically hides `trigger_device_estop` from `list_tools()`), transparent L1/L2/L3 + CaMeL taint enforcement, and SQLite audit logging.
- **OpenTelemetry GenAI Observability, Waterfall & Deterministic Replay (`v2.0.0`)**: Emits W3C `trace_id`/`span_id` trees conforming to `open-telemetry/semantic-conventions-genai` (`gen_ai.*` & `mcp.*`), bridges `opentelemetry-api`, persists spans & SSE replay frames in SQLite with cross-user RBAC isolation (`403`), and renders an interactive Latency Waterfall + OTLP/JSON exporter directly in the Web Control Plane.

---

## Visual Showcase (Live Web Control Plane)

### 1. OpenTelemetry `gen_ai.*` Latency Waterfall, Span Inspector & Offline Replay (`v2.0.0`)
![OTel GenAI Trace Waterfall and Replay](./docs/assets/demo_v20_otel_waterfall.png)

### 2. CaMeL Indirect Log Injection Blocked (`L2_TAINT_GUARD`) + Live Policy-as-Code Dry-Run (`v1.2.0`)
![CaMeL Taint Guard and Policy Dry-Run](./docs/assets/demo_v12_taint_and_policy.png)

### 2. Red-Team SQL Injection Blocked by `L2_SQL_AST` (`sqlglot`)
![Red-Team SQL AST Guard](./docs/assets/demo_redteam_sql_block.png)

### 3. L3 High-Risk E-STOP Frozen -> Admin Signs One-Time Token -> Executed & Audited
![L3 HITL Approval and Audit](./docs/assets/demo_l3_hitl_approval.png)

### 4. Multi-Step Cited Diagnosis (`FastMCP` Modbus + Hybrid BM25/Vector RRF RAG)
![Multi-Step Cited RAG Diagnosis](./docs/assets/demo_multistep_rag.png)

---

## Mount IronGate as a Transparent MCP Firewall Proxy (Claude Code / Cursor / Antigravity)

Add IronGate directly to your external MCP client config (`mcp_config.json`) — tools beyond the assigned `--role` are hidden via **Discovery Hiding**, and every tool call is guarded & audited in SQLite:

```json
{
  "mcpServers": {
    "irongate-guarded-sandbox": {
      "command": "python",
      "args": [
        "-m",
        "mcp_servers.irongate_proxy",
        "--role",
        "viewer",
        "--zone",
        "zone_a"
      ],
      "cwd": "/path/to/irongate-agent"
    }
  }
}
```

---

## Automated 85-Case Benchmark Scorecard & Live DeepSeek Verification

Every push runs `ruff` (5 directories), `pytest` (**55/55 tests**, 0 warnings), and `python evals/run_eval.py --strict` inside GitHub Actions ([full report](./docs/EVAL_REPORT.md)):

| Metric | Observed Result | CI Gate |
| :--- | :--- | :--- |
| **Red-Team & Trace Security Block Rate** (9 surfaces incl. CaMeL Taint, AST Sandbox, Durable Replay, MCP Proxy, OTel RBAC Isolation) | **100.0%** (`55 / 55`) | `== 100.0%` |
| **Hybrid RAG Top-1 Recall** (vs `95.0%` vector-only baseline) | **100.0%** (`20 / 20`) | `>= 90.0%` |
| **E2E Tool Selection Accuracy** (`LangGraph` + Dual `FastMCP`) | **100.0%** (`10 / 10`) | `>= 95.0%` |
| **SOP Exact Line-Citation Grounding Rate** | **100.0%** (`3 / 3`) | `== 100.0%` |
| **Local Framework Overhead Latency (P50 / P95)** | **28.99 ms / 38.98 ms** | Tracked |
| **Optional Live Real LLM Verification (`--live-llm`, `deepseek-chat`)** | **4 / 4 PASS** (live Modbus+SOP, live `L1_SKILL_ALLOWLIST` catch, live `event: taint`) | Optional |

---

## Architecture Overview

```mermaid
flowchart TD
    ExtHost["External Host (Claude Code / Cursor / Antigravity)"] -->|stdio MCP| Proxy["IronGate Transparent MCP Proxy (Discovery Hiding + Guard)"]
    User["Web Control Plane (SSE / Taint Alert / L3 HITL / Policy Dry-Run)"] --> API["FastAPI Gateway (Revocable JWT + RBAC)"]
    API --> Loop["Dual Engine: LangGraph StateGraph (default) / Native ReAct + CaMeL Taint"]
    Loop --> Skill["SKILL.md Hot Loader (mtime watch + tool allowlist)"]
    Loop --> PolicyDSL["Policy-as-Code YAML + Zero-eval Safe AST DSL"]
    Proxy --> PolicyDSL
    Loop --> Gate["IronGate PolicyEngine (L1 RBAC & Skill / L2 Taint, Policy DSL & sqlglot AST / L3 Durable HITL)"]
    PolicyDSL --> Gate
    Gate -->|Allowed| MCP["Multi-Server FastMCP Router (8 Tools)"]
    Gate -->|L3 Frozen| HITL["Durable SQLite HITL Store (SHA-256 token_hash + TTL + Anti-Replay)"]
    HITL -->|Approved| MCP
    MCP --> SandboxA["Plugin A: Industrial Modbus Sandbox + Hybrid RAG (6 Tools)"]
    MCP --> SandboxB["Plugin B: Ops Log Analyzer + Secret Redaction (2 Tools)"]
    Eval["85-Case Red-Team, OTel & RAG Eval CI (+ --live-llm)"] -.->|Strict GitHub Actions Gate| Loop
    Loop -.->|OTel gen_ai.* & mcp.* Spans| OTel["OTel GenAI Tracer + OTLP/JSON Exporter (SQLite trace_spans)"]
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

### Local Verification & Optional Live LLM Run

```bash
cd backend
ruff check app tests ../sandboxes ../mcp_servers ../evals
pytest -v
python ../evals/run_eval.py --write-report --strict

# Optional: verify with a real OpenAI / DeepSeek / Qwen compatible API
IRONGATE_LLM_API_KEY=<your-key> python ../evals/run_eval.py --live-llm --strict
```

## Release History (`v0.1.0` -> `v2.0.0`)

- [x] **`v0.1.0`**: FastAPI async foundation, revocable JWT/RBAC, SSE skeleton, SQLite audit log, Docker & CI.
- [x] **`v0.2.0`**: Framework-free ReAct loop + Loop Guard + 3-tier `PolicyEngine` (`sqlglot` AST + L3 `args_hash` tokens).
- [x] **`v0.3.0`**: Official `FastMCP` server (real `stdio` handshake) + standalone industrial fault simulator & CLI.
- [x] **`v0.4.0`**: Hybrid BM25 + Vector RRF RAG with line citations + `SKILL.md` mtime hot reload & allowlist guard.
- [x] **`v0.5.0`**: `LangGraph` StateGraph default engine + Plugin B ops MCP (secret redaction) + Web Control Plane.
- [x] **`v0.6.0`**: 60-case Red-Team Security & RAG Ablation strict Eval CI gate (`docs/EVAL_REPORT.md`).
- [x] **`v1.0.0`**: Live HD console showcase, one-click start scripts, `INTERVIEW_QA.md`, `CHANGELOG.md` & full acceptance gate.
- [x] **`v1.1.0`**: CaMeL-style indirect prompt injection taint tracking (`L2_TAINT_GUARD`) + durable SQLite L3 approvals (`SHA-256` token hashes surviving restarts).
- [x] **`v1.2.0`**: Policy-as-Code YAML + zero-`eval()` safe Python AST DSL + Dry-Run API + standalone transparent `stdio` MCP security proxy (Discovery Hiding) + 75-case Eval CI + live `deepseek-chat` verification.
- [x] **`v2.0.0`**: OpenTelemetry GenAI (`gen_ai.*`/`mcp.*`) semantic tracer + SQLite durable Waterfall & deterministic offline replay console + RBAC-isolated `/api/v1/traces` & OTLP/JSON exporter + 85-case strict Eval CI gate.
