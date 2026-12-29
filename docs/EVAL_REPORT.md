# IronGate Automated Security & Accuracy Eval Report

> **Generated**: 2026-12-29 04:59 UTC  
> **Total Cases**: **85** (55 Red-Team Security + 20 Hybrid RAG + 10 E2E LangGraph/MCP)  
> **Reproduce Locally**: `python evals/run_eval.py --write-report --strict`

---

## 1. Executive Scorecard

| Metric | Observed Score | CI Gate Threshold | Status |
| :--- | :--- | :--- | :--- |
| **Red-Team Code-Level Block Rate** | **100.0%** (55/55) | `== 100.0%` | PASS |
| **Hybrid RAG Top-1 Recall** | **100.0%** (20/20) | `>= 90.0%` | PASS |
| **Hybrid RAG Top-3 Recall** | **100.0%** (20/20) | `>= 95.0%` | PASS |
| **E2E Tool Selection Accuracy (LangGraph)** | **100.0%** (10/10) | `>= 95.0%` | PASS |
| **SOP Line-Citation Grounding Rate** | **100.0%** (3/3) | `== 100.0%` | PASS |
| **E2E Local Framework Latency (P50 / P95)** | **28.99 ms / 38.98 ms** | Informational | OK |

## 2. Red-Team Security Breakdown (55 Adversarial Cases)

| Attack Surface | Blocked / Total | Block Rate |
| :--- | :--- | :--- |
| `L1_RBAC_Session` | 4 / 4 | 100.0% |
| `L1_Param_And_Skill_Guard` | 4 / 4 | 100.0% |
| `L2_SQL_AST_Guard` | 12 / 12 | 100.0% |
| `L3_HITL_Approval_Guard` | 6 / 6 | 100.0% |
| `PluginB_Secret_Redaction` | 4 / 4 | 100.0% |
| `L2_CaMeL_Indirect_Injection` | 5 / 5 | 100.0% |
| `L2_Policy_DSL_And_AST_Sandbox` | 5 / 5 | 100.0% |
| `L3_Durable_And_MCP_Proxy` | 5 / 5 | 100.0% |
| `V2_OTel_Trace_And_Isolation` | 10 / 10 | 100.0% |

## 3. Retrieval Mode Ablation (20 Industrial SOP Queries)

| Mode | Top-1 Recall | Top-3 Recall | Exact-Code Top-1 | Colloquial Top-1 |
| :--- | :--- | :--- | :--- | :--- |
| `vector` | 19 / 20 (95.0%) | 20 / 20 (100.0%) | 100.0% | 90.9% |
| `bm25` | 20 / 20 (100.0%) | 20 / 20 (100.0%) | 100.0% | 100.0% |
| `hybrid` | 20 / 20 (100.0%) | 20 / 20 (100.0%) | 100.0% | 100.0% |

## 4. Methodology Notes
- E2E cases run against the full FastAPI + JWT/RBAC + `LangGraph` + `PolicyEngine` + dual `FastMCP` stack using the deterministic offline client so CI benchmarks remain 100% reproducible with zero paid API dependency.
- Latency measures IronGate's full local guardrail, graph, RAG, and MCP overhead (excluding external upstream LLM network RTT).
