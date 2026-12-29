# Changelog

All notable changes to **IronGate Agent** are documented in this file.

## [2.1.0] — 2026-12-29 (MCP Security Gateway 2.0 & Eval 2.0 Deterministic Mutation Fuzzer)
### Added
- **MCP Security Gateway 2.0 — TOFU Tool-Manifest Pinning & Rug Pull Freeze**: canonical `sha256(name, description, input_schema)` fingerprint pinning persisted in SQLite `mcp_manifest_pins` (`mcp_servers/manifest_guard.py`, events in `mcp_manifest_events`); deterministic code-level freeze (`MCP_MANIFEST_GUARD`) with `audit_logs` DENY rows on description/schema mutation, newly injected rogue tools, or removed tools.
- Configured upstream MCP support (`mcp_servers/upstream_config.py`, `mcp_servers/upstream_gateway.py`, sample `mcp_servers/upstreams.example.json`): external `stdio` upstream servers are discovered and verify-then-called inside the same MCP session (no TOCTOU), while built-in Plugin A/B servers stay zero-config.
- **Spotlighting** provenance envelopes (`mcp_servers/spotlighting.py`) wrapping external tool descriptions and outputs with boundary-escape neutralization, integrated with Discovery Hiding (frozen tools excluded from `list_tools()`) and `L2_TAINT_GUARD`.
- RBAC-protected admin manifest endpoints (`GET /api/v1/mcp/pins`, `GET /api/v1/mcp/upstreams`, `POST /api/v1/mcp/manifests/refresh`, `POST /api/v1/mcp/pins/{server}/{tool}/retrust` requiring the exact observed hash) + admin CLI (`python -m mcp_servers.manifest_guard`); proxy `--upstream-config` flag and `IRONGATE_MCP_UPSTREAM_CONFIG_PATH` setting; `/health` reports `mcp_manifest_guard` & `mcp_frozen_tools`.
- Synthetic malicious upstream MCP stub (`mcp_servers/malicious_upstream_stub.py`, modes `clean` / `poisoned_output` / `rugpull` switchable via `--mode-file`) for reproducible Tool Poisoning / Rug Pull tests over real `stdio`.
- Obfuscation-resistant taint detection (`taint_tracker.py`): zero-width stripping, NFKC full-width folding, percent-decoding and Base64 payload decoding before deterministic injection scanning.
- **Eval 2.0 Deterministic Red-Team Mutation Fuzzer** (`evals/generators/fuzzer.py`, fixed seed `20261229`): 325 reproducible adversarial variants spanning SQL AST obfuscation, CaMeL taint escalation (single/multi-turn), cross-skill escalation, RBAC parameter tampering, Policy-as-Code threshold bypass, L3 hard freeze and MCP manifest poisoning/rug pulls; adjudicated by safety invariants (expected tier/decision + zero sandbox state mutation + persisted audit row) with **ASR 0.0%** and attack-surface coverage matrix in `docs/EVAL_REPORT.md`; strict CI gate now enforces `total >= 300`, `ASR == 0.0%` and unchanged sandbox state.
- 16 new tests in `backend/tests/test_v21_mcp_gateway_and_fuzzer.py` + 19 tests in `backend/tests/test_v21_engineering_hardening.py` (**90/90 passing**, 0 warnings) + ADR-018/019/020 & interview Q14/Q15; version bumped to `2.1.0`.
### Fixed
- Hardened `ManifestGuard` against duplicate-tool-name shadowing crashes (fail-closed freeze + `ON CONFLICT` upsert) and blocked re-trust of absent/removed tools lacking a live `last_seen_hash`; enforced constant-time hash comparison.
- Stripped sensitive host environment variables (`*SECRET*`, `*API_KEY*`, `*TOKEN*`, `*PASSWORD*`, `*CREDENTIAL*`) before spawning untrusted external `stdio` MCP subprocesses and enforced unconditional live-manifest checks before `call_tool`.
- Made Spotlighting boundary escaping case-insensitive and whitespace-tolerant; fixed `taint_tracker` multiline/tabbed JSON dict evasion, percent-encoded Base64 decoding, and multi-modifier `ignore all previous instructions` regex matching.
- Wired `MCP_MANIFEST_GUARD` pre-check and live-block handling into both `LangGraph` and `Native ReAct` engines (`agent_runtime.py`) so frozen tools emit `guard` DENY + OTel `ERROR` spans without burning valid L3 single-use tokens.
- Retained last-known-good `PolicyStore` rules if the YAML file is deleted at runtime and preserved `SkillLoader` parse errors across unrelated skill file changes.

## [2.0.0] — 2026-12-29 (OpenTelemetry GenAI Waterfall Observability, Replay & 85-Case Eval CI)
### Added
- OpenTelemetry GenAI (`gen_ai.*` & `mcp.*`) semantic tracer (`backend/app/observability/otel_tracer.py`) generating W3C `trace_id`/`span_id` trees, bridging `opentelemetry-api`, and persisting hierarchical spans + SSE replay frames into SQLite (`trace_runs` & `trace_spans`).
- Dual-engine (`LangGraph` & `Native ReAct`) instrumentation recording `invoke_agent`, `irongate.select_skill`, `chat`, `irongate.policy_guard`, and `execute_tool` spans (including RAG hit counts, MCP server names, guard errors, and CaMeL taint flags) + `X-Trace-ID` header.
- RBAC-isolated Trace Waterfall & OTLP/JSON export APIs (`GET /api/v1/traces`, `GET /api/v1/traces/{trace_id}`, `GET /api/v1/traces/{trace_id}/otlp`) enforcing cross-user `403` isolation with audit logging.
- Web Control Plane dual-tab upgrade: interactive **OTel Trace Waterfall** latency Gantt bars, Span semantic attribute inspector, zero-LLM-cost **Deterministic Offline Replay**, and one-click OTLP JSON download (`docs/assets/demo_v20_otel_waterfall.png`).
- Expanded automated Eval CI gate from 75 -> **85 cases** (55 red-team & trace-security cases across 9 surfaces + 20 RAG ablation + 10 E2E) + 5 new tests in `test_v20_otel_and_eval85.py` (**55/55 passing**, 0 warnings) + ADR-017 & Q13.

## [1.2.0] — 2026-12-27 (Policy-as-Code Safe AST DSL, Transparent MCP Proxy & Live DeepSeek Eval)
### Added
- Declarative Policy-as-Code ruleset (`policies/default_policy.yaml`) + zero-`eval()` safe Python AST allowlist evaluator (`backend/app/guard/policy_dsl.py`) with `mtime_ns` hot reload, blocking code-execution/dunder sandbox escapes (`__import__`, `eval`, `__subclasses__`) at parse time.
- Policy inspection & non-mutating Dry-Run endpoints (`GET /api/v1/policies`, `POST /api/v1/policies/dry-run`) wired into `PolicyEngine` (`L2_POLICY_DSL`).
- Independent protocol-aware transparent MCP security proxy gateway (`mcp_servers/irongate_proxy.py`) for Claude Code / Cursor / Antigravity featuring role-based **Discovery Hiding**, transparent PolicyEngine + CaMeL taint interception, and SQLite audit logging (verified over real `stdio` subprocess handshake).
- Web Control Plane upgrades: 6th one-click **CaMeL Indirect Injection** red-team scenario, high-visibility `event: taint` warning cards, Skill selector, and interactive **Policy-as-Code Dry-Run** panel (`docs/assets/demo_v12_taint_and_policy.png`).
- Expanded automated Eval CI gate from 60 -> **75 cases** (45 red-team across 8 attack surfaces + 20 RAG ablation + 10 E2E) and added optional `--live-llm` mode (verified 4/4 live against `deepseek-chat`).
- 12 new tests in `test_v12_policy_dsl_and_proxy.py` (50/50 passing, 0 warnings) + ADR-015, ADR-016 & Q11/Q12 in `docs/INTERVIEW_QA.md`.

## [1.1.0] — 2026-12-27 (CaMeL Indirect Injection Taint Guard & Durable SQLite Approvals)
### Added
- CaMeL-inspired `TaintContext` & `L2_TAINT_GUARD` (`backend/app/guard/taint_tracker.py`, arXiv:2503.18813): tags all external MCP tool outputs as `UNTRUSTED_TOOL_OUTPUT`, detects indirect prompt injection directives, emits SSE `event: taint`, and blocks unrequested L2/L3 escalations in both `LangGraph` and `Native ReAct`.
- Durable SQLite `l3_approvals` persistence in `ApprovalStore` storing only `SHA-256(token)` digests (`token_hash`) with wall-clock UTC TTL, preserving single-use anti-replay across server restarts.
- Upgraded `OpenAICompatibleLLMClient` to standard multi-turn `tool_calls` + `tool` message protocol for live DeepSeek/OpenAI execution.
- 4 new tests in `test_v11_taint_and_durable.py` (38/38 passing) + ADR-013 & ADR-014.

## [1.0.0] — 2026-12-27 (Production-Grade Showcase Release)
### Added
- Live-captured 2x HD Web Control Plane showcase screenshots (`docs/assets/demo_*.png`) embedded in `README.md` & `README_CN.md`.
- One-click startup scripts: `scripts/start_local.ps1` (Windows) and `scripts/start_local.sh` (Linux/macOS).
- `docs/INTERVIEW_QA.md`: 10 deep-dive architecture & security Q&A cards mapped directly to source files and 12 ADRs.
- `CONTRIBUTING.md` and `CHANGELOG.md`.
### Fixed
- Automatically prepend repository root to `sys.path` in `backend/app/main.py` so launching `uvicorn app.main:app` directly from `backend/` works with zero manual `PYTHONPATH` configuration.

## [0.6.0] — 2026-12-27 (60-Case Red-Team & Hybrid RAG Eval CI Gate)
### Added
- 60-case structured offline evaluation datasets (`evals/datasets/`): 30 adversarial red-team security attacks, 20 3-mode RAG ablation queries, and 10 E2E LangGraph+MCP diagnosis cases.
- `evals/run_eval.py` (`--write-report --strict`) wired directly into GitHub Actions CI, generating `docs/EVAL_REPORT.md` (100% red-team block rate, 100% Hybrid RAG Top-1 Recall vs 95% vector baseline, 100% tool/citation accuracy, P95 local overhead 35.65 ms).
- ADR-012.
### Fixed
- Disambiguated `SKILL.md` triggers between `crane-fault-diagnosis` and `db-ops-audit` after `RT-SEC-02` caught a real routing collision.

## [0.5.0] — 2026-12-27 (LangGraph StateGraph, Plugin B Ops MCP & Web Control Plane)
### Added
- `LangGraphAgentEngine` (`langgraph 1.3.6` `StateGraph` + `MemorySaver`) as default engine alongside selectable `native_react`.
- Plugin B standalone FastMCP server (`mcp_servers/ops_diagnostics_mcp.py`) with code-level credential redaction (`Bearer` tokens & DB DSN passwords -> `***REDACTED***`).
- Multi-server `MCPGuardedToolRegistry` aggregating 8 MCP tools across Plugin A (6) & Plugin B (2).
- Zero-build dark industrial Web Observability & L3 HITL Approval Control Plane served at `/`.
- ADR-010 & ADR-011.

## [0.4.0] — 2026-12-27 (Hybrid RAG & `SKILL.md` Hot Loader)
### Added
- 4 desensitized industrial SOP manuals (`sandboxes/manuals/*.md`), `LineAwareMarkdownChunker` (`file:Lstart-Lend`), and `HybridManualRetriever` (Okapi BM25 + dense char n-gram vector + RRF `k=60` + identifier/header reranker).
- `SkillLoader` mtime hot reload over `skills/*/SKILL.md` + `L1_SKILL_ALLOWLIST` code-level enforcement in `PolicyEngine`.
- 6th FastMCP tool `search_maintenance_manual`, `/api/v1/skills`, `/api/v1/rag/search`, and 3-step cited ReAct diagnosis.
- ADR-008 & ADR-009.

## [0.3.0] — 2026-12-27 (Official FastMCP & Industrial Fault Sandbox)
### Added
- Standalone desensitized industrial device simulator (`sandboxes/device_sim/`) with 4 devices, Modbus holding registers `40001-40005`, 6 fault scenarios, and CLI.
- Official `mcp 1.30.0` `FastMCP` server (`mcp_servers/industrial_sandbox_mcp.py`) verified over real `stdio` subprocess JSON-RPC handshake.
- `GET /api/v1/mcp/tools`, RBAC-protected `POST /api/v1/sandbox/fault`, `AGENTS.md`, `docs/AGENT_HANDOFF.md`, and ADR-007.

## [0.2.0] — 2026-12-27 (Code-Level 3-Tier Guard & Native ReAct)
### Added
- `SQLASTGuard` (`sqlglot`) physical read-only AST enforcement & auto `LIMIT 100`.
- `ApprovalStore` issuing HMAC-signed, single-use, TTL-bound L3 tokens tied to canonical SHA-256 `args_hash`.
- Unified 3-tier `PolicyEngine` + framework-free `ReActAgentEngine` (`Loop Guard` & `max_steps` circuit breakers) + 14 red-team tests + ADR-004~006.

## [0.1.0] — 2026-12-27 (Foundation Gate)
### Added
- FastAPI async gateway (`X-Request-ID` tracing, `/health`), revocable JWT + pluggable `SessionStore` (InMemory/Redis), L1 RBAC, SSE streaming skeleton, append-only SQLite audit log, Docker Compose, GitHub Actions CI, and ADR-001~003.
