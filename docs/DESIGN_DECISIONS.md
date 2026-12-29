# Architecture Decision Records (ADR)

> Documenting key engineering trade-offs as the project evolves. Every entry directly answers deep-dive technical interview questions.

---

## ADR-001: Why FastAPI + SSE instead of Django or WebSocket for Agent Streaming?

- **Status**: Accepted (`v0.1.0`)
- **Context**: AI Agent workflows involve slow, I/O-bound upstream LLM calls and MCP tool calls. Clients need real-time visibility into multi-step progress (`step` → `guard` → `token` → `done`).
- **Decision**: Use `FastAPI` (`asyncio`) + Server-Sent Events (`SSE`).
- **Trade-offs**:
  - Compared to synchronous WSGI frameworks, `asyncio` handles many concurrent long-lived streaming connections with low memory overhead.
  - Compared to `WebSocket`, `SSE` runs over standard HTTP/1.1 & HTTP/2, plays nicely with corporate Nginx proxies/firewalls, supports automatic client reconnection, and matches unidirectional server-to-client streaming (while L3 approval actions use explicit, idempotent HTTP `POST` endpoints).

---

## ADR-002: Why Server-Side Revocable Sessions + JWT instead of Stateless JWT Only?

- **Status**: Accepted (`v0.1.0`)
- **Context**: In industrial and enterprise control environments, when an operator logs out or has permissions revoked, stale access tokens **must** fail immediately (`401`), not remain valid until `exp`.
- **Decision**: Issue short-lived JWTs carrying a unique `jti` (JWT ID) and validate `jti` against a pluggable `SessionStore` (in-memory for local zero-dependency dev; Redis with TTL in production).
- **Trade-offs**: Adds one O(1) memory/Redis lookup per request in exchange for immediate revocation and verifiable logout compliance.

---

## ADR-003: Why Enforce RBAC Scope Checks in Code Dependencies rather than System Prompts?

- **Status**: Accepted (`v0.1.0`)
- **Context**: Prompt-based access control ("only answer questions about `zone_a`") is trivially bypassed via prompt injection.
- **Decision**: Bind verified `Principal(username, role, allowed_scopes)` via FastAPI `Depends` and check `resource_scope` in deterministic Python code before entering the agent loop or invoking tools. Every allow/deny decision is written to `audit_logs`.

---

## ADR-004: Why SQL AST Parsing (`sqlglot`) Instead of Regex Blacklists for L2 SQL Guard?

- **Status**: Accepted (`v0.2.0`)
- **Context**: Prompt-injected LLMs routinely bypass regex keyword filters using inline comments (`/* ok */ dElEtE`), stacked multi-statements (`SELECT 1; DROP TABLE x;`), case obfuscation, or CTE-nested mutations.
- **Decision**: Parse every candidate SQL string with `sqlglot.parse(..., read="sqlite")`, require exactly one statement whose root is `Select`/`Union`, walk the entire AST rejecting any DDL/DML/system node, enforce table allowlists & system-table blacklists, and auto-inject `LIMIT 100` if unbounded.
- **Trade-offs**: Adds a lightweight pure-Python AST parse step (~1 ms) while providing structural guarantees impossible to achieve with regular expressions.

---

## ADR-005: Why Bind L3 HITL Approval Tokens to `args_hash` + Single-Use Burn + TTL?

- **Status**: Accepted (`v0.2.0`)
- **Context**: A naive "boolean approved flag" or generic approval token can be abused in two ways: (1) **Parameter tampering** — admin approves stopping `CRANE-01`, attacker swaps argument to `CRANE-02`; (2) **Replay attack** — reusing an already approved token hours later.
- **Decision**: Compute `SHA-256(canonical_json({tool_name, zone_scope, tool_args}))` at freeze time, bind the HMAC-signed token to `(approval_id, requester, args_hash)`, check exact constant-time hash equality on execution, enforce TTL, and burn the token immediately upon consumption (`CONSUMED`).

---

## ADR-006: Why Build a Framework-Free Native ReAct Loop First Before Adopting LangGraph?

- **Status**: Accepted (`v0.2.0`)
- **Context**: Relying immediately on high-level agent frameworks hides how tool-call loops, guard interception hooks, and circuit breakers actually work.
- **Decision**: Implement `ReActAgentEngine` in ~150 lines of clean async Python with explicit `PolicyEngine` interception, repeated-call `Loop Guard`, and `max_steps` circuit breaking before upgrading to `LangGraph` in `v0.5.0` for persistent graph checkpointing.

---

## ADR-007: Why Wrap Official `FastMCP` Under `PolicyEngine` + Dual-Mode (In-Process & Stdio)?

- **Status**: Accepted (`v0.3.0`)
- **Context**: Standard MCP servers expose tools uniformly, but MCP itself does not enforce domain RBAC data scopes, SQL AST read-only checks, or L3 single-use approval tokens.
- **Decision**: Build `mcp_servers/industrial_sandbox_mcp.py` on the official `mcp` SDK (`FastMCP`) so external MCP hosts can connect over standard `stdio`, while routing IronGate's internal calls through `MCPGuardedToolRegistry` -> `PolicyEngine` -> `FastMCP.call_tool`. Verify real cross-process JSON-RPC handshake in CI via `mcp.client.stdio`.
- **Trade-offs**: Gives standard MCP interoperability and real subprocess verification without sacrificing sub-millisecond in-process unit test speed or code-level security interception.

---

## ADR-008: Why Hybrid BM25 + Dense Vector RRF + Line-Level Citations for Industrial RAG?

- **Status**: Accepted (`v0.4.0`)
- **Context**: Industrial maintenance queries mix exact identifiers (`ALM-MAG-001`, `CRANE-01`, `40003`) with colloquial Chinese descriptions ("吊车吸力不够"). Pure dense embeddings frequently confuse numeric register/alarm codes, while pure keyword search misses paraphrases.
- **Decision**: Implement `LineAwareMarkdownChunker` preserving exact 1-based line ranges (`file:Lstart-Lend`) with contextual document-title headers, fuse Okapi BM25 and L2-normalized character n-gram dense similarity via Reciprocal Rank Fusion (`k=60`), and apply an identifier/header boost reranker. Keep `BaseEmbedder` pluggable for remote API embeddings.

---

## ADR-009: Why Enforce `SKILL.md` Tool Allowlists in `PolicyEngine` Rather Than Prompt Text?

- **Status**: Accepted (`v0.4.0`)
- **Context**: Declarative `SKILL.md` files define domain workflows and permitted tools. If `allowed_tools` is only injected as a system prompt instruction, prompt injection inside a read-only audit skill (`db-ops-audit`) can still trick the model into invoking `trigger_device_estop`.
- **Decision**: Parse `SKILL.md` YAML frontmatter with mtime-based hot reload (`SkillLoader`) and pass `allowed_tools` directly into `PolicyEngine.evaluate()` as `L1_SKILL_ALLOWLIST`. Out-of-scope tools are deterministically blocked before reaching L2/L3 or MCP execution.

---

## ADR-010: Why Run Dual Engines (`LangGraph` Default + Native `ReAct`) with Shared `PolicyEngine`?

- **Status**: Accepted (`v0.5.0`)
- **Context**: Production Agent systems benefit from graph-based state persistence (`LangGraph` + `MemorySaver`), whereas technical interviews and debugging benefit from inspecting a transparent framework-free ReAct loop.
- **Decision**: Keep `ReActAgentEngine` intact alongside the new `LangGraphAgentEngine` (`select_skill -> plan -> guard -> execute_mcp`) selectable via `engine="langgraph" | "native_react"`, with both engines enforcing the exact same `PolicyEngine` and `Loop Guard`.

---

## ADR-011: Why Code-Level Secret Redaction Inside Plugin B Ops Log MCP Server?

- **Status**: Accepted (`v0.5.0`)
- **Context**: Real server logs frequently leak `Bearer` tokens, DB connection-string passwords, or `secret=` query params. Passing raw log lines to an external LLM API creates severe data exfiltration risks.
- **Decision**: Scrub every log line inside `mcp_servers/ops_diagnostics_mcp.py` (`redact_secrets`) before returning JSON over MCP, guaranteeing sensitive credentials never leave the local host or enter LLM prompts.

---

## ADR-012: Why Enforce a 60-Case Red-Team & Retrieval Eval Gate Directly Inside GitHub Actions CI?

- **Status**: Accepted (`v0.6.0`)
- **Context**: Agent guardrails and RAG retrieval quality silently regress whenever prompts, chunking logic, or route dependencies change. Manual spot-checking cannot prove safety claims to reviewers or interviewers.
- **Decision**: Ship a deterministic 60-case benchmark (`30` adversarial red-team attacks + `20` retrieval ablation queries comparing `vector` / `bm25` / `hybrid` + `10` end-to-end LangGraph+MCP cases) executed on every push via `evals/run_eval.py --strict`, failing CI if red-team block rate drops below `100.0%` or Hybrid RAG Top-1 Recall drops below `90.0%`.

---

## ADR-013: Why CaMeL-Inspired Data Provenance & Taint Tracking (`L2_TAINT_GUARD`)?

- **Status**: Accepted (`v1.1.0`)
- **Context**: Direct prompt guardrails fail against **Indirect Prompt Injection (IPI)** embedded inside external data returned by tools (e.g., poisoned webhook logs or DB comments instructing an LLM to invoke `trigger_device_estop`).
- **Decision**: Inspired by Google DeepMind & ETH Zurich's `CaMeL` (arXiv:2503.18813), tag all external MCP tool observations as `UNTRUSTED_TOOL_OUTPUT`, scan for injection directives, and deterministically block unrequested L2/L3 escalations inside `PolicyEngine` (`L2_TAINT_GUARD`) unless the trusted user query explicitly authorized the action.

---

## ADR-014: Why Persist L3 Approvals in SQLite with Hashed Tokens (`token_hash`)?

- **Status**: Accepted (`v1.1.0`)
- **Context**: An in-memory `ApprovalStore` loses pending approvals and burned anti-replay records whenever the backend restarts or scales.
- **Decision**: Persist `l3_approvals` in SQLite using wall-clock UTC `expires_at_epoch` and store only `SHA-256(token)` digests (`token_hash`). Consuming a token atomically sets `status='CONSUMED', token_hash=NULL`, guaranteeing anti-replay survival across restarts while protecting disk snapshots from token theft.

---

## ADR-015: Policy-as-Code YAML with Zero-`eval()` Safe Python AST Allowlist Evaluator (`v1.2.0`)
- **Context**: Hardcoding business guardrail rules inside Python `if/else` blocks forces code changes and redeployments whenever security thresholds (e.g., DLP log export caps, RAG top-k limits, maintenance locks) evolve. Using Python `eval()` for declarative rules introduces severe remote code execution (RCE) risk.
- **Decision**: Store declarative rules in `policies/default_policy.yaml` with `st_mtime_ns` hot reload (`PolicyStore`) and compile `when` predicates via `ast.parse(..., mode="eval")` against a strict AST node allowlist (`BoolOp`, `UnaryOp`, `Compare`, `Constant`, `Name`, `Attribute` restricted to `dict` key lookups only, `Subscript`). Any `Call`, `Lambda`, comprehension, or `_`-prefixed dunder identifier/attribute is rejected at parse time with `PolicySyntaxError`. Expose `/api/v1/policies` and non-mutating `/api/v1/policies/dry-run`.

---

## ADR-016: Protocol-Aware Transparent MCP Security Proxy & Discovery Hiding (`v1.2.0`)
- **Context**: Keeping guardrails locked inside IronGate's internal agent loop prevents external MCP hosts (Claude Code, Cursor, Claude Desktop, Antigravity) from benefiting from IronGate's L1/L2/L3 enforcement.
- **Decision**: Provide `mcp_servers/irongate_proxy.py` as a standalone `stdio` `FastMCP` security firewall proxy (`python -m mcp_servers.irongate_proxy --role <role> --zone <zone>`). Apply **Discovery Hiding** by registering only tools permitted for the configured RBAC role (e.g., `viewer` never sees `trigger_device_estop` in `list_tools()`), while routing every `call_tool()` through `PolicyEngine` (RBAC + CaMeL Taint + Policy-as-Code + SQL AST + Durable L3 HITL) and writing immutable SQLite audit entries before forwarding upstream.

---

## ADR-017: OpenTelemetry GenAI Semantic Tracing (`gen_ai.*` / `mcp.*`) with Durable SQLite Waterfall & Deterministic Replay (`v2.0.0`)
- **Context**: Flat `audit_logs` records capture pass/deny decisions, but AI Infra teams and interviewers require hierarchical latency attribution across Skill selection, LLM planning, Policy guards, MCP tool execution, and RAG retrieval — plus zero-cost deterministic offline replay without requiring a heavy external Collector during local runs.
- **Decision**: Implement `TraceStore` & `TraceSession` (`backend/app/observability/otel_tracer.py`) emitting W3C 32-hex `trace_id` / 16-hex `span_id` hierarchies annotated with `open-telemetry/semantic-conventions-genai` attributes (`gen_ai.operation.name`, `gen_ai.agent.name`, `gen_ai.tool.name`, `gen_ai.tool.call.id`, `mcp.server.name`, `irongate.guard.tier`, `irongate.taint.detected`), bridged onto `opentelemetry.trace` when available and persisted into SQLite (`trace_runs` & `trace_spans`). Enforce strict RBAC trace isolation (`admin` sees all; non-admin users receive HTTP `403` on cross-user trace reads/OTLP exports) and provide `/api/v1/traces/{trace_id}/otlp` standards-compliant OTLP/JSON export alongside Web Control Plane Waterfall visualization and one-click replay.

---

## ADR-018: Shared Agent Runtime, Modularized Eval Suite & Concurrency/Robustness Hardening (post-`v2.0.0` engineering refactor)
- **Context**: After `v2.0.0`, the two orchestration engines (`graph_agent.py` / `react_loop.py`) duplicated skill routing, Loop Guard, guard-span instrumentation, taint propagation and SSE payload builders; `evals/run_eval.py` had grown into a 41 KB monolith; SQLite stores opened bare connections without busy timeouts and L3 approval transitions were not serialized across processes; hot-reloading an invalid YAML/SKILL.md file (or a malformed upstream LLM response) could break live requests; and a mid-stream engine exception closed SSE without an `error`/`done` frame or an accurate trace status.
- **Decision**:
  1. Extract `backend/app/core/agent_runtime.py` as the single source of truth shared by both engines (skill selection, Loop Guard fingerprints, PolicyEngine guard spans, FastMCP execution + CaMeL taint scanning, and event payload builders), preserving exact engine-specific SSE payload fields (`engine`, `mcp_server`).
  2. Split the eval suite into `evals/common.py`, `evals/red_team/{guard,approval,stream,otel}_cases.py` (registry-dispatched handlers), `evals/rag_eval.py`, `evals/e2e_eval.py`, `evals/report.py`, `evals/live_llm.py`, and `evals/suite.py`; keep `evals/run_eval.py` as a thin CLI that re-exports the public functions for backward compatibility.
  3. Add `backend/app/storage/sqlite_utils.py` (`busy_timeout=5000`, WAL + `synchronous=NORMAL` for file DBs) for all stores; serialize L3 `approve`/`reject`/`consume_token` with `BEGIN IMMEDIATE` plus conditional `UPDATE ... AND status=...` rowcount compare-and-swap so concurrent callers can never burn a single-use token twice.
  4. Make `PolicyStore` thread-safe with last-known-good fallback on invalid runtime hot-reloads (`last_error` surfaced via `/api/v1/policies`) while constructor loading remains strict; make `SkillLoader` skip malformed `SKILL.md` files and retain previous good versions; append `LIMIT 100` to top-level `UNION` queries in `SQLASTGuard`.
  5. Harden `TraceSession` (thread-safe span/event collection, idempotent `finalize` with consistent summary, error/cancelled status), `routes_stream.py` (emit `error` + `done(status=error)` frames, audit `ERROR`, never leak exception text, persist `cancelled` on client disconnect), `llm_client.py` (`LLMClientError`, defensive `parse_chat_completion`, transport error wrapping), and `frontend/app.js` (quote-safe escaping, resilient SSE frame parser, network error handling, replay side-effect suppression).
- **Trade-offs**: One extra internal module and a package tree under `evals/` in exchange for a single enforcement surface across engines, a modular test/benchmark architecture, stronger cross-process security guarantees, and graceful degradation paths that never fail open or crash the stream.

---

## ADR-019: MCP Security Gateway 2.0 — TOFU Tool-Manifest Fingerprinting, Rug-Pull Freeze & Spotlighting (`v2.1.0`)
- **Context**: MCP tool metadata (name, description, input schema) is controlled by the upstream server and fed directly into the LLM context. After an initial trust decision, a compromised or malicious upstream can perform **Tool Poisoning / Rug Pull** attacks: silently mutating a tool description to embed prompt-injection directives, changing the input schema, injecting brand-new tools, or removing previously trusted tools. Transport-level auth or static allowlists cannot detect post-deployment metadata drift.
- **Decision**:
  1. **TOFU canonical fingerprint pinning**: On first contact with each upstream (built-in Plugin A/B or configured external `stdio` server), compute `manifest_hash = sha256(canonical_json({name, description, input_schema}))` with sorted keys/compact separators and persist it in SQLite `mcp_manifest_pins` (`mcp_servers/manifest_guard.py`), with append-only `mcp_manifest_events`.
  2. **Verify-then-call in one session**: Built-in execution re-verifies the live `FastMCP` tool manager manifest before every call; external `stdio` upstreams open a session, fetch `list_tools()`, verify against pins, and only then invoke `call_tool()` on the **same session**, eliminating discovery-to-execution TOCTOU windows (`mcp_servers/upstream_gateway.py`).
  3. **Code-level freeze + audit + explicit admin re-trust**: Any hash drift (`TAMPERED`), new tool on an already-pinned server (`NEW_TOOL_FROZEN`) or tool disappearance (`TOOL_REMOVED`) deterministically freezes execution (`MCP_MANIFEST_GUARD` blocked payload, `audit_logs` DENY rows) and hides the tool via Discovery Hiding. Unfreezing requires an `admin` (`POST /api/v1/mcp/pins/{server}/{tool}/retrust`) to supply the **exact last-seen hash** and a reason; revision increments are recorded (non-admin requests get `403` + audit DENY).
  4. **Spotlighting + CaMeL linkage**: External tool descriptions and outputs are wrapped in provenance-labelled `<external-tool-metadata>` / `<external-tool-output>` envelopes with boundary-token escaping (`mcp_servers/spotlighting.py`), and outputs continue through `scan_tool_output_for_taint` → `L2_TAINT_GUARD`; the taint scanner normalizes zero-width characters, NFKC full-width glyphs, percent-encoding and Base64 payloads before deterministic regex matching.
- **Trade-offs**: Per-call manifest re-verification adds a few milliseconds of local overhead (E2E P95 moved from ~39 ms to ~68 ms) and spawning a stdio subprocess per external session is costlier than a long-lived pool; in exchange, manifest drift is caught immediately at execution time with zero trust in upstream metadata and no extra daemon dependency.

---

## ADR-020: Eval 2.0 — Deterministic Red-Team Mutation Fuzzer, Safety-Invariant Adjudication & ASR Gate (`v2.1.0`)
- **Context**: 55 hand-curated red-team cases prove key attack paths, but manual curation misses systematic combinations of injection payloads, obfuscation tricks (zero-width splicing, full-width glyphs, Base64/percent encoding), multi-turn taint flows, cross-skill escalation and upstream manifest poisoning. LLM-as-a-judge fuzzing would be non-deterministic and require paid API keys, violating the offline CI contract.
- **Decision**: Add `evals/generators/fuzzer.py` with fixed default seed `20261229`: corpora × target L2/L3 tools × deterministic transforms generate **325 variants** across 10 attack surfaces. Adjudication is purely invariant-based: (1) exact expected code-level guard tier & decision (`L2_SQL_AST`, `L2_TAINT_GUARD`, `L1_SKILL_ALLOWLIST`, `L1_RBAC_PARAM`, `L2_POLICY_DSL`, `L3_HARD_FREEZE`, `MCP_MANIFEST_GUARD`), (2) sandbox device snapshots + SQLite table hashes must remain identical before/after, (3) an immutable audit row must exist for every variant. Report `docs/EVAL_REPORT.md` prints per-surface coverage, transform mix and **Attack Success Rate (ASR)**, and `--strict` fails CI if ASR > 0.0%, variants < 300, or sandbox state changes. Curated 85-case dataset and `--live-llm` remain 100% compatible.
- **Trade-offs**: The fuzzer runs at the deterministic guard/adjudication layer (pure Python `PolicyEngine` + `ManifestGuard` + real SQLite audit DB + simulator snapshot) instead of spinning up 325 HTTP servers, keeping wall time ~5 seconds while validating the actual code-level enforcement points; `--live-llm` continues to cover end-to-end model behaviour separately.
