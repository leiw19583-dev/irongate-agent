# IronGate System Architecture

## 1. Layered Architecture (`v0.1.0` Foundation → `v1.0.0` Target)

1. **API & Transport Layer (`backend/app/api/`)**
   - `FastAPI` async REST + `SSE` (`text/event-stream`) for real-time agent reasoning, guard interception events, and token streaming.
   - Request-scoped `X-Request-ID` tracing middleware for end-to-end audit correlation.
2. **Identity, Session & RBAC Layer (`backend/app/auth/`)**
   - `JWT` signed tokens backed by a **server-side revocable `SessionStore`** (`InMemorySessionStore` for zero-dependency dev/test, `RedisSessionStore` for multi-worker deployment).
   - Logout immediately invalidates the `jti` session ID so replayed tokens receive HTTP `401`.
   - Role & Zone Scope matrix (`viewer` / `operator` / `admin`) enforced in dependency injection before business logic or tool execution runs.
3. **Audit & Persistence Layer (`backend/app/storage/`)**
   - Append-only `audit_logs` table recording `request_id`, `username`, `role`, `action`, `resource_scope`, `decision` (`ALLOW` / `DENY`), and `detail`.
4. **Planned Layers (`v0.2.0` – `v0.6.0`)**
   - `core/`: Native ReAct loop → `LangGraph` state machine + `SKILL.md` hot loader.
   - `guard/`: 3-tier code-level policy engine (`L1` RBAC, `L2` SQL AST / Schema guard, `L3` HITL signed one-time token).
   - `rag/`: Hybrid BM25 + dense retrieval + Rerank with line-level citations.
   - `mcp_servers/`: FastMCP industrial fault sandbox & ops diagnostics servers.
   - `evals/`: Automated red-team & diagnosis accuracy benchmark suite in GitHub Actions.
