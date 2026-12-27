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
