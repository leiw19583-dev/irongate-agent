# IronGate Acceptance & Verification Log

> Every release milestone records reproducible verification commands and real observed outcomes (no mock claims).

## `v0.1.0` — Foundation Gate (2026-12-27)

### Scope
- FastAPI async gateway with `X-Request-ID` middleware and `/health` endpoint
- JWT authentication backed by pluggable revocable `SessionStore` (`InMemorySessionStore` / `RedisSessionStore`)
- Deterministic L1 RBAC role & `zone_scope` enforcement
- SSE streaming endpoint (`POST /api/v1/agent/stream`)
- SQLite append-only `audit_logs` table + admin-only audit query endpoint
- Automated `ruff` + `pytest` suite & GitHub Actions CI workflow

### Verification Commands
```powershell
cd backend
.\.venv\Scripts\python.exe -m ruff check app tests
.\.venv\Scripts\python.exe -m pytest -v
```

### Verification Results (Observed 2026-12-27, Python 3.11.3, Windows)
- `ruff check app tests`: **PASS** (`All checks passed!`)
- `pytest -v`: **PASS** (`6 passed in 2.75s`)
  - `test_health_check_and_request_id`: PASSED
  - `test_login_failure_returns_401`: PASSED
  - `test_logout_immediately_revokes_token`: PASSED
  - `test_l1_rbac_blocks_cross_zone_access_in_code`: PASSED
  - `test_sse_stream_succeeds_for_allowed_scope`: PASSED
  - `test_audit_logs_require_admin_and_record_decisions`: PASSED
