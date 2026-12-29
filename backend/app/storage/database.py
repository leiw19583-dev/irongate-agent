"""Lightweight SQLite persistence for append-only security audit logs."""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from app.storage.sqlite_utils import connect_sqlite


class AuditDatabase:
    """Thread-safe SQLite store for authentication and RBAC guard audit records."""

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = connect_sqlite(self.db_path)
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    request_id TEXT NOT NULL,
                    username TEXT NOT NULL,
                    role TEXT NOT NULL,
                    action TEXT NOT NULL,
                    resource_scope TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    detail TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS l3_approvals (
                    approval_id TEXT PRIMARY KEY,
                    requester TEXT NOT NULL,
                    requester_role TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    zone_scope TEXT NOT NULL,
                    tool_args_json TEXT NOT NULL,
                    args_hash TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at_epoch REAL NOT NULL,
                    approver TEXT,
                    decision_note TEXT,
                    token_hash TEXT UNIQUE
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS trace_runs (
                    trace_id TEXT PRIMARY KEY,
                    request_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    username TEXT NOT NULL,
                    role TEXT NOT NULL,
                    zone_scope TEXT NOT NULL,
                    engine TEXT NOT NULL,
                    query TEXT NOT NULL,
                    status TEXT NOT NULL,
                    guard_blocked INTEGER NOT NULL DEFAULT 0,
                    taint_detected INTEGER NOT NULL DEFAULT 0,
                    span_count INTEGER NOT NULL DEFAULT 0,
                    started_at TEXT NOT NULL,
                    duration_ms REAL NOT NULL DEFAULT 0.0,
                    replay_events_json TEXT NOT NULL DEFAULT '[]'
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS trace_spans (
                    span_id TEXT PRIMARY KEY,
                    trace_id TEXT NOT NULL,
                    parent_span_id TEXT,
                    name TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    status_code TEXT NOT NULL,
                    start_time_unix_nano INTEGER NOT NULL,
                    end_time_unix_nano INTEGER NOT NULL,
                    offset_ms REAL NOT NULL,
                    duration_ms REAL NOT NULL,
                    attributes_json TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_trace_spans_trace_id
                ON trace_spans (trace_id, start_time_unix_nano)
                """
            )

    def record(
        self,
        *,
        request_id: str,
        username: str,
        role: str,
        action: str,
        resource_scope: str,
        decision: str,
        detail: str,
    ) -> int:
        created_at = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO audit_logs (
                    created_at, request_id, username, role,
                    action, resource_scope, decision, detail
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    created_at,
                    request_id,
                    username,
                    role,
                    action,
                    resource_scope,
                    decision,
                    detail,
                ),
            )
            return int(cursor.lastrowid)

    def list_recent(self, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, created_at, request_id, username, role,
                       action, resource_scope, decision, detail
                FROM audit_logs
                ORDER BY id DESC
                LIMIT ?
                """,
                (safe_limit,),
            ).fetchall()
            return [dict(row) for row in rows]
