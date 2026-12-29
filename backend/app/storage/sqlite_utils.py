"""Shared SQLite connection helpers with concurrency-safe pragmas.

Every IronGate SQLite store (audit logs, L3 approvals, OTel traces) previously
opened bare connections without a busy timeout. Under concurrent SSE streams
and L3 approval writes that could surface transient `database is locked`
errors. Centralizing connection setup here adds `busy_timeout` and WAL journal
mode for file-backed databases while keeping `:memory:` behavior unchanged.
"""

from __future__ import annotations

import sqlite3

DEFAULT_BUSY_TIMEOUT_MS = 5000


def connect_sqlite(db_path: str, *, timeout: float = 5.0) -> sqlite3.Connection:
    """Open a Row-configured SQLite connection with busy timeout and WAL for file DBs."""
    conn = sqlite3.connect(db_path, timeout=timeout)
    conn.row_factory = sqlite3.Row
    conn.execute(f"PRAGMA busy_timeout = {DEFAULT_BUSY_TIMEOUT_MS}")
    if db_path != ":memory:":
        try:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA synchronous = NORMAL")
        except sqlite3.DatabaseError:
            # Read-only or unusual filesystems may not support WAL; busy_timeout still applies.
            pass
    return conn
