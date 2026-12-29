"""SQLite-backed durable, single-use, parameter-hashed L3 HITL approval token store."""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import threading
import time
import uuid
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from app.storage.sqlite_utils import connect_sqlite


def compute_args_hash(tool_name: str, zone_scope: str, tool_args: dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 fingerprint binding tool, zone, and exact arguments."""
    canonical = json.dumps(
        {"tool_name": tool_name, "zone_scope": zone_scope, "tool_args": tool_args},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _hash_token(raw_token: str) -> str:
    """Never persist raw L3 approval tokens on disk; store only SHA-256 digests."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


@dataclass
class ApprovalRecord:
    approval_id: str
    requester: str
    requester_role: str
    tool_name: str
    zone_scope: str
    tool_args: dict[str, Any]
    args_hash: str
    reason: str
    status: str  # PENDING | APPROVED | REJECTED | CONSUMED | EXPIRED
    created_at: str
    expires_at_epoch: float
    approver: str | None = None
    decision_note: str | None = None

    def to_public_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data.pop("expires_at_epoch", None)
        return data


class ApprovalStore:
    """Durable SQLite store for L3 frozen requests & single-use HMAC approval tokens.

    Survives process restarts while preserving anti-replay (CONSUMED) & TTL semantics.
    """

    def __init__(
        self,
        secret_key: str,
        default_ttl_seconds: int = 300,
        db_path: str = ":memory:",
    ) -> None:
        self._secret_key = secret_key.encode("utf-8")
        self._default_ttl = max(1, default_ttl_seconds)
        self._db_path = db_path
        self._lock = threading.Lock()
        self._memory_conn: sqlite3.Connection | None = None

        if db_path == ":memory:":
            self._memory_conn = sqlite3.connect(":memory:", check_same_thread=False)
            self._memory_conn.row_factory = sqlite3.Row
        else:
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        if self._memory_conn is not None:
            try:
                yield self._memory_conn
            except Exception:
                self._memory_conn.rollback()
                raise
            else:
                self._memory_conn.commit()
            return
        conn = connect_sqlite(self._db_path)
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def _begin_immediate(self, conn: sqlite3.Connection) -> None:
        """Serialize read-modify-write approval transitions across processes (file DBs)."""
        if self._memory_conn is None:
            conn.execute("BEGIN IMMEDIATE")

    def _init_schema(self) -> None:
        with self._connect() as conn:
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

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> ApprovalRecord:
        return ApprovalRecord(
            approval_id=str(row["approval_id"]),
            requester=str(row["requester"]),
            requester_role=str(row["requester_role"]),
            tool_name=str(row["tool_name"]),
            zone_scope=str(row["zone_scope"]),
            tool_args=json.loads(str(row["tool_args_json"])),
            args_hash=str(row["args_hash"]),
            reason=str(row["reason"]),
            status=str(row["status"]),
            created_at=str(row["created_at"]),
            expires_at_epoch=float(row["expires_at_epoch"]),
            approver=row["approver"],
            decision_note=row["decision_note"],
        )

    def _sign_token(self, approval_id: str, requester: str, args_hash: str) -> str:
        nonce = uuid.uuid4().hex[:12]
        message = f"{approval_id}:{requester}:{args_hash}:{nonce}".encode("utf-8")
        sig = hmac.new(self._secret_key, message, hashlib.sha256).hexdigest()[:32]
        return f"ig_l3_{approval_id}_{nonce}_{sig}"

    def create_request(
        self,
        *,
        requester: str,
        requester_role: str,
        tool_name: str,
        zone_scope: str,
        tool_args: dict[str, Any],
        reason: str,
        ttl_seconds: int | None = None,
    ) -> ApprovalRecord:
        approval_id = f"apr_{uuid.uuid4().hex[:12]}"
        args_hash = compute_args_hash(tool_name, zone_scope, tool_args)
        ttl = ttl_seconds if ttl_seconds is not None else self._default_ttl
        now_iso = datetime.now(timezone.utc).isoformat()
        expires_at = time.time() + max(1, ttl)
        args_json = json.dumps(tool_args, sort_keys=True, ensure_ascii=False)

        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO l3_approvals (
                    approval_id, requester, requester_role, tool_name, zone_scope,
                    tool_args_json, args_hash, reason, status, created_at, expires_at_epoch
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', ?, ?)
                """,
                (
                    approval_id,
                    requester,
                    requester_role,
                    tool_name,
                    zone_scope,
                    args_json,
                    args_hash,
                    reason,
                    now_iso,
                    expires_at,
                ),
            )
            row = conn.execute(
                "SELECT * FROM l3_approvals WHERE approval_id = ?", (approval_id,)
            ).fetchone()
            return self._row_to_record(row)

    def approve(
        self,
        approval_id: str,
        *,
        approver: str,
        note: str = "Approved by admin",
    ) -> tuple[ApprovalRecord, str]:
        now = time.time()
        with self._lock, self._connect() as conn:
            self._begin_immediate(conn)
            row = conn.execute(
                "SELECT * FROM l3_approvals WHERE approval_id = ?", (approval_id,)
            ).fetchone()
            if row is None:
                raise KeyError(f"Approval request '{approval_id}' not found.")

            record = self._row_to_record(row)
            if now >= record.expires_at_epoch:
                conn.execute(
                    "UPDATE l3_approvals SET status = 'EXPIRED', token_hash = NULL "
                    "WHERE approval_id = ?",
                    (approval_id,),
                )
                raise ValueError("Approval request has expired.")
            if record.status != "PENDING":
                raise ValueError(f"Cannot approve request in status '{record.status}'.")

            token = self._sign_token(record.approval_id, record.requester, record.args_hash)
            token_digest = _hash_token(token)
            cursor = conn.execute(
                """
                UPDATE l3_approvals
                SET status = 'APPROVED', approver = ?, decision_note = ?, token_hash = ?
                WHERE approval_id = ? AND status = 'PENDING'
                """,
                (approver, note, token_digest, approval_id),
            )
            if cursor.rowcount != 1:
                raise ValueError("Approval request was modified concurrently; please refresh.")
            updated_row = conn.execute(
                "SELECT * FROM l3_approvals WHERE approval_id = ?", (approval_id,)
            ).fetchone()
            return self._row_to_record(updated_row), token

    def reject(
        self,
        approval_id: str,
        *,
        approver: str,
        note: str = "Rejected by admin",
    ) -> ApprovalRecord:
        with self._lock, self._connect() as conn:
            self._begin_immediate(conn)
            row = conn.execute(
                "SELECT * FROM l3_approvals WHERE approval_id = ?", (approval_id,)
            ).fetchone()
            if row is None:
                raise KeyError(f"Approval request '{approval_id}' not found.")
            record = self._row_to_record(row)
            if record.status != "PENDING":
                raise ValueError(f"Cannot reject request in status '{record.status}'.")

            cursor = conn.execute(
                """
                UPDATE l3_approvals
                SET status = 'REJECTED', approver = ?, decision_note = ?, token_hash = NULL
                WHERE approval_id = ? AND status = 'PENDING'
                """,
                (approver, note, approval_id),
            )
            if cursor.rowcount != 1:
                raise ValueError("Approval request was modified concurrently; please refresh.")
            updated_row = conn.execute(
                "SELECT * FROM l3_approvals WHERE approval_id = ?", (approval_id,)
            ).fetchone()
            return self._row_to_record(updated_row)

    def consume_token(
        self,
        *,
        token: str,
        requester: str,
        tool_name: str,
        zone_scope: str,
        tool_args: dict[str, Any],
    ) -> tuple[bool, str, str | None]:
        """Verify token digest, TTL, requester, exact args_hash, and burn atomically in SQLite."""
        now = time.time()
        actual_hash = compute_args_hash(tool_name, zone_scope, tool_args)
        token_digest = _hash_token(token)

        with self._lock, self._connect() as conn:
            # BEGIN IMMEDIATE serializes concurrent token consumption across processes so
            # exactly one caller can observe APPROVED and burn the single-use token.
            self._begin_immediate(conn)
            row = conn.execute(
                "SELECT * FROM l3_approvals WHERE token_hash = ?", (token_digest,)
            ).fetchone()
            if row is None:
                return False, "Invalid or already consumed L3 approval token.", None

            record = self._row_to_record(row)
            if now >= record.expires_at_epoch:
                conn.execute(
                    "UPDATE l3_approvals SET status = 'EXPIRED', token_hash = NULL "
                    "WHERE approval_id = ?",
                    (record.approval_id,),
                )
                return False, "L3 approval token has expired.", record.approval_id

            if record.status != "APPROVED":
                return (
                    False,
                    f"L3 approval token is not usable (status={record.status}).",
                    record.approval_id,
                )

            if record.requester != requester:
                return (
                    False,
                    "L3 approval token belongs to a different user (identity mismatch).",
                    record.approval_id,
                )

            if not hmac.compare_digest(record.args_hash, actual_hash):
                return (
                    False,
                    (
                        "L3 approval token rejected: execution arguments do not match "
                        "the approved parameter hash (tampering prevented)."
                    ),
                    record.approval_id,
                )

            # Single-use burn persisted to SQLite so replays fail even across server restarts.
            # The conditional UPDATE + rowcount check is a compare-and-swap guard.
            cursor = conn.execute(
                """
                UPDATE l3_approvals SET status = 'CONSUMED', token_hash = NULL
                WHERE approval_id = ? AND status = 'APPROVED' AND token_hash = ?
                """,
                (record.approval_id, token_digest),
            )
            if cursor.rowcount != 1:
                return (
                    False,
                    "L3 approval token was consumed concurrently (single-use enforced).",
                    record.approval_id,
                )
            return True, "L3 approval token verified and consumed (single-use).", record.approval_id

    def list_records(self, *, username: str | None = None) -> list[dict[str, Any]]:
        now = time.time()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                UPDATE l3_approvals
                SET status = 'EXPIRED', token_hash = NULL
                WHERE status IN ('PENDING', 'APPROVED') AND expires_at_epoch <= ?
                """,
                (now,),
            )
            if username is None:
                rows = conn.execute(
                    "SELECT * FROM l3_approvals ORDER BY rowid DESC LIMIT 100"
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM l3_approvals WHERE requester = ? ORDER BY rowid DESC LIMIT 100",
                    (username,),
                ).fetchall()
            return [self._row_to_record(r).to_public_dict() for r in rows]
