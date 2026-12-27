"""Single-use, parameter-hashed, TTL-bound L3 HITL approval token store."""

from __future__ import annotations

import hashlib
import hmac
import json
import threading
import time
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any


def compute_args_hash(tool_name: str, zone_scope: str, tool_args: dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 fingerprint binding tool, zone, and exact arguments."""
    canonical = json.dumps(
        {"tool_name": tool_name, "zone_scope": zone_scope, "tool_args": tool_args},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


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
    expires_at_mono: float
    approver: str | None = None
    decision_note: str | None = None

    def to_public_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data.pop("expires_at_mono", None)
        return data


class ApprovalStore:
    """Manages L3 frozen requests and cryptographically signed single-use approval tokens."""

    def __init__(self, secret_key: str, default_ttl_seconds: int = 300) -> None:
        self._secret_key = secret_key.encode("utf-8")
        self._default_ttl = max(10, default_ttl_seconds)
        self._lock = threading.Lock()
        self._records: dict[str, ApprovalRecord] = {}
        self._issued_tokens: dict[str, str] = {}  # token -> approval_id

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
        record = ApprovalRecord(
            approval_id=approval_id,
            requester=requester,
            requester_role=requester_role,
            tool_name=tool_name,
            zone_scope=zone_scope,
            tool_args=dict(tool_args),
            args_hash=args_hash,
            reason=reason,
            status="PENDING",
            created_at=datetime.now(timezone.utc).isoformat(),
            expires_at_mono=time.monotonic() + max(1, ttl),
        )
        with self._lock:
            self._records[approval_id] = record
        return record

    def approve(
        self,
        approval_id: str,
        *,
        approver: str,
        note: str = "Approved by admin",
    ) -> tuple[ApprovalRecord, str]:
        now = time.monotonic()
        with self._lock:
            record = self._records.get(approval_id)
            if record is None:
                raise KeyError(f"Approval request '{approval_id}' not found.")
            if now >= record.expires_at_mono:
                record.status = "EXPIRED"
                raise ValueError("Approval request has expired.")
            if record.status != "PENDING":
                raise ValueError(f"Cannot approve request in status '{record.status}'.")

            record.status = "APPROVED"
            record.approver = approver
            record.decision_note = note
            token = self._sign_token(record.approval_id, record.requester, record.args_hash)
            self._issued_tokens[token] = approval_id
            return record, token

    def reject(
        self,
        approval_id: str,
        *,
        approver: str,
        note: str = "Rejected by admin",
    ) -> ApprovalRecord:
        with self._lock:
            record = self._records.get(approval_id)
            if record is None:
                raise KeyError(f"Approval request '{approval_id}' not found.")
            if record.status != "PENDING":
                raise ValueError(f"Cannot reject request in status '{record.status}'.")
            record.status = "REJECTED"
            record.approver = approver
            record.decision_note = note
            return record

    def consume_token(
        self,
        *,
        token: str,
        requester: str,
        tool_name: str,
        zone_scope: str,
        tool_args: dict[str, Any],
    ) -> tuple[bool, str, str | None]:
        """Verify signature, TTL, requester identity, exact args_hash, and single-use burn."""
        now = time.monotonic()
        actual_hash = compute_args_hash(tool_name, zone_scope, tool_args)

        with self._lock:
            approval_id = self._issued_tokens.get(token)
            if approval_id is None:
                return False, "Invalid or already consumed L3 approval token.", None

            record = self._records.get(approval_id)
            if record is None:
                return False, "Approval record missing for supplied token.", None

            if now >= record.expires_at_mono:
                record.status = "EXPIRED"
                self._issued_tokens.pop(token, None)
                return False, "L3 approval token has expired.", approval_id

            if record.status != "APPROVED":
                return (
                    False,
                    f"L3 approval token is not usable (status={record.status}).",
                    approval_id,
                )

            if record.requester != requester:
                return (
                    False,
                    "L3 approval token belongs to a different user (identity mismatch).",
                    approval_id,
                )

            if not hmac.compare_digest(record.args_hash, actual_hash):
                return (
                    False,
                    (
                        "L3 approval token rejected: execution arguments do not match "
                        "the approved parameter hash (tampering prevented)."
                    ),
                    approval_id,
                )

            # Single-use burn: immediately invalidate token so replay is impossible
            record.status = "CONSUMED"
            self._issued_tokens.pop(token, None)
            return True, "L3 approval token verified and consumed (single-use).", approval_id

    def list_records(self, *, username: str | None = None) -> list[dict[str, Any]]:
        now = time.monotonic()
        with self._lock:
            result: list[dict[str, Any]] = []
            for rec in self._records.values():
                if rec.status in {"PENDING", "APPROVED"} and now >= rec.expires_at_mono:
                    rec.status = "EXPIRED"
                if username is None or rec.requester == username:
                    result.append(rec.to_public_dict())
            return list(reversed(result))
