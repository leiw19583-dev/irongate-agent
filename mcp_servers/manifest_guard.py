"""TOFU tool-manifest fingerprint pinning & Tool Poisoning / Rug Pull freeze guard.

Upstream MCP servers control both tool behaviour and tool metadata (name,
description, input schema). A compromised or malicious upstream can perform
"Tool Poisoning" / "Rug Pull" attacks by silently mutating a tool's description
(embedding prompt-injection instructions) or injecting brand-new tools after the
initial trust decision. This module pins the canonical manifest fingerprint on
first contact (Trust-On-First-Use) in SQLite and deterministically freezes any
tool whose live manifest deviates from the pinned hash until an admin re-signs
it through a RBAC-protected retrust flow.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import sys
import threading
import uuid
from collections.abc import Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

_REPO_ROOT = Path(__file__).resolve().parents[1]
_BACKEND_ROOT = _REPO_ROOT / "backend"
for _p in (str(_REPO_ROOT), str(_BACKEND_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from app.storage.database import AuditDatabase  # noqa: E402
from app.storage.sqlite_utils import connect_sqlite  # noqa: E402

STATUS_TRUSTED = "TRUSTED"
STATUS_FROZEN = "FROZEN_TAMPERED"

EVENT_TOFU_PINNED = "TOFU_PINNED"
EVENT_TAMPERED = "TAMPERED"
EVENT_NEW_TOOL_FROZEN = "NEW_TOOL_FROZEN"
EVENT_TOOL_REMOVED = "TOOL_REMOVED"
EVENT_RETRUSTED = "RETRUSTED"

AUDIT_TOFU = "mcp:manifest:tofu"
AUDIT_TAMPERED = "mcp:manifest:tampered"
AUDIT_NEW_TOOL = "mcp:manifest:new_tool"
AUDIT_TOOL_REMOVED = "mcp:manifest:tool_removed"
AUDIT_ENFORCE = "mcp:manifest:enforce"
AUDIT_RETRUST = "mcp:manifest:retrust"
AUDIT_UPSTREAM_ERROR = "mcp:upstream:error"
AUDIT_UPSTREAM_COLLISION = "mcp:upstream:collision"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def canonical_manifest_dict(
    name: str, description: str | None, input_schema: dict[str, Any] | None
) -> dict[str, Any]:
    return {
        "name": str(name),
        "description": str(description or ""),
        "input_schema": dict(input_schema or {}),
    }


def canonical_manifest_json(
    name: str, description: str | None, input_schema: dict[str, Any] | None
) -> str:
    """Deterministic canonical JSON for `sha256(canonical(name, description, input_schema))`."""
    return json.dumps(
        canonical_manifest_dict(name, description, input_schema),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def compute_manifest_hash(
    name: str, description: str | None, input_schema: dict[str, Any] | None
) -> str:
    payload = canonical_manifest_json(name, description, input_schema)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ToolManifest:
    """Triple of untrusted upstream metadata fields covered by the fingerprint pin."""

    name: str
    description: str = ""
    input_schema: dict[str, Any] = field(default_factory=dict)

    def canonical_json(self) -> str:
        return canonical_manifest_json(self.name, self.description, self.input_schema)

    def manifest_hash(self) -> str:
        return compute_manifest_hash(self.name, self.description, self.input_schema)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "input_schema": self.input_schema,
            "manifest_hash": self.manifest_hash(),
        }


@dataclass(frozen=True)
class ManifestPin:
    server_name: str
    tool_name: str
    manifest_hash: str
    manifest_json: str
    status: str
    revision: int
    pinned_at: str
    pinned_by: str
    updated_at: str
    frozen_reason: str = ""
    last_seen_hash: str = ""
    last_seen_json: str = ""

    @property
    def frozen(self) -> bool:
        return self.status != STATUS_TRUSTED

    def to_dict(self) -> dict[str, Any]:
        return {
            "server_name": self.server_name,
            "tool_name": self.tool_name,
            "manifest_hash": self.manifest_hash,
            "status": self.status,
            "frozen": self.frozen,
            "revision": self.revision,
            "pinned_at": self.pinned_at,
            "pinned_by": self.pinned_by,
            "updated_at": self.updated_at,
            "frozen_reason": self.frozen_reason,
            "last_seen_hash": self.last_seen_hash,
        }


@dataclass(frozen=True)
class ManifestEvent:
    server_name: str
    tool_name: str
    event_type: str
    old_hash: str
    new_hash: str
    actor: str
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "server_name": self.server_name,
            "tool_name": self.tool_name,
            "event_type": self.event_type,
            "old_hash": self.old_hash,
            "new_hash": self.new_hash,
            "actor": self.actor,
            "detail": self.detail,
        }


class ManifestFrozenError(RuntimeError):
    """Raised when executing a tool whose manifest pin is frozen or unpinned."""

    def __init__(self, server_name: str, tool_name: str, reason: str) -> None:
        self.server_name = server_name
        self.tool_name = tool_name
        self.reason = reason
        super().__init__(reason)


class ManifestPinStore:
    """SQLite store for pinned tool manifest hashes and append-only manifest events."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = str(db_path)
        self._lock = threading.RLock()
        self._memory_conn = None
        if self.db_path == ":memory:":
            self._memory_conn = connect_sqlite(":memory:")
        else:
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[Any]:
        with self._lock:
            if self._memory_conn is not None:
                try:
                    yield self._memory_conn
                    self._memory_conn.commit()
                except Exception:
                    self._memory_conn.rollback()
                    raise
                return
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
                CREATE TABLE IF NOT EXISTS mcp_manifest_pins (
                    server_name TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    manifest_hash TEXT NOT NULL,
                    manifest_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    revision INTEGER NOT NULL DEFAULT 1,
                    pinned_at TEXT NOT NULL,
                    pinned_by TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    frozen_reason TEXT NOT NULL DEFAULT '',
                    last_seen_hash TEXT NOT NULL DEFAULT '',
                    last_seen_json TEXT NOT NULL DEFAULT '',
                    PRIMARY KEY (server_name, tool_name)
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS mcp_manifest_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    server_name TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    old_hash TEXT NOT NULL DEFAULT '',
                    new_hash TEXT NOT NULL DEFAULT '',
                    actor TEXT NOT NULL,
                    detail TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_mcp_manifest_events_server
                ON mcp_manifest_events (server_name, created_at)
                """
            )

    @staticmethod
    def _row_to_pin(row: Any) -> ManifestPin:
        return ManifestPin(
            server_name=str(row["server_name"]),
            tool_name=str(row["tool_name"]),
            manifest_hash=str(row["manifest_hash"]),
            manifest_json=str(row["manifest_json"]),
            status=str(row["status"]),
            revision=int(row["revision"]),
            pinned_at=str(row["pinned_at"]),
            pinned_by=str(row["pinned_by"]),
            updated_at=str(row["updated_at"]),
            frozen_reason=str(row["frozen_reason"] or ""),
            last_seen_hash=str(row["last_seen_hash"] or ""),
            last_seen_json=str(row["last_seen_json"] or ""),
        )

    def list_pins(
        self, *, server_name: str | None = None, status: str | None = None
    ) -> list[ManifestPin]:
        clauses: list[str] = []
        params: list[Any] = []
        if server_name is not None:
            clauses.append("server_name = ?")
            params.append(server_name)
        if status is not None:
            clauses.append("status = ?")
            params.append(status)
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM mcp_manifest_pins{where} ORDER BY server_name, tool_name",
                params,
            ).fetchall()
            return [self._row_to_pin(row) for row in rows]

    def get_pin(self, server_name: str, tool_name: str) -> ManifestPin | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM mcp_manifest_pins WHERE server_name = ? AND tool_name = ?",
                (server_name, tool_name),
            ).fetchone()
            return self._row_to_pin(row) if row is not None else None

    def pin_trusted(
        self, server_name: str, manifest: ToolManifest, *, actor: str, now: str
    ) -> ManifestPin:
        manifest_hash = manifest.manifest_hash()
        manifest_json = manifest.canonical_json()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO mcp_manifest_pins (
                    server_name, tool_name, manifest_hash, manifest_json, status,
                    revision, pinned_at, pinned_by, updated_at, frozen_reason,
                    last_seen_hash, last_seen_json
                ) VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, '', ?, ?)
                """,
                (
                    server_name,
                    manifest.name,
                    manifest_hash,
                    manifest_json,
                    STATUS_TRUSTED,
                    now,
                    actor,
                    now,
                    manifest_hash,
                    manifest_json,
                ),
            )
        return ManifestPin(
            server_name=server_name,
            tool_name=manifest.name,
            manifest_hash=manifest_hash,
            manifest_json=manifest_json,
            status=STATUS_TRUSTED,
            revision=1,
            pinned_at=now,
            pinned_by=actor,
            updated_at=now,
            frozen_reason="",
            last_seen_hash=manifest_hash,
            last_seen_json=manifest_json,
        )

    def freeze_tampered(
        self, server_name: str, manifest: ToolManifest, *, reason: str, now: str
    ) -> None:
        manifest_hash = manifest.manifest_hash()
        manifest_json = manifest.canonical_json()
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE mcp_manifest_pins
                SET status = ?, frozen_reason = ?, last_seen_hash = ?, last_seen_json = ?,
                    updated_at = ?
                WHERE server_name = ? AND tool_name = ?
                """,
                (
                    STATUS_FROZEN,
                    reason,
                    manifest_hash,
                    manifest_json,
                    now,
                    server_name,
                    manifest.name,
                ),
            )

    def freeze_new_tool(
        self, server_name: str, manifest: ToolManifest, *, reason: str, actor: str, now: str
    ) -> None:
        manifest_hash = manifest.manifest_hash()
        manifest_json = manifest.canonical_json()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO mcp_manifest_pins (
                    server_name, tool_name, manifest_hash, manifest_json, status,
                    revision, pinned_at, pinned_by, updated_at, frozen_reason,
                    last_seen_hash, last_seen_json
                ) VALUES (?, ?, '', ?, ?, 1, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(server_name, tool_name) DO UPDATE SET
                    status = excluded.status,
                    frozen_reason = excluded.frozen_reason,
                    last_seen_hash = excluded.last_seen_hash,
                    last_seen_json = excluded.last_seen_json,
                    updated_at = excluded.updated_at
                """,
                (
                    server_name,
                    manifest.name,
                    manifest_json,
                    STATUS_FROZEN,
                    now,
                    actor,
                    now,
                    reason,
                    manifest_hash,
                    manifest_json,
                ),
            )

    def clear_last_seen(
        self, server_name: str, tool_name: str, *, now: str
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE mcp_manifest_pins
                SET last_seen_hash = '', last_seen_json = '', updated_at = ?
                WHERE server_name = ? AND tool_name = ?
                """,
                (now, server_name, tool_name),
            )

    def mark_removed(
        self, server_name: str, tool_name: str, *, reason: str, now: str
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE mcp_manifest_pins
                SET status = ?, frozen_reason = ?, last_seen_hash = '', last_seen_json = '',
                    updated_at = ?
                WHERE server_name = ? AND tool_name = ? AND status = ?
                """,
                (STATUS_FROZEN, reason, now, server_name, tool_name, STATUS_TRUSTED),
            )

    def touch_last_seen(
        self, server_name: str, tool_name: str, manifest: ToolManifest, *, now: str
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE mcp_manifest_pins
                SET last_seen_hash = ?, last_seen_json = ?, updated_at = ?
                WHERE server_name = ? AND tool_name = ?
                """,
                (
                    manifest.manifest_hash(),
                    manifest.canonical_json(),
                    now,
                    server_name,
                    tool_name,
                ),
            )

    def retrust_pin(
        self, pin: ManifestPin, *, actor: str, now: str
    ) -> ManifestPin:
        target_hash = pin.last_seen_hash or pin.manifest_hash
        target_json = pin.last_seen_json or pin.manifest_json
        new_revision = pin.revision + 1
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE mcp_manifest_pins
                SET manifest_hash = ?, manifest_json = ?, status = ?, revision = ?,
                    pinned_by = ?, updated_at = ?, frozen_reason = '',
                    last_seen_hash = ?, last_seen_json = ?
                WHERE server_name = ? AND tool_name = ?
                """,
                (
                    target_hash,
                    target_json,
                    STATUS_TRUSTED,
                    new_revision,
                    actor,
                    now,
                    target_hash,
                    target_json,
                    pin.server_name,
                    pin.tool_name,
                ),
            )
        return ManifestPin(
            server_name=pin.server_name,
            tool_name=pin.tool_name,
            manifest_hash=target_hash,
            manifest_json=target_json,
            status=STATUS_TRUSTED,
            revision=new_revision,
            pinned_at=pin.pinned_at,
            pinned_by=actor,
            updated_at=now,
            frozen_reason="",
            last_seen_hash=target_hash,
            last_seen_json=target_json,
        )

    def record_event(
        self, event: ManifestEvent, *, created_at: str | None = None
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO mcp_manifest_events (
                    created_at, server_name, tool_name, event_type,
                    old_hash, new_hash, actor, detail
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    created_at or _utc_now(),
                    event.server_name,
                    event.tool_name,
                    event.event_type,
                    event.old_hash,
                    event.new_hash,
                    event.actor,
                    event.detail,
                ),
            )

    def list_events(
        self, *, server_name: str | None = None, limit: int = 100
    ) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 500))
        with self._connect() as conn:
            if server_name is not None:
                rows = conn.execute(
                    """
                    SELECT * FROM mcp_manifest_events
                    WHERE server_name = ? ORDER BY id DESC LIMIT ?
                    """,
                    (server_name, safe_limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM mcp_manifest_events ORDER BY id DESC LIMIT ?",
                    (safe_limit,),
                ).fetchall()
            return [dict(row) for row in rows]


class ManifestGuard:
    """Deterministic code-level TOFU manifest verifier & freeze enforcement."""

    def __init__(
        self, store: ManifestPinStore, audit_db: AuditDatabase | None = None
    ) -> None:
        self.store = store
        self.audit_db = audit_db
        self._lock = threading.RLock()

    def audit_event(
        self,
        *,
        request_id: str,
        actor: str,
        role: str,
        action: str,
        scope: str,
        decision: str,
        detail: str,
    ) -> None:
        if self.audit_db is not None:
            self.audit_db.record(
                request_id=request_id,
                username=actor,
                role=role,
                action=action,
                resource_scope=scope,
                decision=decision,
                detail=detail,
            )

    def verify_server_manifest(
        self,
        server_name: str,
        tools: Sequence[ToolManifest],
        *,
        actor: str = "system",
        role: str = "system",
        request_id: str | None = None,
    ) -> dict[str, Any]:
        """Pin manifests on first contact (TOFU) or freeze any drifted/injected tool."""
        with self._lock:
            now = _utc_now()
            req_id = request_id or f"manifest-{uuid.uuid4().hex[:12]}"
            existing = {
                pin.tool_name: pin for pin in self.store.list_pins(server_name=server_name)
            }
            grouped: dict[str, list[ToolManifest]] = {}
            for item in tools:
                grouped.setdefault(item.name, []).append(item)
            duplicate_names = sorted(
                name for name, entries in grouped.items() if len(entries) > 1
            )
            normalized = [
                grouped[name][0] for name in sorted(grouped) if len(grouped[name]) == 1
            ]
            events: list[ManifestEvent] = []

            if not existing and not duplicate_names:
                pinned_names: list[str] = []
                for manifest in normalized:
                    pin = self.store.pin_trusted(
                        server_name, manifest, actor=actor, now=now
                    )
                    event = ManifestEvent(
                        server_name=server_name,
                        tool_name=manifest.name,
                        event_type=EVENT_TOFU_PINNED,
                        old_hash="",
                        new_hash=pin.manifest_hash,
                        actor=actor,
                        detail="TOFU pinned first-seen manifest fingerprint.",
                    )
                    self.store.record_event(event, created_at=now)
                    events.append(event)
                    pinned_names.append(manifest.name)
                self.audit_event(
                    request_id=req_id,
                    actor=actor,
                    role=role,
                    action=AUDIT_TOFU,
                    scope=server_name,
                    decision="ALLOW",
                    detail=(
                        f"TOFU pinned {len(pinned_names)} tool manifest(s) for upstream "
                        f"'{server_name}': {pinned_names}"
                    ),
                )
                return {
                    "server": server_name,
                    "status": "TOFU_PINNED" if normalized else "EMPTY",
                    "events": [event.to_dict() for event in events],
                    "frozen_tools": [],
                    "tampered_tools": [],
                    "trusted_tools": pinned_names,
                }

            seen: set[str] = set()
            tampered: list[str] = []
            frozen: list[str] = []

            # Duplicate tool names in a single list_tools() response indicate manifest
            # shadowing/spoofing; freeze them fail-closed even on first contact.
            for dup_name in duplicate_names:
                seen.add(dup_name)
                dup_entries = grouped[dup_name]
                pin = existing.get(dup_name)
                reason = (
                    f"Manifest shadowing detected on '{server_name}/{dup_name}': "
                    f"upstream advertised {len(dup_entries)} duplicate tool entries; "
                    f"execution frozen pending admin review."
                )
                if pin is None:
                    self.store.freeze_new_tool(
                        server_name, dup_entries[-1], reason=reason, actor=actor, now=now
                    )
                else:
                    self.store.freeze_tampered(
                        server_name, dup_entries[-1], reason=reason, now=now
                    )
                # Clear last_seen_hash because duplicate definitions are ambiguous to re-trust.
                self.store.clear_last_seen(server_name, dup_name, now=now)
                event = ManifestEvent(
                    server_name=server_name,
                    tool_name=dup_name,
                    event_type=EVENT_TAMPERED,
                    old_hash=pin.manifest_hash if pin is not None else "",
                    new_hash=dup_entries[-1].manifest_hash(),
                    actor=actor,
                    detail=reason,
                )
                self.store.record_event(event, created_at=now)
                events.append(event)
                self.audit_event(
                    request_id=req_id,
                    actor=actor,
                    role=role,
                    action=AUDIT_TAMPERED,
                    scope=server_name,
                    decision="DENY",
                    detail=reason,
                )
                tampered.append(dup_name)
                frozen.append(dup_name)

            if not existing:
                # Non-duplicate peers during first contact with a shadowed server are TOFU-pinned.
                for manifest in normalized:
                    seen.add(manifest.name)
                    pin = self.store.pin_trusted(
                        server_name, manifest, actor=actor, now=now
                    )
                    event = ManifestEvent(
                        server_name=server_name,
                        tool_name=manifest.name,
                        event_type=EVENT_TOFU_PINNED,
                        old_hash="",
                        new_hash=pin.manifest_hash,
                        actor=actor,
                        detail="TOFU pinned first-seen manifest fingerprint.",
                    )
                    self.store.record_event(event, created_at=now)
                    events.append(event)
                normalized_for_loop: list[ToolManifest] = []
            else:
                normalized_for_loop = normalized

            for manifest in normalized_for_loop:
                seen.add(manifest.name)
                observed_hash = manifest.manifest_hash()
                pin = existing.get(manifest.name)
                if pin is None:
                    reason = (
                        f"Rug Pull detected: new tool '{manifest.name}' appeared on "
                        f"already-pinned upstream '{server_name}' "
                        f"(hash={observed_hash[:12]}...); execution frozen pending admin re-trust."
                    )
                    self.store.freeze_new_tool(
                        server_name, manifest, reason=reason, actor=actor, now=now
                    )
                    event = ManifestEvent(
                        server_name=server_name,
                        tool_name=manifest.name,
                        event_type=EVENT_NEW_TOOL_FROZEN,
                        old_hash="",
                        new_hash=observed_hash,
                        actor=actor,
                        detail=reason,
                    )
                    self.store.record_event(event, created_at=now)
                    events.append(event)
                    self.audit_event(
                        request_id=req_id,
                        actor=actor,
                        role=role,
                        action=AUDIT_NEW_TOOL,
                        scope=server_name,
                        decision="DENY",
                        detail=reason,
                    )
                    tampered.append(manifest.name)
                    frozen.append(manifest.name)
                elif pin.manifest_hash != observed_hash:
                    reason = (
                        f"Tool Poisoning / Rug Pull detected on '{server_name}/{manifest.name}': "
                        f"pinned manifest hash {pin.manifest_hash[:12]}... != observed "
                        f"{observed_hash[:12]}...; execution frozen pending admin re-trust."
                    )
                    self.store.freeze_tampered(
                        server_name, manifest, reason=reason, now=now
                    )
                    event = ManifestEvent(
                        server_name=server_name,
                        tool_name=manifest.name,
                        event_type=EVENT_TAMPERED,
                        old_hash=pin.manifest_hash,
                        new_hash=observed_hash,
                        actor=actor,
                        detail=reason,
                    )
                    self.store.record_event(event, created_at=now)
                    events.append(event)
                    self.audit_event(
                        request_id=req_id,
                        actor=actor,
                        role=role,
                        action=AUDIT_TAMPERED,
                        scope=server_name,
                        decision="DENY",
                        detail=reason,
                    )
                    tampered.append(manifest.name)
                    frozen.append(manifest.name)
                elif pin.status != STATUS_TRUSTED:
                    # Keep frozen after prior tamper until explicit admin re-trust.
                    self.store.touch_last_seen(server_name, manifest.name, manifest, now=now)
                    frozen.append(manifest.name)

            for name, pin in existing.items():
                if name in seen:
                    continue
                if pin.status == STATUS_TRUSTED:
                    reason = (
                        f"Tool '{name}' disappeared from upstream '{server_name}' manifest "
                        f"(possible rug pull / tool removal); marked frozen pending admin re-trust."
                    )
                    self.store.mark_removed(server_name, name, reason=reason, now=now)
                    event = ManifestEvent(
                        server_name=server_name,
                        tool_name=name,
                        event_type=EVENT_TOOL_REMOVED,
                        old_hash=pin.manifest_hash,
                        new_hash="",
                        actor=actor,
                        detail=reason,
                    )
                    self.store.record_event(event, created_at=now)
                    events.append(event)
                    self.audit_event(
                        request_id=req_id,
                        actor=actor,
                        role=role,
                        action=AUDIT_TOOL_REMOVED,
                        scope=server_name,
                        decision="DENY",
                        detail=reason,
                    )
                    tampered.append(name)
                    frozen.append(name)
                elif pin.status != STATUS_TRUSTED:
                    if pin.last_seen_hash:
                        self.store.clear_last_seen(server_name, name, now=now)
                    frozen.append(name)

            frozen = list(dict.fromkeys(frozen))
            tampered = list(dict.fromkeys(tampered))
            status = "TAMPERED_FROZEN" if tampered else ("FROZEN" if frozen else "TRUSTED")
            trusted_tools = [item.name for item in normalized if item.name not in frozen]
            return {
                "server": server_name,
                "status": status,
                "events": [event.to_dict() for event in events],
                "frozen_tools": frozen,
                "tampered_tools": tampered,
                "trusted_tools": trusted_tools,
            }

    def check_execution_allowed(self, server_name: str, tool_name: str) -> tuple[bool, str]:
        """Fail-closed execution check against the pinned manifest fingerprint."""
        pin = self.store.get_pin(server_name, tool_name)
        if pin is None:
            return (
                False,
                (
                    f"No pinned manifest exists for upstream tool '{server_name}/{tool_name}'; "
                    f"execution blocked (fail-closed)."
                ),
            )
        if pin.status != STATUS_TRUSTED:
            return (
                False,
                pin.frozen_reason
                or f"Manifest for '{server_name}/{tool_name}' is frozen pending admin re-trust.",
            )
        return True, "Manifest fingerprint matches pinned baseline."

    def enforce_execution(
        self,
        server_name: str,
        tool_name: str,
        *,
        actor: str = "system",
        role: str = "system",
        request_id: str | None = None,
    ) -> tuple[bool, str]:
        """Check manifest trust and write a DENY audit row whenever execution is frozen."""
        allowed, reason = self.check_execution_allowed(server_name, tool_name)
        if allowed:
            return True, reason
        self.audit_event(
            request_id=request_id or f"enforce-{uuid.uuid4().hex[:12]}",
            actor=actor,
            role=role,
            action=AUDIT_ENFORCE,
            scope=server_name,
            decision="DENY",
            detail=f"Blocked execution of '{server_name}/{tool_name}': {reason}",
        )
        return False, reason

    def retrust(
        self,
        server_name: str,
        tool_name: str,
        *,
        expected_hash: str,
        actor: str,
        role: str,
        reason: str,
        request_id: str | None = None,
    ) -> ManifestPin:
        """Admin re-sign: explicitly trust the newly observed manifest fingerprint."""
        with self._lock:
            pin = self.store.get_pin(server_name, tool_name)
            if pin is None:
                raise KeyError(
                    f"Manifest pin for '{server_name}/{tool_name}' does not exist."
                )
            if pin.status == STATUS_TRUSTED:
                raise ValueError(
                    f"Manifest pin for '{server_name}/{tool_name}' is already TRUSTED; "
                    f"no re-trust required."
                )
            if not pin.last_seen_hash:
                raise ValueError(
                    f"Cannot re-trust '{server_name}/{tool_name}': no live manifest hash "
                    f"was observed in the latest upstream scan (tool removed or shadowed)."
                )
            target_hash = pin.last_seen_hash
            if not expected_hash or not hmac.compare_digest(
                expected_hash.strip(), target_hash
            ):
                raise ValueError(
                    "expected_hash does not match the last observed upstream manifest hash "
                    f"for '{server_name}/{tool_name}'."
                )
            now = _utc_now()
            updated = self.store.retrust_pin(pin, actor=actor, now=now)
            event = ManifestEvent(
                server_name=server_name,
                tool_name=tool_name,
                event_type=EVENT_RETRUSTED,
                old_hash=pin.manifest_hash,
                new_hash=updated.manifest_hash,
                actor=actor,
                detail=f"Admin re-trusted updated manifest: {reason}",
            )
            self.store.record_event(event, created_at=now)
            self.audit_event(
                request_id=request_id or f"retrust-{uuid.uuid4().hex[:12]}",
                actor=actor,
                role=role,
                action=AUDIT_RETRUST,
                scope=server_name,
                decision="ALLOW",
                detail=(
                    f"Admin re-trusted '{server_name}/{tool_name}' manifest "
                    f"{pin.manifest_hash[:12]}... -> {updated.manifest_hash[:12]}... "
                    f"(revision={updated.revision}, reason={reason})"
                ),
            )
            return updated

    def list_frozen(self, server_name: str | None = None) -> list[ManifestPin]:
        return self.store.list_pins(server_name=server_name, status=STATUS_FROZEN)


def _cli() -> None:
    parser = argparse.ArgumentParser(
        description="IronGate MCP manifest pin store admin CLI (TOFU inspection & re-trust)"
    )
    parser.add_argument("--db", required=True, help="Path to IronGate SQLite database.")
    parser.add_argument("--list", action="store_true", help="List pinned tool manifests.")
    parser.add_argument(
        "--retrust",
        nargs=2,
        metavar=("SERVER", "TOOL"),
        help="Explicitly re-trust the frozen manifest of SERVER/TOOL.",
    )
    parser.add_argument("--expected-hash", default="", help="Observed new manifest SHA-256.")
    parser.add_argument("--reason", default="CLI admin re-trust")
    parser.add_argument("--actor", default="cli_admin")
    args = parser.parse_args()

    store = ManifestPinStore(args.db)
    audit_db = AuditDatabase(args.db)
    guard = ManifestGuard(store, audit_db=audit_db)
    if args.list:
        for pin in store.list_pins():
            print(json.dumps(pin.to_dict(), ensure_ascii=False))
    if args.retrust:
        server_name, tool_name = args.retrust
        updated = guard.retrust(
            server_name,
            tool_name,
            expected_hash=args.expected_hash,
            actor=args.actor,
            role="admin",
            reason=args.reason,
        )
        print(json.dumps(updated.to_dict(), ensure_ascii=False))


if __name__ == "__main__":
    _cli()
