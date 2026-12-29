"""OpenTelemetry GenAI (`gen_ai.*` & `mcp.*`) semantic tracer with SQLite durability.

Follows `open-telemetry/semantic-conventions-genai`:
- Generates W3C-compliant 32-hex `trace_id` and 16-hex `span_id` identifiers.
- Mirrors spans onto the standard `opentelemetry.trace` API when available so any
  configured OTLP exporter / Collector receives them seamlessly.
- Persists complete parent/child span trees + SSE replay timelines into SQLite
  (`trace_runs` & `trace_spans`) for zero-collector local Waterfall UI and replay.
- Exports standards-compliant OTLP/JSON (`resourceSpans -> scopeSpans -> spans`).
"""

from __future__ import annotations

import json
import secrets
import sqlite3
import sys
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from app.storage.sqlite_utils import connect_sqlite

try:
    from opentelemetry import trace as otel_trace
except ImportError:  # pragma: no cover - fallback when opentelemetry-api is absent
    otel_trace = None

_OTEL_TRACER: Any | None = None


def _get_otel_tracer() -> Any | None:
    """Lazily resolve and cache the global OpenTelemetry tracer."""
    global _OTEL_TRACER
    if otel_trace is None:
        return None
    if _OTEL_TRACER is None:
        _OTEL_TRACER = otel_trace.get_tracer("irongate.agent", "2.0.0")
    return _OTEL_TRACER


def _new_trace_id() -> str:
    return secrets.token_hex(16)


def _new_span_id() -> str:
    return secrets.token_hex(8)


def _to_otlp_attr_value(value: Any) -> dict[str, Any]:
    if isinstance(value, bool):
        return {"boolValue": value}
    if isinstance(value, int):
        return {"intValue": str(value)}
    if isinstance(value, float):
        return {"doubleValue": value}
    if isinstance(value, (list, tuple)):
        return {"arrayValue": {"values": [_to_otlp_attr_value(v) for v in value]}}
    return {"stringValue": str(value)}


@dataclass
class SpanRecord:
    span_id: str
    trace_id: str
    parent_span_id: str | None
    name: str
    kind: str
    status_code: str
    start_time_unix_nano: int
    end_time_unix_nano: int
    offset_ms: float
    duration_ms: float
    attributes: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "span_id": self.span_id,
            "trace_id": self.trace_id,
            "parent_span_id": self.parent_span_id,
            "name": self.name,
            "kind": self.kind,
            "status_code": self.status_code,
            "start_time_unix_nano": self.start_time_unix_nano,
            "end_time_unix_nano": self.end_time_unix_nano,
            "offset_ms": self.offset_ms,
            "duration_ms": self.duration_ms,
            "attributes": dict(self.attributes),
        }

    def to_otlp_span(self) -> dict[str, Any]:
        kind_map = {"INTERNAL": 1, "SERVER": 2, "CLIENT": 3}
        status_code_num = 2 if self.status_code == "ERROR" else 1
        span: dict[str, Any] = {
            "traceId": self.trace_id,
            "spanId": self.span_id,
            "name": self.name,
            "kind": kind_map.get(self.kind, 1),
            "startTimeUnixNano": str(self.start_time_unix_nano),
            "endTimeUnixNano": str(self.end_time_unix_nano),
            "attributes": [
                {"key": k, "value": _to_otlp_attr_value(v)}
                for k, v in self.attributes.items()
                if v is not None
            ],
            "status": {"code": status_code_num},
        }
        if self.parent_span_id:
            span["parentSpanId"] = self.parent_span_id
        return span


class ActiveSpanHandle:
    """Mutable handle allowing instrumentation blocks to attach attributes/status."""

    def __init__(self, span_id: str, attributes: dict[str, Any]) -> None:
        self.span_id = span_id
        self.attributes = attributes
        self.status_code = "OK"

    def set_attribute(self, key: str, value: Any) -> None:
        if value is not None:
            self.attributes[key] = value

    def set_error(self, reason: str | None = None) -> None:
        self.status_code = "ERROR"
        if reason:
            self.attributes["error.message"] = reason


class TraceSession:
    """Collects hierarchical OpenTelemetry GenAI spans & SSE replay frames for one run."""

    def __init__(
        self,
        *,
        store: TraceStore,
        request_id: str,
        session_id: str,
        username: str,
        role: str,
        zone_scope: str,
        engine: str,
        query: str,
        model_name: str,
    ) -> None:
        self.store = store
        self.trace_id = _new_trace_id()
        self.root_span_id = _new_span_id()
        self.request_id = request_id
        self.session_id = session_id
        self.username = username
        self.role = role
        self.zone_scope = zone_scope
        self.engine = engine
        self.query = query
        self.model_name = model_name

        self.started_at = datetime.now(timezone.utc).isoformat()
        self._root_start_ns = time.time_ns()
        self._root_perf_start = time.perf_counter()
        self._spans: list[SpanRecord] = []
        self._replay_events: list[dict[str, Any]] = []
        self.status = "running"
        self.guard_blocked = False
        self.taint_detected = False
        self._finalized = False
        self._finalized_summary: dict[str, Any] | None = None
        self._lock = threading.Lock()

    def record_event(self, event_name: str, payload: dict[str, Any]) -> None:
        elapsed_ms = round((time.perf_counter() - self._root_perf_start) * 1000.0, 3)
        with self._lock:
            self._replay_events.append(
                {
                    "offset_ms": elapsed_ms,
                    "event": event_name,
                    "data": payload,
                }
            )
            if event_name == "taint":
                self.taint_detected = True
            elif event_name == "guard" and payload.get("decision") in {"DENY", "REQUIRE_APPROVAL"}:
                self.guard_blocked = True
            elif event_name == "done" and payload.get("status"):
                self.status = str(payload["status"])

    @contextmanager
    def span(
        self,
        name: str,
        *,
        kind: str = "INTERNAL",
        attributes: dict[str, Any] | None = None,
        parent_span_id: str | None = None,
    ) -> Iterator[ActiveSpanHandle]:
        span_id = _new_span_id()
        resolved_parent = parent_span_id or self.root_span_id
        attrs = dict(attributes or {})
        handle = ActiveSpanHandle(span_id=span_id, attributes=attrs)

        start_ns = time.time_ns()
        perf_start = time.perf_counter()
        offset_ms = round((perf_start - self._root_perf_start) * 1000.0, 3)

        otel_cm = None
        otel_span = None
        tracer = _get_otel_tracer()
        if tracer is not None:
            try:
                otel_cm = tracer.start_as_current_span(name)
                otel_span = otel_cm.__enter__()
            except Exception:  # pragma: no cover - exporter/API failures must never break runs
                otel_cm = None
                otel_span = None

        exc_info: tuple[Any, Any, Any] = (None, None, None)
        try:
            yield handle
        except Exception as exc:
            exc_info = sys.exc_info()
            handle.set_error(str(exc))
            raise
        finally:
            duration_ms = max(0.01, round((time.perf_counter() - perf_start) * 1000.0, 3))
            end_ns = max(start_ns + 10_000, time.time_ns())
            if otel_span is not None and otel_cm is not None:
                try:
                    for k, v in handle.attributes.items():
                        if isinstance(v, (str, bool, int, float)):
                            otel_span.set_attribute(k, v)
                    otel_cm.__exit__(*exc_info)
                except Exception:  # pragma: no cover - never lose the persisted span
                    pass

            with self._lock:
                if handle.attributes.get("irongate.guard.decision") in {
                    "DENY",
                    "REQUIRE_APPROVAL",
                }:
                    self.guard_blocked = True
                if handle.attributes.get("irongate.taint.detected"):
                    self.taint_detected = True

                self._spans.append(
                    SpanRecord(
                        span_id=span_id,
                        trace_id=self.trace_id,
                        parent_span_id=resolved_parent,
                        name=name,
                        kind=kind,
                        status_code=handle.status_code,
                        start_time_unix_nano=start_ns,
                        end_time_unix_nano=end_ns,
                        offset_ms=offset_ms,
                        duration_ms=duration_ms,
                        attributes=handle.attributes,
                    )
                )

    def finalize(self, *, status: str | None = None) -> dict[str, Any]:
        with self._lock:
            if self._finalized:
                if self._finalized_summary is not None:
                    return dict(self._finalized_summary)
                return {"trace_id": self.trace_id, "status": self.status}
            self._finalized = True
            if status:
                self.status = status
            elif self.status == "running":
                self.status = "completed"

            total_ms = max(0.05, round((time.perf_counter() - self._root_perf_start) * 1000.0, 3))
            end_ns = max(self._root_start_ns + 50_000, time.time_ns())
            root_status = "ERROR" if self.status in {
                "denied",
                "loop_breaker_halted",
                "error",
            } else "OK"

            root_span = SpanRecord(
                span_id=self.root_span_id,
                trace_id=self.trace_id,
                parent_span_id=None,
                name="invoke_agent",
                kind="SERVER",
                status_code=root_status,
                start_time_unix_nano=self._root_start_ns,
                end_time_unix_nano=end_ns,
                offset_ms=0.0,
                duration_ms=total_ms,
                attributes={
                    "gen_ai.operation.name": "invoke_agent",
                    "gen_ai.agent.name": "irongate-agent",
                    "gen_ai.system": "irongate",
                    "gen_ai.request.model": self.model_name,
                    "gen_ai.conversation.id": self.session_id,
                    "irongate.engine": self.engine,
                    "irongate.request_id": self.request_id,
                    "irongate.zone_scope": self.zone_scope,
                    "irongate.user.role": self.role,
                    "irongate.run.status": self.status,
                    "irongate.guard.blocked": self.guard_blocked,
                    "irongate.taint.detected": self.taint_detected,
                },
            )
            all_spans = [root_span, *self._spans]
            self.store.save_trace(
                trace_id=self.trace_id,
                request_id=self.request_id,
                session_id=self.session_id,
                username=self.username,
                role=self.role,
                zone_scope=self.zone_scope,
                engine=self.engine,
                query=self.query,
                status=self.status,
                guard_blocked=self.guard_blocked,
                taint_detected=self.taint_detected,
                started_at=self.started_at,
                duration_ms=total_ms,
                spans=all_spans,
                replay_events=list(self._replay_events),
            )
            self._finalized_summary = {
                "trace_id": self.trace_id,
                "status": self.status,
                "duration_ms": total_ms,
                "span_count": len(all_spans),
            }
            return dict(self._finalized_summary)


class TraceStore:
    """Durable SQLite persistence and OTLP/JSON exporter for GenAI traces."""

    def __init__(self, db_path: str, service_version: str = "2.0.0") -> None:
        self.db_path = db_path
        self.service_version = service_version
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._ensure_tables()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = connect_sqlite(self.db_path)
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def _ensure_tables(self) -> None:
        with self._connect() as conn:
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
                CREATE INDEX IF NOT EXISTS idx_trace_runs_username_started
                ON trace_runs (username, started_at DESC)
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_trace_spans_trace_offset
                ON trace_spans (trace_id, offset_ms)
                """
            )

    def start_trace(
        self,
        *,
        request_id: str,
        session_id: str,
        username: str,
        role: str,
        zone_scope: str,
        engine: str,
        query: str,
        model_name: str,
    ) -> TraceSession:
        return TraceSession(
            store=self,
            request_id=request_id,
            session_id=session_id,
            username=username,
            role=role,
            zone_scope=zone_scope,
            engine=engine,
            query=query,
            model_name=model_name,
        )

    def save_trace(
        self,
        *,
        trace_id: str,
        request_id: str,
        session_id: str,
        username: str,
        role: str,
        zone_scope: str,
        engine: str,
        query: str,
        status: str,
        guard_blocked: bool,
        taint_detected: bool,
        started_at: str,
        duration_ms: float,
        spans: list[SpanRecord],
        replay_events: list[dict[str, Any]],
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO trace_runs (
                    trace_id, request_id, session_id, username, role, zone_scope,
                    engine, query, status, guard_blocked, taint_detected,
                    span_count, started_at, duration_ms, replay_events_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    trace_id,
                    request_id,
                    session_id,
                    username,
                    role,
                    zone_scope,
                    engine,
                    query,
                    status,
                    1 if guard_blocked else 0,
                    1 if taint_detected else 0,
                    len(spans),
                    started_at,
                    duration_ms,
                    json.dumps(replay_events, ensure_ascii=False, default=str),
                ),
            )
            conn.executemany(
                """
                INSERT OR REPLACE INTO trace_spans (
                    span_id, trace_id, parent_span_id, name, kind, status_code,
                    start_time_unix_nano, end_time_unix_nano, offset_ms,
                    duration_ms, attributes_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        s.span_id,
                        s.trace_id,
                        s.parent_span_id,
                        s.name,
                        s.kind,
                        s.status_code,
                        s.start_time_unix_nano,
                        s.end_time_unix_nano,
                        s.offset_ms,
                        s.duration_ms,
                        json.dumps(s.attributes, ensure_ascii=False, default=str),
                    )
                    for s in spans
                ],
            )

    def list_traces(
        self, *, limit: int = 25, username: str | None = None
    ) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 100))
        with self._connect() as conn:
            if username:
                rows = conn.execute(
                    """
                    SELECT trace_id, request_id, session_id, username, role, zone_scope,
                           engine, query, status, guard_blocked, taint_detected,
                           span_count, started_at, duration_ms
                    FROM trace_runs
                    WHERE username = ?
                    ORDER BY started_at DESC, rowid DESC
                    LIMIT ?
                    """,
                    (username, safe_limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT trace_id, request_id, session_id, username, role, zone_scope,
                           engine, query, status, guard_blocked, taint_detected,
                           span_count, started_at, duration_ms
                    FROM trace_runs
                    ORDER BY started_at DESC, rowid DESC
                    LIMIT ?
                    """,
                    (safe_limit,),
                ).fetchall()
        items: list[dict[str, Any]] = []
        for row in rows:
            d = dict(row)
            d["guard_blocked"] = bool(d["guard_blocked"])
            d["taint_detected"] = bool(d["taint_detected"])
            items.append(d)
        return items

    def get_trace(self, trace_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            run = conn.execute(
                "SELECT * FROM trace_runs WHERE trace_id = ?", (trace_id,)
            ).fetchone()
            if run is None:
                return None
            span_rows = conn.execute(
                """
                SELECT span_id, trace_id, parent_span_id, name, kind, status_code,
                       start_time_unix_nano, end_time_unix_nano, offset_ms,
                       duration_ms, attributes_json
                FROM trace_spans
                WHERE trace_id = ?
                ORDER BY offset_ms ASC, start_time_unix_nano ASC
                """,
                (trace_id,),
            ).fetchall()

        spans = [
            SpanRecord(
                span_id=r["span_id"],
                trace_id=r["trace_id"],
                parent_span_id=r["parent_span_id"],
                name=r["name"],
                kind=r["kind"],
                status_code=r["status_code"],
                start_time_unix_nano=int(r["start_time_unix_nano"]),
                end_time_unix_nano=int(r["end_time_unix_nano"]),
                offset_ms=float(r["offset_ms"]),
                duration_ms=float(r["duration_ms"]),
                attributes=_loads_json_object(r["attributes_json"]),
            )
            for r in span_rows
        ]
        replay_events = _loads_json_list(run["replay_events_json"])
        return {
            "trace_id": run["trace_id"],
            "request_id": run["request_id"],
            "session_id": run["session_id"],
            "username": run["username"],
            "role": run["role"],
            "zone_scope": run["zone_scope"],
            "engine": run["engine"],
            "query": run["query"],
            "status": run["status"],
            "guard_blocked": bool(run["guard_blocked"]),
            "taint_detected": bool(run["taint_detected"]),
            "span_count": int(run["span_count"]),
            "started_at": run["started_at"],
            "duration_ms": float(run["duration_ms"]),
            "spans": [s.to_dict() for s in spans],
            "replay_events": replay_events,
            "_span_records": spans,
        }

    def export_otlp_json(self, trace_id: str) -> dict[str, Any] | None:
        detail = self.get_trace(trace_id)
        if detail is None:
            return None
        return build_otlp_payload(detail, service_version=self.service_version)


def _loads_json_object(raw: str | None) -> dict[str, Any]:
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except (TypeError, json.JSONDecodeError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _loads_json_list(raw: str | None) -> list[dict[str, Any]]:
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
    except (TypeError, json.JSONDecodeError):
        return []
    return parsed if isinstance(parsed, list) else []


def build_otlp_payload(
    trace_detail: dict[str, Any], *, service_version: str = "2.0.0"
) -> dict[str, Any]:
    """Render an already-fetched trace detail dict as standards-compliant OTLP/JSON."""
    spans: list[SpanRecord] = trace_detail["_span_records"]
    return {
        "resourceSpans": [
            {
                "resource": {
                    "attributes": [
                        {"key": "service.name", "value": {"stringValue": "irongate-agent"}},
                        {
                            "key": "service.version",
                            "value": {"stringValue": service_version},
                        },
                        {
                            "key": "telemetry.sdk.name",
                            "value": {"stringValue": "irongate-otel-genai"},
                        },
                    ]
                },
                "scopeSpans": [
                    {
                        "scope": {"name": "irongate.agent", "version": service_version},
                        "spans": [s.to_otlp_span() for s in spans],
                    }
                ],
            }
        ]
    }
