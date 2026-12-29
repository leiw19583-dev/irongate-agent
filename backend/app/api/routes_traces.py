"""RBAC-protected OpenTelemetry GenAI Trace Waterfall, Replay & OTLP Export endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

from app.auth.rbac import Principal, Role
from app.auth.security import get_current_principal
from app.observability.otel_tracer import TraceStore, build_otlp_payload
from app.storage.database import AuditDatabase

router = APIRouter(prefix="/api/v1/traces", tags=["otel-observability"])


def _authorize_trace_access(
    *,
    request: Request,
    principal: Principal,
    trace_detail: dict[str, Any],
    action: str,
) -> None:
    if principal.role == Role.ADMIN:
        return
    if trace_detail["username"] == principal.username:
        return
    audit_db: AuditDatabase = request.app.state.audit_db
    audit_db.record(
        request_id=request.state.request_id,
        username=principal.username,
        role=principal.role.value,
        action=action,
        resource_scope=str(trace_detail["trace_id"]),
        decision="DENY",
        detail=(
            f"Cross-user trace isolation blocked '{principal.username}' from reading "
            f"trace owned by '{trace_detail['username']}'."
        ),
    )
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Trace isolation guard denied access to another user's execution trace.",
    )


@router.get("")
def list_traces(
    request: Request,
    limit: int = Query(default=25, ge=1, le=100),
    principal: Principal = Depends(get_current_principal),
) -> dict[str, Any]:
    """List recent execution traces (admin sees all; other roles see only their own traces)."""
    trace_store: TraceStore = request.app.state.trace_store
    owner_filter = None if principal.role == Role.ADMIN else principal.username
    items = trace_store.list_traces(limit=limit, username=owner_filter)
    return {
        "viewer_role": principal.role.value,
        "scoped_to_user": owner_filter,
        "total": len(items),
        "items": items,
    }


@router.get("/{trace_id}")
def get_trace_detail(
    trace_id: str,
    request: Request,
    principal: Principal = Depends(get_current_principal),
) -> dict[str, Any]:
    """Return hierarchical OTel GenAI spans (Waterfall) and SSE replay timeline for a trace."""
    trace_store: TraceStore = request.app.state.trace_store
    detail = trace_store.get_trace(trace_id)
    if detail is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Trace '{trace_id}' not found.",
        )
    _authorize_trace_access(
        request=request,
        principal=principal,
        trace_detail=detail,
        action="trace:read",
    )
    public = {k: v for k, v in detail.items() if not k.startswith("_")}
    return public


@router.get("/{trace_id}/otlp")
def export_trace_otlp(
    trace_id: str,
    request: Request,
    principal: Principal = Depends(get_current_principal),
) -> dict[str, Any]:
    """Export a persisted trace as standards-compliant OTLP/JSON (`resourceSpans`)."""
    trace_store: TraceStore = request.app.state.trace_store
    detail = trace_store.get_trace(trace_id)
    if detail is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Trace '{trace_id}' not found.",
        )
    _authorize_trace_access(
        request=request,
        principal=principal,
        trace_detail=detail,
        action="trace:export_otlp",
    )
    return build_otlp_payload(detail, service_version=trace_store.service_version)
