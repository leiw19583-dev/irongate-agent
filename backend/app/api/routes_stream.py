"""RBAC-protected SSE streaming endpoint backed by ReActAgentEngine & PolicyEngine."""

from __future__ import annotations

import asyncio
import json
import logging
from typing import AsyncIterator

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from app.auth.rbac import Principal, can_access_scope
from app.auth.security import get_current_principal
from app.observability.otel_tracer import TraceStore
from app.storage.database import AuditDatabase

logger = logging.getLogger("irongate.stream")

router = APIRouter(prefix="/api/v1/agent", tags=["agent-stream"])


class AgentStreamRequest(BaseModel):
    query: str = Field(..., min_length=1, max_length=2000)
    zone_scope: str = Field(default="zone_a", min_length=1, max_length=64)
    session_id: str = Field(default="default-session", min_length=1, max_length=64)
    approval_token: str | None = Field(default=None, max_length=256)
    skill_name: str | None = Field(default=None, max_length=64)
    engine: str = Field(default="langgraph", pattern="^(langgraph|native_react)$")


def _format_sse(event: str, data: dict[str, object]) -> str:
    """Format a standard Server-Sent Events frame."""
    payload = json.dumps(data, ensure_ascii=False)
    return f"event: {event}\ndata: {payload}\n\n"


@router.post("/stream")
async def stream_agent(
    body: AgentStreamRequest,
    request: Request,
    principal: Principal = Depends(get_current_principal),
) -> StreamingResponse:
    audit_db: AuditDatabase = request.app.state.audit_db
    agent_engine = (
        request.app.state.native_agent_engine
        if body.engine == "native_react"
        else request.app.state.graph_agent_engine
    )
    request_id: str = request.state.request_id

    # L1 Code-Level Entry Guard: enforce zone scope BEFORE entering ReAct loop
    if not can_access_scope(principal, body.zone_scope):
        audit_db.record(
            request_id=request_id,
            username=principal.username,
            role=principal.role.value,
            action="agent:stream",
            resource_scope=body.zone_scope,
            decision="DENY",
            detail=f"Scope '{body.zone_scope}' not in allowed scopes {principal.allowed_scopes}",
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                f"L1 RBAC Guard blocked request: role '{principal.role.value}' "
                f"cannot access scope '{body.zone_scope}'."
            ),
        )

    audit_db.record(
        request_id=request_id,
        username=principal.username,
        role=principal.role.value,
        action="agent:stream",
        resource_scope=body.zone_scope,
        decision="ALLOW",
        detail=f"SSE stream started for session={body.session_id}",
    )

    trace_store: TraceStore = request.app.state.trace_store
    model_name = getattr(
        agent_engine.llm_client, "model", type(agent_engine.llm_client).__name__
    )
    trace_session = trace_store.start_trace(
        request_id=request_id,
        session_id=body.session_id,
        username=principal.username,
        role=principal.role.value,
        zone_scope=body.zone_scope,
        engine=body.engine,
        query=body.query,
        model_name=str(model_name),
    )

    async def event_generator() -> AsyncIterator[str]:
        entry_payload: dict[str, object] = {
            "tier": "L1_RBAC",
            "decision": "ALLOW",
            "username": principal.username,
            "role": principal.role.value,
            "zone_scope": body.zone_scope,
            "request_id": request_id,
            "trace_id": trace_session.trace_id,
        }
        trace_session.record_event("guard", entry_payload)
        yield _format_sse("guard", entry_payload)

        try:
            async for event_name, payload in agent_engine.run_stream(
                request_id=request_id,
                session_id=body.session_id,
                principal=principal,
                query=body.query,
                zone_scope=body.zone_scope,
                approval_token=body.approval_token,
                skill_name=body.skill_name,
                trace_session=trace_session,
            ):
                if event_name == "done":
                    payload = {**payload, "trace_id": trace_session.trace_id}
                trace_session.record_event(event_name, payload)
                yield _format_sse(event_name, payload)
        except asyncio.CancelledError:
            # Client disconnected before the run completed: persist an honest trace status.
            trace_session.record_event(
                "client_disconnected",
                {"request_id": request_id, "trace_id": trace_session.trace_id},
            )
            trace_session.finalize(status="cancelled")
            raise
        except Exception as exc:
            # Never leak internal exception details or stack traces to SSE clients.
            logger.exception("Agent stream failed for request_id=%s", request_id)
            error_payload: dict[str, object] = {
                "message": "Agent execution failed due to an internal error.",
                "request_id": request_id,
                "trace_id": trace_session.trace_id,
            }
            done_payload: dict[str, object] = {
                "request_id": request_id,
                "session_id": body.session_id,
                "status": "error",
                "engine": body.engine,
                "trace_id": trace_session.trace_id,
            }
            audit_db.record(
                request_id=request_id,
                username=principal.username,
                role=principal.role.value,
                action="agent:stream",
                resource_scope=body.zone_scope,
                decision="ERROR",
                detail=f"Stream aborted by unhandled {type(exc).__name__}",
            )
            trace_session.record_event("error", error_payload)
            trace_session.record_event("done", done_payload)
            trace_session.finalize(status="error")
            yield _format_sse("error", error_payload)
            yield _format_sse("done", done_payload)
        else:
            trace_session.finalize()
        finally:
            # Idempotent safety net for early generator close before try/except completes.
            trace_session.finalize()

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Request-ID": request_id,
            "X-Trace-ID": trace_session.trace_id,
        },
    )
