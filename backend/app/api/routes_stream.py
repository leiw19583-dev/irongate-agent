"""RBAC-protected SSE streaming endpoint for the v0.1.0 Agent diagnostic skeleton."""

from __future__ import annotations

import asyncio
import json
from typing import AsyncIterator

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from app.auth.rbac import Principal, can_access_scope
from app.auth.security import get_current_principal
from app.storage.database import AuditDatabase

router = APIRouter(prefix="/api/v1/agent", tags=["agent-stream"])


class AgentStreamRequest(BaseModel):
    query: str = Field(..., min_length=1, max_length=2000)
    zone_scope: str = Field(default="zone_a", min_length=1, max_length=64)
    session_id: str = Field(default="default-session", min_length=1, max_length=64)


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
    request_id: str = request.state.request_id

    # L1 Code-Level Guard: enforce zone scope BEFORE entering any agent loop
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

    async def event_generator() -> AsyncIterator[str]:
        yield _format_sse(
            "guard",
            {
                "tier": "L1_RBAC",
                "decision": "ALLOW",
                "username": principal.username,
                "role": principal.role.value,
                "zone_scope": body.zone_scope,
                "request_id": request_id,
            },
        )
        await asyncio.sleep(0.01)

        yield _format_sse(
            "step",
            {
                "stage": "plan",
                "session_id": body.session_id,
                "message": (
                    "v0.1.0 skeleton received verified request; "
                    "ready for v0.2.0 ReAct loop."
                ),
            },
        )
        await asyncio.sleep(0.01)

        reply_chunks = [
            f"[IronGate v0.1.0] Verified principal={principal.username} ",
            f"(role={principal.role.value}, scope={body.zone_scope}). ",
            f"Received query: {body.query}",
        ]
        for chunk in reply_chunks:
            yield _format_sse("token", {"delta": chunk})
            await asyncio.sleep(0.01)

        yield _format_sse(
            "done",
            {
                "request_id": request_id,
                "session_id": body.session_id,
                "status": "completed",
            },
        )

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Request-ID": request_id,
        },
    )
