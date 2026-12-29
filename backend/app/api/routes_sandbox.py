"""MCP tool catalog and industrial fault-injection sandbox demo endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field

from app.auth.rbac import Principal, can_access_scope, has_permission
from app.auth.security import get_current_principal
from app.core.mcp_adapter import MCPGuardedToolRegistry
from app.storage.database import AuditDatabase

router = APIRouter(prefix="/api/v1", tags=["mcp-and-sandbox"])


class FaultInjectionRequest(BaseModel):
    device_id: str = Field(..., min_length=1, max_length=64)
    scenario: str = Field(..., min_length=1, max_length=32)


@router.get("/mcp/tools")
def list_mcp_tools(
    request: Request,
    principal: Principal = Depends(get_current_principal),
) -> dict[str, object]:
    """List MCP tools along with IronGate code-level L1/L2/L3 risk tier metadata."""
    registry: MCPGuardedToolRegistry = request.app.state.tool_registry
    return {
        "server": registry.mcp_server.name,
        "servers": registry.list_servers(),
        "viewer_role": principal.role.value,
        "tools": [
            {
                "name": spec.name,
                "mcp_server": registry.get_server_name(spec.name),
                "tier": spec.tier.value,
                "required_permission": spec.required_permission,
                "requires_sql_ast": spec.requires_sql_ast,
                "description": spec.description,
                "permitted_for_current_role": has_permission(principal, spec.required_permission),
                "frozen": registry.is_tool_frozen(spec.name),
            }
            for spec in registry.list_specs()
        ],
    }


@router.post("/sandbox/fault")
def inject_sandbox_fault(
    body: FaultInjectionRequest,
    request: Request,
    principal: Principal = Depends(get_current_principal),
) -> dict[str, object]:
    """Inject a deterministic fault scenario into the desensitized industrial sandbox."""
    registry: MCPGuardedToolRegistry = request.app.state.tool_registry
    audit_db: AuditDatabase = request.app.state.audit_db
    request_id: str = request.state.request_id

    if not has_permission(principal, "approval:request"):
        audit_db.record(
            request_id=request_id,
            username=principal.username,
            role=principal.role.value,
            action="sandbox:fault",
            resource_scope=body.device_id,
            decision="DENY",
            detail="Viewer role cannot inject sandbox faults",
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Permission denied: operator or admin role required to inject sandbox faults.",
        )

    snapshot = registry.get_device_snapshot(body.device_id)
    if snapshot is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Device '{body.device_id}' not found in sandbox.",
        )

    device_zone = str(snapshot["zone"])
    if not can_access_scope(principal, device_zone):
        audit_db.record(
            request_id=request_id,
            username=principal.username,
            role=principal.role.value,
            action="sandbox:fault",
            resource_scope=device_zone,
            decision="DENY",
            detail=f"Cross-zone fault injection blocked for {body.device_id}",
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "L1 RBAC blocked fault injection on device in unauthorized "
                f"zone '{device_zone}'."
            ),
        )

    try:
        updated = registry.simulator.inject_fault(body.device_id, body.scenario)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc

    audit_db.record(
        request_id=request_id,
        username=principal.username,
        role=principal.role.value,
        action="sandbox:fault",
        resource_scope=device_zone,
        decision="ALLOW",
        detail=f"Injected scenario '{body.scenario}' into {updated['device_id']}",
    )
    return {"device": updated}
