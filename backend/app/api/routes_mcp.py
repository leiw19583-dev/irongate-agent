"""RBAC-protected MCP Security Gateway 2.0 admin endpoints (TOFU pins & re-trust)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from mcp_servers.manifest_guard import ManifestGuard
from pydantic import BaseModel, Field

from app.auth.rbac import Principal, Role
from app.auth.security import get_current_principal
from app.core.mcp_adapter import MCPGuardedToolRegistry
from app.storage.database import AuditDatabase

router = APIRouter(prefix="/api/v1/mcp", tags=["mcp-manifest-gateway"])


class RetrustRequest(BaseModel):
    expected_hash: str = Field(..., min_length=16, max_length=64)
    reason: str = Field(default="Admin reviewed upstream manifest change", max_length=256)


def _require_admin(
    *,
    request: Request,
    principal: Principal,
    action: str,
    scope: str,
) -> None:
    if principal.role == Role.ADMIN:
        return
    audit_db: AuditDatabase = request.app.state.audit_db
    audit_db.record(
        request_id=request.state.request_id,
        username=principal.username,
        role=principal.role.value,
        action=action,
        resource_scope=scope,
        decision="DENY",
        detail="RBAC guard denied non-admin access to MCP manifest gateway administration.",
    )
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Permission denied: only admin role may manage MCP manifest pins / re-trust.",
    )


@router.get("/pins")
def list_manifest_pins(
    request: Request,
    principal: Principal = Depends(get_current_principal),
) -> dict[str, Any]:
    """List all TOFU-pinned tool manifest fingerprints and frozen statuses (admin only)."""
    _require_admin(
        request=request,
        principal=principal,
        action="mcp:manifest:list",
        scope="mcp_manifest_pins",
    )
    manifest_guard: ManifestGuard = request.app.state.manifest_guard
    pins = [pin.to_dict() for pin in manifest_guard.store.list_pins()]
    return {
        "viewer_role": principal.role.value,
        "total": len(pins),
        "frozen_count": sum(1 for pin in pins if pin["frozen"]),
        "pins": pins,
    }


@router.get("/upstreams")
def list_upstreams(
    request: Request,
    principal: Principal = Depends(get_current_principal),
) -> dict[str, Any]:
    """List built-in & configured external upstream MCP servers and their trust status."""
    _require_admin(
        request=request,
        principal=principal,
        action="mcp:upstream:list",
        scope="mcp_upstreams",
    )
    registry: MCPGuardedToolRegistry = request.app.state.tool_registry
    manifest_guard: ManifestGuard = request.app.state.manifest_guard
    builtin_servers = [
        {
            "name": registry.mcp_server.name,
            "transport": "inprocess",
            "external": False,
            "enabled": True,
        },
        {
            "name": registry.ops_mcp_server.name,
            "transport": "inprocess",
            "external": False,
            "enabled": True,
        },
    ]
    upstreams = list(builtin_servers)
    if registry.upstream_gateway is not None:
        upstreams.extend(registry.upstream_gateway.upstream_summaries())
    return {
        "viewer_role": principal.role.value,
        "total": len(upstreams),
        "frozen_tools": [
            pin.to_dict()
            for pin in manifest_guard.store.list_pins(status="FROZEN_TAMPERED")
        ],
        "upstreams": upstreams,
    }


@router.post("/manifests/refresh")
async def refresh_manifests(
    request: Request,
    principal: Principal = Depends(get_current_principal),
) -> dict[str, Any]:
    """Re-discover built-in + external upstream manifests and freeze any tampered tool."""
    _require_admin(
        request=request,
        principal=principal,
        action="mcp:manifest:refresh",
        scope="mcp_manifest_pins",
    )
    registry: MCPGuardedToolRegistry = request.app.state.tool_registry
    audit_db: AuditDatabase = request.app.state.audit_db
    request_id: str = request.state.request_id
    report = await registry.initialize_all_manifests(
        actor=principal.username,
        role=principal.role.value,
        request_id=request_id,
    )
    audit_db.record(
        request_id=request_id,
        username=principal.username,
        role=principal.role.value,
        action="mcp:manifest:refresh",
        resource_scope="mcp_manifest_pins",
        decision="ALLOW",
        detail=(
            f"Refreshed {len(report.get('servers', []))} upstream manifest(s); "
            f"frozen_tools={report.get('frozen_tools', [])}"
        ),
    )
    return report


@router.post("/pins/{server_name}/{tool_name}/retrust")
def retrust_manifest_pin(
    server_name: str,
    tool_name: str,
    body: RetrustRequest,
    request: Request,
    principal: Principal = Depends(get_current_principal),
) -> dict[str, Any]:
    """Admin re-sign: explicitly trust the newly observed manifest fingerprint of a frozen tool."""
    _require_admin(
        request=request,
        principal=principal,
        action="mcp:manifest:retrust",
        scope=f"{server_name}/{tool_name}",
    )
    manifest_guard: ManifestGuard = request.app.state.manifest_guard
    try:
        updated = manifest_guard.retrust(
            server_name,
            tool_name,
            expected_hash=body.expected_hash,
            actor=principal.username,
            role=principal.role.value,
            reason=body.reason,
            request_id=request.state.request_id,
        )
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    return {"pin": updated.to_dict()}
