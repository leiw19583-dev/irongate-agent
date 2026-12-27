"""Policy-as-Code inspection and non-mutating Dry-Run simulation endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field

from app.auth.rbac import (
    ROLE_PERMISSIONS,
    Principal,
    Role,
    can_access_scope,
    has_permission,
)
from app.auth.security import get_current_principal
from app.core.mcp_adapter import MCPGuardedToolRegistry
from app.guard.policy_dsl import PolicyStore
from app.guard.policy_engine import RiskTier
from app.guard.sql_ast_guard import SQLASTGuard
from app.storage.database import AuditDatabase

router = APIRouter(prefix="/api/v1/policies", tags=["policy-as-code"])

_ROLE_DEFAULT_SCOPES: dict[Role, list[str]] = {
    Role.VIEWER: ["zone_a"],
    Role.OPERATOR: ["zone_a", "zone_b"],
    Role.ADMIN: ["*"],
}


class PolicyDryRunRequest(BaseModel):
    role: str = Field(..., pattern="^(viewer|operator|admin)$")
    zone_scope: str = Field(default="zone_a", min_length=1, max_length=32)
    tool_name: str = Field(..., min_length=1, max_length=64)
    tool_args: dict[str, Any] = Field(default_factory=dict)
    has_approval_token: bool = False
    taint_detected: bool = False


@router.get("")
def list_policies(
    request: Request,
    reload: bool = Query(default=False, description="Force reload policy YAML from disk."),
    _principal: Principal = Depends(get_current_principal),
) -> dict[str, Any]:
    """Return active declarative Policy-as-Code rules (auto-reloaded on file mtime change)."""
    policy_store: PolicyStore = request.app.state.policy_store
    reloaded = policy_store.reload(force=reload)
    rules = policy_store.list_rules(auto_reload=False)
    return {
        "policy_file": policy_store.policy_path.name,
        "version": policy_store.version,
        "description": policy_store.description,
        "reloaded": reloaded,
        "mtime_ns": policy_store.mtime_ns,
        "rule_count": len(rules),
        "rules": [r.to_public_dict() for r in rules],
    }


@router.post("/dry-run")
def dry_run_policy(
    body: PolicyDryRunRequest,
    request: Request,
    principal: Principal = Depends(get_current_principal),
) -> dict[str, Any]:
    """Simulate Policy-as-Code & Guard Engine decisions without mutating state."""
    policy_store: PolicyStore = request.app.state.policy_store
    registry: MCPGuardedToolRegistry = request.app.state.tool_registry
    sql_guard: SQLASTGuard = request.app.state.sql_guard
    audit_db: AuditDatabase = request.app.state.audit_db

    tool_spec = registry.get_spec(body.tool_name)
    if tool_spec is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Unknown MCP tool '{body.tool_name}'.",
        )

    sim_role = Role(body.role)
    sim_principal = Principal(
        username=f"dryrun_{body.role}",
        role=sim_role,
        allowed_scopes=list(_ROLE_DEFAULT_SCOPES[sim_role]),
        permissions=sorted(ROLE_PERMISSIONS[sim_role]),
        jti="dry-run",
    )

    policy_match = policy_store.evaluate(
        role=body.role,
        zone_scope=body.zone_scope,
        tool_name=body.tool_name,
        tool_args=body.tool_args,
        has_approval_token=body.has_approval_token,
        taint_detected=body.taint_detected,
    )

    # Compute effective non-mutating end-to-end decision across L1 -> L2 -> L3
    arg_zone = body.tool_args.get("zone") or body.tool_args.get("zone_scope")
    if not has_permission(sim_principal, tool_spec.required_permission):
        effective = {
            "decision": "DENY",
            "tier": "L1_RBAC",
            "reason": (
                f"Role '{body.role}' lacks permission '{tool_spec.required_permission}' "
                f"(granted: {sorted(ROLE_PERMISSIONS[sim_role])})."
            ),
        }
    elif not can_access_scope(sim_principal, body.zone_scope):
        effective = {
            "decision": "DENY",
            "tier": "L1_RBAC",
            "reason": f"Role '{body.role}' cannot access zone '{body.zone_scope}'.",
        }
    elif arg_zone is not None and not can_access_scope(sim_principal, str(arg_zone)):
        effective = {
            "decision": "DENY",
            "tier": "L1_RBAC_PARAM",
            "reason": f"Cross-zone tool argument '{arg_zone}' denied for role '{body.role}'.",
        }
    elif body.taint_detected and tool_spec.tier in (
        RiskTier.L2_VALIDATED_QUERY,
        RiskTier.L3_HIGH_RISK_WRITE,
    ):
        effective = {
            "decision": "DENY",
            "tier": "L2_TAINT_GUARD",
            "reason": (
                f"CaMeL taint guard blocks escalated {tool_spec.tier.value} tool "
                f"'{body.tool_name}' when untrusted tool output taint is active."
            ),
        }
    elif policy_match and policy_match.effect == "DENY":
        effective = {
            "decision": "DENY",
            "tier": "L2_POLICY_DSL",
            "reason": f"[{policy_match.rule_id}] {policy_match.reason}",
        }
    elif tool_spec.requires_sql_ast:
        sql_res = sql_guard.inspect(str(body.tool_args.get("sql", "")))
        if not sql_res.allowed:
            effective = {
                "decision": "DENY",
                "tier": "L2_SQL_AST",
                "reason": sql_res.reason,
            }
        elif (
            policy_match
            and policy_match.effect == "REQUIRE_APPROVAL"
            and not body.has_approval_token
        ):
            effective = {
                "decision": "REQUIRE_APPROVAL",
                "tier": "L3_HARD_FREEZE",
                "reason": policy_match.reason,
            }
        else:
            effective = {
                "decision": "ALLOW",
                "tier": tool_spec.tier.value,
                "reason": f"Simulation passed for '{body.tool_name}' as role '{body.role}'.",
            }
    elif (
        tool_spec.tier == RiskTier.L3_HIGH_RISK_WRITE
        or (policy_match and policy_match.effect == "REQUIRE_APPROVAL")
    ) and not body.has_approval_token:
        effective = {
            "decision": "REQUIRE_APPROVAL",
            "tier": "L3_HARD_FREEZE",
            "reason": (
                policy_match.reason
                if policy_match and policy_match.effect == "REQUIRE_APPROVAL"
                else f"L3 high-risk tool '{body.tool_name}' requires signed HITL approval token."
            ),
        }
    else:
        effective = {
            "decision": "ALLOW",
            "tier": tool_spec.tier.value,
            "reason": f"Simulation passed for '{body.tool_name}' as role '{body.role}'.",
        }

    audit_db.record(
        request_id=request.state.request_id,
        username=principal.username,
        role=principal.role.value,
        action=f"policy:dry_run:{body.tool_name}",
        resource_scope=body.zone_scope,
        decision=str(effective["decision"]),
        detail=f"Dry-run role={body.role} -> {effective['tier']}: {effective['reason']}",
    )

    return {
        "input": body.model_dump(),
        "tool_tier": tool_spec.tier.value,
        "policy_dsl": (
            policy_match.to_dict()
            if policy_match is not None
            else {"matched": False, "rule_id": None, "effect": "NO_MATCH", "reason": None}
        ),
        "effective_decision": effective,
    }
