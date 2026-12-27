"""Three-tier code-level PolicyEngine (L1 RBAC -> L2 AST/Schema -> L3 Hard Freeze)."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any

from app.auth.rbac import Principal, can_access_scope, has_permission
from app.guard.approval_store import ApprovalStore
from app.guard.policy_dsl import PolicyStore
from app.guard.sql_ast_guard import SQLASTGuard
from app.guard.taint_tracker import TaintContext, evaluate_taint_guard
from app.storage.database import AuditDatabase


class RiskTier(str, Enum):
    L1_READ_ONLY = "L1_READ_ONLY"
    L2_VALIDATED_QUERY = "L2_VALIDATED_QUERY"
    L3_HIGH_RISK_WRITE = "L3_HIGH_RISK_WRITE"


@dataclass(frozen=True)
class ToolSpec:
    name: str
    tier: RiskTier
    required_permission: str
    description: str
    requires_sql_ast: bool = False


@dataclass(frozen=True)
class GuardDecision:
    decision: str  # ALLOW | DENY | REQUIRE_APPROVAL
    tier: str
    reason: str
    approval_id: str | None = None
    args_hash: str | None = None
    sanitized_args: dict[str, Any] | None = None


class PolicyEngine:
    """Deterministic Python enforcement gate executed before every Agent tool invocation."""

    def __init__(
        self,
        *,
        sql_guard: SQLASTGuard,
        approval_store: ApprovalStore,
        audit_db: AuditDatabase,
        policy_store: PolicyStore | None = None,
    ) -> None:
        self.sql_guard = sql_guard
        self.approval_store = approval_store
        self.audit_db = audit_db
        self.policy_store = policy_store

    def evaluate(
        self,
        *,
        request_id: str,
        principal: Principal,
        tool_spec: ToolSpec,
        tool_args: dict[str, Any],
        zone_scope: str,
        approval_token: str | None = None,
        allowed_tools_override: frozenset[str] | None = None,
        active_skill_name: str | None = None,
        taint_context: TaintContext | None = None,
    ) -> GuardDecision:
        sanitized = dict(tool_args)

        # ---- Tier L1-Skill: Deterministic SKILL.md Tool Allowlist Guard ----
        if allowed_tools_override is not None and tool_spec.name not in allowed_tools_override:
            reason = (
                f"L1 Skill Allowlist Guard blocked tool '{tool_spec.name}': "
                f"active skill '{active_skill_name}' only permits "
                f"{sorted(allowed_tools_override)}."
            )
            self._audit(request_id, principal, tool_spec.name, zone_scope, "DENY", reason)
            return GuardDecision(decision="DENY", tier="L1_SKILL_ALLOWLIST", reason=reason)

        # ---- Tier L1: Deterministic RBAC Permission & Zone Scope Guard ----
        if not has_permission(principal, tool_spec.required_permission):
            reason = (
                f"L1 RBAC Guard denied tool '{tool_spec.name}': role '{principal.role.value}' "
                f"lacks permission '{tool_spec.required_permission}'."
            )
            self._audit(request_id, principal, tool_spec.name, zone_scope, "DENY", reason)
            return GuardDecision(decision="DENY", tier="L1_RBAC", reason=reason)

        if not can_access_scope(principal, zone_scope):
            reason = (
                f"L1 RBAC Guard denied scope '{zone_scope}' for role '{principal.role.value}'."
            )
            self._audit(request_id, principal, tool_spec.name, zone_scope, "DENY", reason)
            return GuardDecision(decision="DENY", tier="L1_RBAC", reason=reason)

        # Prevent prompt-injected cross-zone override inside tool arguments
        arg_zone = sanitized.get("zone") or sanitized.get("zone_scope")
        if arg_zone is not None and not can_access_scope(principal, str(arg_zone)):
            reason = (
                f"L1 Parameter Scope Guard blocked prompt-injected cross-zone argument "
                f"'{arg_zone}' (allowed: {principal.allowed_scopes})."
            )
            self._audit(request_id, principal, tool_spec.name, str(arg_zone), "DENY", reason)
            return GuardDecision(decision="DENY", tier="L1_RBAC_PARAM", reason=reason)

        # ---- Tier L2-Taint: CaMeL Indirect Prompt Injection Provenance Guard ----
        taint_ok, taint_reason = evaluate_taint_guard(taint_context, tool_spec)
        if not taint_ok:
            self._audit(request_id, principal, tool_spec.name, zone_scope, "DENY", taint_reason)
            return GuardDecision(
                decision="DENY",
                tier="L2_TAINT_GUARD",
                reason=taint_reason,
            )

        # ---- Tier L2-Policy: Hot-Reloadable Policy-as-Code Safe AST DSL ----
        force_hitl_approval = False
        policy_freeze_reason: str | None = None
        if self.policy_store is not None:
            policy_match = self.policy_store.evaluate(
                role=principal.role.value,
                zone_scope=zone_scope,
                tool_name=tool_spec.name,
                tool_args=sanitized,
                has_approval_token=bool(approval_token),
                taint_detected=bool(taint_context and taint_context.injection_signals),
            )
            if policy_match is not None:
                if policy_match.effect == "DENY":
                    reason = f"[{policy_match.rule_id}] {policy_match.reason}"
                    self._audit(request_id, principal, tool_spec.name, zone_scope, "DENY", reason)
                    return GuardDecision(
                        decision="DENY",
                        tier="L2_POLICY_DSL",
                        reason=reason,
                    )
                if policy_match.effect == "REQUIRE_APPROVAL":
                    force_hitl_approval = True
                    policy_freeze_reason = f"[{policy_match.rule_id}] {policy_match.reason}"

        # ---- Tier L2: Static Validation & SQL AST Read-Only Enforcement ----
        if tool_spec.requires_sql_ast:
            raw_sql = str(sanitized.get("sql", ""))
            sql_result = self.sql_guard.inspect(raw_sql)
            if not sql_result.allowed:
                self._audit(
                    request_id, principal, tool_spec.name, zone_scope, "DENY", sql_result.reason
                )
                return GuardDecision(
                    decision="DENY",
                    tier="L2_SQL_AST",
                    reason=sql_result.reason,
                )
            sanitized["sql"] = sql_result.normalized_sql

        # ---- Tier L3: High-Risk Write/Control Physical Freeze + HITL Token ----
        if tool_spec.tier == RiskTier.L3_HIGH_RISK_WRITE or force_hitl_approval:
            if approval_token:
                ok, msg, apr_id = self.approval_store.consume_token(
                    token=approval_token,
                    requester=principal.username,
                    tool_name=tool_spec.name,
                    zone_scope=zone_scope,
                    tool_args=sanitized,
                )
                if ok:
                    self._audit(request_id, principal, tool_spec.name, zone_scope, "ALLOW", msg)
                    return GuardDecision(
                        decision="ALLOW",
                        tier="L3_APPROVED",
                        reason=msg,
                        approval_id=apr_id,
                        sanitized_args=sanitized,
                    )
                self._audit(request_id, principal, tool_spec.name, zone_scope, "DENY", msg)
                return GuardDecision(
                    decision="DENY",
                    tier="L3_TOKEN_INVALID",
                    reason=msg,
                    approval_id=apr_id,
                )

            # No approval token supplied -> freeze execution and issue PENDING approval record
            record = self.approval_store.create_request(
                requester=principal.username,
                requester_role=principal.role.value,
                tool_name=tool_spec.name,
                zone_scope=zone_scope,
                tool_args=sanitized,
                reason=policy_freeze_reason
                or f"L3 hard freeze on high-risk tool '{tool_spec.name}'",
            )
            freeze_msg = (
                f"L3 Hard Freeze: high-risk tool '{tool_spec.name}' requires admin HITL approval "
                f"(approval_id={record.approval_id})."
            )
            self._audit(
                request_id,
                principal,
                tool_spec.name,
                zone_scope,
                "REQUIRE_APPROVAL",
                freeze_msg,
            )
            return GuardDecision(
                decision="REQUIRE_APPROVAL",
                tier="L3_HARD_FREEZE",
                reason=freeze_msg,
                approval_id=record.approval_id,
                args_hash=record.args_hash,
            )

        # ---- L1 / L2 Passed ----
        ok_msg = f"{tool_spec.tier.value} passed for tool '{tool_spec.name}'."
        self._audit(request_id, principal, tool_spec.name, zone_scope, "ALLOW", ok_msg)
        return GuardDecision(
            decision="ALLOW",
            tier=tool_spec.tier.value,
            reason=ok_msg,
            sanitized_args=sanitized,
        )

    def _audit(
        self,
        request_id: str,
        principal: Principal,
        action: str,
        scope: str,
        decision: str,
        detail: str,
    ) -> None:
        self.audit_db.record(
            request_id=request_id,
            username=principal.username,
            role=principal.role.value,
            action=f"tool:{action}",
            resource_scope=scope,
            decision=decision,
            detail=detail,
        )
