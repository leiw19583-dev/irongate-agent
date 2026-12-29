"""Shared runtime primitives for both LangGraph and native ReAct agent engines.

Centralizes skill routing, Loop Guard signature tracking, PolicyEngine guard
instrumentation, guarded MCP execution with CaMeL taint propagation, and SSE
event-payload builders. Both engines therefore enforce identical code-level
semantics while keeping their own orchestration topology and engine-specific
SSE payload fields.
"""

from __future__ import annotations

from contextlib import AbstractContextManager, nullcontext
from typing import Any

from mcp_servers.manifest_guard import AUDIT_ENFORCE

from app.auth.rbac import Principal
from app.core.llm_client import BaseLLMClient
from app.core.mcp_adapter import MCPGuardedToolRegistry
from app.core.skill_loader import LoadedSkill, SkillLoader
from app.guard.approval_store import compute_args_hash
from app.guard.policy_engine import GuardDecision, PolicyEngine, ToolSpec
from app.guard.taint_tracker import TaintContext, scan_tool_output_for_taint
from app.observability.otel_tracer import ActiveSpanHandle, TraceSession

NOOP_SPAN_ID = "noop"


def open_span(
    trace_session: TraceSession | None,
    name: str,
    *,
    kind: str = "INTERNAL",
    attributes: dict[str, Any] | None = None,
) -> AbstractContextManager[ActiveSpanHandle]:
    """Return a real OTel span context when tracing is active, otherwise a no-op handle."""
    if trace_session is None:
        return nullcontext(ActiveSpanHandle(NOOP_SPAN_ID, {}))
    return trace_session.span(name, kind=kind, attributes=attributes)


def resolve_model_name(llm_client: BaseLLMClient) -> str:
    return str(getattr(llm_client, "model", type(llm_client).__name__))


def normalize_tool_args(raw_args: Any) -> dict[str, Any]:
    """Defensive normalisation for tool arguments emitted by any LLM client."""
    return dict(raw_args) if isinstance(raw_args, dict) else {}


def select_skill(
    skill_loader: SkillLoader | None,
    requested_skill: str | None,
    query: str,
) -> LoadedSkill | None:
    if skill_loader is None:
        return None
    return skill_loader.get(requested_skill) if requested_skill else skill_loader.match(query)


def chat_span_attributes(llm_client: BaseLLMClient, step_idx: int) -> dict[str, Any]:
    return {
        "gen_ai.operation.name": "chat",
        "gen_ai.request.model": resolve_model_name(llm_client),
        "gen_ai.agent.step": step_idx,
    }


def register_call_attempt(
    seen_calls: dict[str, int],
    tool_name: str,
    zone_scope: str,
    tool_args: dict[str, Any],
) -> int:
    """Record a tool-call fingerprint and return how many times it has been attempted."""
    call_sig = compute_args_hash(tool_name, zone_scope, tool_args)
    count = seen_calls.get(call_sig, 0) + 1
    seen_calls[call_sig] = count
    return count


def build_loop_guard_message(tool_name: str, step_idx: int) -> str:
    return (
        f"Loop Guard circuit breaker triggered: repeated identical tool call "
        f"'{tool_name}' detected at step {step_idx}."
    )


def loop_guard_span_attributes(tool_name: str) -> dict[str, Any]:
    return {
        "irongate.operation.name": "policy_guard",
        "gen_ai.tool.name": tool_name,
        "irongate.guard.tier": "LOOP_GUARD",
        "irongate.guard.decision": "DENY",
    }


def append_denied_history(
    history: list[dict[str, Any]],
    *,
    thought: str,
    tool_name: str,
    tool_args: dict[str, Any],
    tier: str,
    observation: str,
) -> None:
    history.append(
        {
            "thought": thought,
            "tool_name": tool_name,
            "tool_args": tool_args,
            "guard_decision": "DENY",
            "guard_tier": tier,
            "observation": observation,
        }
    )


def build_skill_event(
    skill: LoadedSkill, *, engine: str | None = None
) -> tuple[str, dict[str, Any]]:
    payload: dict[str, Any] = {
        "name": skill.name,
        "allowed_tools": sorted(skill.allowed_tools),
        "max_risk_tier": skill.max_risk_tier,
    }
    if engine is not None:
        payload["engine"] = engine
    return ("skill", payload)


def build_step_event(
    *,
    step: int,
    session_id: str,
    thought: str,
    action_type: str,
    engine: str | None = None,
) -> tuple[str, dict[str, Any]]:
    payload: dict[str, Any] = {
        "step": step,
        "session_id": session_id,
        "thought": thought,
        "action_type": action_type,
    }
    if engine is not None:
        payload["engine"] = engine
    return ("step", payload)


def build_done_event(
    *,
    request_id: str,
    session_id: str,
    status: str,
    steps: int,
    engine: str | None = None,
    approval_id: str | None = None,
) -> tuple[str, dict[str, Any]]:
    payload: dict[str, Any] = {
        "request_id": request_id,
        "session_id": session_id,
        "status": status,
    }
    if approval_id is not None:
        payload["approval_id"] = approval_id
    payload["steps"] = steps
    if engine is not None:
        payload["engine"] = engine
    return ("done", payload)


def build_guard_event(guard: GuardDecision) -> tuple[str, dict[str, Any]]:
    return (
        "guard",
        {
            "tier": guard.tier,
            "decision": guard.decision,
            "reason": guard.reason,
            "approval_id": guard.approval_id,
            "args_hash": guard.args_hash,
        },
    )


def build_approval_required_event(
    *,
    approval_id: str | None,
    tool_name: str,
    tool_args: dict[str, Any],
    zone_scope: str,
    args_hash: str | None,
    message: str,
) -> tuple[str, dict[str, Any]]:
    return (
        "approval_required",
        {
            "approval_id": approval_id,
            "tool_name": tool_name,
            "tool_args": tool_args,
            "zone_scope": zone_scope,
            "args_hash": args_hash,
            "message": message,
        },
    )


def build_tool_call_event(
    *,
    step: int,
    tool_name: str,
    tool_args: dict[str, Any],
    mcp_server: str | None = None,
) -> tuple[str, dict[str, Any]]:
    payload: dict[str, Any] = {
        "step": step,
        "tool_name": tool_name,
        "tool_args": tool_args,
    }
    if mcp_server is not None:
        payload["mcp_server"] = mcp_server
    return ("tool_call", payload)


def build_tool_result_event(
    *,
    step: int,
    tool_name: str,
    result: dict[str, Any],
    mcp_server: str | None = None,
) -> tuple[str, dict[str, Any]]:
    payload: dict[str, Any] = {
        "step": step,
        "tool_name": tool_name,
        "result": result,
    }
    if mcp_server is not None:
        payload["mcp_server"] = mcp_server
    return ("tool_result", payload)


def build_taint_event(source_tool: str, taint: TaintContext) -> tuple[str, dict[str, Any]]:
    return (
        "taint",
        {
            "source_tool": source_tool,
            "provenance": "UNTRUSTED_TOOL_OUTPUT",
            "injection_signals": list(taint.injection_signals),
            "sources": list(taint.sources),
        },
    )


def check_manifest_freeze(
    *,
    tool_registry: MCPGuardedToolRegistry,
    trace_session: TraceSession | None,
    request_id: str,
    principal: Principal,
    tool_name: str,
    zone_scope: str,
) -> GuardDecision | None:
    """Fail-closed manifest check before PolicyEngine so frozen tools never burn L3 tokens."""
    if not tool_registry.is_tool_frozen(tool_name):
        return None
    reason = tool_registry.freeze_reason(tool_name)
    server_name = tool_registry.get_server_name(tool_name)
    if tool_registry.manifest_guard is not None:
        tool_registry.manifest_guard.audit_event(
            request_id=request_id,
            actor=principal.username,
            role=principal.role.value,
            action=AUDIT_ENFORCE,
            scope=server_name,
            decision="DENY",
            detail=(
                f"Blocked agent execution of frozen manifest tool "
                f"'{server_name}/{tool_name}': {reason}"
            ),
        )
    decision = GuardDecision(
        decision="DENY",
        tier="MCP_MANIFEST_GUARD",
        reason=reason,
    )
    with open_span(
        trace_session,
        "irongate.policy_guard",
        attributes={
            "irongate.operation.name": "policy_guard",
            "gen_ai.tool.name": tool_name,
            "irongate.zone_scope": zone_scope,
            "irongate.guard.tier": decision.tier,
            "irongate.guard.decision": decision.decision,
        },
    ) as sp:
        sp.set_error(reason)
    return decision


def is_blocked_tool_result(result: Any) -> bool:
    return isinstance(result, dict) and result.get("blocked") is True


def guard_decision_from_blocked_result(result: dict[str, Any], tool_name: str) -> GuardDecision:
    return GuardDecision(
        decision=str(result.get("decision") or "DENY"),
        tier=str(result.get("tier") or "MCP_MANIFEST_GUARD"),
        reason=str(result.get("reason") or f"Blocked execution of '{tool_name}'."),
    )


def evaluate_guarded_tool(
    *,
    policy_engine: PolicyEngine,
    trace_session: TraceSession | None,
    request_id: str,
    principal: Principal,
    tool_spec: ToolSpec,
    tool_name: str,
    tool_args: dict[str, Any],
    zone_scope: str,
    approval_token: str | None,
    allowed_tools_override: frozenset[str] | None,
    active_skill_name: str | None,
    taint_context: TaintContext,
) -> GuardDecision:
    """Run the mandatory code-level PolicyEngine gate inside an instrumented span."""
    with open_span(
        trace_session,
        "irongate.policy_guard",
        attributes={
            "irongate.operation.name": "policy_guard",
            "gen_ai.tool.name": tool_name,
            "irongate.zone_scope": zone_scope,
            "irongate.taint.detected": bool(taint_context.injection_signals),
        },
    ) as sp:
        guard = policy_engine.evaluate(
            request_id=request_id,
            principal=principal,
            tool_spec=tool_spec,
            tool_args=tool_args,
            zone_scope=zone_scope,
            approval_token=approval_token,
            allowed_tools_override=allowed_tools_override,
            active_skill_name=active_skill_name,
            taint_context=taint_context,
        )
        sp.set_attribute("irongate.guard.tier", guard.tier)
        sp.set_attribute("irongate.guard.decision", guard.decision)
        if guard.decision in {"DENY", "REQUIRE_APPROVAL"}:
            sp.set_error(guard.reason)
    return guard


async def execute_guarded_tool(
    *,
    tool_registry: MCPGuardedToolRegistry,
    trace_session: TraceSession | None,
    request_id: str,
    step_idx: int,
    tool_name: str,
    safe_args: dict[str, Any],
    taint_context: TaintContext,
) -> tuple[dict[str, Any], TaintContext]:
    """Execute a PolicyEngine-approved tool via FastMCP and propagate CaMeL taint."""
    server_name = tool_registry.get_server_name(tool_name)
    call_id = f"{request_id}-s{step_idx}-{tool_name}"
    with open_span(
        trace_session,
        f"execute_tool {tool_name}",
        kind="CLIENT",
        attributes={
            "gen_ai.operation.name": "execute_tool",
            "gen_ai.tool.name": tool_name,
            "gen_ai.tool.call.id": call_id,
            "mcp.server.name": server_name,
            "mcp.method.name": "tools/call",
        },
    ) as sp:
        result = await tool_registry.execute(tool_name, safe_args)
        if is_blocked_tool_result(result):
            blocked = guard_decision_from_blocked_result(result, tool_name)
            sp.set_attribute("irongate.guard.tier", blocked.tier)
            sp.set_attribute("irongate.guard.decision", blocked.decision)
            sp.set_error(blocked.reason)
            return result, taint_context
        new_taint = scan_tool_output_for_taint(
            taint_context,
            source_tool=tool_name,
            observation=result,
        )
        sp.set_attribute("irongate.taint.detected", bool(new_taint.injection_signals))
        if tool_name == "search_maintenance_manual" and isinstance(result, dict):
            sp.set_attribute("irongate.rag.mode", result.get("mode", "hybrid"))
            sp.set_attribute("irongate.rag.hit_count", result.get("hit_count", 0))
    return result, new_taint
