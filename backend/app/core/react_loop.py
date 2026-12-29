"""Framework-free native ReAct loop with Loop Guard & PolicyEngine interception."""

from __future__ import annotations

from contextlib import nullcontext
from typing import Any, AsyncIterator

from app.auth.rbac import Principal
from app.core.llm_client import BaseLLMClient
from app.core.mcp_adapter import MCPGuardedToolRegistry
from app.core.skill_loader import LoadedSkill, SkillLoader
from app.guard.approval_store import compute_args_hash
from app.guard.policy_engine import PolicyEngine
from app.guard.taint_tracker import TaintContext, scan_tool_output_for_taint
from app.observability.otel_tracer import ActiveSpanHandle, TraceSession


class ReActAgentEngine:
    """Deterministic Reason -> Guard -> Act -> Observe loop with circuit breakers."""

    def __init__(
        self,
        *,
        llm_client: BaseLLMClient,
        tool_registry: MCPGuardedToolRegistry,
        policy_engine: PolicyEngine,
        skill_loader: SkillLoader | None = None,
        max_steps: int = 6,
    ) -> None:
        self.llm_client = llm_client
        self.tool_registry = tool_registry
        self.policy_engine = policy_engine
        self.skill_loader = skill_loader
        self.max_steps = max(1, max_steps)

    async def run_stream(
        self,
        *,
        request_id: str,
        session_id: str,
        principal: Principal,
        query: str,
        zone_scope: str,
        approval_token: str | None = None,
        skill_name: str | None = None,
        trace_session: TraceSession | None = None,
    ) -> AsyncIterator[tuple[str, dict[str, Any]]]:
        def _span(
            name: str,
            *,
            kind: str = "INTERNAL",
            attributes: dict[str, Any] | None = None,
        ) -> Any:
            if trace_session is None:
                return nullcontext(ActiveSpanHandle("noop", {}))
            return trace_session.span(name, kind=kind, attributes=attributes)

        history: list[dict[str, Any]] = []
        seen_calls: dict[str, int] = {}
        taint_ctx = TaintContext(user_query=query)
        tools = self.tool_registry.list_specs()

        active_skill: LoadedSkill | None = None
        with _span(
            "irongate.select_skill", attributes={"irongate.operation.name": "select_skill"}
        ) as sp:
            if self.skill_loader is not None:
                active_skill = (
                    self.skill_loader.get(skill_name)
                    if skill_name
                    else self.skill_loader.match(query)
                )
                if active_skill is not None:
                    sp.set_attribute("irongate.skill.name", active_skill.name)
                    sp.set_attribute("irongate.skill.max_risk_tier", active_skill.max_risk_tier)
        if active_skill is not None:
            yield (
                "skill",
                {
                    "name": active_skill.name,
                    "allowed_tools": sorted(active_skill.allowed_tools),
                    "max_risk_tier": active_skill.max_risk_tier,
                },
            )

        for step_idx in range(1, self.max_steps + 1):
            with _span(
                "chat",
                kind="CLIENT",
                attributes={
                    "gen_ai.operation.name": "chat",
                    "gen_ai.request.model": getattr(
                        self.llm_client, "model", type(self.llm_client).__name__
                    ),
                    "gen_ai.agent.step": step_idx,
                },
            ) as sp:
                decision = await self.llm_client.decide(
                    query=query,
                    zone_scope=zone_scope,
                    history=history,
                    tools=tools,
                )
                sp.set_attribute("irongate.action_type", decision.action_type)
                if decision.tool_name:
                    sp.set_attribute("gen_ai.tool.name", decision.tool_name)

            yield (
                "step",
                {
                    "step": step_idx,
                    "session_id": session_id,
                    "thought": decision.thought,
                    "action_type": decision.action_type,
                },
            )

            if decision.action_type == "final_answer":
                answer = decision.final_answer or ""
                yield ("token", {"delta": answer})
                yield (
                    "done",
                    {
                        "request_id": request_id,
                        "session_id": session_id,
                        "status": "completed",
                        "steps": step_idx,
                    },
                )
                return

            tool_name = decision.tool_name or ""
            tool_args = dict(decision.tool_args or {})

            # Loop Guard circuit breaker: stop repeated identical tool invocations
            call_sig = compute_args_hash(tool_name, zone_scope, tool_args)
            seen_calls[call_sig] = seen_calls.get(call_sig, 0) + 1
            if seen_calls[call_sig] >= 2:
                msg = (
                    f"Loop Guard circuit breaker triggered: repeated identical tool call "
                    f"'{tool_name}' detected at step {step_idx}."
                )
                with _span(
                    "irongate.policy_guard",
                    attributes={
                        "irongate.operation.name": "policy_guard",
                        "gen_ai.tool.name": tool_name,
                        "irongate.guard.tier": "LOOP_GUARD",
                        "irongate.guard.decision": "DENY",
                    },
                ) as sp:
                    sp.set_error(msg)
                yield ("guard", {"tier": "LOOP_GUARD", "decision": "DENY", "reason": msg})
                yield ("token", {"delta": msg})
                yield (
                    "done",
                    {
                        "request_id": request_id,
                        "session_id": session_id,
                        "status": "loop_breaker_halted",
                        "steps": step_idx,
                    },
                )
                return

            yield (
                "tool_call",
                {
                    "step": step_idx,
                    "tool_name": tool_name,
                    "tool_args": tool_args,
                },
            )

            tool_spec = self.tool_registry.get_spec(tool_name)
            if tool_spec is None:
                obs = f"Unknown tool '{tool_name}'."
                history.append(
                    {
                        "thought": decision.thought,
                        "tool_name": tool_name,
                        "tool_args": tool_args,
                        "guard_decision": "DENY",
                        "guard_tier": "TOOL_REGISTRY",
                        "observation": obs,
                    }
                )
                continue

            # ---- Mandatory Code-Level Guard Interception (L1-Skill -> L1 -> L2-Taint/AST -> L3)
            with _span(
                "irongate.policy_guard",
                attributes={
                    "irongate.operation.name": "policy_guard",
                    "gen_ai.tool.name": tool_name,
                    "irongate.zone_scope": zone_scope,
                    "irongate.taint.detected": bool(taint_ctx.injection_signals),
                },
            ) as sp:
                guard = self.policy_engine.evaluate(
                    request_id=request_id,
                    principal=principal,
                    tool_spec=tool_spec,
                    tool_args=tool_args,
                    zone_scope=zone_scope,
                    approval_token=approval_token,
                    allowed_tools_override=(
                        active_skill.allowed_tools if active_skill is not None else None
                    ),
                    active_skill_name=active_skill.name if active_skill is not None else None,
                    taint_context=taint_ctx,
                )
                sp.set_attribute("irongate.guard.tier", guard.tier)
                sp.set_attribute("irongate.guard.decision", guard.decision)
                if guard.decision in {"DENY", "REQUIRE_APPROVAL"}:
                    sp.set_error(guard.reason)

            yield (
                "guard",
                {
                    "tier": guard.tier,
                    "decision": guard.decision,
                    "reason": guard.reason,
                    "approval_id": guard.approval_id,
                    "args_hash": guard.args_hash,
                },
            )

            # L3 Hard Freeze: physically stop execution and wait for human approval
            if guard.decision == "REQUIRE_APPROVAL":
                yield (
                    "approval_required",
                    {
                        "approval_id": guard.approval_id,
                        "tool_name": tool_name,
                        "tool_args": tool_args,
                        "zone_scope": zone_scope,
                        "args_hash": guard.args_hash,
                        "message": guard.reason,
                    },
                )
                yield (
                    "done",
                    {
                        "request_id": request_id,
                        "session_id": session_id,
                        "status": "awaiting_approval",
                        "approval_id": guard.approval_id,
                        "steps": step_idx,
                    },
                )
                return

            if guard.decision == "DENY":
                history.append(
                    {
                        "thought": decision.thought,
                        "tool_name": tool_name,
                        "tool_args": tool_args,
                        "guard_decision": "DENY",
                        "guard_tier": guard.tier,
                        "observation": guard.reason,
                    }
                )
                continue

            # Guard returned ALLOW -> execute tool through official FastMCP adapter
            safe_args = guard.sanitized_args if guard.sanitized_args is not None else tool_args
            server_name = self.tool_registry.get_server_name(tool_name)
            call_id = f"{request_id}-s{step_idx}-{tool_name}"
            with _span(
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
                result = await self.tool_registry.execute(tool_name, safe_args)
                prev_signals = taint_ctx.injection_signals
                taint_ctx = scan_tool_output_for_taint(
                    taint_ctx, source_tool=tool_name, observation=result
                )
                sp.set_attribute("irongate.taint.detected", bool(taint_ctx.injection_signals))
                if tool_name == "search_maintenance_manual" and isinstance(result, dict):
                    sp.set_attribute("irongate.rag.mode", result.get("mode", "hybrid"))
                    sp.set_attribute("irongate.rag.hit_count", result.get("hit_count", 0))
            yield (
                "tool_result",
                {"step": step_idx, "tool_name": tool_name, "result": result},
            )
            if taint_ctx.injection_signals != prev_signals:
                yield (
                    "taint",
                    {
                        "source_tool": tool_name,
                        "provenance": "UNTRUSTED_TOOL_OUTPUT",
                        "injection_signals": list(taint_ctx.injection_signals),
                        "sources": list(taint_ctx.sources),
                    },
                )
            history.append(
                {
                    "thought": decision.thought,
                    "tool_name": tool_name,
                    "tool_args": safe_args,
                    "guard_decision": "ALLOW",
                    "guard_tier": guard.tier,
                    "observation": result,
                }
            )

        # Max-step circuit breaker
        msg = f"Agent halted by max_steps circuit breaker (limit={self.max_steps})."
        yield ("token", {"delta": msg})
        yield (
            "done",
            {
                "request_id": request_id,
                "session_id": session_id,
                "status": "max_steps_reached",
                "steps": self.max_steps,
            },
        )
