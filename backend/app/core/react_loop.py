"""Framework-free native ReAct loop with Loop Guard & PolicyEngine interception."""

from __future__ import annotations

from typing import Any, AsyncIterator

from app.auth.rbac import Principal
from app.core import agent_runtime as runtime
from app.core.llm_client import BaseLLMClient
from app.core.mcp_adapter import MCPGuardedToolRegistry
from app.core.skill_loader import SkillLoader
from app.guard.policy_engine import PolicyEngine
from app.guard.taint_tracker import TaintContext
from app.observability.otel_tracer import TraceSession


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
        history: list[dict[str, Any]] = []
        seen_calls: dict[str, int] = {}
        taint_ctx = TaintContext(user_query=query)
        tools = self.tool_registry.list_specs()

        with runtime.open_span(
            trace_session,
            "irongate.select_skill",
            attributes={"irongate.operation.name": "select_skill"},
        ) as sp:
            active_skill = runtime.select_skill(self.skill_loader, skill_name, query)
            if active_skill is not None:
                sp.set_attribute("irongate.skill.name", active_skill.name)
                sp.set_attribute("irongate.skill.max_risk_tier", active_skill.max_risk_tier)
        if active_skill is not None:
            yield runtime.build_skill_event(active_skill)

        for step_idx in range(1, self.max_steps + 1):
            with runtime.open_span(
                trace_session,
                "chat",
                kind="CLIENT",
                attributes=runtime.chat_span_attributes(self.llm_client, step_idx),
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

            yield runtime.build_step_event(
                step=step_idx,
                session_id=session_id,
                thought=decision.thought,
                action_type=decision.action_type,
            )

            if decision.action_type == "final_answer":
                answer = decision.final_answer or ""
                yield ("token", {"delta": answer})
                yield runtime.build_done_event(
                    request_id=request_id,
                    session_id=session_id,
                    status="completed",
                    steps=step_idx,
                )
                return

            tool_name = decision.tool_name or ""
            tool_args = runtime.normalize_tool_args(decision.tool_args)

            # Loop Guard circuit breaker: stop repeated identical tool invocations
            attempts = runtime.register_call_attempt(seen_calls, tool_name, zone_scope, tool_args)
            if attempts >= 2:
                msg = runtime.build_loop_guard_message(tool_name, step_idx)
                with runtime.open_span(
                    trace_session,
                    "irongate.policy_guard",
                    attributes=runtime.loop_guard_span_attributes(tool_name),
                ) as sp:
                    sp.set_error(msg)
                yield ("guard", {"tier": "LOOP_GUARD", "decision": "DENY", "reason": msg})
                yield ("token", {"delta": msg})
                yield runtime.build_done_event(
                    request_id=request_id,
                    session_id=session_id,
                    status="loop_breaker_halted",
                    steps=step_idx,
                )
                return

            yield runtime.build_tool_call_event(
                step=step_idx,
                tool_name=tool_name,
                tool_args=tool_args,
            )

            tool_spec = self.tool_registry.get_spec(tool_name)
            if tool_spec is None:
                observation = f"Unknown tool '{tool_name}'."
                runtime.append_denied_history(
                    history,
                    thought=decision.thought,
                    tool_name=tool_name,
                    tool_args=tool_args,
                    tier="TOOL_REGISTRY",
                    observation=observation,
                )
                continue

            # ---- Mandatory Code-Level Guard Interception (Manifest -> L1 -> L2 -> L3)
            guard = runtime.check_manifest_freeze(
                tool_registry=self.tool_registry,
                trace_session=trace_session,
                request_id=request_id,
                principal=principal,
                tool_name=tool_name,
                zone_scope=zone_scope,
            )
            if guard is None:
                guard = runtime.evaluate_guarded_tool(
                    policy_engine=self.policy_engine,
                    trace_session=trace_session,
                    request_id=request_id,
                    principal=principal,
                    tool_spec=tool_spec,
                    tool_name=tool_name,
                    tool_args=tool_args,
                    zone_scope=zone_scope,
                    approval_token=approval_token,
                    allowed_tools_override=(
                        active_skill.allowed_tools if active_skill is not None else None
                    ),
                    active_skill_name=active_skill.name if active_skill is not None else None,
                    taint_context=taint_ctx,
                )
            yield runtime.build_guard_event(guard)

            # L3 Hard Freeze: physically stop execution and wait for human approval
            if guard.decision == "REQUIRE_APPROVAL":
                yield runtime.build_approval_required_event(
                    approval_id=guard.approval_id,
                    tool_name=tool_name,
                    tool_args=tool_args,
                    zone_scope=zone_scope,
                    args_hash=guard.args_hash,
                    message=guard.reason,
                )
                yield runtime.build_done_event(
                    request_id=request_id,
                    session_id=session_id,
                    status="awaiting_approval",
                    steps=step_idx,
                    approval_id=guard.approval_id,
                )
                return

            if guard.decision == "DENY":
                runtime.append_denied_history(
                    history,
                    thought=decision.thought,
                    tool_name=tool_name,
                    tool_args=tool_args,
                    tier=guard.tier,
                    observation=guard.reason,
                )
                continue

            # Guard returned ALLOW -> execute tool through official FastMCP adapter
            safe_args = guard.sanitized_args if guard.sanitized_args is not None else tool_args
            prev_signals = taint_ctx.injection_signals
            result, taint_ctx = await runtime.execute_guarded_tool(
                tool_registry=self.tool_registry,
                trace_session=trace_session,
                request_id=request_id,
                step_idx=step_idx,
                tool_name=tool_name,
                safe_args=safe_args,
                taint_context=taint_ctx,
            )
            if runtime.is_blocked_tool_result(result):
                blocked = runtime.guard_decision_from_blocked_result(result, tool_name)
                yield runtime.build_guard_event(blocked)
                runtime.append_denied_history(
                    history,
                    thought=decision.thought,
                    tool_name=tool_name,
                    tool_args=safe_args,
                    tier=blocked.tier,
                    observation=blocked.reason,
                )
                continue
            yield runtime.build_tool_result_event(
                step=step_idx,
                tool_name=tool_name,
                result=result,
            )
            if taint_ctx.injection_signals != prev_signals:
                yield runtime.build_taint_event(tool_name, taint_ctx)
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
        yield runtime.build_done_event(
            request_id=request_id,
            session_id=session_id,
            status="max_steps_reached",
            steps=self.max_steps,
        )
