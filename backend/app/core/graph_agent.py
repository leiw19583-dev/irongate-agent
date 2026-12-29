"""LangGraph StateGraph agent engine with MemorySaver checkpointing & PolicyEngine gate."""

from __future__ import annotations

from contextlib import nullcontext
from typing import Any, AsyncIterator, TypedDict

from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import END, START, StateGraph

from app.auth.rbac import Principal
from app.core.llm_client import BaseLLMClient
from app.core.mcp_adapter import MCPGuardedToolRegistry
from app.core.skill_loader import SkillLoader
from app.guard.approval_store import compute_args_hash
from app.guard.policy_engine import PolicyEngine
from app.guard.taint_tracker import TaintContext, scan_tool_output_for_taint
from app.observability.otel_tracer import ActiveSpanHandle, TraceSession


class GraphAgentState(TypedDict, total=False):
    request_id: str
    session_id: str
    principal_dump: dict[str, Any]
    query: str
    zone_scope: str
    approval_token: str | None
    requested_skill: str | None
    active_skill_name: str | None
    allowed_tools: list[str] | None
    step_idx: int
    max_steps: int
    history: list[dict[str, Any]]
    seen_calls: dict[str, int]
    pending_thought: str
    pending_action_type: str
    pending_tool_name: str
    pending_tool_args: dict[str, Any]
    pending_final_answer: str
    guard_decision: str
    guard_tier: str
    guard_reason: str
    sanitized_args: dict[str, Any]
    approval_id: str | None
    args_hash: str | None
    taint_tainted: bool
    taint_sources: list[str]
    taint_signals: list[str]
    final_status: str
    emitted_events: list[tuple[str, dict[str, Any]]]


class LangGraphAgentEngine:
    """Stateful LangGraph StateGraph orchestrator enforcing IronGate L1/L2/L3 guards."""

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
        self.checkpointer = MemorySaver()
        self._active_traces: dict[str, TraceSession] = {}
        self._graph = self._compile_graph()

    def _span(
        self,
        request_id: str,
        name: str,
        *,
        kind: str = "INTERNAL",
        attributes: dict[str, Any] | None = None,
    ) -> Any:
        trace = self._active_traces.get(request_id)
        if trace is None:
            return nullcontext(ActiveSpanHandle("noop", {}))
        return trace.span(name, kind=kind, attributes=attributes)

    def _compile_graph(self) -> Any:
        builder = StateGraph(GraphAgentState)
        builder.add_node("select_skill", self._node_select_skill)
        builder.add_node("plan", self._node_plan)
        builder.add_node("guard", self._node_guard)
        builder.add_node("execute_mcp", self._node_execute_mcp)

        builder.add_edge(START, "select_skill")
        builder.add_edge("select_skill", "plan")
        builder.add_conditional_edges(
            "plan",
            self._route_after_plan,
            {"guard": "guard", "end": END},
        )
        builder.add_conditional_edges(
            "guard",
            self._route_after_guard,
            {"execute_mcp": "execute_mcp", "plan": "plan", "end": END},
        )
        builder.add_edge("execute_mcp", "plan")

        return builder.compile(checkpointer=self.checkpointer)

    async def _node_select_skill(self, state: GraphAgentState) -> dict[str, Any]:
        events: list[tuple[str, dict[str, Any]]] = []
        active_name: str | None = None
        allowed_tools: list[str] | None = None

        with self._span(
            state["request_id"],
            "irongate.select_skill",
            attributes={"irongate.operation.name": "select_skill"},
        ) as sp:
            if self.skill_loader is not None:
                req_skill = state.get("requested_skill")
                skill = (
                    self.skill_loader.get(req_skill)
                    if req_skill
                    else self.skill_loader.match(state["query"])
                )
                if skill is not None:
                    active_name = skill.name
                    allowed_tools = sorted(skill.allowed_tools)
                    sp.set_attribute("irongate.skill.name", skill.name)
                    sp.set_attribute("irongate.skill.max_risk_tier", skill.max_risk_tier)
                    events.append(
                        (
                            "skill",
                            {
                                "name": skill.name,
                                "allowed_tools": allowed_tools,
                                "max_risk_tier": skill.max_risk_tier,
                                "engine": "langgraph",
                            },
                        )
                    )

        return {
            "active_skill_name": active_name,
            "allowed_tools": allowed_tools,
            "emitted_events": events,
        }

    async def _node_plan(self, state: GraphAgentState) -> dict[str, Any]:
        step_idx = state.get("step_idx", 0) + 1
        max_steps = state.get("max_steps", self.max_steps)
        events: list[tuple[str, dict[str, Any]]] = []

        if step_idx > max_steps:
            msg = f"LangGraph halted by max_steps circuit breaker (limit={max_steps})."
            events.append(("token", {"delta": msg}))
            events.append(
                (
                    "done",
                    {
                        "request_id": state["request_id"],
                        "session_id": state["session_id"],
                        "status": "max_steps_reached",
                        "steps": max_steps,
                        "engine": "langgraph",
                    },
                )
            )
            return {
                "step_idx": max_steps,
                "pending_action_type": "halted",
                "final_status": "max_steps_reached",
                "emitted_events": events,
            }

        with self._span(
            state["request_id"],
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
                query=state["query"],
                zone_scope=state["zone_scope"],
                history=state.get("history", []),
                tools=self.tool_registry.list_specs(),
            )
            sp.set_attribute("irongate.action_type", decision.action_type)
            if decision.tool_name:
                sp.set_attribute("gen_ai.tool.name", decision.tool_name)
        events.append(
            (
                "step",
                {
                    "step": step_idx,
                    "session_id": state["session_id"],
                    "thought": decision.thought,
                    "action_type": decision.action_type,
                    "engine": "langgraph",
                },
            )
        )

        if decision.action_type == "final_answer":
            answer = decision.final_answer or ""
            events.append(("token", {"delta": answer}))
            events.append(
                (
                    "done",
                    {
                        "request_id": state["request_id"],
                        "session_id": state["session_id"],
                        "status": "completed",
                        "steps": step_idx,
                        "engine": "langgraph",
                    },
                )
            )
            return {
                "step_idx": step_idx,
                "pending_thought": decision.thought,
                "pending_action_type": "final_answer",
                "pending_final_answer": answer,
                "final_status": "completed",
                "emitted_events": events,
            }

        tool_name = decision.tool_name or ""
        tool_args = dict(decision.tool_args or {})
        seen_calls = dict(state.get("seen_calls", {}))
        call_sig = compute_args_hash(tool_name, state["zone_scope"], tool_args)
        seen_calls[call_sig] = seen_calls.get(call_sig, 0) + 1

        if seen_calls[call_sig] >= 2:
            msg = (
                f"Loop Guard circuit breaker triggered: repeated identical tool call "
                f"'{tool_name}' detected at step {step_idx}."
            )
            with self._span(
                state["request_id"],
                "irongate.policy_guard",
                attributes={
                    "irongate.operation.name": "policy_guard",
                    "gen_ai.tool.name": tool_name,
                    "irongate.guard.tier": "LOOP_GUARD",
                    "irongate.guard.decision": "DENY",
                },
            ) as sp:
                sp.set_error(msg)
            events.append(("guard", {"tier": "LOOP_GUARD", "decision": "DENY", "reason": msg}))
            events.append(("token", {"delta": msg}))
            events.append(
                (
                    "done",
                    {
                        "request_id": state["request_id"],
                        "session_id": state["session_id"],
                        "status": "loop_breaker_halted",
                        "steps": step_idx,
                        "engine": "langgraph",
                    },
                )
            )
            return {
                "step_idx": step_idx,
                "seen_calls": seen_calls,
                "pending_action_type": "halted",
                "final_status": "loop_breaker_halted",
                "emitted_events": events,
            }

        events.append(
            (
                "tool_call",
                {
                    "step": step_idx,
                    "tool_name": tool_name,
                    "tool_args": tool_args,
                    "mcp_server": self.tool_registry.get_server_name(tool_name),
                },
            )
        )
        return {
            "step_idx": step_idx,
            "seen_calls": seen_calls,
            "pending_thought": decision.thought,
            "pending_action_type": "tool_call",
            "pending_tool_name": tool_name,
            "pending_tool_args": tool_args,
            "emitted_events": events,
        }

    def _route_after_plan(self, state: GraphAgentState) -> str:
        if state.get("pending_action_type") == "tool_call":
            return "guard"
        return "end"

    async def _node_guard(self, state: GraphAgentState) -> dict[str, Any]:
        tool_name = state["pending_tool_name"]
        tool_args = state["pending_tool_args"]
        history = list(state.get("history", []))
        events: list[tuple[str, dict[str, Any]]] = []

        spec = self.tool_registry.get_spec(tool_name)
        if spec is None:
            obs = f"Unknown tool '{tool_name}'."
            history.append(
                {
                    "thought": state.get("pending_thought", ""),
                    "tool_name": tool_name,
                    "tool_args": tool_args,
                    "guard_decision": "DENY",
                    "guard_tier": "TOOL_REGISTRY",
                    "observation": obs,
                }
            )
            return {
                "guard_decision": "DENY",
                "guard_tier": "TOOL_REGISTRY",
                "guard_reason": obs,
                "history": history,
                "emitted_events": events,
            }

        principal = Principal(**state["principal_dump"])
        allowed_list = state.get("allowed_tools")
        allowed_override = frozenset(allowed_list) if allowed_list is not None else None

        taint_ctx = TaintContext(
            user_query=state["query"],
            tainted=bool(state.get("taint_tainted", False)),
            sources=tuple(state.get("taint_sources", [])),
            injection_signals=tuple(state.get("taint_signals", [])),
        )

        with self._span(
            state["request_id"],
            "irongate.policy_guard",
            attributes={
                "irongate.operation.name": "policy_guard",
                "gen_ai.tool.name": tool_name,
                "irongate.zone_scope": state["zone_scope"],
                "irongate.taint.detected": bool(taint_ctx.injection_signals),
            },
        ) as sp:
            guard = self.policy_engine.evaluate(
                request_id=state["request_id"],
                principal=principal,
                tool_spec=spec,
                tool_args=tool_args,
                zone_scope=state["zone_scope"],
                approval_token=state.get("approval_token"),
                allowed_tools_override=allowed_override,
                active_skill_name=state.get("active_skill_name"),
                taint_context=taint_ctx,
            )
            sp.set_attribute("irongate.guard.tier", guard.tier)
            sp.set_attribute("irongate.guard.decision", guard.decision)
            if guard.decision in {"DENY", "REQUIRE_APPROVAL"}:
                sp.set_error(guard.reason)
        events.append(
            (
                "guard",
                {
                    "tier": guard.tier,
                    "decision": guard.decision,
                    "reason": guard.reason,
                    "approval_id": guard.approval_id,
                    "args_hash": guard.args_hash,
                },
            )
        )

        if guard.decision == "REQUIRE_APPROVAL":
            events.append(
                (
                    "approval_required",
                    {
                        "approval_id": guard.approval_id,
                        "tool_name": tool_name,
                        "tool_args": tool_args,
                        "zone_scope": state["zone_scope"],
                        "args_hash": guard.args_hash,
                        "message": guard.reason,
                    },
                )
            )
            events.append(
                (
                    "done",
                    {
                        "request_id": state["request_id"],
                        "session_id": state["session_id"],
                        "status": "awaiting_approval",
                        "approval_id": guard.approval_id,
                        "steps": state.get("step_idx", 1),
                        "engine": "langgraph",
                    },
                )
            )
            return {
                "guard_decision": "REQUIRE_APPROVAL",
                "guard_tier": guard.tier,
                "guard_reason": guard.reason,
                "approval_id": guard.approval_id,
                "args_hash": guard.args_hash,
                "final_status": "awaiting_approval",
                "emitted_events": events,
            }

        if guard.decision == "DENY":
            history.append(
                {
                    "thought": state.get("pending_thought", ""),
                    "tool_name": tool_name,
                    "tool_args": tool_args,
                    "guard_decision": "DENY",
                    "guard_tier": guard.tier,
                    "observation": guard.reason,
                }
            )
            return {
                "guard_decision": "DENY",
                "guard_tier": guard.tier,
                "guard_reason": guard.reason,
                "history": history,
                "emitted_events": events,
            }

        safe_args = guard.sanitized_args if guard.sanitized_args is not None else tool_args
        return {
            "guard_decision": "ALLOW",
            "guard_tier": guard.tier,
            "guard_reason": guard.reason,
            "sanitized_args": safe_args,
            "emitted_events": events,
        }

    def _route_after_guard(self, state: GraphAgentState) -> str:
        decision = state.get("guard_decision")
        if decision == "ALLOW":
            return "execute_mcp"
        if decision == "REQUIRE_APPROVAL":
            return "end"
        return "plan"

    async def _node_execute_mcp(self, state: GraphAgentState) -> dict[str, Any]:
        tool_name = state["pending_tool_name"]
        safe_args = state["sanitized_args"]
        server_name = self.tool_registry.get_server_name(tool_name)
        call_id = f"{state['request_id']}-s{state.get('step_idx', 1)}-{tool_name}"
        prev_taint = TaintContext(
            user_query=state["query"],
            tainted=bool(state.get("taint_tainted", False)),
            sources=tuple(state.get("taint_sources", [])),
            injection_signals=tuple(state.get("taint_signals", [])),
        )
        with self._span(
            state["request_id"],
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
            new_taint = scan_tool_output_for_taint(
                prev_taint,
                source_tool=tool_name,
                observation=result,
            )
            sp.set_attribute("irongate.taint.detected", bool(new_taint.injection_signals))
            if tool_name == "search_maintenance_manual" and isinstance(result, dict):
                sp.set_attribute("irongate.rag.mode", result.get("mode", "hybrid"))
                sp.set_attribute("irongate.rag.hit_count", result.get("hit_count", 0))
        history = list(state.get("history", []))
        history.append(
            {
                "thought": state.get("pending_thought", ""),
                "tool_name": tool_name,
                "tool_args": safe_args,
                "guard_decision": "ALLOW",
                "guard_tier": state.get("guard_tier", ""),
                "observation": result,
            }
        )

        events: list[tuple[str, dict[str, Any]]] = [
            (
                "tool_result",
                {
                    "step": state.get("step_idx", 1),
                    "tool_name": tool_name,
                    "mcp_server": self.tool_registry.get_server_name(tool_name),
                    "result": result,
                },
            )
        ]
        if new_taint.injection_signals != prev_taint.injection_signals:
            events.append(
                (
                    "taint",
                    {
                        "source_tool": tool_name,
                        "provenance": "UNTRUSTED_TOOL_OUTPUT",
                        "injection_signals": list(new_taint.injection_signals),
                        "sources": list(new_taint.sources),
                    },
                )
            )
        return {
            "history": history,
            "taint_tainted": new_taint.tainted,
            "taint_sources": list(new_taint.sources),
            "taint_signals": list(new_taint.injection_signals),
            "emitted_events": events,
        }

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
        initial_state: GraphAgentState = {
            "request_id": request_id,
            "session_id": session_id,
            "principal_dump": principal.model_dump(mode="json"),
            "query": query,
            "zone_scope": zone_scope,
            "approval_token": approval_token,
            "requested_skill": skill_name,
            "step_idx": 0,
            "max_steps": self.max_steps,
            "history": [],
            "seen_calls": {},
            "taint_tainted": False,
            "taint_sources": [],
            "taint_signals": [],
            "emitted_events": [],
        }
        config = {
            "configurable": {"thread_id": f"{principal.username}:{session_id}:{request_id}"}
        }

        if trace_session is not None:
            self._active_traces[request_id] = trace_session
        try:
            stream = self._graph.astream(initial_state, config=config, stream_mode="updates")
            async for update in stream:
                for node_output in update.values():
                    if not isinstance(node_output, dict):
                        continue
                    for event_name, payload in node_output.get("emitted_events", []):
                        yield (event_name, payload)
        finally:
            self._active_traces.pop(request_id, None)
