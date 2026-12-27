"""Framework-free native ReAct loop with Loop Guard & PolicyEngine interception."""

from __future__ import annotations

from typing import Any, AsyncIterator

from app.auth.rbac import Principal
from app.core.llm_client import BaseLLMClient
from app.core.mcp_adapter import MCPGuardedToolRegistry
from app.guard.approval_store import compute_args_hash
from app.guard.policy_engine import PolicyEngine


class ReActAgentEngine:
    """Deterministic Reason -> Guard -> Act -> Observe loop with circuit breakers."""

    def __init__(
        self,
        *,
        llm_client: BaseLLMClient,
        tool_registry: MCPGuardedToolRegistry,
        policy_engine: PolicyEngine,
        max_steps: int = 6,
    ) -> None:
        self.llm_client = llm_client
        self.tool_registry = tool_registry
        self.policy_engine = policy_engine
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
    ) -> AsyncIterator[tuple[str, dict[str, Any]]]:
        history: list[dict[str, Any]] = []
        seen_calls: dict[str, int] = {}
        tools = self.tool_registry.list_specs()

        for step_idx in range(1, self.max_steps + 1):
            decision = await self.llm_client.decide(
                query=query,
                zone_scope=zone_scope,
                history=history,
                tools=tools,
            )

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

            # ---- Mandatory Code-Level Guard Interception (L1 -> L2 -> L3) ----
            guard = self.policy_engine.evaluate(
                request_id=request_id,
                principal=principal,
                tool_spec=tool_spec,
                tool_args=tool_args,
                zone_scope=zone_scope,
                approval_token=approval_token,
            )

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
            result = await self.tool_registry.execute(tool_name, safe_args)
            yield (
                "tool_result",
                {"step": step_idx, "tool_name": tool_name, "result": result},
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
