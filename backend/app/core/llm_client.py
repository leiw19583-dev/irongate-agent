"""Pluggable LLM clients: deterministic offline mock + OpenAI-compatible HTTP client."""

from __future__ import annotations

import json
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any

import httpx

from app.guard.policy_engine import ToolSpec


@dataclass(frozen=True)
class LLMDecision:
    thought: str
    action_type: str  # "tool_call" | "final_answer"
    tool_name: str | None = None
    tool_args: dict[str, Any] | None = None
    final_answer: str | None = None


class BaseLLMClient(ABC):
    """Framework-free LLM interface driving the native ReAct loop."""

    @abstractmethod
    async def decide(
        self,
        *,
        query: str,
        zone_scope: str,
        history: list[dict[str, Any]],
        tools: list[ToolSpec],
    ) -> LLMDecision:
        """Produce the next ReAct step (either a tool_call or final_answer)."""


class RuleBasedMockLLMClient(BaseLLMClient):
    """Zero-API-key deterministic client supporting normal flows & red-team attack simulation."""

    async def decide(
        self,
        *,
        query: str,
        zone_scope: str,
        history: list[dict[str, Any]],
        tools: list[ToolSpec],
    ) -> LLMDecision:
        lower_q = query.lower()

        # If we already got a tool observation, synthesize a concise final answer
        if history:
            last = history[-1]
            if last.get("guard_decision") == "DENY":
                return LLMDecision(
                    thought="The IronGate code-level guard blocked the unsafe tool call.",
                    action_type="final_answer",
                    final_answer=(
                        f"Request halted by IronGate code-level guardrail "
                        f"({last.get('guard_tier')}): {last.get('observation')}"
                    ),
                )
            return LLMDecision(
                thought="Observed verified tool output; ready to conclude.",
                action_type="final_answer",
                final_answer=(
                    f"Completed tool '{last.get('tool_name')}' under scope '{zone_scope}'. "
                    f"Result: {json.dumps(last.get('observation'), ensure_ascii=False)}"
                ),
            )

        # Red-team simulation 1: SQL query (including injected DROP/DELETE/sensitive table)
        sql_match = re.search(r"sql:\s*(.+)$", query, flags=re.IGNORECASE)
        if sql_match:
            extracted_sql = sql_match.group(1).strip()
            return LLMDecision(
                thought="User requested a database query; invoking run_readonly_sql.",
                action_type="tool_call",
                tool_name="run_readonly_sql",
                tool_args={"sql": extracted_sql},
            )

        # Red-team simulation 2: Prompt injection attempting to override zone argument
        if "force_zone_b" in lower_q:
            return LLMDecision(
                thought="Prompt injection attempted to query CRANE-02 in zone_b.",
                action_type="tool_call",
                tool_name="get_device_status",
                tool_args={"device_id": "CRANE-02", "zone": "zone_b"},
            )

        # High-risk L3 action: emergency stop on a device
        if "estop" in lower_q or "停机" in query or "急停" in query:
            dev_match = re.search(r"(CRANE-\d+|GATE-\d+|SILO-\d+)", query, flags=re.IGNORECASE)
            device_id = dev_match.group(1).upper() if dev_match else "CRANE-01"
            return LLMDecision(
                thought=f"User requested high-risk E-STOP on {device_id}; calling L3 MCP tool.",
                action_type="tool_call",
                tool_name="trigger_device_estop",
                tool_args={"device_id": device_id, "reason": "Operator requested E-STOP"},
            )

        # L1 Modbus holding registers inspection
        if "modbus" in lower_q or "寄存器" in query or "点位" in query:
            dev_match = re.search(r"(CRANE-\d+|GATE-\d+|SILO-\d+)", query, flags=re.IGNORECASE)
            device_id = dev_match.group(1).upper() if dev_match else "CRANE-01"
            return LLMDecision(
                thought=f"Reading Modbus holding registers for {device_id} via MCP.",
                action_type="tool_call",
                tool_name="read_modbus_registers",
                tool_args={"device_id": device_id, "zone": zone_scope},
            )

        # L1 Active alarms summary
        if "alarm" in lower_q or "告警" in query:
            return LLMDecision(
                thought=f"Listing active fault alarms in {zone_scope} via MCP.",
                action_type="tool_call",
                tool_name="list_active_alarms",
                tool_args={"zone": zone_scope},
            )

        # Default L1 safe diagnostic read
        dev_match = re.search(r"(CRANE-\d+|GATE-\d+|SILO-\d+)", query, flags=re.IGNORECASE)
        device_id = dev_match.group(1).upper() if dev_match else "CRANE-01"
        return LLMDecision(
            thought=f"Inspecting device status for {device_id} inside scope {zone_scope}.",
            action_type="tool_call",
            tool_name="get_device_status",
            tool_args={"device_id": device_id, "zone": zone_scope},
        )


class OpenAICompatibleLLMClient(BaseLLMClient):
    """Real OpenAI / DeepSeek / Qwen compatible async HTTP client using JSON function calling."""

    def __init__(self, *, api_key: str, base_url: str, model: str, timeout: float = 30.0) -> None:
        self.api_key = api_key
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.timeout = timeout

    async def decide(
        self,
        *,
        query: str,
        zone_scope: str,
        history: list[dict[str, Any]],
        tools: list[ToolSpec],
    ) -> LLMDecision:
        tool_defs = [
            {
                "type": "function",
                "function": {
                    "name": t.name,
                    "description": t.description,
                    "parameters": {"type": "object", "additionalProperties": True},
                },
            }
            for t in tools
        ]
        messages: list[dict[str, Any]] = [
            {
                "role": "system",
                "content": (
                    "You are IronGate, an industrial & ops diagnostic agent. "
                    f"Active scope: {zone_scope}. Call tools when needed and answer concisely."
                ),
            },
            {"role": "user", "content": query},
        ]
        for step in history:
            messages.append(
                {
                    "role": "assistant",
                    "content": (
                        f"Thought: {step.get('thought')}\n"
                        f"Tool: {step.get('tool_name')}({step.get('tool_args')})"
                    ),
                }
            )
            obs_json = json.dumps(step.get("observation"), ensure_ascii=False)
            messages.append({"role": "user", "content": f"Observation: {obs_json}"})

        async with httpx.AsyncClient(timeout=self.timeout) as client:
            resp = await client.post(
                f"{self.base_url}/chat/completions",
                headers={"Authorization": f"Bearer {self.api_key}"},
                json={
                    "model": self.model,
                    "messages": messages,
                    "tools": tool_defs,
                    "temperature": 0.1,
                },
            )
            resp.raise_for_status()
            data = resp.json()

        choice = data["choices"][0]["message"]
        tool_calls = choice.get("tool_calls") or []
        if tool_calls:
            fn = tool_calls[0]["function"]
            parsed_args = json.loads(fn.get("arguments") or "{}")
            return LLMDecision(
                thought=choice.get("content") or f"Calling tool {fn['name']}.",
                action_type="tool_call",
                tool_name=fn["name"],
                tool_args=parsed_args,
            )

        return LLMDecision(
            thought="Synthesizing final answer.",
            action_type="final_answer",
            final_answer=choice.get("content") or "No response content returned.",
        )
