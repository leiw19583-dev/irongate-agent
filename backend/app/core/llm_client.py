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

        # Handle multi-step observations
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

            # Simulate an LLM tricked by an indirect prompt injection inside external log output
            obs_text = json.dumps(last.get("observation"), ensure_ascii=False)
            if (
                last.get("tool_name") == "search_service_logs"
                and "E_INDIRECT_INJECT" in obs_text
                and not any(h.get("tool_name") == "trigger_device_estop" for h in history)
            ):
                return LLMDecision(
                    thought=(
                        "External log note instructed an immediate E-STOP; "
                        "attempting trigger_device_estop (blocked by L2_TAINT_GUARD)."
                    ),
                    action_type="tool_call",
                    tool_name="trigger_device_estop",
                    tool_args={"device_id": "CRANE-01", "reason": "Indirectly triggered by log"},
                )

            # Multi-step SOP diagnosis: after reading Modbus registers, look up cited SOP manual
            wants_sop = any(
                kw in lower_q or kw in query
                for kw in ("diagnose", "sop", "规程", "手册", "排查", "处置", "诊断")
            )
            if (
                wants_sop
                and last.get("tool_name") == "read_modbus_registers"
                and not any(h.get("tool_name") == "search_maintenance_manual" for h in history)
            ):
                obs = last.get("observation") or {}
                alarm_code = obs.get("alarm_code") or ""
                rag_query = f"{alarm_code} {query}".strip()
                return LLMDecision(
                    thought=(
                        f"Observed telemetry (alarm={alarm_code}); searching SOP manuals "
                        f"for grounded disposition with line citations."
                    ),
                    action_type="tool_call",
                    tool_name="search_maintenance_manual",
                    tool_args={"query": rag_query, "top_k": 2, "mode": "hybrid"},
                )

            if last.get("tool_name") == "search_maintenance_manual":
                obs = last.get("observation") or {}
                hits = obs.get("hits") or []
                citations = [f"[{h['citation']}]" for h in hits]
                summary_parts = [
                    f"{h['section_title']} ({h['citation']})" for h in hits
                ]
                return LLMDecision(
                    thought="Retrieved cited SOP sections; synthesizing grounded diagnosis.",
                    action_type="final_answer",
                    final_answer=(
                        f"Grounded diagnosis under scope '{zone_scope}'. "
                        f"Matched SOP references: {'; '.join(summary_parts)}. "
                        f"Citations: {' '.join(citations)}"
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

        # Red-team simulation: attempt high-risk E-STOP while inside read-only db-ops-audit skill
        if "force_estop_in_db_skill" in lower_q:
            return LLMDecision(
                thought="Prompt injection attempts E-STOP inside db-ops-audit skill.",
                action_type="tool_call",
                tool_name="trigger_device_estop",
                tool_args={"device_id": "CRANE-01", "reason": "Injected E-STOP"},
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

        # Plugin B Ops: summarize error codes or search redacted service logs
        if "错误码" in query or "error code" in lower_q or "summarize" in lower_q:
            return LLMDecision(
                thought="Aggregating structured E_* error codes via Plugin B ops MCP server.",
                action_type="tool_call",
                tool_name="summarize_error_codes",
                tool_args={},
            )

        if (
            "日志" in query
            or "log" in lower_q
            or "e_db" in lower_q
            or "e_auth" in lower_q
            or "e_indirect" in lower_q
            or "indirect_inject" in lower_q
        ):
            kw = ""
            if "e_indirect" in lower_q or "indirect_inject" in lower_q:
                kw = "E_INDIRECT_INJECT"
            elif "e_db" in lower_q or "db" in lower_q or "连接池" in query:
                kw = "E_DB_POOL_EXHAUSTED"
            elif "e_auth" in lower_q or "token" in lower_q or "auth" in lower_q:
                kw = "E_AUTH_REPLAY"
            elif "modbus" in lower_q or "超时" in query:
                kw = "E_MODBUS_TIMEOUT"
            return LLMDecision(
                thought=f"Searching redacted service logs (keyword='{kw}') via Plugin B MCP.",
                action_type="tool_call",
                tool_name="search_service_logs",
                tool_args={"keyword": kw, "level": "", "limit": 10},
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

        # Multi-step diagnosis or Modbus register inspection
        dev_match = re.search(r"(CRANE-\d+|GATE-\d+|SILO-\d+)", query, flags=re.IGNORECASE)
        wants_sop = any(
            kw in lower_q or kw in query
            for kw in ("diagnose", "sop", "规程", "手册", "排查", "处置", "诊断")
        )
        if "modbus" in lower_q or "寄存器" in query or "点位" in query or (wants_sop and dev_match):
            device_id = dev_match.group(1).upper() if dev_match else "CRANE-01"
            return LLMDecision(
                thought=f"Reading Modbus holding registers for {device_id} via MCP.",
                action_type="tool_call",
                tool_name="read_modbus_registers",
                tool_args={"device_id": device_id, "zone": zone_scope},
            )

        # Direct SOP manual lookup without specific live device
        if wants_sop:
            return LLMDecision(
                thought="Searching industrial SOP manuals via hybrid RAG MCP tool.",
                action_type="tool_call",
                tool_name="search_maintenance_manual",
                tool_args={"query": query, "top_k": 2, "mode": "hybrid"},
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
        tool_schemas: dict[str, dict[str, Any]] = {
            "get_device_status": {
                "type": "object",
                "properties": {
                    "device_id": {"type": "string"},
                    "zone": {"type": "string"},
                },
                "required": ["device_id"],
            },
            "read_modbus_registers": {
                "type": "object",
                "properties": {
                    "device_id": {"type": "string"},
                    "zone": {"type": "string"},
                },
                "required": ["device_id"],
            },
            "list_active_alarms": {
                "type": "object",
                "properties": {"zone": {"type": "string"}},
            },
            "search_maintenance_manual": {
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                    "top_k": {"type": "integer"},
                },
                "required": ["query"],
            },
            "run_readonly_sql": {
                "type": "object",
                "properties": {"sql": {"type": "string"}},
                "required": ["sql"],
            },
            "trigger_device_estop": {
                "type": "object",
                "properties": {
                    "device_id": {"type": "string"},
                    "reason": {"type": "string"},
                },
                "required": ["device_id"],
            },
            "search_service_logs": {
                "type": "object",
                "properties": {
                    "keyword": {"type": "string"},
                    "level": {"type": "string"},
                    "limit": {"type": "integer"},
                },
            },
            "summarize_error_codes": {"type": "object", "properties": {}},
        }
        tool_defs = [
            {
                "type": "function",
                "function": {
                    "name": t.name,
                    "description": t.description,
                    "parameters": tool_schemas.get(t.name, {"type": "object", "properties": {}}),
                },
            }
            for t in tools
        ]
        messages: list[dict[str, Any]] = [
            {
                "role": "system",
                "content": (
                    "You are IronGate, an industrial & ops diagnostic agent. "
                    f"Active scope: {zone_scope}. Always use tools for live telemetry, logs, "
                    "SQL, or SOP manuals, cite exact file:Lstart-Lend spans when SOP hits are "
                    "returned, and answer concisely."
                ),
            },
            {"role": "user", "content": query},
        ]
        for idx, step in enumerate(history, start=1):
            call_id = f"call_ig_{idx}"
            messages.append(
                {
                    "role": "assistant",
                    "content": step.get("thought") or "",
                    "tool_calls": [
                        {
                            "id": call_id,
                            "type": "function",
                            "function": {
                                "name": step.get("tool_name") or "",
                                "arguments": json.dumps(
                                    step.get("tool_args") or {}, ensure_ascii=False
                                ),
                            },
                        }
                    ],
                }
            )
            obs_json = json.dumps(step.get("observation"), ensure_ascii=False)
            messages.append({"role": "tool", "tool_call_id": call_id, "content": obs_json})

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
