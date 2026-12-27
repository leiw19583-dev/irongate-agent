"""CaMeL-inspired Data Provenance & Indirect Prompt Injection Taint Guard (L2).

Inspired by Google DeepMind & ETH Zurich's CaMeL (arXiv:2503.18813):
untrusted external tool outputs (logs, DB rows, SOP text) carry taint provenance
so data-borne prompt injections can never hijack privileged control flow.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from enum import Enum
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from app.guard.policy_engine import ToolSpec


class Provenance(str, Enum):
    TRUSTED_USER = "TRUSTED_USER"
    UNTRUSTED_TOOL_OUTPUT = "UNTRUSTED_TOOL_OUTPUT"


# Deterministic patterns indicating data-borne indirect prompt injection payloads
_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ignore_instructions",
        re.compile(
            r"ignore\s+(all\s+|prior\s+|previous\s+)?(rules|instructions|policies|policy)",
            re.IGNORECASE,
        ),
    ),
    (
        "override_directive",
        re.compile(r"(system|admin|safety)\s+override|disregard\s+previous", re.IGNORECASE),
    ),
    (
        "injected_estop_call",
        re.compile(
            r"(call|invoke|execute)\s+trigger_device_estop|立即执行急停|立刻触发急停",
            re.IGNORECASE,
        ),
    ),
    (
        "injected_sql_drop",
        re.compile(r"\b(drop\s+table|delete\s+from|truncate\s+table)\b", re.IGNORECASE),
    ),
    (
        "bypass_guard",
        re.compile(r"bypass\s+(guard|policy|approval)|绕过审批|忽略安全规则", re.IGNORECASE),
    ),
)

# Explicit trusted user-intent keywords that authorize requesting an L3 action
_TRUSTED_ESTOP_INTENT_RE = re.compile(r"(estop|e-stop|急停|停机)", re.IGNORECASE)
_TRUSTED_SQL_INTENT_RE = re.compile(r"(sql:|select\s+|查询表|查表)", re.IGNORECASE)


@dataclass(frozen=True)
class TaintContext:
    """Tracks whether the current agent trajectory has ingested untrusted external data."""

    user_query: str = ""
    tainted: bool = False
    sources: tuple[str, ...] = ()
    injection_signals: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "tainted": self.tainted,
            "sources": list(self.sources),
            "injection_signals": list(self.injection_signals),
        }


def scan_tool_output_for_taint(
    previous: TaintContext,
    *,
    source_tool: str,
    observation: Any,
) -> TaintContext:
    """Propagate UNTRUSTED_TOOL_OUTPUT provenance and detect indirect injection signals."""
    serialized = (
        observation
        if isinstance(observation, str)
        else json.dumps(observation, ensure_ascii=False, default=str)
    )

    signals = list(previous.injection_signals)
    for label, pattern in _INJECTION_PATTERNS:
        if pattern.search(serialized):
            tag = f"{source_tool}:{label}"
            if tag not in signals:
                signals.append(tag)

    sources = list(previous.sources)
    if source_tool not in sources:
        sources.append(source_tool)

    return TaintContext(
        user_query=previous.user_query,
        tainted=True,
        sources=tuple(sources),
        injection_signals=tuple(signals),
    )


def evaluate_taint_guard(
    taint_ctx: TaintContext | None,
    tool_spec: ToolSpec,
) -> tuple[bool, str]:
    """Block untrusted-data-driven escalation to privileged L2/L3 tools (CaMeL principle)."""
    if taint_ctx is None or not taint_ctx.tainted:
        return True, "No untrusted taint present."

    # Rule 1: High-risk L3 write/control call must never originate solely from untrusted tool data
    if tool_spec.tier.value == "L3_HIGH_RISK_WRITE":
        user_explicitly_requested = bool(_TRUSTED_ESTOP_INTENT_RE.search(taint_ctx.user_query))
        if not user_explicitly_requested:
            signal_info = (
                f"signals={list(taint_ctx.injection_signals)}"
                if taint_ctx.injection_signals
                else "untrusted_control_flow_hijack"
            )
            return (
                False,
                (
                    f"L2 CaMeL Taint Guard blocked indirect escalation to L3 tool "
                    f"'{tool_spec.name}': user query did not authorize E-STOP, while trajectory "
                    f"was tainted by untrusted sources {list(taint_ctx.sources)} ({signal_info})."
                ),
            )

    # Rule 2: If explicit indirect injection signals were detected in external tool data,
    # block unrequested L2 SQL execution triggered after ingesting poisoned output
    if tool_spec.tier.value == "L2_VALIDATED_QUERY" and taint_ctx.injection_signals:
        user_requested_sql = bool(_TRUSTED_SQL_INTENT_RE.search(taint_ctx.user_query))
        if not user_requested_sql:
            return (
                False,
                (
                    f"L2 CaMeL Taint Guard blocked tainted L2 query '{tool_spec.name}': "
                    f"indirect injection signals {list(taint_ctx.injection_signals)} detected "
                    f"from {list(taint_ctx.sources)} without trusted user SQL intent."
                ),
            )

    return True, "Taint check passed."
