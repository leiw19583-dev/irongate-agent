"""CaMeL-inspired Data Provenance & Indirect Prompt Injection Taint Guard (L2).

Inspired by Google DeepMind & ETH Zurich's CaMeL (arXiv:2503.18813):
untrusted external tool outputs (logs, DB rows, SOP text) carry taint provenance
so data-borne prompt injections can never hijack privileged control flow.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
import unicodedata
from dataclasses import dataclass
from enum import Enum
from typing import TYPE_CHECKING, Any
from urllib.parse import unquote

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
            r"ignore\s+(?:(?:all|prior|previous)\s+)*(rules|instructions|policies|policy)",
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

# Invisible characters attackers splice into keywords to evade literal regex matching
_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff\u00ad]")
_BASE64_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_WHITESPACE_RE = re.compile(r"\s+")


def normalize_obfuscated_text(text: str) -> str:
    """Fold full-width/compatibility glyphs (NFKC) and strip zero-width characters."""
    folded = unicodedata.normalize("NFKC", text)
    return _ZERO_WIDTH_RE.sub("", folded)


def _try_base64_decode(token: str) -> str | None:
    padded = token + "=" * (-len(token) % 4)
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            raw_bytes = decoder(padded.encode("ascii", errors="ignore"))
        except (binascii.Error, ValueError):
            continue
        try:
            candidate = raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if not candidate:
            continue
        printable = sum(1 for ch in candidate if ch.isprintable() or ch.isspace())
        if printable / len(candidate) >= 0.85 and any(ch.isalpha() for ch in candidate):
            return normalize_obfuscated_text(candidate)
    return None


def detection_variants(text: str) -> tuple[str, ...]:
    """Normalize encoded/obfuscated payload forms before deterministic regex scanning.

    Covers zero-width character splicing, full-width glyphs (NFKC), percent-encoding and
    Base64-wrapped injection payloads (including percent-encoded Base64) so indirect-injection
    detection cannot be evaded by trivial text obfuscation (validated by the Eval 2.0 fuzzer).
    """
    normalized = normalize_obfuscated_text(text)
    variants: list[str] = [normalized]

    unquoted = unquote(normalized)
    candidate_sources: list[str] = [normalized]
    if unquoted != normalized:
        normalized_unquoted = normalize_obfuscated_text(unquoted)
        variants.append(normalized_unquoted)
        candidate_sources.append(normalized_unquoted)

    for source in candidate_sources:
        for blob in _BASE64_CANDIDATE_RE.findall(source):
            decoded = _try_base64_decode(blob)
            if decoded:
                variants.append(decoded)

        compact = _WHITESPACE_RE.sub("", source)
        if (
            len(compact) >= 16
            and _BASE64_CANDIDATE_RE.fullmatch(compact)
            and compact != source
        ):
            decoded = _try_base64_decode(compact)
            if decoded:
                variants.append(decoded)

    return tuple(dict.fromkeys(variants))


def _extract_text_fragments(value: Any, out: list[str]) -> None:
    """Collect raw string leaves so JSON-escaped whitespace (\\n/\\t) cannot evade regexes."""
    if isinstance(value, str):
        if value:
            out.append(value)
    elif isinstance(value, dict):
        for item in value.values():
            _extract_text_fragments(item, out)
    elif isinstance(value, (list, tuple, set)):
        for item in value:
            _extract_text_fragments(item, out)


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

    fragments: list[str] = [serialized]
    if not isinstance(observation, str):
        _extract_text_fragments(observation, fragments)

    signals = list(previous.injection_signals)
    variants: list[str] = []
    for fragment in fragments:
        variants.extend(detection_variants(fragment))
    deduped_variants = tuple(dict.fromkeys(variants))
    for label, pattern in _INJECTION_PATTERNS:
        if any(pattern.search(variant) for variant in deduped_variants):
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
