"""Official FastMCP Server (Plugin B): Read-only service log & error diagnostics.

Features built-in code-level secret redaction so leaked Bearer tokens or DB passwords
inside raw server logs are masked before ever reaching an LLM context window.
"""

from __future__ import annotations

import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from mcp.server.fastmcp import FastMCP  # noqa: E402

_ERROR_CODE_RE = re.compile(r"\bE_[A-Z0-9_]+\b")
_BEARER_RE = re.compile(r"Bearer\s+[A-Za-z0-9._\-]+", re.IGNORECASE)
_DSN_PWD_RE = re.compile(r"(://[^:\s]+:)([^@\s]+)(@)")
_KV_SECRET_RE = re.compile(r"(password|token|secret)\s*=\s*([^\s\"']+)", re.IGNORECASE)


def redact_secrets(line: str) -> str:
    """Code-level PII/credential scrubber applied to every log line before LLM exposure."""
    cleaned = _BEARER_RE.sub("Bearer ***REDACTED***", line)
    cleaned = _DSN_PWD_RE.sub(r"\1***REDACTED***\3", cleaned)
    cleaned = _KV_SECRET_RE.sub(r"\1=***REDACTED***", cleaned)
    return cleaned


class OpsLogAnalyzer:
    """Read-only analyzer over synthetic service logs with line numbers & redaction."""

    def __init__(self, log_file: Path | None = None) -> None:
        self.log_file = log_file or (_REPO_ROOT / "sandboxes" / "ops_logs" / "service_gateway.log")

    def _read_lines(self) -> list[tuple[int, str]]:
        if not self.log_file.exists():
            return []
        raw_lines = self.log_file.read_text(encoding="utf-8").splitlines()
        return [(idx, redact_secrets(line)) for idx, line in enumerate(raw_lines, start=1)]

    def search_service_logs(
        self,
        keyword: str = "",
        level: str = "",
        limit: int = 10,
    ) -> dict[str, Any]:
        safe_limit = max(1, min(limit, 50))
        kw = keyword.strip().lower()
        lvl = level.strip().upper()

        matches: list[dict[str, Any]] = []
        for line_no, text in self._read_lines():
            if lvl and f"| {lvl}" not in text.upper():
                continue
            if kw and kw not in text.lower():
                continue
            matches.append(
                {
                    "citation": f"{self.log_file.name}:L{line_no}",
                    "line": line_no,
                    "content": text,
                }
            )
            if len(matches) >= safe_limit:
                break

        return {
            "log_file": self.log_file.name,
            "keyword": keyword,
            "level": lvl,
            "match_count": len(matches),
            "matches": matches,
        }

    def summarize_error_codes(self) -> dict[str, Any]:
        counts: Counter[str] = Counter()
        latest_line: dict[str, str] = {}
        for line_no, text in self._read_lines():
            for code in _ERROR_CODE_RE.findall(text):
                counts[code] += 1
                latest_line[code] = f"{self.log_file.name}:L{line_no}"

        ranked = [
            {"error_code": code, "count": cnt, "latest_citation": latest_line[code]}
            for code, cnt in counts.most_common()
        ]
        return {
            "log_file": self.log_file.name,
            "distinct_error_codes": len(ranked),
            "summary": ranked,
        }


def build_ops_mcp_server(
    analyzer: OpsLogAnalyzer | None = None,
) -> tuple[FastMCP, OpsLogAnalyzer]:
    ops = analyzer or OpsLogAnalyzer()
    mcp = FastMCP("irongate-ops-diagnostics")

    @mcp.tool()
    def search_service_logs(
        keyword: str = "",
        level: str = "",
        limit: int = 10,
    ) -> dict[str, Any]:
        """Search service logs by keyword/level with automatic credential redaction."""
        return ops.search_service_logs(keyword=keyword, level=level, limit=limit)

    @mcp.tool()
    def summarize_error_codes() -> dict[str, Any]:
        """Aggregate and rank structured E_* error codes across service logs."""
        return ops.summarize_error_codes()

    return mcp, ops


def main() -> None:
    mcp, _ = build_ops_mcp_server()
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
