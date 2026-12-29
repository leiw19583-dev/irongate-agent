"""Upstream MCP Gateway: configured stdio/in-process upstream discovery & guarded calls.

Every upstream interaction follows a strict verify-then-call protocol:
1. Open a session to the upstream MCP server and fetch its live `list_tools()` manifest.
2. Verify each canonical `sha256(name, description, input_schema)` fingerprint against
   the SQLite TOFU pin store via `ManifestGuard` (freezing drifted/new tools in code).
3. Only when the requested tool is TRUSTED, invoke `call_tool` on the SAME session
   (eliminating discovery-to-execution TOCTOU windows).
4. Wrap external tool outputs with provenance-isolated Spotlighting envelopes so
   downstream CaMeL `L2_TAINT_GUARD` scanning & LLM context treat them as untrusted data.
"""

from __future__ import annotations

import asyncio
import json
import os
import threading
import uuid
from collections.abc import AsyncIterator, Mapping, Sequence
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any, Protocol

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.server.fastmcp import FastMCP

from mcp_servers.manifest_guard import (
    AUDIT_ENFORCE,
    AUDIT_UPSTREAM_ERROR,
    ManifestGuard,
    ToolManifest,
)
from mcp_servers.spotlighting import (
    spotlight_external_result,
    wrap_external_tool_description,
)
from mcp_servers.upstream_config import UpstreamServerConfig


def decode_mcp_result(raw_result: Any) -> dict[str, Any]:
    """Normalize FastMCP `call_tool` return shapes (tuple/dict/ContentBlock list) to a dict."""
    if isinstance(raw_result, dict):
        return raw_result
    if isinstance(raw_result, tuple) and len(raw_result) == 2 and isinstance(raw_result[1], dict):
        return raw_result[1]
    if isinstance(raw_result, (list, tuple)) and raw_result:
        first = raw_result[0]
        text = getattr(first, "text", None)
        if isinstance(text, str):
            try:
                parsed = json.loads(text)
                return parsed if isinstance(parsed, dict) else {"value": parsed}
            except json.JSONDecodeError:
                return {"text": text}
    return {"raw": str(raw_result)}


def decode_call_tool_result(result: Any) -> dict[str, Any]:
    """Decode an MCP protocol `CallToolResult` into a plain dict payload."""
    is_error = bool(getattr(result, "isError", False))
    structured = getattr(result, "structuredContent", None)
    if isinstance(structured, dict):
        payload: dict[str, Any] = dict(structured)
    else:
        texts = [
            item.text
            for item in (getattr(result, "content", None) or [])
            if isinstance(getattr(item, "text", None), str)
        ]
        if len(texts) == 1:
            try:
                parsed = json.loads(texts[0])
                payload = parsed if isinstance(parsed, dict) else {"value": parsed}
            except json.JSONDecodeError:
                payload = {"text": texts[0]}
        elif texts:
            payload = {"text": "\n".join(texts)}
        else:
            payload = {}
    if is_error:
        payload = {"error": True, "detail": payload}
    return payload


def artifact_to_manifest(tool: Any) -> ToolManifest:
    """Convert an `mcp.types.Tool` (or FastMCP Tool) to our canonical ToolManifest."""
    schema = getattr(tool, "inputSchema", None)
    if schema is None:
        schema = getattr(tool, "parameters", None)
    return ToolManifest(
        name=str(getattr(tool, "name", "")),
        description=str(getattr(tool, "description", None) or ""),
        input_schema=dict(schema or {}),
    )


def manifest_from_fastmcp_sync(server: FastMCP) -> list[ToolManifest]:
    """Synchronously extract manifest entries from an in-process FastMCP server."""
    infos = server._tool_manager.list_tools()
    return [
        ToolManifest(
            name=info.name,
            description=info.description or "",
            input_schema=dict(info.parameters or {}),
        )
        for info in infos
    ]


def run_coroutine_sync(coro: Any) -> Any:
    """Run an async coroutine from synchronous code (thread fallback if loop is running)."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    box: dict[str, Any] = {}

    def _runner() -> None:
        try:
            box["value"] = asyncio.run(coro)
        except BaseException as exc:  # pragma: no cover - propagated to caller
            box["error"] = exc

    thread = threading.Thread(target=_runner, name="irongate-upstream-sync")
    thread.start()
    thread.join()
    if "error" in box:
        raise box["error"]
    return box.get("value")


class UpstreamSession(Protocol):
    async def list_tools(self) -> list[ToolManifest]: ...
    async def call_tool(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]: ...


class _InProcessSession:
    def __init__(self, server: FastMCP) -> None:
        self._server = server

    async def list_tools(self) -> list[ToolManifest]:
        tools = await self._server.list_tools()
        return [artifact_to_manifest(tool) for tool in tools]

    async def call_tool(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        raw = await self._server.call_tool(tool_name, arguments)
        return decode_mcp_result(raw)


class InProcessUpstreamTransport:
    """Adapter around an in-process FastMCP server instance."""

    def __init__(self, server: FastMCP) -> None:
        self.server = server

    @asynccontextmanager
    async def open(self) -> AsyncIterator[UpstreamSession]:
        yield _InProcessSession(self.server)


class _StdioSession:
    def __init__(self, session: ClientSession, timeout_seconds: float) -> None:
        self._session = session
        self._timeout = max(0.5, timeout_seconds)

    async def list_tools(self) -> list[ToolManifest]:
        result = await asyncio.wait_for(self._session.list_tools(), timeout=self._timeout)
        return [artifact_to_manifest(tool) for tool in result.tools]

    async def call_tool(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        result = await asyncio.wait_for(
            self._session.call_tool(tool_name, arguments), timeout=self._timeout
        )
        return decode_call_tool_result(result)


_SENSITIVE_ENV_MARKERS = (
    "SECRET",
    "API_KEY",
    "TOKEN",
    "PASSWORD",
    "PASSWD",
    "PRIVATE_KEY",
    "CREDENTIAL",
)


def _sanitized_inherited_env(*, external: bool) -> dict[str, str]:
    """Strip host secret variables before spawning untrusted external stdio upstreams."""
    if not external:
        return dict(os.environ)
    return {
        key: value
        for key, value in os.environ.items()
        if not any(marker in key.upper() for marker in _SENSITIVE_ENV_MARKERS)
    }


class StdioUpstreamTransport:
    """Adapter spawning a configured external stdio MCP server subprocess per session."""

    def __init__(self, config: UpstreamServerConfig) -> None:
        self.config = config

    def _server_parameters(self) -> StdioServerParameters:
        env = _sanitized_inherited_env(external=self.config.external)
        env.update(self.config.env_dict())
        return StdioServerParameters(
            command=self.config.command,
            args=list(self.config.args),
            env=env,
            cwd=self.config.cwd or None,
        )

    @asynccontextmanager
    async def open(self) -> AsyncIterator[UpstreamSession]:
        params = self._server_parameters()
        timeout = max(0.5, self.config.timeout_seconds)
        async with stdio_client(params) as (read_stream, write_stream):
            async with ClientSession(read_stream, write_stream) as session:
                await asyncio.wait_for(session.initialize(), timeout=timeout)
                yield _StdioSession(session, timeout)


class UpstreamMCPGateway:
    """Configured upstream MCP fleet protected by TOFU manifest pinning & Spotlighting."""

    def __init__(
        self,
        configs: Sequence[UpstreamServerConfig],
        *,
        manifest_guard: ManifestGuard,
        inprocess_servers: Mapping[str, FastMCP] | None = None,
    ) -> None:
        self.manifest_guard = manifest_guard
        self.configs = [cfg for cfg in configs if cfg.enabled]
        self._configs_by_name = {cfg.name: cfg for cfg in self.configs}
        self._transports: dict[str, Any] = {}
        for cfg in self.configs:
            if cfg.transport == "inprocess":
                server = (inprocess_servers or {}).get(cfg.name)
                if server is None:
                    raise ValueError(
                        f"In-process upstream '{cfg.name}' is not registered in this process."
                    )
                self._transports[cfg.name] = InProcessUpstreamTransport(server)
            else:
                self._transports[cfg.name] = StdioUpstreamTransport(cfg)
        self.discovered: dict[str, list[ToolManifest]] = {}
        self._last_reports: dict[str, dict[str, Any]] = {}

    def config_for(self, server_name: str) -> UpstreamServerConfig | None:
        return self._configs_by_name.get(server_name)

    def discovered_manifests(self) -> dict[str, list[ToolManifest]]:
        return {name: list(tools) for name, tools in self.discovered.items()}

    async def discover_all(
        self,
        *,
        actor: str = "system",
        role: str = "system",
        request_id: str | None = None,
    ) -> dict[str, Any]:
        """Connect to every configured upstream, list tools, TOFU-pin & detect tampering."""
        servers_report: list[dict[str, Any]] = []
        total_tools = 0
        all_frozen: list[str] = []
        for cfg in self.configs:
            transport = self._transports[cfg.name]
            tool_entries: list[dict[str, Any]] = []
            try:
                async with transport.open() as session:
                    manifests = await session.list_tools()
            except Exception as exc:  # noqa: BLE001 - upstream boundary must never crash host
                detail = f"{type(exc).__name__}: {exc}"
                self.manifest_guard.audit_event(
                    request_id=request_id or f"discover-{uuid.uuid4().hex[:12]}",
                    actor=actor,
                    role=role,
                    action=AUDIT_UPSTREAM_ERROR,
                    scope=cfg.name,
                    decision="DENY",
                    detail=f"Failed to discover upstream MCP '{cfg.name}': {detail}",
                )
                servers_report.append(
                    {
                        "name": cfg.name,
                        "external": cfg.external,
                        "status": "UNREACHABLE",
                        "error": detail,
                        "tool_count": 0,
                        "tools": [],
                        "frozen_tools": [],
                        "events": [],
                    }
                )
                continue

            self.discovered[cfg.name] = manifests
            report = self.manifest_guard.verify_server_manifest(
                cfg.name,
                manifests,
                actor=actor,
                role=role,
                request_id=request_id,
            )
            self._last_reports[cfg.name] = report
            total_tools += len(manifests)
            for manifest in manifests:
                description = (
                    wrap_external_tool_description(
                        server_name=cfg.name,
                        tool_name=manifest.name,
                        description=manifest.description,
                    )
                    if cfg.external
                    else manifest.description
                )
                tool_entries.append(
                    {
                        "name": manifest.name,
                        "manifest_hash": manifest.manifest_hash(),
                        "description": description,
                    }
                )
            for frozen_tool in report["frozen_tools"]:
                all_frozen.append(f"{cfg.name}/{frozen_tool}")
            servers_report.append(
                {
                    "name": cfg.name,
                    "external": cfg.external,
                    "status": report["status"],
                    "tool_count": len(manifests),
                    "tools": tool_entries,
                    "frozen_tools": report["frozen_tools"],
                    "tampered_tools": report.get("tampered_tools", []),
                    "events": report["events"],
                }
            )

        return {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "servers": servers_report,
            "total_tools": total_tools,
            "frozen_tools": all_frozen,
        }

    async def call_tool(
        self,
        server_name: str,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        actor: str = "mcp_gateway",
        role: str = "system",
        request_id: str | None = None,
    ) -> dict[str, Any]:
        """Verify live upstream manifest then call the tool in the same session."""
        cfg = self._configs_by_name.get(server_name)
        transport = self._transports.get(server_name)
        req_id = request_id or f"upstream-{uuid.uuid4().hex[:12]}"
        if cfg is None or transport is None:
            return {
                "blocked": True,
                "decision": "DENY",
                "tier": "MCP_UPSTREAM_ERROR",
                "reason": f"Unknown upstream MCP server '{server_name}'.",
            }

        allowed, reason = self.manifest_guard.enforce_execution(
            server_name,
            tool_name,
            actor=actor,
            role=role,
            request_id=req_id,
        )
        if not allowed:
            return {
                "blocked": True,
                "decision": "DENY",
                "tier": "MCP_MANIFEST_GUARD",
                "reason": reason,
                "mcp_server": server_name,
                "tool_name": tool_name,
                "request_id": req_id,
            }

        try:
            async with transport.open() as session:
                manifests = await session.list_tools()
                report = self.manifest_guard.verify_server_manifest(
                    server_name,
                    manifests,
                    actor=actor,
                    role=role,
                    request_id=req_id,
                )
                self.discovered[server_name] = manifests
                self._last_reports[server_name] = report
                live_names = {item.name for item in manifests}
                allowed, reason = self.manifest_guard.check_execution_allowed(
                    server_name, tool_name
                )
                if not allowed or tool_name not in live_names:
                    block_reason = (
                        reason
                        if not allowed
                        else (
                            f"Tool '{tool_name}' is not advertised by live upstream "
                            f"'{server_name}'."
                        )
                    )
                    self.manifest_guard.audit_event(
                        request_id=req_id,
                        actor=actor,
                        role=role,
                        action=AUDIT_ENFORCE,
                        scope=server_name,
                        decision="DENY",
                        detail=(
                            f"Blocked live execution of '{server_name}/{tool_name}': "
                            f"{block_reason}"
                        ),
                    )
                    return {
                        "blocked": True,
                        "decision": "DENY",
                        "tier": "MCP_MANIFEST_GUARD",
                        "reason": block_reason,
                        "mcp_server": server_name,
                        "tool_name": tool_name,
                        "request_id": req_id,
                    }
                payload = await session.call_tool(tool_name, arguments)
        except Exception as exc:  # noqa: BLE001 - upstream boundary must fail closed
            detail = f"{type(exc).__name__}: {exc}"
            self.manifest_guard.audit_event(
                request_id=req_id,
                actor=actor,
                role=role,
                action=AUDIT_UPSTREAM_ERROR,
                scope=server_name,
                decision="DENY",
                detail=f"Upstream MCP call failed for '{server_name}/{tool_name}': {detail}",
            )
            return {
                "blocked": True,
                "decision": "DENY",
                "tier": "MCP_UPSTREAM_ERROR",
                "reason": f"Upstream MCP error: {detail}",
                "mcp_server": server_name,
                "tool_name": tool_name,
                "request_id": req_id,
            }

        if cfg.external:
            return spotlight_external_result(
                server_name=server_name, tool_name=tool_name, payload=payload
            )
        return payload

    def upstream_summaries(self) -> list[dict[str, Any]]:
        summaries: list[dict[str, Any]] = []
        for cfg in self.configs:
            manifests = self.discovered.get(cfg.name, [])
            pins = self.manifest_guard.store.list_pins(server_name=cfg.name)
            summaries.append(
                {
                    **cfg.to_public_dict(),
                    "discovered_tool_count": len(manifests),
                    "pinned_tool_count": len(pins),
                    "frozen_tools": [
                        pin.tool_name for pin in pins if pin.status != "TRUSTED"
                    ],
                    "last_status": self._last_reports.get(cfg.name, {}).get(
                        "status", "NOT_DISCOVERED"
                    ),
                }
            )
        return summaries
