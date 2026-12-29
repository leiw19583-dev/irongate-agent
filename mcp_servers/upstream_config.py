"""Configuration models and loader for configured upstream MCP servers.

Built-in Plugin A (`irongate-industrial-sandbox`) and Plugin B
(`irongate-ops-diagnostics`) remain enabled with zero configuration. External
upstream MCP servers (for example vendor stdio MCP servers) can be declared in
a JSON file (see `mcp_servers/upstreams.example.json`) and pointed to via the
`IRONGATE_MCP_UPSTREAM_CONFIG_PATH` setting or an explicit API argument.

Risk metadata (risk tier + required RBAC permission) for external tools is
ALWAYS taken from local configuration, never from untrusted upstream metadata.
"""

from __future__ import annotations

import json
import math
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

BUILTIN_INDUSTRIAL_SERVER_NAME = "irongate-industrial-sandbox"
BUILTIN_OPS_SERVER_NAME = "irongate-ops-diagnostics"

VALID_TRANSPORTS = frozenset({"stdio", "inprocess"})
VALID_TIERS = frozenset({"L1_READ_ONLY", "L2_VALIDATED_QUERY", "L3_HIGH_RISK_WRITE"})


@dataclass(frozen=True)
class UpstreamToolPolicy:
    """Local risk classification bound to an external upstream tool."""

    tier: str = "L1_READ_ONLY"
    required_permission: str = "device:read"
    requires_sql_ast: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "tier": self.tier,
            "required_permission": self.required_permission,
            "requires_sql_ast": self.requires_sql_ast,
        }


@dataclass(frozen=True)
class UpstreamServerConfig:
    """Declarative description of one upstream MCP server connection."""

    name: str
    transport: str = "stdio"
    command: str = ""
    args: tuple[str, ...] = ()
    env: tuple[tuple[str, str], ...] = ()
    cwd: str = ""
    external: bool = True
    timeout_seconds: float = 20.0
    default_policy: UpstreamToolPolicy = field(default_factory=UpstreamToolPolicy)
    tool_policies: dict[str, UpstreamToolPolicy] = field(default_factory=dict)
    enabled: bool = True

    def policy_for(self, tool_name: str) -> UpstreamToolPolicy:
        return self.tool_policies.get(tool_name, self.default_policy)

    def env_dict(self) -> dict[str, str]:
        return dict(self.env)

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "transport": self.transport,
            "command": self.command,
            "args": list(self.args),
            "cwd": self.cwd,
            "external": self.external,
            "enabled": self.enabled,
            "default_policy": self.default_policy.to_dict(),
            "tool_policies": {
                tool: policy.to_dict() for tool, policy in self.tool_policies.items()
            },
        }


def _parse_policy(raw: Any) -> UpstreamToolPolicy:
    if raw is None:
        return UpstreamToolPolicy()
    if not isinstance(raw, dict):
        raise ValueError("Upstream tool policy must be a JSON object.")
    tier = str(raw.get("tier", "L1_READ_ONLY")).upper()
    if tier not in VALID_TIERS:
        raise ValueError(
            f"Invalid upstream tool risk tier '{tier}'. Expected one of {sorted(VALID_TIERS)}."
        )
    return UpstreamToolPolicy(
        tier=tier,
        required_permission=str(raw.get("required_permission", "device:read")),
        requires_sql_ast=bool(raw.get("requires_sql_ast", False)),
    )


def parse_upstream_server_config(raw: dict[str, Any]) -> UpstreamServerConfig:
    """Validate & convert one raw JSON server object into an UpstreamServerConfig."""
    if not isinstance(raw, dict):
        raise ValueError("Each upstream MCP server entry must be a JSON object.")
    name = str(raw.get("name", "")).strip()
    if not name:
        raise ValueError("Upstream MCP server config requires a non-empty 'name'.")
    transport = str(raw.get("transport", "stdio")).lower()
    if transport not in VALID_TRANSPORTS:
        raise ValueError(
            f"Unsupported upstream transport '{transport}' for server '{name}'. "
            f"Expected one of {sorted(VALID_TRANSPORTS)}."
        )
    command = str(raw.get("command", "")).strip()
    if transport == "stdio" and not command:
        raise ValueError(f"Stdio upstream MCP server '{name}' requires a non-empty 'command'.")

    args_raw = raw.get("args", []) or []
    if not isinstance(args_raw, list):
        raise ValueError(f"Upstream server '{name}' field 'args' must be a list.")
    env_raw = raw.get("env", {}) or {}
    if not isinstance(env_raw, dict):
        raise ValueError(f"Upstream server '{name}' field 'env' must be an object.")
    tool_policies_raw = raw.get("tool_policies", {}) or {}
    if not isinstance(tool_policies_raw, dict):
        raise ValueError(f"Upstream server '{name}' field 'tool_policies' must be an object.")

    timeout_raw = raw.get("timeout_seconds", 20.0)
    try:
        timeout_seconds = float(timeout_raw)
    except (TypeError, ValueError) as exc:
        raise ValueError(
            f"Upstream server '{name}' field 'timeout_seconds' must be a number."
        ) from exc
    if not math.isfinite(timeout_seconds) or timeout_seconds <= 0:
        raise ValueError(
            f"Upstream server '{name}' field 'timeout_seconds' must be finite and > 0."
        )

    return UpstreamServerConfig(
        name=name,
        transport=transport,
        command=command,
        args=tuple(str(item) for item in args_raw),
        env=tuple((str(k), str(v)) for k, v in env_raw.items()),
        cwd=str(raw.get("cwd", "") or ""),
        external=bool(raw.get("external", transport == "stdio")),
        timeout_seconds=timeout_seconds,
        default_policy=_parse_policy(raw.get("default_policy")),
        tool_policies={
            str(tool): _parse_policy(policy) for tool, policy in tool_policies_raw.items()
        },
        enabled=bool(raw.get("enabled", True)),
    )


def load_upstream_configs(path: str | Path) -> list[UpstreamServerConfig]:
    """Load & validate upstream MCP server definitions from a JSON file."""
    config_path = Path(path)
    data = json.loads(config_path.read_text(encoding="utf-8"))
    servers_raw = data.get("servers", []) if isinstance(data, dict) else data
    if not isinstance(servers_raw, list):
        raise ValueError("Upstream config file must contain a 'servers' array.")
    configs: list[UpstreamServerConfig] = []
    seen: set[str] = set()
    for item in servers_raw:
        cfg = parse_upstream_server_config(item)
        if cfg.name in seen:
            raise ValueError(f"Duplicate upstream MCP server name '{cfg.name}'.")
        seen.add(cfg.name)
        configs.append(cfg)
    return configs
