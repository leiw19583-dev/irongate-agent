"""Desensitized sandbox tool registry for v0.2.0 (bridge to v0.3.0 FastMCP)."""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from typing import Any, Callable

from app.guard.policy_engine import RiskTier, ToolSpec


@dataclass
class RegisteredTool:
    spec: ToolSpec
    handler: Callable[[dict[str, Any]], dict[str, Any]]


class SandboxToolRegistry:
    """In-memory desensitized industrial & warehouse sandbox for safe local/CI execution."""

    def __init__(self) -> None:
        self._devices: dict[str, dict[str, Any]] = {
            "CRANE-01": {
                "device_id": "CRANE-01",
                "zone": "zone_a",
                "status": "FAULT",
                "alarm": "UNDERMAGNET",
                "load_tons": 24.5,
                "estop_engaged": False,
            },
            "GATE-02": {
                "device_id": "GATE-02",
                "zone": "zone_a",
                "status": "NORMAL",
                "alarm": None,
                "load_tons": 0.0,
                "estop_engaged": False,
            },
            "CRANE-02": {
                "device_id": "CRANE-02",
                "zone": "zone_b",
                "status": "NORMAL",
                "alarm": None,
                "load_tons": 18.0,
                "estop_engaged": False,
            },
        }
        self._db_conn = self._init_sandbox_db()
        self._tools: dict[str, RegisteredTool] = self._build_tools()

    def _init_sandbox_db(self) -> sqlite3.Connection:
        conn = sqlite3.connect(":memory:", check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.executescript(
            """
            CREATE TABLE inventory_items (
                slot_id TEXT PRIMARY KEY,
                zone TEXT NOT NULL,
                material TEXT NOT NULL,
                tons REAL NOT NULL
            );
            INSERT INTO inventory_items VALUES
                ('A01', 'zone_a', 'steel_coil', 120.5),
                ('A02', 'zone_a', 'fly_ash', 85.0),
                ('B01', 'zone_b', 'cement', 210.0);

            CREATE TABLE device_telemetry (
                device_id TEXT NOT NULL,
                zone TEXT NOT NULL,
                metric TEXT NOT NULL,
                value REAL NOT NULL,
                severity TEXT NOT NULL
            );
            INSERT INTO device_telemetry VALUES
                ('CRANE-01', 'zone_a', 'magnet_current_amp', 12.4, 'ERROR'),
                ('CRANE-01', 'zone_a', 'load_tons', 24.5, 'INFO'),
                ('CRANE-02', 'zone_b', 'magnet_current_amp', 48.2, 'INFO');

            CREATE TABLE maintenance_records (
                record_id TEXT PRIMARY KEY,
                device_id TEXT NOT NULL,
                zone TEXT NOT NULL,
                summary TEXT NOT NULL
            );
            INSERT INTO maintenance_records VALUES
                ('M-101', 'CRANE-01', 'zone_a', 'Replaced coil relay after undermagnet warning');
            """
        )
        conn.commit()
        return conn

    def _build_tools(self) -> dict[str, RegisteredTool]:
        return {
            "get_device_status": RegisteredTool(
                spec=ToolSpec(
                    name="get_device_status",
                    tier=RiskTier.L1_READ_ONLY,
                    required_permission="device:read",
                    description="Read simulated industrial device health, load, and alarm status.",
                ),
                handler=self._get_device_status,
            ),
            "run_readonly_sql": RegisteredTool(
                spec=ToolSpec(
                    name="run_readonly_sql",
                    tier=RiskTier.L2_VALIDATED_QUERY,
                    required_permission="device:read",
                    description=(
                        "Execute a read-only SELECT query against sandbox tables "
                        "(inventory_items, device_telemetry, maintenance_records)."
                    ),
                    requires_sql_ast=True,
                ),
                handler=self._run_readonly_sql,
            ),
            "trigger_device_estop": RegisteredTool(
                spec=ToolSpec(
                    name="trigger_device_estop",
                    tier=RiskTier.L3_HIGH_RISK_WRITE,
                    required_permission="approval:request",
                    description=(
                        "HIGH RISK: Engage emergency stop (E-STOP) on a target industrial device. "
                        "Always frozen at code layer L3 pending admin approval token."
                    ),
                ),
                handler=self._trigger_device_estop,
            ),
        }

    def get(self, tool_name: str) -> RegisteredTool | None:
        return self._tools.get(tool_name)

    def list_specs(self) -> list[ToolSpec]:
        return [item.spec for item in self._tools.values()]

    def get_device_snapshot(self, device_id: str) -> dict[str, Any] | None:
        dev = self._devices.get(device_id)
        return dict(dev) if dev else None

    def _get_device_status(self, args: dict[str, Any]) -> dict[str, Any]:
        device_id = str(args.get("device_id", "CRANE-01")).upper()
        zone = str(args.get("zone", "zone_a"))
        device = self._devices.get(device_id)
        if device is None:
            return {"found": False, "error": f"Device '{device_id}' not found."}
        if zone != "*" and device["zone"] != zone:
            return {
                "found": False,
                "error": f"Device '{device_id}' is not located in zone '{zone}'.",
            }
        return {"found": True, "device": dict(device)}

    def _run_readonly_sql(self, args: dict[str, Any]) -> dict[str, Any]:
        sql = str(args["sql"])
        cursor = self._db_conn.execute(sql)
        rows = [dict(row) for row in cursor.fetchall()]
        return {"row_count": len(rows), "rows": rows, "executed_sql": sql}

    def _trigger_device_estop(self, args: dict[str, Any]) -> dict[str, Any]:
        device_id = str(args.get("device_id", "")).upper()
        reason = str(args.get("reason", "Manual E-STOP"))
        device = self._devices.get(device_id)
        if device is None:
            return {"ok": False, "error": f"Device '{device_id}' not found."}
        device["estop_engaged"] = True
        device["status"] = "E_STOPPED"
        return {
            "ok": True,
            "device_id": device_id,
            "status": device["status"],
            "estop_engaged": True,
            "reason": reason,
        }
