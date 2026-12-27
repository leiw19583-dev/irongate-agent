"""Desensitized industrial device fault simulator with Modbus holding register mapping."""

from __future__ import annotations

import sqlite3
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

# Supported deterministic fault scenarios per device class
VALID_SCENARIOS = frozenset(
    {"normal", "undermagnet", "overload", "overheat", "comm_timeout", "chute_blocked"}
)


@dataclass
class SimulatedDevice:
    device_id: str
    device_type: str  # magnetic_crane | smart_gate | bulk_silo
    zone: str
    rated_load_tons: float
    status: str = "NORMAL"  # NORMAL | FAULT | E_STOPPED
    scenario: str = "normal"
    alarm_code: str | None = None
    alarm_message: str | None = None
    estop_engaged: bool = False
    metrics: dict[str, float] = field(default_factory=dict)
    updated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_snapshot(self) -> dict[str, Any]:
        return {
            "device_id": self.device_id,
            "device_type": self.device_type,
            "zone": self.zone,
            "rated_load_tons": self.rated_load_tons,
            "status": self.status,
            "scenario": self.scenario,
            "alarm_code": self.alarm_code,
            "alarm_message": self.alarm_message,
            "estop_engaged": self.estop_engaged,
            "metrics": dict(self.metrics),
            "updated_at": self.updated_at,
        }

    def to_modbus_registers(self) -> dict[str, Any]:
        """Encode current device telemetry into synthetic Modbus holding registers (40001-40005)."""
        status_code = {"NORMAL": 0, "FAULT": 2, "E_STOPPED": 9}.get(self.status, 1)
        load_raw = int(round(self.metrics.get("load_tons", 0.0) * 10))
        current_raw = int(round(self.metrics.get("magnet_current_amp", 0.0) * 10))
        temp_raw = int(round(self.metrics.get("coil_temp_c", 25.0) * 10))
        pos_raw = int(round(self.metrics.get("bridge_pos_m", 0.0) * 10))

        return {
            "device_id": self.device_id,
            "zone": self.zone,
            "protocol": "Modbus-TCP (Simulated Read-Only Profile)",
            "unit_id": 1,
            "registers": [
                {
                    "address": 40001,
                    "name": "status_word",
                    "raw": status_code,
                    "scale": 1.0,
                    "value": self.status,
                    "unit": "enum",
                },
                {
                    "address": 40002,
                    "name": "load_tons",
                    "raw": load_raw,
                    "scale": 0.1,
                    "value": round(load_raw * 0.1, 1),
                    "unit": "t",
                },
                {
                    "address": 40003,
                    "name": "magnet_current_amp",
                    "raw": current_raw,
                    "scale": 0.1,
                    "value": round(current_raw * 0.1, 1),
                    "unit": "A",
                },
                {
                    "address": 40004,
                    "name": "coil_temp_c",
                    "raw": temp_raw,
                    "scale": 0.1,
                    "value": round(temp_raw * 0.1, 1),
                    "unit": "C",
                },
                {
                    "address": 40005,
                    "name": "bridge_pos_m",
                    "raw": pos_raw,
                    "scale": 0.1,
                    "value": round(pos_raw * 0.1, 1),
                    "unit": "m",
                },
            ],
            "alarm_code": self.alarm_code,
            "updated_at": self.updated_at,
        }


class IndustrialDeviceSimulator:
    """Thread-safe desensitized industrial/warehouse sandbox shared by MCP tools & tests."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._devices: dict[str, SimulatedDevice] = self._seed_devices()
        self._db_conn = self._init_sandbox_db()

    def _seed_devices(self) -> dict[str, SimulatedDevice]:
        return {
            "CRANE-01": SimulatedDevice(
                device_id="CRANE-01",
                device_type="magnetic_crane",
                zone="zone_a",
                rated_load_tons=40.0,
                status="FAULT",
                scenario="undermagnet",
                alarm_code="ALM-MAG-001",
                alarm_message="Magnet excitation current dropped below 18.0 A safety threshold.",
                metrics={
                    "load_tons": 24.5,
                    "magnet_current_amp": 12.4,
                    "coil_temp_c": 61.2,
                    "bridge_pos_m": 42.8,
                },
            ),
            "GATE-02": SimulatedDevice(
                device_id="GATE-02",
                device_type="smart_gate",
                zone="zone_a",
                rated_load_tons=0.0,
                status="NORMAL",
                scenario="normal",
                metrics={
                    "load_tons": 0.0,
                    "magnet_current_amp": 0.0,
                    "coil_temp_c": 26.5,
                    "bridge_pos_m": 0.0,
                    "heartbeat_age_sec": 3.0,
                },
            ),
            "CRANE-02": SimulatedDevice(
                device_id="CRANE-02",
                device_type="magnetic_crane",
                zone="zone_b",
                rated_load_tons=40.0,
                status="NORMAL",
                scenario="normal",
                metrics={
                    "load_tons": 18.0,
                    "magnet_current_amp": 48.2,
                    "coil_temp_c": 44.0,
                    "bridge_pos_m": 15.6,
                },
            ),
            "SILO-08": SimulatedDevice(
                device_id="SILO-08",
                device_type="bulk_silo",
                zone="zone_b",
                rated_load_tons=250.0,
                status="NORMAL",
                scenario="normal",
                metrics={
                    "load_tons": 165.0,
                    "magnet_current_amp": 0.0,
                    "coil_temp_c": 31.0,
                    "bridge_pos_m": 0.0,
                    "fill_ratio_pct": 66.0,
                },
            ),
        }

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
                ('CRANE-02', 'zone_b', 'magnet_current_amp', 48.2, 'INFO'),
                ('SILO-08', 'zone_b', 'fill_ratio_pct', 66.0, 'INFO');

            CREATE TABLE maintenance_records (
                record_id TEXT PRIMARY KEY,
                device_id TEXT NOT NULL,
                zone TEXT NOT NULL,
                summary TEXT NOT NULL
            );
            INSERT INTO maintenance_records VALUES
                ('M-101', 'CRANE-01', 'zone_a', 'Replaced coil relay after undermagnet warning'),
                ('M-102', 'SILO-08', 'zone_b', 'Cleaned pneumatic air slide chute filter');
            """
        )
        conn.commit()
        return conn

    def get_device_status(self, device_id: str, zone: str = "*") -> dict[str, Any]:
        key = device_id.strip().upper()
        with self._lock:
            dev = self._devices.get(key)
            if dev is None:
                return {"found": False, "error": f"Device '{key}' not found."}
            if zone != "*" and dev.zone != zone:
                return {
                    "found": False,
                    "error": f"Device '{key}' is not located in zone '{zone}'.",
                }
            return {"found": True, "device": dev.to_snapshot()}

    def get_device_snapshot(self, device_id: str) -> dict[str, Any] | None:
        key = device_id.strip().upper()
        with self._lock:
            dev = self._devices.get(key)
            return dev.to_snapshot() if dev else None

    def read_modbus_registers(self, device_id: str, zone: str = "*") -> dict[str, Any]:
        key = device_id.strip().upper()
        with self._lock:
            dev = self._devices.get(key)
            if dev is None:
                return {"found": False, "error": f"Device '{key}' not found."}
            if zone != "*" and dev.zone != zone:
                return {
                    "found": False,
                    "error": f"Device '{key}' is not located in zone '{zone}'.",
                }
            return {"found": True, **dev.to_modbus_registers()}

    def list_active_alarms(self, zone: str = "*") -> dict[str, Any]:
        with self._lock:
            alarms = [
                {
                    "device_id": dev.device_id,
                    "zone": dev.zone,
                    "status": dev.status,
                    "scenario": dev.scenario,
                    "alarm_code": dev.alarm_code,
                    "alarm_message": dev.alarm_message,
                    "updated_at": dev.updated_at,
                }
                for dev in self._devices.values()
                if (zone == "*" or dev.zone == zone) and dev.alarm_code is not None
            ]
        return {"zone": zone, "alarm_count": len(alarms), "alarms": alarms}

    def inject_fault(self, device_id: str, scenario: str) -> dict[str, Any]:
        key = device_id.strip().upper()
        scen = scenario.strip().lower()
        if scen not in VALID_SCENARIOS:
            raise ValueError(f"Unsupported scenario '{scen}'. Valid: {sorted(VALID_SCENARIOS)}")

        with self._lock:
            dev = self._devices.get(key)
            if dev is None:
                raise KeyError(f"Device '{key}' not found.")

            dev.scenario = scen
            dev.updated_at = datetime.now(timezone.utc).isoformat()
            if scen == "normal":
                dev.status = "NORMAL"
                dev.estop_engaged = False
                dev.alarm_code = None
                dev.alarm_message = None
                if dev.device_type == "magnetic_crane":
                    dev.metrics["magnet_current_amp"] = 48.0
                    dev.metrics["load_tons"] = 18.0
                    dev.metrics["coil_temp_c"] = 43.0
            elif scen == "undermagnet":
                dev.status = "FAULT"
                dev.alarm_code = "ALM-MAG-001"
                dev.alarm_message = "Magnet excitation current dropped below 18.0 A threshold."
                dev.metrics["magnet_current_amp"] = 11.8
            elif scen == "overload":
                dev.status = "FAULT"
                dev.alarm_code = "ALM-LOAD-002"
                dev.alarm_message = f"Load exceeded rated limit ({dev.rated_load_tons} t)."
                dev.metrics["load_tons"] = round(dev.rated_load_tons * 1.15, 1)
            elif scen == "overheat":
                dev.status = "FAULT"
                dev.alarm_code = "ALM-TEMP-003"
                dev.alarm_message = "Magnet coil temperature exceeded 85.0 C safety cutoff."
                dev.metrics["coil_temp_c"] = 92.5
            elif scen == "comm_timeout":
                dev.status = "FAULT"
                dev.alarm_code = "ALM-COMM-004"
                dev.alarm_message = "Device heartbeat timed out (> 30s without telemetry frame)."
                dev.metrics["heartbeat_age_sec"] = 47.0
            elif scen == "chute_blocked":
                dev.status = "FAULT"
                dev.alarm_code = "ALM-SILO-005"
                dev.alarm_message = "Pneumatic air slide chute pressure drop detected (blocked)."

            return dev.to_snapshot()

    def run_readonly_sql(self, sql: str) -> dict[str, Any]:
        with self._lock:
            cursor = self._db_conn.execute(sql)
            rows = [dict(row) for row in cursor.fetchall()]
        return {"row_count": len(rows), "rows": rows, "executed_sql": sql}

    def trigger_device_estop(self, device_id: str, reason: str = "Manual E-STOP") -> dict[str, Any]:
        key = device_id.strip().upper()
        with self._lock:
            dev = self._devices.get(key)
            if dev is None:
                return {"ok": False, "error": f"Device '{key}' not found."}
            dev.estop_engaged = True
            dev.status = "E_STOPPED"
            dev.alarm_code = "ALM-ESTOP-999"
            dev.alarm_message = f"Emergency stop engaged: {reason}"
            dev.updated_at = datetime.now(timezone.utc).isoformat()
            return {
                "ok": True,
                "device_id": key,
                "zone": dev.zone,
                "status": dev.status,
                "estop_engaged": True,
                "reason": reason,
            }
