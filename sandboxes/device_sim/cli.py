"""Standalone CLI to inspect simulated industrial devices and inject fault scenarios."""

from __future__ import annotations

import argparse
import json

from sandboxes.device_sim.simulator import VALID_SCENARIOS, IndustrialDeviceSimulator


def main() -> None:
    parser = argparse.ArgumentParser(
        description="IronGate Desensitized Industrial Device Simulator CLI"
    )
    parser.add_argument("--device", default="CRANE-01", help="Target device ID (e.g. CRANE-01)")
    parser.add_argument(
        "--scenario",
        default=None,
        choices=sorted(VALID_SCENARIOS),
        help="Optional fault scenario to inject before printing telemetry",
    )
    parser.add_argument(
        "--modbus",
        action="store_true",
        help="Output simulated Modbus holding registers (40001-40005)",
    )
    args = parser.parse_args()

    sim = IndustrialDeviceSimulator()
    if args.scenario:
        sim.inject_fault(args.device, args.scenario)

    output = (
        sim.read_modbus_registers(args.device, zone="*")
        if args.modbus
        else sim.get_device_status(args.device, zone="*")
    )
    print(json.dumps(output, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
