---
name: crane-fault-diagnosis
description: Industrial crane, silo, and gate fault diagnosis workflow combining live MCP telemetry and cited SOP RAG.
triggers:
  - crane
  - gate
  - silo
  - modbus
  - alarm
  - estop
  - sop
  - 门吊
  - 寄存器
  - 点位
  - 告警
  - 欠磁
  - 超载
  - 过热
  - 故障
  - 规程
  - 手册
  - 急停
  - 停机
  - 设备排查
  - 故障诊断
allowed_tools:
  - get_device_status
  - read_modbus_registers
  - list_active_alarms
  - search_maintenance_manual
  - search_service_logs
  - trigger_device_estop
max_risk_tier: L3_HIGH_RISK_WRITE
---

# Industrial Fault Diagnosis Skill

1. **Observe Before Acting**: Always inspect live device telemetry (`get_device_status` or `read_modbus_registers`) or active alarms (`list_active_alarms`) before proposing actions.
2. **Ground Every Recommendation**: Retrieve matching operating procedures via `search_maintenance_manual` and include exact file & line citations (e.g., `crane_undermagnet_sop.md:L12-L20`).
3. **Respect Code-Level L3 Guard**: Never claim that an E-STOP has executed if `PolicyEngine` returned `REQUIRE_APPROVAL`; surface the `approval_id` and wait for admin sign-off.
