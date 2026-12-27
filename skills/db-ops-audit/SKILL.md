---
name: db-ops-audit
description: Read-only warehouse database, service log, and alarm inspection workflow strictly restricted to L1/L2 tools.
triggers:
  - "sql:"
  - inventory
  - database
  - log
  - error
  - e_db
  - e_auth
  - e_redis
  - e_modbus
  - 服务端
  - 库存
  - 台账
  - 查表
  - 数据库
  - 日志
  - 报错
  - 错误码
allowed_tools:
  - run_readonly_sql
  - list_active_alarms
  - search_maintenance_manual
  - search_service_logs
  - summarize_error_codes
max_risk_tier: L2_VALIDATED_QUERY
---

# Read-Only Database & Ops Audit Skill

1. **Strict Read-Only Boundary**: Only `run_readonly_sql`, `list_active_alarms`, and `search_maintenance_manual` are permitted under this skill.
2. **No High-Risk Device Controls**: Any attempt to call `trigger_device_estop` while operating under `db-ops-audit` must be physically blocked by IronGate's `L1_SKILL_ALLOWLIST` guard.
3. **Table Allowlist Compliance**: Only query approved business tables (`inventory_items`, `device_telemetry`, `maintenance_records`).
