# IronGate Agent · 全 Agent 共同维护交接文档

> **最后更新**：2026-12-27  
> **当前版本**：`v0.4.0`（下一里程碑：`v0.5.0`）  
> **远程仓库**：https://github.com/leiw19583-dev/irongate-agent  
> **本地路径**：`d:\claude测试\irongate-agent`（Python 3.11 虚拟环境位于 `backend\.venv`）

---

## 一、版本里程碑总览

| 版本 | 主题 | 状态 | 核心交付物 |
| :--- | :--- | :--- | :--- |
| **`v0.1.0`** | Foundation Gate | ✅ 已发布 + CI 绿 | FastAPI 异步网关、JWT + 可吊销 `SessionStore`（内存/Redis）、L1 RBAC、SSE 流式骨架、SQLite 审计库、Docker Compose、GitHub Actions CI |
| **`v0.2.0`** | Guard & Native ReAct | ✅ 已发布 + CI 绿 | `sqlglot` SQL AST 只读硬拦、L3 绑定 `args_hash` 的一次性防重放审批令牌、三档 `PolicyEngine`、纯原生无框架 `ReActAgentEngine`（含 `Loop Guard`）、14 项红队单测 |
| **`v0.3.0`** | FastMCP & Industrial Sandbox | ✅ 已发布 + CI 绿 | 官方 `mcp 1.30.0` `FastMCP` 服务端（5 工具）、独立脱敏工业设备故障仿真沙箱（4 类设备 + Modbus 40001–40005 + 6 种故障注入 + CLI）、`MCPGuardedToolRegistry`、真实跨进程 `stdio` MCP 握手测试、全 Agent 共同维护文档 |
| **`v0.4.0`** | Hybrid RAG + `SKILL.md` | ✅ 本次交付 | 4 份脱敏工业运维 SOP 手册、行级出处分块（`file:L起-L止`）、**BM25 + 向量 RRF 融合 + Rerank**、第 6 个 MCP 工具 `search_maintenance_manual`、`skills/*/SKILL.md` 热加载器与 `L1_SKILL_ALLOWLIST` 代码级白名单硬拦、多步 ReAct 溯源诊断闭环 |
| **`v0.5.0`** | LangGraph + 插件 B + Web 控制台 | ⏳ 下一站（优先开工） | 升级 `LangGraph` 状态机（持久化中断恢复 Interrupt/Resume）、插件 B（服务端日志与只读 DB 排查 MCP）、极简 Web 可观测控制台（SSE 轨迹回放 + L3 一键审批弹窗） |
| **`v0.6.0`** | Red-Team & Accuracy Eval CI | ⏳ 待开始 | 50+ 条离线评测集（红队越权/Prompt 注入/SQL 攻击 + 故障诊断准确率）接入 `evals/run_eval.py` 与 GitHub Actions，自动生成 `docs/EVAL_REPORT.md` 量化报表 |
| **`v1.0.0`** | Release & Showcase | ⏳ 待开始 | 全套验收报告、中英文高颜值 README、演示 GIF、最终压测与对外社区推广 |

---

## 二、当前代码模块地图（截至 `v0.3.0`）

| 路径 | 职责 | 关键注意事项 |
| :--- | :--- | :--- |
| `backend/app/main.py` | 应用工厂 `create_app()`、依赖注入与中间件 | 支持测试注入独立 `Settings` / `SessionStore` / `LLMClient` |
| `backend/app/auth/rbac.py` | 角色权限矩阵（`viewer`/`operator`/`admin`）、PBKDF2 密码校验、L1 scope 校验 | 严禁把权限判断下放给 Prompt |
| `backend/app/auth/security.py` | JWT 签发/验签 + `SessionStore` 吊销核验 | 登出后 `jti` 立刻失效返回 401 |
| `backend/app/guard/sql_ast_guard.py` | `sqlglot` AST 只读 SQL 硬拦（L2） | 禁止多语句、禁止 DDL/DML/PRAGMA、敏感表黑名单、业务表白名单、自动补 `LIMIT 100` |
| `backend/app/guard/approval_store.py` | L3 一次性审批令牌与防篡改/防重放存储 | 绑定 `SHA-256(tool_name, zone_scope, tool_args)` + TTL + `CONSUMED` 单次核销 |
| `backend/app/guard/policy_engine.py` | 统一三档代码级拦截器 | 所有工具执行前必经此门禁并全量写入 `audit_logs` |
| `backend/app/core/mcp_adapter.py` | 官方 `FastMCP` 适配器 `MCPGuardedToolRegistry` | 把 L1/L2/L3 风险元数据绑定到 MCP 工具并统一解码 `FastMCP.call_tool` |
| `backend/app/core/react_loop.py` | 原生异步 ReAct 循环引擎 | 含重复调用 `Loop Guard` 与 `max_steps` 熔断 |
| `backend/app/core/llm_client.py` | `RuleBasedMockLLMClient` & `OpenAICompatibleLLMClient` | 离线确定性 Mock 保障 CI 0 成本可复现 |
| `backend/app/core/skill_loader.py` | `skills/*/SKILL.md` YAML 解析、mtime 热加载与触发词路由 | 产出的 `allowed_tools` 强制传入 `PolicyEngine` 做 `L1_SKILL_ALLOWLIST` 硬拦 |
| `backend/app/rag/` | `chunker.py`（行级分块）与 `hybrid_retriever.py`（BM25 + 向量 RRF + Rerank） | 零外部依赖可离线秒跑，`BaseEmbedder` 支持无缝替换远程 Embedding API |
| `backend/app/api/` | `routes_auth.py`、`routes_approval.py`、`routes_sandbox.py`、`routes_knowledge.py`、`routes_stream.py` | 分别负责认证审计、L3 审批、MCP/沙箱故障注入、RAG/Skill 查询、SSE 流式诊断 |
| `sandboxes/device_sim/` & `sandboxes/manuals/` | 独立脱敏工业设备故障仿真沙箱 + 4 份脱敏 SOP 规程手册 | 支持 `CRANE-01`/`CRANE-02`/`GATE-02`/`SILO-08`、Modbus 40001–40005 与行级出处检索 |
| `skills/*/SKILL.md` | `crane-fault-diagnosis`、`db-ops-audit` 声明式技能规范 | `db-ops-audit` 严格锁定为只读 L1/L2 工具白名单 |
| `mcp_servers/industrial_sandbox_mcp.py` | 标准 `FastMCP` 服务端（支持 `stdio` 跨进程启动） | 暴露 6 个工具（含 `search_maintenance_manual`），已通过官方 `mcp.client.stdio` 跨进程握手测试 |
| `backend/tests/` | `test_v01`、`test_v02`、`test_v03`、`test_v04_rag_and_skills.py` | 全部在 GitHub Actions CI 自动执行 |

---

## 三、下一任 AI 开工清单（直冲 `v0.5.0`）

如果你是接手开发 **`v0.5.0`（LangGraph 状态机 + 插件 B 通用运维沙箱 + 极简 Web 可观测控制台）** 的 AI，请按以下步骤推进：

1. **安装并接入 `langgraph`**（注意先跑 `pip check` 确认与 `fastapi 0.168.5` / `pydantic 2.14.4` / `mcp 1.30.0` 无冲突）：
   - 新建 `backend/app/core/graph_agent.py`，保留 `react_loop.py` 作为原生参照，基于 `langgraph.graph.StateGraph` + `MemorySaver` 实现 `plan -> guard -> execute_tool -> observe` 状态机，支持 **L3 `REQUIRE_APPROVAL` 节点级中断挂起与携带一次性 Token 恢复（Resume）**！
2. **新增插件 B：通用服务端日志与只读运维 MCP Server**（`mcp_servers/ops_diagnostics_mcp.py` + `sandboxes/ops_logs/` 模拟脱敏服务日志）：
   - 暴露只读日志异常检索 `search_service_logs`、高频错误聚合 `summarize_error_codes` 与安全配置审计工具（全部纳入 `PolicyEngine` L1/L2 管控，绝不允许任意 Shell 执行！）。
3. **打造极简高颜值 Web 可观测控制台（`frontend/`，静态单页 HTML/CSS/JS 或轻量挂载到 FastAPI `/`）**：
   - 登录切换演示账号（`viewer_demo` / `operator_demo` / `admin_demo`）；
   - 左侧发起自然语言诊断/故障注入，中间实时流式渲染 SSE 轨迹（`skill` → `step` → `tool_call` → `guard` → `tool_result` → 带高亮出处引用的 `token`）；
   - 当触发 **L3 代码级硬拦冻结** 时弹出红色审批卡片，支持一键切换管理员签发一次性 Token 并恢复执行（极佳的录屏 GIF 演示素材！）。
4. **补齐 `backend/tests/test_v05_langgraph_ops_ui.py`** + ADR-010 → 跑通 `ruff` + `pytest` → 更新 `ACCEPTANCE.md`、`README*`、本交接文档台账 → 推送发布 `v0.5.0` Release！

---

## 四、已知环境与技术备注

- 本机 Python 3.11 位于 `backend\.venv`，核心版本已锁定无冲突：`fastapi==0.168.5`、`pydantic==2.14.4`、`pydantic-settings==2.16.4`、`sqlglot==26.3.0`、`mcp==1.30.0`。
- 本机未安装 Docker，但 `backend/Dockerfile` 与 `docker-compose.yml` 已按标准上下文（repo root）维护，供容器环境及面试官一键启动。
- Git 远程 `origin` 已绑定 `https://github.com/leiw19583-dev/irongate-agent.git`，作者希望持续分阶段推进版本与真实 Commit，并在最后投递面试前集中结合 `docs/LEARNING_GUIDE_v*.md` 和 `docs/DESIGN_DECISIONS.md` 突击复盘代码。

---

## 五、全 Agent 作业交接台账（每次任务必追加）

| 日期 | 执行 AI | 完成版本 / 事项 | 验证证据 | 遗留 / 下一步 |
| :--- | :--- | :--- | :--- | :--- |
| 2026-12-27 | Antigravity | 初始化仓库并发布 `v0.1.0`（FastAPI + 可吊销 JWT/RBAC + SSE + SQLite 审计 + CI） | `ruff` 0 错；`pytest` 6/6；GitHub Actions `d3647a1` 全绿 | 进入 `v0.2.0` |
| 2026-12-27 | Antigravity | 发布 `v0.2.0`（`sqlglot` SQL AST 硬拦 + L3 `args_hash` 审批令牌 + 三档 `PolicyEngine` + 原生 ReAct 循环 + 14 项红队测试 + ADR-004~006） | `ruff` 0 错；`pytest` 20/20；GitHub Actions `03b7eef` 全绿 | 进入 `v0.3.0` |
| 2026-12-27 | Antigravity | 发布 `v0.3.0`（官方 `FastMCP` 5 工具服务端 + 独立脱敏工业设备故障仿真沙箱 + `MCPGuardedToolRegistry` + 跨进程 `stdio` 握手测试 + 建立 `AGENTS.md` 与本交接文档） | `ruff` 覆盖 4 目录 0 错；`pytest` 24/24（含真实跨进程 `stdio` MCP 握手）；GitHub Actions `2f1218c` 全绿 | 进入 `v0.4.0` |
| 2026-12-27 | Antigravity | 发布 `v0.4.0`（4 份脱敏 SOP + 行级出处分块 + BM25/向量 RRF 混合检索 RAG + 第 6 个 MCP 工具 `search_maintenance_manual` + `SKILL.md` 热加载 + `L1_SKILL_ALLOWLIST` 代码级白名单硬拦 + 多步 ReAct 溯源诊断 + ADR-008/009） | `ruff` 覆盖 4 目录 0 错；`pytest` 29/29（含热加载、Skill 越界硬拦、多步引用溯源） | 下一任 AI 按第三节直接开工 `v0.5.0`（LangGraph 状态机 + 插件 B 运维沙箱 + 极简 Web 控制台） |
