# IronGate Agent · 全 Agent 共同维护交接文档

> **最后更新**：2026-12-27  
> **当前版本**：`v0.5.0`（下一里程碑：`v0.6.0`）  
> **远程仓库**：https://github.com/leiw19583-dev/irongate-agent  
> **本地路径**：`d:\claude测试\irongate-agent`（Python 3.11 虚拟环境位于 `backend\.venv`）

---

## 一、版本里程碑总览

| 版本 | 主题 | 状态 | 核心交付物 |
| :--- | :--- | :--- | :--- |
| **`v0.1.0`** | Foundation Gate | ✅ 已发布 + CI 绿 | FastAPI 异步网关、JWT + 可吊销 `SessionStore`（内存/Redis）、L1 RBAC、SSE 流式骨架、SQLite 审计库、Docker Compose、GitHub Actions CI |
| **`v0.2.0`** | Guard & Native ReAct | ✅ 已发布 + CI 绿 | `sqlglot` SQL AST 只读硬拦、L3 绑定 `args_hash` 的一次性防重放审批令牌、三档 `PolicyEngine`、纯原生无框架 `ReActAgentEngine`（含 `Loop Guard`）、14 项红队单测 |
| **`v0.3.0`** | FastMCP & Industrial Sandbox | ✅ 已发布 + CI 绿 | 官方 `mcp 1.30.0` `FastMCP` 服务端（5 工具）、独立脱敏工业设备故障仿真沙箱（4 类设备 + Modbus 40001–40005 + 6 种故障注入 + CLI）、`MCPGuardedToolRegistry`、真实跨进程 `stdio` MCP 握手测试、全 Agent 共同维护文档 |
| **`v0.4.0`** | Hybrid RAG + `SKILL.md` | ✅ 已发布 + CI 绿 | 4 份脱敏工业运维 SOP 手册、行级出处分块（`file:L起-L止`）、**BM25 + 向量 RRF 融合 + Rerank**、第 6 个 MCP 工具 `search_maintenance_manual`、`skills/*/SKILL.md` 热加载器与 `L1_SKILL_ALLOWLIST` 代码级白名单硬拦、多步 ReAct 溯源诊断闭环 |
| **`v0.5.0`** | LangGraph + 插件 B + Web 控制台 | ✅ 本次交付 | `langgraph 1.3.6` `StateGraph + MemorySaver` 默认状态机（支持与原生 ReAct 双引擎切换）、插件 B 独立 `FastMCP` 日志诊断服务端（含代码级凭据脱敏，双 Server 共 8 个 MCP 工具）、零构建 Web 可观测与 L3 一键审批控制台（挂载在 `/`） |
| **`v0.6.0`** | Red-Team & Accuracy Eval CI | ⏳ 下一站（优先开工） | 50+ 条离线评测集（红队越权/Prompt 注入/SQL 攻击/L3 篡改重放 + RAG 与故障诊断准确率）接入 `evals/run_eval.py` 与 GitHub Actions，自动生成 `docs/EVAL_REPORT.md` 量化对比报表（含延迟与安全拦截率） |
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
| `backend/app/core/graph_agent.py` | 官方 `LangGraph` 状态机引擎（`select_skill -> plan -> guard -> execute_mcp`） | 接入 `MemorySaver` 检查点，默认引擎，支持 `engine="native_react"` 切换对照 |
| `mcp_servers/industrial_sandbox_mcp.py` & `ops_diagnostics_mcp.py` | 双独立 `FastMCP` 服务端（插件 A 6 工具 + 插件 B 2 工具） | 插件 B 内置代码级 `redact_secrets` 凭据脱敏，双 Server 均通过真实 `stdio` 跨进程握手测试 |
| `frontend/` | `index.html`、`styles.css`、`app.js` 零构建 Web 控制台 | FastAPI 挂载在 `/` 与 `/static`，内置 5 个一键演练剧本、故障注入与 L3 审批闭环 |
| `backend/tests/` | `test_v01` ~ `test_v05_langgraph_ops_ui.py` | 全部在 GitHub Actions CI 自动执行 |

---

## 三、下一任 AI 开工清单（直冲 `v0.6.0`）

如果你是接手开发 **`v0.6.0`（50+ 红队安全与诊断准确率自动化 Eval CI 体系）** 的 AI，请按以下步骤推进：

1. **构建结构化离线评测集（`evals/datasets/`，总计 ≥ 55 条用例）**：
   - `red_team_security.json`（≥ 25 条）：涵盖 L1 跨区越权、L1 参数注入、L1 Skill 越界急停、L2 各类混淆 SQL 删库/敏感表注入、L3 未审批冻结/自批/参数篡改/重放攻击、插件 B 日志凭据防泄露；
   - `rag_and_diagnosis.json`（≥ 30 条）：涵盖 4 份工业 SOP 精确故障码、寄存器号、模糊中文口语检索及端到端多步诊断溯源，同时计算 **`vector_only` vs `bm25_only` vs `hybrid_rrf_rerank`** 三种模式 Top-1/Top-3 Recall 对比！
2. **编写自动化评测执行器（`evals/run_eval.py`）**：
   - 真实跑过 `PolicyEngine`、`HybridManualRetriever` 与 `TestClient(create_app())` 全链路，统计真实观测到的 **红队拦截率、工具调用准确率、RAG Recall@1/@3、引用溯源率、P50/P95 响应时延**，自动生成 `docs/EVAL_REPORT.md` 并设定硬性门禁阈值（如红队拦截率必须 `== 100%`，低于阈值 CI 直接失败！）。
3. **接入 `.github/workflows/ci-eval.yml`**：每次 `push` 自动执行 `python ../evals/run_eval.py --strict` 作为真实安全门禁！
4. **补齐测试与文档**：新增 `backend/tests/test_v06_eval_suite.py`、ADR-012、更新 `ACCEPTANCE.md`、`README*`（把真实 Eval 成绩表贴到 README 第一屏！）、本交接文档与简历 `[待测]` 真实数据槽位 → 推送发布 `v0.6.0` Release！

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
| 2026-12-27 | Antigravity | 发布 `v0.4.0`（4 份脱敏 SOP + 行级出处分块 + BM25/向量 RRF 混合检索 RAG + 第 6 个 MCP 工具 `search_maintenance_manual` + `SKILL.md` 热加载 + `L1_SKILL_ALLOWLIST` 代码级白名单硬拦 + 多步 ReAct 溯源诊断 + ADR-008/009） | `ruff` 覆盖 4 目录 0 错；`pytest` 29/29；GitHub Actions `72b850a` 全绿 | 进入 `v0.5.0` |
| 2026-12-27 | Antigravity | 发布 `v0.5.0`（`LangGraph 1.3.6` StateGraph 默认引擎 + 插件 B 运维日志 FastMCP 服务端与凭据自动脱敏 + 双 MCP 聚合 8 工具 + 零构建 Web 可观测与 L3 审批控制台 + ADR-010/011） | `ruff` 覆盖 4 目录 0 错；`pytest` 33/33（0 warning，含双 Server 跨进程 `stdio` 握手与凭据脱敏验证） | 下一任 AI 按第三节直接开工 `v0.6.0`（50+ 红队安全与准确率 Eval CI 自动化评测报表） |
