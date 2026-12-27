# IronGate Agent · 全 Agent 共同维护交接文档

> **最后更新**：2026-12-27  
> **当前版本**：`v0.3.0`（下一里程碑：`v0.4.0`）  
> **远程仓库**：https://github.com/leiw19583-dev/irongate-agent  
> **本地路径**：`d:\claude测试\irongate-agent`（Python 3.11 虚拟环境位于 `backend\.venv`）

---

## 一、版本里程碑总览

| 版本 | 主题 | 状态 | 核心交付物 |
| :--- | :--- | :--- | :--- |
| **`v0.1.0`** | Foundation Gate | ✅ 已发布 + CI 绿 | FastAPI 异步网关、JWT + 可吊销 `SessionStore`（内存/Redis）、L1 RBAC、SSE 流式骨架、SQLite 审计库、Docker Compose、GitHub Actions CI |
| **`v0.2.0`** | Guard & Native ReAct | ✅ 已发布 + CI 绿 | `sqlglot` SQL AST 只读硬拦、L3 绑定 `args_hash` 的一次性防重放审批令牌、三档 `PolicyEngine`、纯原生无框架 `ReActAgentEngine`（含 `Loop Guard`）、14 项红队单测 |
| **`v0.3.0`** | FastMCP & Industrial Sandbox | ✅ 本次交付 | 官方 `mcp 1.30.0` `FastMCP` 服务端（5 工具）、独立脱敏工业设备故障仿真沙箱（4 类设备 + Modbus 40001–40005 + 6 种故障注入 + CLI）、`MCPGuardedToolRegistry`、真实跨进程 `stdio` MCP 握手测试、全 Agent 共同维护文档 |
| **`v0.4.0`** | Hybrid RAG + `SKILL.md` | ⏳ 下一站（优先开工） | 脱敏工业维护手册知识库、**BM25 + 向量语义 RRF 混合检索 + Rerank + 行级出处溯源**（零外部 API Key 可离线跑通，支持外部 Embedding/Rerank 可插拔）、`skills/*/SKILL.md` 声明式技能解析与热加载、新 MCP 检索工具 `search_maintenance_manual` |
| **`v0.5.0`** | LangGraph + 插件 B + Web 控制台 | ⏳ 待开始 | 升级 `LangGraph` 状态机（持久化中断恢复 Interrupt/Resume）、插件 B（服务端日志与只读 DB 排查 MCP）、极简 Web 可观测控制台（SSE 轨迹回放 + L3 一键审批弹窗） |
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
| `backend/app/api/` | `routes_auth.py`、`routes_approval.py`、`routes_sandbox.py`、`routes_stream.py` | 分别负责认证审计、L3 审批、MCP/沙箱故障注入、SSE 流式诊断 |
| `sandboxes/device_sim/` | 独立脱敏工业设备故障仿真沙箱与 CLI | 支持 `CRANE-01`/`CRANE-02`/`GATE-02`/`SILO-08` 与 Modbus 40001–40005 解码 |
| `mcp_servers/industrial_sandbox_mcp.py` | 标准 `FastMCP` 服务端（支持 `stdio` 跨进程启动） | 暴露 5 个工具，已通过官方 `mcp.client.stdio` 跨进程握手测试 |
| `backend/tests/` | `test_v01_foundation.py`、`test_v02_guard_and_react.py`、`test_v03_mcp_and_sandbox.py` | 全部在 GitHub Actions CI 自动执行 |

---

## 三、下一任 AI 开工清单（直冲 `v0.4.0`）

如果你是接手开发 **`v0.4.0`（混合检索 RAG + `SKILL.md` 技能热加载）** 的 AI，请按以下步骤推进：

1. **创建脱敏模拟工业运维规程语料库**：在 `sandboxes/manuals/` 下编写 3–4 份高质量 Markdown 规程文档（如 `crane_undermagnet_sop.md`、`crane_overload_overheat_sop.md`、`silo_air_slide_sop.md`、`gate_comm_recovery_sop.md`），带明确章节号与故障码（`ALM-MAG-001` ~ `ALM-SILO-005`）。
2. **实现 `backend/app/rag/` 混合检索与溯源模块**：
   - 文档分块器（保留文件路径 + 起止行号 `file:L10-L24`）；
   - **BM25 关键词检索**（精准命中 `CRANE-01`、`ALM-MAG-001`、寄存器 `40003` 等精确标识符）；
   - **轻量语义向量检索**（提供零外部依赖的本地 TF-IDF/Hashing 或 `sentence-transformers`/API 可插拔接口，确保 CI 轻量秒跑）；
   - **RRF（Reciprocal Rank Fusion）融合 + 可插拔 Reranker**，返回带**精确出处行号**的 Top-K 片段，并强制要求诊断回复附带引用来源。
3. **实现 `backend/app/core/skill_loader.py` 与 `skills/` 目录**：
   - 创建 `skills/crane-fault-diagnosis/SKILL.md` 与 `skills/db-ops-audit/SKILL.md`（YAML frontmatter 声明 `name`、`allowed_tools`、`default_tier`、`triggers` + Markdown 排查步骤）；
   - 实现热加载与场景路由，将命中的 Skill 约束注入 ReAct 上下文（同时在代码层校验工具白名单）。
4. **通过 FastMCP 暴露新 L1 工具 `search_maintenance_manual(query: str, top_k: int = 3)`**，并补齐 `backend/tests/test_v04_rag_and_skills.py`（重点测试精确故障码检索、BM25 vs 纯向量对比、引用行号完整、Skill 路由与工具白名单生效）。
5. **收尾规范**：补 ADR-008/009 → 跑通 `ruff` + `pytest` → 更新 `docs/ACCEPTANCE.md`、`README*`、本交接文档台账 → 提交并推送 `v0.4.0` Release，确认 CI 绿灯！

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
| 2026-12-27 | Antigravity | 发布 `v0.3.0`（官方 `FastMCP` 5 工具服务端 + 独立脱敏工业设备故障仿真沙箱 + `MCPGuardedToolRegistry` + 跨进程 `stdio` 握手测试 + 建立 `AGENTS.md` 与本交接文档） | `ruff` 覆盖 4 目录 0 错；`pytest` 24/24（含真实跨进程 `stdio` MCP 握手）；CLI 实测通过 | 下一任 AI 按第三节直接开工 `v0.4.0`（混合检索 RAG + `SKILL.md`） |
