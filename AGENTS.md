# AGENTS.md — IronGate Agent 跨 AI 协作与开发铁律

> **适用对象**：所有接手本仓库的 AI Agent（Gemini、Claude Code、Codex、Cursor、Antigravity 等）。  
> **强制规定**：在修改任何代码、提交 Commit 或发布 Release 之前，必须先阅读本文件与 [`docs/AGENT_HANDOFF.md`](./docs/AGENT_HANDOFF.md)。

---

## 1. 项目定位（绝对不可跑偏）

- **仓库**：`leiw19583-dev/irongate-agent`（100% 公开 MIT 开源项目）
- **核心价值**：一个把安全审批硬拦下沉到 Python 代码层的 AI Agent 平台（FastAPI + 官方 FastMCP + `SKILL.md` + LangGraph + 混合检索 RAG + 双开源沙箱 + 红队安全 Eval CI）。
- **目标用途**：用于作者 2027 年春招实习与秋招求职的旗舰级开源 Proof-of-Work 作品，需兼顾 **AI 应用/Agent 工程岗、AI Native Builder 岗与工业/物流数字化开发岗** 的深度代码级面试审查。

---

## 2. 不可妥协的 6 条工程红线

1. **严格脱敏与隐私红线**：
   - 本仓库为 **公开开源项目**，严禁写入任何外部私有项目名称、真实客户名、真实图纸/点位表、内网 IP、SSH 凭据、API Key、密码或个人敏感信息。
   - 所有工业/仓储设备数据、维护手册、数据库样例必须是 100% 原创合成的通用脱敏数据。
2. **代码级安全硬拦不可降级**：
   - L1（RBAC 角色 + 数据域 + 参数防跨区覆盖）、L2（`sqlglot` SQL AST 只读解析 + 表白名单）、L3（高危写控物理冻结 + 绑定 `args_hash` 的一次性防重放审批令牌）必须在 Python 代码层强制执行，**严禁退化为 Prompt 软约束或正则表达式黑名单**。
3. **本机零外部依赖可运行**：
   - 本地开发环境默认不依赖 Docker、外部 Redis 或付费大模型 API Key（默认 SQLite + `InMemorySessionStore` + 离线确定性 Mock / 局部开源检索），同时保留环境变量无缝接入 Redis 与 OpenAI/DeepSeek 兼容真模型。
4. **验证门禁（不绿不提）**：
   - 每次提交前必须在 `backend/` 下运行以下全部命令并确保 **0 错全通过**：
     ```powershell
     .\.venv\Scripts\python.exe -m ruff check app tests ..\sandboxes ..\mcp_servers
     .\.venv\Scripts\python.exe -m pytest -v
     ```
   - 不得伪造测试通过结果，不得删除或弱化既有红队断言。
5. **版本与文档同步**：
   - 每个里程碑（`v0.x.0`）必须同步更新：`backend/app/__init__.py`、`backend/app/config.py`、`README.md`、`README_CN.md`、`docs/ACCEPTANCE.md`、`docs/DESIGN_DECISIONS.md`（关键架构取舍写 ADR），并打 Git Annotated Tag + 发布 GitHub Release。
6. **强制交接更新**：
   - **每次任务完成或中断前**，必须在 [`docs/AGENT_HANDOFF.md`](./docs/AGENT_HANDOFF.md) 底部「作业交接台账」按既定格式追加本次已完成事项、验证结果、已知风险和下一任 AI 的精确开工指令。

---

## 3. 接手 AI 的标准开工顺序

1. 读本文件 `AGENTS.md`；
2. 读 `docs/AGENT_HANDOFF.md`（掌握当前最新版本号、模块地图、未完成项与下一个里程碑任务）；
3. 读 `docs/DESIGN_DECISIONS.md`（避免推翻已拍板的架构取舍）；
4. 运行一次 `ruff` + `pytest` 确认基线全绿后再动代码；
5. 任务完成后追加 `docs/AGENT_HANDOFF.md` 台账，做语义化 Commit，推送并确认 GitHub Actions CI 全绿。
