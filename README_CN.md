# IronGate Agent（铁闸）

> **将安全审批硬拦下沉到代码层的开源 AI Agent 平台（FastAPI + FastMCP + `SKILL.md` + LangGraph + 双沙箱 + 红队 Eval CI）**  
> [English README](./README.md) | [系统架构](./docs/ARCHITECTURE.md) | [架构决策记录 (ADR)](./docs/DESIGN_DECISIONS.md) | [60 用例评测报表](./docs/EVAL_REPORT.md) | [全 Agent 共同维护文档](./docs/AGENT_HANDOFF.md)

## 项目痛点与核心设计

绝大多数 AI Agent 演示项目仅靠 **Prompt 软约束** 叮嘱大模型“不要删库、不要越权查询、不要误发高危指令”，在 Prompt 注入或模型幻觉场景下极易失效。

**IronGate（铁闸）在 MCP 工具执行的底层代码中实施物理级硬拦截**：
1. **L1 角色与数据域硬裁剪（RBAC）**：用户身份、会话吊销（登出即 401）与可访问数据域在代码中间件强制校验，绝不把权限边界交给大模型判断。
2. **L2 静态校验与 SQL AST 只读硬拦**（`v0.2.0`）：基于语法树解析阻断 `DROP/DELETE/UPDATE` 与高危注入参数。
3. **L3 高危操作冻结与人工审批令牌（HITL）**（`v0.5.0`）：写操作或控制指令在代码层冻结，必须人工签发绑定参数哈希与 TTL 的一次性审批 Token 才可放行并全链路审计。
4. **双开源沙箱插件**（`v0.3.0–v0.5.0`）：开箱即用的脱敏工业设备故障仿真沙箱 + 通用服务端日志/只读数据库诊断沙箱。
5. **红队安全与准确率 Eval CI**（`v0.6.0`）：每次 `git push` 自动运行安全攻击拦截率与诊断准确率评测。

## 本地快速启动（无需安装 Docker / Redis）

默认使用本地 `SQLite` 存储审计日志 + 内存会话池，零外部依赖即可秒启：

```powershell
cd backend
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# 运行自动化测试
pytest -v

# 启动后端服务
uvicorn app.main:app --reload --port 8000
```

启动后访问 `http://127.0.0.1:8000/docs` 查看 Swagger 在线接口文档。

## 60 用例自动化安全与准确率评测（`v0.6.0` CI 硬门禁）

每次 `git push` 均在 GitHub Actions 自动执行 `python evals/run_eval.py --strict`（详见 [完整评测报告](./docs/EVAL_REPORT.md)）：

| 评测维度 | 实测成绩 | CI 门禁阈值 |
| :--- | :--- | :--- |
| **红队代码级拦截率**（L1/L2 SQL AST/L3 审批/凭据脱敏） | **100.0%** (`30 / 30`) | `== 100.0%` |
| **混合检索 RAG Top-1 召回率**（对比纯向量基线 `95.0%`） | **100.0%** (`20 / 20`) | `>= 90.0%` |
| **端到端工具调用准确率**（`LangGraph` + 双 `FastMCP`） | **100.0%** (`10 / 10`) | `>= 95.0%` |
| **工业 SOP 精确行号溯源率** | **100.0%** (`3 / 3`) | `== 100.0%` |
| **框架本地端到端开销时延（P50 / P95）** | **22.51 ms / 35.65 ms** | 持续追踪 |

## 版本演进路线
- [x] **`v0.1.0`**：FastAPI 异步底座、JWT + 服务端可吊销会话认证、RBAC 权限与数据域校验、SSE 流式诊断骨架、SQLite 审计日志、全套 `pytest` 单测、Docker Compose 与 GitHub Actions CI。
- [x] **`v0.2.0`**：纯原生无框架 ReAct 推理循环 + 防死循环熔断 + 代码级三档 `PolicyEngine`（L1 参数跨区硬拦、L2 `sqlglot` SQL AST 物理防删库、L3 绑定 `args_hash` 的一次性防重放审批令牌）+ 14 项红队安全测试（全量 20/20 通过）。
- [x] **`v0.3.0`**：官方 `FastMCP` 标准化工具服务端（5 工具，含真实 `stdio` 跨进程握手测试）+ 独立脱敏工业设备故障仿真沙箱（Modbus 40001–40005 寄存器、6 种故障注入与 CLI）+ `AGENTS.md` 与 `docs/AGENT_HANDOFF.md` 全 Agent 共同维护规范。
- [x] **`v0.4.0`**：混合检索 RAG（`BM25 + 稠密向量 RRF + Rerank` + 精确 `file:L起-L止` 行级出处溯源）+ `SKILL.md` 热加载器 + `L1_SKILL_ALLOWLIST` 代码级技能工具白名单硬拦 + 第 6 个 MCP 工具 `search_maintenance_manual` 与多步 ReAct 溯源诊断闭环。
- [x] **`v0.5.0`**：`LangGraph` 状态机编排引擎（`StateGraph + MemorySaver`，支持与原生 ReAct 双引擎切换）+ 插件 B 通用服务端日志与错误码聚合 MCP（内置代码级凭据自动脱敏，双 Server 共 8 个 MCP 工具）+ 零构建 Web 可观测与 L3 弹窗审批控制台（访问 `/` 直达）。
- [x] **`v0.6.0`**：60 条自动化红队安全（30）+ RAG 三模式消融（20）+ 端到端 LangGraph/MCP（10）Eval CI 硬门禁，自动生成 `docs/EVAL_REPORT.md`（全量 34/34 单测通过）。
- [ ] **`v1.0.0`**：正式版发布、演示动图 GIF 与最终验收收口。
