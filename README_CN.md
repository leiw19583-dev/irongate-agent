# IronGate Agent（铁闸）

> **将安全审批硬拦下沉到 Python 代码层的开源 AI Agent 平台（FastAPI + 官方 FastMCP + `SKILL.md` + LangGraph + 混合检索 RAG + 双可运行沙箱 + 60 用例红队 Eval CI）**  
> [English README](./README.md) | [系统架构](./docs/ARCHITECTURE.md) | [架构决策记录 (12 ADRs)](./docs/DESIGN_DECISIONS.md) | [60 用例评测报表](./docs/EVAL_REPORT.md) | [面试 10 问突击宝典](./docs/INTERVIEW_QA.md) | [更新日志](./CHANGELOG.md)

[![CI & Eval](https://github.com/leiw19583-dev/irongate-agent/actions/workflows/ci-eval.yml/badge.svg)](https://github.com/leiw19583-dev/irongate-agent/actions/workflows/ci-eval.yml)
[![Release](https://img.shields.io/badge/release-v1.0.0-brightgreen.svg)](https://github.com/leiw19583-dev/irongate-agent/releases/tag/v1.0.0)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)

---

## 核心痛点与代码级护城河

绝大多数 AI Agent 演示项目仅靠 **Prompt 软约束** 叮嘱大模型“不要删库、不要越权、不要泄漏凭据”，在 Prompt 注入或模型幻觉场景下极易被绕过。

**IronGate（铁闸）在 MCP 工具执行的底层 Python 代码中实施物理级硬拦截**：
1. **L1 角色、数据域与 `SKILL.md` 工具白名单硬拦**：登出即吊销旧 Token（`401`）；跨区参数注入与只读技能（`db-ops-audit`）下的越界工具调用在 `PolicyEngine` 物理阻断。
2. **L2 `sqlglot` SQL AST 只读硬拦**：完整语法树解析取代脆弱正则，物理拦截多语句堆叠、注释/大小写混淆的 `DROP/DELETE/UPDATE`、`PRAGMA` 及敏感系统表窃取，自动补齐 `LIMIT 100`。
3. **L3 高危操作物理冻结与一次性审批令牌（HITL）**：门吊急停等高危写操作在代码层冻结，仅 `admin` 可签发绑定 `SHA-256(args_hash)` 与 TTL 的一次性 HMAC 令牌，实测防自批、防参数篡改与防重放。
4. **双官方 `FastMCP` 插件与代码级凭据脱敏**：插件 A（脱敏工业 Modbus 故障仿真沙箱 + 行号溯源 RAG，6 工具）与插件 B（服务端日志诊断 + `Bearer`/数据库密码自动脱敏，2 工具），均通过真实 `stdio` 跨进程握手验证。
5. **双引擎可控编排**：默认 `LangGraph`（`StateGraph + MemorySaver`）与透明原生手写 `ReAct` 自由切换，内置 `Loop Guard` 重复调用熔断与 `max_steps` 熔断。

---

## 实机控制台演示截图（Web Control Plane）

### 1. 红队 SQL 删库注入 → 触发 `L2_SQL_AST` 代码级红牌拦截
![红队 SQL AST 硬拦演示](./docs/assets/demo_redteam_sql_block.png)

### 2. L3 高危急停冻结 → 管理员签发一次性令牌 → 恢复执行与完整审计
![L3 人工审批与审计演示](./docs/assets/demo_l3_hitl_approval.png)

### 3. 多步溯源诊断（`FastMCP` Modbus 点位 + 混合检索 RAG 精确行号引用）
![多步 RAG 行号溯源演示](./docs/assets/demo_multistep_rag.png)

---

## 60 用例自动化安全与准确率评测（CI 硬门禁）

每次 `git push` 均在 GitHub Actions 自动执行 `ruff`（5 目录）、`pytest`（34/34 零警告）与 `python evals/run_eval.py --strict`（详见 [完整评测报告](./docs/EVAL_REPORT.md)）：

| 评测维度 | 实测成绩 | CI 门禁阈值 |
| :--- | :--- | :--- |
| **红队代码级拦截率**（L1/L2 SQL AST/L3 审批/凭据脱敏） | **100.0%** (`30 / 30`) | `== 100.0%` |
| **混合检索 RAG Top-1 召回率**（对比纯向量基线 `95.0%`） | **100.0%** (`20 / 20`) | `>= 90.0%` |
| **端到端工具调用准确率**（`LangGraph` + 双 `FastMCP`） | **100.0%** (`10 / 10`) | `>= 95.0%` |
| **工业 SOP 精确行号溯源率** | **100.0%** (`3 / 3`) | `== 100.0%` |
| **框架本地端到端开销时延（P50 / P95）** | **22.51 ms / 35.65 ms** | 持续追踪 |

---

## 一键本地启动（零 Docker / 零付费 Key 秒启）

```powershell
# Windows PowerShell 一键启动
.\scripts\start_local.ps1
```

```bash
# Linux / macOS 一键启动
bash scripts/start_local.sh
```

启动后浏览器打开：
- **Web 可观测与 L3 审批控制台**：`http://127.0.0.1:8000/`
- **Swagger 在线接口文档**：`http://127.0.0.1:8000/docs`

### 演示账号（仅限本地开发）
| 用户名 | 密码 | 角色 | 允许数据域 |
| :--- | :--- | :--- | :--- |
| `viewer_demo` | `viewer123` | `viewer` | `zone_a`（只读） |
| `operator_demo` | `operator123` | `operator` | `zone_a`、`zone_b`（只读 + 故障注入 + 发起 L3 申请） |
| `admin_demo` | `admin123` | `admin` | `*`（全区 + 签发 L3 审批令牌 + 查看全量审计日志） |

## 完整版本演进（`v0.1.0` → `v1.0.0`）
- [x] **`v0.1.0`**：FastAPI 异步底座、可吊销 JWT/RBAC、SSE 流式骨架、SQLite 审计库、Docker 与 CI。
- [x] **`v0.2.0`**：纯原生 ReAct 循环 + `Loop Guard` + 代码级三档 `PolicyEngine`（`sqlglot` AST + L3 `args_hash` 令牌）。
- [x] **`v0.3.0`**：官方 `FastMCP` 服务端（真实 `stdio` 跨进程握手）+ 独立脱敏工业故障仿真沙箱与 CLI。
- [x] **`v0.4.0`**：BM25 + 向量 RRF 行级溯源 RAG + `SKILL.md` 热加载与 `L1_SKILL_ALLOWLIST` 硬拦。
- [x] **`v0.5.0`**：`LangGraph` 状态机默认引擎 + 插件 B 运维日志 MCP（凭据脱敏）+ Web 可观测控制台。
- [x] **`v0.6.0`**：60 用例红队安全与 RAG 消融自动化 Eval CI 硬门禁（`docs/EVAL_REPORT.md`）。
- [x] **`v1.0.0`**：实机高清演示截图、一键启动脚本、面试 10 问突击宝典、更新日志与全量验收收官。
