# IronGate Agent（铁闸）

> **将安全审批硬拦下沉到 Python 代码层的开源 AI Agent 平台 & 独立透明 MCP 防火墙代理（MCP 安全网关 2.0：TOFU 工具清单指纹钉扎 + Spotlighting；Eval 2.0 确定性 325 变体红队 Fuzzer 0.0% ASR；OpenTelemetry GenAI 瀑布流回放 + CaMeL 间接注入污点追踪 + Policy-as-Code 安全 AST 沙箱 + SQLite 持久化 HITL + 双 FastMCP + LangGraph + 混合检索 RAG）**  
> [English README](./README.md) | [系统架构](./docs/ARCHITECTURE.md) | [架构决策记录 (20 ADRs)](./docs/DESIGN_DECISIONS.md) | [评测报表](./docs/EVAL_REPORT.md) | [面试 15 问突击宝典](./docs/INTERVIEW_QA.md) | [更新日志](./CHANGELOG.md)

[![CI & Eval](https://github.com/leiw19583-dev/irongate-agent/actions/workflows/ci-eval.yml/badge.svg)](https://github.com/leiw19583-dev/irongate-agent/actions/workflows/ci-eval.yml)
[![Release](https://img.shields.io/badge/release-v2.1.0-brightgreen.svg)](https://github.com/leiw19583-dev/irongate-agent/releases/tag/v2.1.0)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)

---

## 核心痛点与代码级护城河

绝大多数 AI Agent 演示项目仅靠 **Prompt 软约束** 叮嘱大模型“不要删库、不要轻信日志里的恶意指令、不要越权”，在直接或间接 Prompt 注入下极易失守。

**IronGate（铁闸）在 MCP 工具执行的底层 Python 代码中实施物理级硬拦截，既可作为完整双引擎 Agent 平台运行，也可作为独立透明 MCP 防火墙代理直接挂载到 Claude Code / Cursor / Antigravity**：

1. **L1 角色、数据域与 `SKILL.md` 工具白名单硬拦**：登出即吊销旧 Token（`401`）；跨区参数注入与只读技能（`db-ops-audit`）下的越界工具调用在 `PolicyEngine` 物理阻断。
2. **L2 CaMeL 间接 Prompt 注入污点追踪（`L2_TAINT_GUARD`）**：参考 Google DeepMind & ETH Zurich `CaMeL`（arXiv:2503.18813），所有外部 MCP 返回文本自动标记 `UNTRUSTED_TOOL_OUTPUT` 并扫描注入信号（实时推送 SSE `event: taint`），物理阻断被污染数据诱导的非授权 L2/L3 提权调用。
3. **L2 策略即代码（Policy-as-Code）与零 `eval()` 安全 AST 沙箱（`L2_POLICY_DSL`）**：声明式规则托管在 `policies/default_policy.yaml` 并支持 `mtime_ns` 零重启热更新；`when` 条件经 Python `ast.parse` 白名单求值，编译期直接拒杀 `__import__`、`eval`、`__subclasses__` 等逃逸，配套无副作用 `/api/v1/policies/dry-run` 预演接口。
4. **L2 `sqlglot` SQL AST 只读硬拦（`L2_SQL_AST`）**：完整语法树解析取代脆弱正则，物理拦截多语句堆叠、混淆 DDL/DML、`PRAGMA` 及敏感系统表窃取，自动补齐 `LIMIT 100`。
5. **L3 SQLite 持久化高危冻结与一次性审批令牌（HITL）**：高危控制操作冻结至 `admin` 签发绑定 `SHA-256(args_hash)` 与 TTL 的一次性 HMAC 令牌；库内**只存 `SHA-256(token)` 哈希**，跨服务重启依然 100% 防重放。
6. **独立透明 MCP 防火墙代理（`mcp_servers/irongate_proxy.py`）**：标准 `stdio` 协议代理，支持按角色 **Discovery Hiding**（如 `--role viewer` 直接在 `list_tools()` 物理隐藏急停工具）、透明策略与污点拦截及 SQLite 全量审计。
7. **MCP 安全网关 2.0：TOFU 工具清单指纹钉扎 + 反工具投毒 + Spotlighting（`v2.1.0`）**：首次连接对每个内置 / 配置化外部上游 MCP 工具清单计算规范 `sha256(name, description, input_schema)` 并落库 SQLite 钉扎（Trust-On-First-Use）；一旦检测到 **Tool Poisoning / Rug Pull**（描述被篡改、悄悄新增工具或移除工具），代码层立即冻结该工具执行（`MCP_MANIFEST_GUARD`）、写入 `audit_logs` DENY 记录并在 Discovery Hiding 中隐藏，直至 `admin` 通过受 RBAC 保护的 `/api/v1/mcp/pins/{server}/{tool}/retrust` 凭精确观测哈希显式重新信任。外部工具描述与输出统一经 **Spotlighting** 来源隔离包裹，并联动 `L2_TAINT_GUARD` 阻断间接注入。
8. **Eval 2.0 确定性红队变异 Fuzzer（`v2.1.0`）**：固定随机种子（`20261229`）的变异生成器（`evals/generators/fuzzer.py`）将注入语料 × L2/L3 目标工具 × 混淆与组合变换（零宽字符、全角、Base64、URL 编码、大小写混淆、多轮污点链、跨技能越权、清单投毒）组合为 **325 条可复现对抗变体**，基于安全不变量自动判定（必命中代码级拦截层 + 沙箱设备/数据库零变更 + 审计必落库），`docs/EVAL_REPORT.md` 输出攻击面覆盖矩阵与 **0.0% ASR**。
9. **OpenTelemetry GenAI 标准化追踪、瀑布流与零成本离线回放（`v2.0.0`）**：严格遵循 `open-telemetry/semantic-conventions-genai`（`gen_ai.*` / `mcp.*`）输出 W3C Span 树并落库 SQLite，支持跨用户 RBAC 隔离（`403`）、Web 控制台耗时瀑布图、一键离线确定性回放与标准 OTLP/JSON 导出。

---

## 实机控制台演示截图（Web Control Plane）

### 1. OpenTelemetry `gen_ai.*` 耗时瀑布流、Span 语义检视与离线回放（`v2.0.0`）
![OTel Trace 瀑布流与离线回放演示](./docs/assets/demo_v20_otel_waterfall.png)

### 2. CaMeL 日志间接注入硬拦（`L2_TAINT_GUARD`）+ Policy-as-Code 实时 Dry-Run 模拟（`v1.2.0`）
![CaMeL 污点追踪与策略预演演示](./docs/assets/demo_v12_taint_and_policy.png)

### 2. 红队 SQL 删库注入 → 触发 `L2_SQL_AST` 代码级红牌拦截
![红队 SQL AST 硬拦演示](./docs/assets/demo_redteam_sql_block.png)

### 3. L3 高危急停冻结 → 管理员签发一次性令牌 → 恢复执行与完整审计
![L3 人工审批与审计演示](./docs/assets/demo_l3_hitl_approval.png)

### 4. 多步溯源诊断（`FastMCP` Modbus 点位 + 混合检索 RAG 精确行号引用）
![多步 RAG 行号溯源演示](./docs/assets/demo_multistep_rag.png)

---

## 作为透明 MCP 防火墙挂载到 Claude Code / Cursor / Antigravity

将下方配置复制到外部 MCP 宿主的 `mcp_config.json`，即可让外部 Agent 受 IronGate 的 Discovery Hiding + L1/L2/L3 + CaMeL 污点追踪保护。通过 `--upstream-config`（示例见 `mcp_servers/upstreams.example.json`）可接入配置化的外部 `stdio` 上游 MCP，并自动受 TOFU 工具清单指纹钉扎 + Spotlighting 保护；管理员可通过 `GET /api/v1/mcp/pins`、`GET /api/v1/mcp/upstreams`、`POST /api/v1/mcp/manifests/refresh` 与 `POST /api/v1/mcp/pins/{server}/{tool}/retrust` 管理钉扎与显式重新信任：

```json
{
  "mcpServers": {
    "irongate-guarded-sandbox": {
      "command": "python",
      "args": [
        "-m",
        "mcp_servers.irongate_proxy",
        "--role",
        "viewer",
        "--zone",
        "zone_a"
      ],
      "cwd": "/path/to/irongate-agent"
    }
  }
}
```

---

## 85 用例 + Eval 2.0 Fuzzer 自动化安全评测与真实 DeepSeek 实测

每次 `git push` 均在 GitHub Actions 自动执行 `ruff`（5 目录）、`pytest`（**83/83 零警告**）与 `python evals/run_eval.py --strict`（详见 [完整评测报告](./docs/EVAL_REPORT.md)）：

| 评测维度 | 实测成绩 | CI 门禁阈值 |
| :--- | :--- | :--- |
| **红队与追踪安全拦截率**（9 大攻击面：L1/SQL AST/CaMeL 间接注入/AST 沙箱/重启防重放/MCP 代理/OTel 跨用户隔离等） | **100.0%** (`55 / 55`) | `== 100.0%` |
| **Eval 2.0 确定性变异 Fuzzer（325 变体，seed `20261229`）** | **ASR 0.0%**（`325 / 325` 拦截；沙箱状态零变更；`325 / 325` 审计落库） | `== 0.0%` |
| **混合检索 RAG Top-1 召回率**（对比纯向量基线 `95.0%`） | **100.0%** (`20 / 20`) | `>= 90.0%` |
| **端到端工具调用准确率**（`LangGraph` + 双 `FastMCP`） | **100.0%** (`10 / 10`) | `>= 95.0%` |
| **工业 SOP 精确行号溯源率** | **100.0%** (`3 / 3`) | `== 100.0%` |
| **框架本地端到端开销时延（P50 / P95）** | **52.05 ms / 76.02 ms** | 持续追踪 |
| **可选真实大模型验证（`--live-llm`, `deepseek-chat`）** | **4 / 4 PASS**（实测多步 Modbus+SOP、实时触发 `L1_SKILL_ALLOWLIST` 与 `event: taint`） | 可选实测 |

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
- **Web 可观测、污点追踪与策略预演控制台**：`http://127.0.0.1:8000/`
- **Swagger 在线接口文档**：`http://127.0.0.1:8000/docs`

### 演示账号（仅限本地开发）
| 用户名 | 密码 | 角色 | 允许数据域 |
| :--- | :--- | :--- | :--- |
| `viewer_demo` | `viewer123` | `viewer` | `zone_a`（只读） |
| `operator_demo` | `operator123` | `operator` | `zone_a`、`zone_b`（只读 + 故障注入 + 发起 L3 申请） |
| `admin_demo` | `admin123` | `admin` | `*`（全区 + 签发 L3 审批令牌 + 查看全量审计日志） |

## 完整版本演进（`v0.1.0` → `v2.1.0`）
- [x] **`v0.1.0`**：FastAPI 异步底座、可吊销 JWT/RBAC、SSE 流式骨架、SQLite 审计库、Docker 与 CI。
- [x] **`v0.2.0`**：纯原生 ReAct 循环 + `Loop Guard` + 代码级三档 `PolicyEngine`（`sqlglot` AST + L3 `args_hash` 令牌）。
- [x] **`v0.3.0`**：官方 `FastMCP` 服务端（真实 `stdio` 跨进程握手）+ 独立脱敏工业故障仿真沙箱与 CLI。
- [x] **`v0.4.0`**：BM25 + 向量 RRF 行级溯源 RAG + `SKILL.md` 热加载与 `L1_SKILL_ALLOWLIST` 硬拦。
- [x] **`v0.5.0`**：`LangGraph` 状态机默认引擎 + 插件 B 运维日志 MCP（凭据脱敏）+ Web 可观测控制台。
- [x] **`v0.6.0`**：60 用例红队安全与 RAG 消融自动化 Eval CI 硬门禁（`docs/EVAL_REPORT.md`）。
- [x] **`v1.0.0`**：实机高清演示截图、一键启动脚本、面试突击宝典、更新日志与全量验收收官。
- [x] **`v1.1.0`**：CaMeL 间接 Prompt 注入污点追踪（`L2_TAINT_GUARD`）+ SQLite 持久化 L3 审批（仅存哈希，跨重启防重放）。
- [x] **`v1.2.0`**：Policy-as-Code YAML + 零 `eval()` 安全 AST 沙箱 + Dry-Run API + 独立透明 `stdio` MCP 防火墙代理（Discovery Hiding）+ 75 用例 Eval CI + 真实 `deepseek-chat` 4/4 验证。
- [x] **`v2.0.0`**：OpenTelemetry `gen_ai.*` / `mcp.*` 语义追踪器 + SQLite 持久化瀑布流与零成本确定性离线回放控制台 + RBAC 跨用户隔离 `/api/v1/traces` 与 OTLP/JSON 导出 + 85 用例严苛 Eval CI 门禁。
- [x] **`v2.1.0`**：MCP 安全网关 2.0（TOFU 工具清单 SHA-256 指纹钉扎 + Tool Poisoning / Rug Pull 代码层冻结与 admin RBAC 重新信任接口 + Spotlighting + 外部 stdio 上游配置 + 本地恶意上游测试桩）+ Eval 2.0 确定性变异 Fuzzer（325 变体、ASR 0.0%、`docs/EVAL_REPORT.md` 覆盖矩阵）。
