# IronGate Agent · 全 Agent 共同维护交接文档

> **最后更新**：2026-12-29  
> **当前版本**：`v2.1.0`（MCP 安全网关 2.0：TOFU 工具清单指纹钉扎 + Tool Poisoning/Rug Pull 代码层冻结 + Spotlighting + 配置化外部 stdio 上游；Eval 2.0 确定性 325 变体红队 Fuzzer ASR 0.0%；OTel 瀑布流回放 + CaMeL 污点 + Policy-as-Code + 85 精选用例）  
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
| **`v0.5.0`** | LangGraph + 插件 B + Web 控制台 | ✅ 已发布 + CI 绿 | `langgraph 1.3.6` `StateGraph + MemorySaver` 默认状态机（支持与原生 ReAct 双引擎切换）、插件 B 独立 `FastMCP` 日志诊断服务端（含代码级凭据脱敏，双 Server 共 8 个 MCP 工具）、零构建 Web 可观测与 L3 一键审批控制台（挂载在 `/`） |
| **`v0.6.0`** | Red-Team & Accuracy Eval CI | ✅ 已发布 + CI 绿 | 60 条结构化评测集（30 红队 + 20 RAG 三模式消融 + 10 端到端 LangGraph/MCP）、`evals/run_eval.py --strict` 接入 GitHub Actions 硬门禁、自动生成 `docs/EVAL_REPORT.md`（并真实捕获修复 1 处 Skill 路由冲突 Bug） |
| **`v1.0.0`** | Release & Showcase | ✅ 已发布 + CI 绿 | 修复直启路径、实机抓取 3 张 2x 高清 Web 控制台演示图嵌入双语首页 README、新增一键启动脚本（`scripts/start_local.ps1/.sh`）、`CHANGELOG.md`、`CONTRIBUTING.md` 及面试突击宝典 `docs/INTERVIEW_QA.md` |
| **`v1.1.0`** | CaMeL Taint & Durable HITL | ✅ 已发布 + CI 绿 | CaMeL 风格外部数据污点追踪（`taint_tracker.py`、`L2_TAINT_GUARD`、SSE `event: taint`）、SQLite `l3_approvals` 持久化存储（仅存 `SHA-256(token)` 哈希，跨 3 次重启防重放实证）、标准多轮 OpenAI/DeepSeek Function Calling 协议升级、ADR-013/014 |
| **`v1.2.0`** | Policy-as-Code & MCP Proxy | ✅ 已发布 + CI 绿 | 声明式 YAML 策略（`policies/default_policy.yaml`）+ 零 `eval()` 安全 Python AST 白名单求值器（`policy_dsl.py` 热加载）、`/api/v1/policies` 与 Dry-Run 模拟接口、独立透明 `stdio` MCP 防火墙代理（`mcp_servers/irongate_proxy.py`，按角色 Discovery Hiding + 审计）、Web 控制台污点与 Dry-Run 升级、75 用例 Eval 门禁 + 真实 `deepseek-chat` 4/4 端到端验证、ADR-015/016 |
| **`v2.0.0`** | OTel GenAI Waterfall & Replay | ✅ 已发布 | OpenTelemetry `gen_ai.*` / `mcp.*` 语义 Span 追踪（`otel_tracer.py`，桥接 `opentelemetry-api` + SQLite `trace_runs`/`trace_spans` 持久化 + 标准 OTLP/JSON 导出）、双引擎全阶段耗时打点、RBAC 跨用户隔离 `/api/v1/traces` 接口、Web 控制台 **Trace Waterfall 瀑布图 + 零成本确定性离线回放**、85 用例红队与追踪评测 CI 门禁、ADR-017 与面试 Q13 |
| **`v2.1.0`** | MCP Gateway 2.0 & Eval 2.0 Fuzzer | ✅ 独立审查加固后发布 + CI 验证 | MCP 安全网关 2.0（`manifest_guard.py` TOFU `sha256(name, description, input_schema)` SQLite 指纹钉扎、Tool Poisoning / Rug Pull 与重名遮蔽代码层冻结 + `audit_logs` DENY、admin RBAC 重新信任接口、`upstream_gateway.py` 配置化外部 stdio 上游先校验后调用与敏感环境变量剥离、`spotlighting.py` 大小写/空白无关外部描述/输出来源隔离包裹、`malicious_upstream_stub.py` 本地恶意上游测试桩）、Eval 2.0 确定性 325 变体变异 Fuzzer（seed `20261229`、安全不变量判定、ASR 0.0% 覆盖矩阵）、污点检测抗混淆与多行/复合修饰词加固、双引擎冻结态与 L3 令牌保护联动、90 项测试、ADR-018/019/020 与面试 Q14/Q15 |

---

## 二、当前代码模块地图（截至 `v2.1.0`）

| 路径 | 职责 | 关键注意事项 |
| :--- | :--- | :--- |
| `backend/app/main.py` | 应用工厂 `create_app()`、依赖注入与中间件 | 支持测试注入独立 `Settings` / `SessionStore` / `LLMClient` |
| `backend/app/auth/rbac.py` | 角色权限矩阵（`viewer`/`operator`/`admin`）、PBKDF2 密码校验、L1 scope 校验 | 严禁把权限判断下放给 Prompt |
| `backend/app/auth/security.py` | JWT 签发/验签 + `SessionStore` 吊销核验 | 登出后 `jti` 立刻失效返回 401 |
| `backend/app/guard/sql_ast_guard.py` | `sqlglot` AST 只读 SQL 硬拦（L2） | 禁止多语句、禁止 DDL/DML/PRAGMA、敏感表黑名单、业务表白名单、自动补 `LIMIT 100` |
| `backend/app/guard/approval_store.py` | L3 一次性审批令牌与防篡改/防重放存储 | 绑定 `SHA-256(tool_name, zone_scope, tool_args)` + TTL + `CONSUMED` 单次核销 |
| `backend/app/guard/policy_engine.py` | 统一三档代码级拦截器（L1 RBAC/Skill → L2 CaMeL 污点/YAML DSL/SQL AST → L3 持久化 HITL） | 所有工具执行前必经此门禁并全量写入 `audit_logs` |
| `backend/app/guard/taint_tracker.py` | CaMeL 数据来源污点追踪与间接注入检测（`L2_TAINT_GUARD`）；抗混淆归一化（零宽剥离 / NFKC 全角折叠 / percent 与 Base64 载荷解码） | 外部工具输出自动打标 `UNTRUSTED_TOOL_OUTPUT`，阻断非用户授权的高危提权 |
| `mcp_servers/manifest_guard.py` | TOFU 工具清单指纹钉扎（`sha256(canonical(name, description, input_schema))`）SQLite `mcp_manifest_pins` / `mcp_manifest_events`；Tool Poisoning / Rug Pull 冻结与 admin 显式重新信任（`retrust` 精确哈希校验 + revision 递增）及命令行 | 篡改 / 已钉扎服务器新增流氓工具 / 工具移除均触发 `MCP_MANIFEST_GUARD` 冻结并写 `audit_logs` DENY |
| `mcp_servers/upstream_config.py` & `upstream_gateway.py` | 配置化外部 `stdio` 上游 MCP 接入（`--upstream-config` / `IRONGATE_MCP_UPSTREAM_CONFIG_PATH`，示例 `upstreams.example.json`）+ 同会话先 `list_tools` 校验指纹后 `call_tool` 防 TOCTOU | 外部工具风险等级仅来自本地配置；内置双 FastMCP 零配置保持可用；外部输出自动 Spotlighting 包裹 |
| `mcp_servers/spotlighting.py` | 外部工具 description / output 的 `<external-tool-metadata>` / `<external-tool-output>` 来源隔离包裹与边界标签转义 | 与 Discovery Hiding 和 `L2_TAINT_GUARD` 联动 |
| `mcp_servers/malicious_upstream_stub.py` | 本地合成「恶意上游 MCP」测试桩（`clean` / `poisoned_output` / `rugpull`，支持 `--mode-file` 动态切换） | 仅用于测试与红队演示，数据完全脱敏合成 |
| `backend/app/api/routes_mcp.py` | 受 admin RBAC 保护的 `/api/v1/mcp/pins`、`/api/v1/mcp/upstreams`、`/api/v1/mcp/manifests/refresh`、`/api/v1/mcp/pins/{server}/{tool}/retrust` | 非 admin 返回 403 并记 DENY 审计；retrust 必须提交精确 `last_seen_hash` |
| `evals/generators/fuzzer.py` | Eval 2.0 固定 seed `20261229` 确定性红队变异生成器（注入语料 × L2/L3 工具 × 混淆/组合变换）与安全不变量判定器 | 325 变体覆盖 10 攻击面；门禁要求 `total>=300`、`ASR==0.0%`、沙箱状态 unchanged、审计必落库 |
| `backend/app/guard/policy_dsl.py` & `policies/default_policy.yaml` | 零 `eval()` 安全 Python AST 白名单策略引擎 + YAML 热加载 | 解析期直接拒绝 `ast.Call`/双下划线逃逸，支持 `/api/v1/policies/dry-run` 预演 |
| `mcp_servers/irongate_proxy.py` | 独立透明 `stdio` MCP 安全代理网关 | 供 Claude Code / Cursor / Antigravity 直接挂载，支持按角色 Discovery Hiding + 统一拦截审计 |
| `backend/app/core/mcp_adapter.py` | 官方 `FastMCP` 适配器 `MCPGuardedToolRegistry` | 把 L1/L2/L3 风险元数据绑定到 MCP 工具并统一解码 `FastMCP.call_tool` |
| `backend/app/core/react_loop.py` | 原生异步 ReAct 循环引擎 | 含重复调用 `Loop Guard` 与 `max_steps` 熔断 |
| `backend/app/core/llm_client.py` | `RuleBasedMockLLMClient` & `OpenAICompatibleLLMClient` | 离线确定性 Mock 保障 CI 0 成本可复现 |
| `backend/app/core/skill_loader.py` | `skills/*/SKILL.md` YAML 解析、mtime 热加载与触发词路由 | 产出的 `allowed_tools` 强制传入 `PolicyEngine` 做 `L1_SKILL_ALLOWLIST` 硬拦 |
| `backend/app/rag/` | `chunker.py`（行级分块）与 `hybrid_retriever.py`（BM25 + 向量 RRF + Rerank） | 零外部依赖可离线秒跑，`BaseEmbedder` 支持无缝替换远程 Embedding API |
| `backend/app/api/` | `routes_auth.py`、`routes_approval.py`、`routes_sandbox.py`、`routes_knowledge.py`、`routes_stream.py` | 分别负责认证审计、L3 审批、MCP/沙箱故障注入、RAG/Skill 查询、SSE 流式诊断 |
| `sandboxes/device_sim/` & `sandboxes/manuals/` | 独立脱敏工业设备故障仿真沙箱 + 4 份脱敏 SOP 规程手册 | 支持 `CRANE-01`/`CRANE-02`/`GATE-02`/`SILO-08`、Modbus 40001–40005 与行级出处检索 |
| `skills/*/SKILL.md` | `crane-fault-diagnosis`、`db-ops-audit` 声明式技能规范 | `db-ops-audit` 严格锁定为只读 L1/L2 工具白名单 |
| `backend/app/core/graph_agent.py` | 官方 `LangGraph` 状态机引擎（`select_skill -> plan -> guard -> execute_mcp`） | 接入 `MemorySaver` 检查点，默认引擎，支持 `engine="native_react"` 切换对照；运行时原语复用 `agent_runtime.py` |
| `backend/app/core/agent_runtime.py` | 双引擎共享运行时（技能路由、Loop Guard 指纹、守卫 Span、MCP 执行与 CaMeL 污点传播、SSE 事件负载构造） | 任何跨引擎安全语义改动只需改此模块，并保持 `engine` / `mcp_server` 字段差异 |
| `backend/app/storage/sqlite_utils.py` | 统一 SQLite 连接助手（Row 工厂、`busy_timeout=5000`、文件库 WAL） | 审计库 / L3 审批库 / Trace 库共用，保障并发流式写入稳定 |
| `mcp_servers/industrial_sandbox_mcp.py` & `ops_diagnostics_mcp.py` | 双独立 `FastMCP` 服务端（插件 A 6 工具 + 插件 B 2 工具） | 插件 B 内置代码级 `redact_secrets` 凭据脱敏，双 Server 均通过真实 `stdio` 跨进程握手测试 |
| `frontend/` | `index.html`、`styles.css`、`app.js` 零构建 Web 控制台 | FastAPI 挂载在 `/` 与 `/static`，内置 5 个一键演练剧本、故障注入与 L3 审批闭环；SSE 解析具备分块/CRLF/异常帧容错 |
| `backend/app/observability/otel_tracer.py` & `routes_traces.py` | OpenTelemetry `gen_ai.*` / `mcp.*` 语义 Span 追踪、SQLite 持久化、OTLP/JSON 导出与跨用户 RBAC 隔离 | 每次流式执行自动透传 `X-Trace-ID`，支持 Waterfall 耗时归因与零 LLM 成本离线回放；`finalize` 幂等并区分 `error`/`cancelled` |
| `evals/` | `datasets/*.json`（85 条精选用例）+ `generators/fuzzer.py`（325 条确定性变异变体）+ 模块化评测包（`common.py`、`red_team/*`、`rag_eval.py`、`e2e_eval.py`、`report.py`、`live_llm.py`、`suite.py`）+ 薄 CLI `run_eval.py`（含 `--live-llm`） | 每次 push 在 GitHub Actions 自动执行 `--strict`，输出 `docs/EVAL_REPORT.md`（含覆盖矩阵与 ASR）；新增 case 只需在 `evals/red_team/` 注册 handler |
| `backend/tests/` | `test_v01` ~ `test_v20_otel_and_eval85.py` + `test_v21_engineering_hardening.py` + `test_v21_mcp_gateway_and_fuzzer.py`（共 90 项） | 全部在 GitHub Actions CI 自动执行 |

---

## 三、后续维护与面试前增量扩展建议（`v1.0.0` 之后）

`v1.0.0` 已完整闭环全部核心工程目标。若后续需继续增加真实 Commit 绿格子或接入真实 API，推荐以下低风险增量方向：
1. **接入真实 DeepSeek / Qwen API 实测对比**：配置 `backend/.env` 中的 `IRONGATE_LLM_API_KEY`，新增一组真实 LLM 实测对比记录追加进 `docs/EVAL_REPORT.md`；
2. **PostgreSQL + `LangGraph PostgresSaver` 持久化适配器**：进一步提升高并发架构谈资；
3. **面试突击复盘**：作者重点结合 `docs/INTERVIEW_QA.md`（15 问）、`docs/DESIGN_DECISIONS.md`（20 篇 ADR）与 `docs/LEARNING_GUIDE_v01.md` / `v02.md` 逐行复盘核心代码并亲手提交 2–4 个红队/优化 Commit。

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
| 2026-12-27 | Antigravity | 发布 `v0.5.0`（`LangGraph 1.3.6` StateGraph 默认引擎 + 插件 B 运维日志 FastMCP 服务端与凭据自动脱敏 + 双 MCP 聚合 8 工具 + 零构建 Web 可观测与 L3 审批控制台 + ADR-010/011） | `ruff` 覆盖 4 目录 0 错；`pytest` 33/33；GitHub Actions `5df050d` 全绿 | 进入 `v0.6.0` |
| 2026-12-27 | Antigravity | 发布 `v0.6.0`（60 用例自动化红队/RAG/端到端评测套件 + `evals/run_eval.py --strict` 接入 CI 门禁 + 修复 Skill 触发词路由冲突 Bug + 生成 `docs/EVAL_REPORT.md` + ADR-012） | `ruff` 覆盖 5 目录 0 错；红队 30/30 (`100%`)、Hybrid RAG 20/20 (`100%` vs 纯向量 `95%`)、E2E 10/10 (`100%`, P95 `35.65 ms`)；GitHub Actions `d4ab5c0` 全绿 | 进入 `v1.0.0` 收官 |
| 2026-12-27 | Antigravity | 正式发布 **`v1.0.0`**（修复直启路径、实机抓 3 张 2x 演示截图嵌入双语首页、一键启动脚本、`CHANGELOG.md`、`CONTRIBUTING.md`、`docs/INTERVIEW_QA.md`） | `ruff` 5 目录 0 错；60 用例 Eval 门禁全绿；`pytest` 34/34 零警告通过 | 推进 `v1.1.0` 前沿安全升级 |
| 2026-12-27 | Antigravity | 发布 **`v1.1.0`**（CaMeL 间接注入污点追踪 `L2_TAINT_GUARD` + SQLite 持久化 `l3_approvals` 哈希存储防重启重放 + 标准多轮 Function Calling + ADR-013/014） | `ruff` 0 错；`pytest` 38/38 零警告；GitHub Actions `63b359b` 全绿 | 推进 `v1.2.0` Policy-as-Code 与独立 MCP 代理 |
| 2026-12-27 | Antigravity | 发布 **`v1.2.0`**（YAML Policy-as-Code + 零 `eval()` 安全 AST 沙箱 + Dry-Run API + 独立透明 `stdio` MCP 防火墙代理含 Discovery Hiding + Web 控制台升级 + 75 用例 Eval + 真实 `deepseek-chat` 4/4 验证 + ADR-015/016） | `ruff` 0 错；`pytest` 50/50 零警告；75 用例 Eval 门禁全绿（红队 45/45 100%）；真实 `deepseek-chat` 4/4 PASS；GitHub Actions `5260a3c` 全绿 | 推进 `v2.0.0` OTel GenAI 瀑布流与 85 用例 Eval |
| 2026-12-29 | Antigravity | 发布 **`v2.0.0`**（OpenTelemetry `gen_ai.*`/`mcp.*` 语义追踪器 + SQLite `trace_runs`/`trace_spans` 持久化 + OTLP/JSON 导出 + 跨用户 RBAC 隔离 + Web 控制台 Waterfall 瀑布图与离线回放 + 85 用例 Eval 门禁 + ADR-017/Q13） | `ruff` 0 错；`pytest` 55/55 零警告；85 用例 Eval 门禁全绿（红队与追踪 55/55 100%）；实机抓取 `demo_v20_otel_waterfall.png` | `v2.0.0` 全蓝图满配收官！作者主攻 Python/算法与 `INTERVIEW_QA.md` 13 问复盘 |
| 2026-12-29 | Claude Code (DeepSeek V4.1 Flash) | 工程审计与高收益重构（不改版本号、**未 push/tag**）：抽离 `agent_runtime.py` 消除双引擎重复逻辑；`evals/run_eval.py` 按职责拆分为 `evals/` 模块化包；`sqlite_utils.py`（WAL + busy_timeout）与 L3 审批 `BEGIN IMMEDIATE` + 条件 UPDATE 行数校验防并发双花；`PolicyStore` 热加载容错保留上一版规则、`SkillLoader` 跳过坏文件保留旧版；SQL AST UNION 补 `LIMIT 100`；OTel `finalize` 幂等与 SSE `error`/`cancelled` 状态；`LLMClientError` 安全解析；前端 SSE 解析健壮性；新增 18 项回归测试与 ADR-018 | `ruff` 5 目录 0 错；`pytest -v` 73/73 零警告；85 用例 Eval 门禁全绿；`node --check frontend/app.js` 通过；本地提交（未 push/tag） | 待用户验收重构并拍板下一阶段创新方向后再统一推送发布 |
| 2026-12-29 | Claude Code (DeepSeek V4.1 Flash) | 推进 **`v2.1.0`**（MCP 安全网关 2.0：`manifest_guard.py` TOFU 清单指纹 SQLite 钉扎 + Tool Poisoning/Rug Pull 代码层冻结 + admin RBAC 重新信任接口/CLI + `spotlighting.py` 来源隔离包裹 + `upstream_gateway.py` 配置化外部 stdio 上游与本地恶意上游测试桩；Eval 2.0 确定性 325 变体红队 Fuzzer（seed `20261229`，安全不变量判定，ASR 0.0%）+ `docs/EVAL_REPORT.md` 攻击面覆盖矩阵；`taint_tracker.py` 抗零宽/全角/Base64 混淆加固；版本/文档同步：`README*.md`、`CHANGELOG.md`、`ACCEPTANCE.md`、ADR-019/020、面试 Q14/Q15；**本地提交，未 push/tag**） | `ruff check app tests ../sandboxes ../mcp_servers ../evals` 0 错；`pytest -v` 83/83 零警告（92.97s）；`evals/run_eval.py --write-report --strict` 门禁全绿（85 精选全过 + 325/325 Fuzzer 变体拦截 ASR 0.0%，沙箱状态 unchanged，审计 325/325 落库） | 待用户验收并确认一次性 `git push` 本地全部提交、打 `v2.1.0` Tag 与发布 GitHub Release |
| 2026-12-29 | Antigravity (Gemini Neon) | 独立代码级安全审查 + 修复加固 + 推送发布 **`v2.1.0`**：修复 7 类真实隐患（① `manifest_guard.py` 重名工具遮蔽防 `IntegrityError` 崩溃并 fail-closed 冻结、禁止对已移除/无实测哈希工具 retrust、`hmac.compare_digest`；② `upstream_gateway.py` 外部 stdio 子进程剥离宿主敏感环境变量、无条件活态清单校验与正有限超时校验；③ `spotlighting.py` 大小写/空白无关边界转义防逃逸；④ `taint_tracker.py` 修复 dict 多行/制表符 JSON 转义绕过、URL+Base64 双重编码绕过及 `ignore all previous instructions` 复合修饰词漏检；⑤ `agent_runtime.py`/`graph_agent.py`/`react_loop.py` 前置冻结硬拦防止 L3 令牌误消耗并将活态阻断如实上抛 SSE `guard` DENY 与 OTel `ERROR` Span；⑥ `policy_dsl.py` 运行期删除策略文件 fail-closed 保留旧规则、`skill_loader.py` 保留未修复文件的解析错误；⑦ `fuzzer.py` 强化 L3 污点变体必检 `injection_signals` 断言）；新增 7 项回归测试并同步双语 README / CHANGELOG / ACCEPTANCE / EVAL_REPORT | `ruff` 5 目录 0 错；`pytest -v` 90/90 零警告；`evals/run_eval.py --write-report --strict` 全绿（85 精选 + 325/325 Fuzzer ASR 0.0%）；`node --check frontend/app.js` 0 错；已 push `main` 与 Annotated Tag `v2.1.0` 并确认云端 GitHub Actions CI 全绿 | 若本机尚未安装 `gh` CLI，可在 GitHub 网页 Releases 页面基于已推送的 `v2.1.0` Tag 一键点 Publish Release；`docs/LEARNING_GUIDE_v01.md` 与 `v02.md` 仍保留供复盘 |
