# v0.1.0 精读与亲手实践任务卡（给雷文）

> **铁律**：AI 帮你搭好了 `v0.1.0` 工程骨架，但**在进入 `v0.2.0` 之前，你必须花 2–3 天吃透这几个文件并亲手提交 2 个你自己的 Commit**——这样面试官问你任何一行代码，你都能稳稳接住！

## 1. 按顺序精读这 4 个核心文件（配合你第 1–2 周 Python 学习）
1. `backend/app/auth/rbac.py`（约 80 行）
   - 重点看懂：`Enum` 枚举、`dataclass`、`frozenset`、`can_access_scope()` 是怎么在代码层做 L1 权限拦截的。
2. `backend/app/storage/session_store.py`（约 60 行）
   - 重点看懂：抽象基类 `ABC`、线程锁 `threading.Lock`、`InMemorySessionStore` 和 `RedisSessionStore` 为什么采用同一套接口（多态/依赖倒置，面试高频加分点！）。
3. `backend/app/auth/security.py`（约 70 行）
   - 重点看懂：为什么登出后旧 JWT 立刻变 `401`（看 `jti` 怎么写入和校验）。
4. `backend/app/api/routes_stream.py`（约 90 行）
   - 重点看懂：`async def` 异步生成器 `yield` 如何拼装标准 `SSE` 数据帧（`event: ...\ndata: ...\n\n`）。

## 2. 必须由你亲自敲完并 Commit 的 2 个练手任务（关掉 AI 补全！）
- **任务 1（练 Python 字典与 API）**：在 `backend/app/api/routes_auth.py` 新增一个 `GET /api/v1/audit/summary` 接口（仅 `admin` 可访问），统计 `audit_logs` 中 `ALLOW` 和 `DENY` 各自的总次数，并在 `tests/test_v01_foundation.py` 里补 1 个单元测试通过。
- **任务 2（练 RBAC 扩展）**：在 `rbac.py` 给演示账号新增一个 `auditor_demo`（角色 `auditor`，只拥有 `audit:read` 权限，不能调 `agent:stream`），写测试验证它能看审计日志但调 `/agent/stream` 会返回 `403`。

做完后把代码发给我做 Code Review，确认无误我们立刻启动 **`v0.2.0`（纯原生手写 ReAct 循环 + 代码级三档审批硬拦 + SQL AST 防删库引擎）**！
