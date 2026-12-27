# v0.2.0 精读与红队实战任务卡（给雷文）

> `v0.2.0` 是整个 `IronGate` 简历里含金量最高、面试官最爱深挖的核心模块！请按下面顺序把这 3 个文件彻底吃透，面试时任何 CTO 问你“代码级硬拦怎么做”你都能对答如流。

## 1. 必读 3 个核心文件（总共约 350 行）
1. `backend/app/guard/sql_ast_guard.py`
   - **面试必问**：为什么不用正则表达式拦截 `DROP`/`DELETE`，而用 `sqlglot` AST 解析？（答案见 `docs/DESIGN_DECISIONS.md` ADR-004：防分号多语句堆叠、防注释与大小写混淆、防 CTE 嵌套写操作、防系统表窃取）。
2. `backend/app/guard/approval_store.py`
   - **面试必问**：审批令牌如何防止“审批停机 CRANE-01，实际传参改成停机 CRANE-02”？如何防止重放攻击？（看 `compute_args_hash` + `hmac.compare_digest` + `CONSUMED` 单次核销）。
3. `backend/app/core/react_loop.py`
   - **面试必问**：原生 ReAct 循环怎么运行？如果大模型陷入死循环反复调用同一个错误工具怎么办？（看 `seen_calls` Loop Guard 熔断与 `max_steps` 熔断）。

## 2. 留给你亲手敲的 2 个红队加分 Commit（关掉 AI 补全！）
- **任务 1**：在 `backend/tests/test_v02_guard_and_react.py` 里自己追加 3 条更刁钻的 SQL 注入测试用例（例如 `ATTACH DATABASE`、嵌套子查询访问 `audit_logs`、大小写混合 `TrUnCaTe`）并跑通 `pytest`。
- **任务 2**：在 `approval_store.py` 测试一条 **TTL 过期令牌攻击用例**（创建一个 `ttl_seconds=1` 的审批单，等过期后再用该 Token 尝试执行，验证被拒绝并标记为 `EXPIRED`）。
