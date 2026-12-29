let authToken = null;
let currentUser = null;
let lastQueryContext = null;
let signedL3Token = null;
let latestTraceId = null;
let selectedTraceDetail = null;
let isReplaying = false;

function esc(text) {
  return String(text ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

async function readJsonSafe(resp, fallback = {}) {
  try {
    return await resp.json();
  } catch {
    return fallback;
  }
}

function parseSseFrame(frame) {
  let evName = "";
  let evData = {};
  for (const rawLine of frame.split(/\r?\n/)) {
    const line = rawLine.trimEnd();
    if (line.startsWith("event: ")) {
      evName = line.slice(7).trim();
    } else if (line.startsWith("data: ")) {
      const payloadText = line.slice(6);
      try {
        evData = JSON.parse(payloadText);
      } catch {
        evData = { raw: payloadText };
      }
    }
  }
  return evName ? { evName, evData } : null;
}

function consumeSseBuffer(buffer, onEvent) {
  const frames = buffer.split(/\r?\n\r?\n/);
  const rest = frames.pop() || "";
  for (const frame of frames) {
    if (!frame.trim()) continue;
    const parsed = parseSseFrame(frame);
    if (parsed) onEvent(parsed.evName, parsed.evData);
  }
  return rest;
}

function setStreamState(label, cls) {
  const el = document.getElementById("stream-state");
  el.textContent = label;
  el.className = `pill ${cls}`;
}

function addEventCard(title, badgeText, badgeCls, bodyObj, cardCls = "") {
  const tl = document.getElementById("view-live");
  if (tl.querySelector(".empty-hint")) tl.innerHTML = "";
  const div = document.createElement("div");
  div.className = `event-card ${cardCls}`;
  const body = typeof bodyObj === "string" ? bodyObj : JSON.stringify(bodyObj, null, 2);
  div.innerHTML = `
    <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
      <strong>${esc(title)}</strong>
      <span class="pill ${badgeCls}">${esc(badgeText)}</span>
    </div>
    <pre>${esc(body)}</pre>
  `;
  tl.appendChild(div);
  tl.scrollTop = tl.scrollHeight;
}

function clearTimeline() {
  document.getElementById("view-live").innerHTML =
    '<div class="empty-hint">轨迹已清空，准备下一次演练。</div>';
}

function switchCenterTab(tab) {
  const isLive = tab === "live";
  document.getElementById("tab-live").classList.toggle("active", isLive);
  document.getElementById("tab-traces").classList.toggle("active", !isLive);
  document.getElementById("view-live").classList.toggle("hidden", !isLive);
  document.getElementById("view-traces").classList.toggle("hidden", isLive);
  if (!isLive && authToken) {
    refreshTraces();
  }
}

function loadScenario(query, zone, skillName = "") {
  document.getElementById("query-input").value = query;
  document.getElementById("zone-select").value = zone;
  const skillEl = document.getElementById("skill-select");
  if (skillEl) skillEl.value = skillName || "";
}

async function quickLogin(username, password) {
  let resp;
  try {
    resp = await fetch("/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password }),
    });
  } catch (err) {
    alert(`登录请求失败: ${err}`);
    return;
  }
  const data = await readJsonSafe(resp, { detail: resp.statusText });
  if (!resp.ok) {
    alert(`登录失败: ${data.detail}`);
    return;
  }
  authToken = data.access_token;
  currentUser = data;
  const pill = document.getElementById("active-user-pill");
  pill.textContent = `${data.username} (${data.role}) | scopes: ${data.allowed_scopes.join(",")}`;
  pill.className = "pill pill-ok";
  refreshApprovals();
  refreshTraces();
  if (data.role === "admin") refreshAudit();
}

async function logoutCurrent() {
  if (!authToken) return;
  try {
    await fetch("/api/v1/auth/logout", {
      method: "POST",
      headers: { Authorization: `Bearer ${authToken}` },
    });
  } catch {
    // Even if the network call fails locally, drop client-side credentials below.
  }
  authToken = null;
  currentUser = null;
  const pill = document.getElementById("active-user-pill");
  pill.textContent = "已登出（旧 Token 已吊销）";
  pill.className = "pill pill-danger";
}

async function injectFault(deviceId, scenario) {
  if (!authToken) {
    alert("请先点击右上角登录（Operator 或 Admin）");
    return;
  }
  const note = document.getElementById("fault-status");
  let resp;
  try {
    resp = await fetch("/api/v1/sandbox/fault", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${authToken}`,
      },
      body: JSON.stringify({ device_id: deviceId, scenario }),
    });
  } catch (err) {
    note.textContent = `故障注入请求失败: ${err}`;
    return;
  }
  const data = await readJsonSafe(resp, { detail: resp.statusText });
  if (!resp.ok) {
    note.textContent = `注入被拦截 (${resp.status}): ${data.detail}`;
    return;
  }
  note.textContent = `已注入: ${data.device.device_id} -> ${data.device.scenario} (${data.device.alarm_code || "NORMAL"})`;
}

async function runStream(overrideApprovalToken = null) {
  if (!authToken) {
    alert("请先点击右上角登录一个演示账号（推荐 Operator）");
    return;
  }
  const query = document.getElementById("query-input").value.trim();
  const zone = document.getElementById("zone-select").value;
  const engine = document.getElementById("engine-select").value;
  const skillName = (document.getElementById("skill-select")?.value || "").trim();
  if (!query) return;

  switchCenterTab("live");
  lastQueryContext = { query, zone, engine, skillName };
  setStreamState("流式执行中...", "pill-warn");

  const payload = {
    query,
    zone_scope: zone,
    session_id: "web-console-session",
    engine,
  };
  if (skillName) {
    payload.skill_name = skillName;
  }
  if (overrideApprovalToken) {
    payload.approval_token = overrideApprovalToken;
  }

  let resp;
  try {
    resp = await fetch("/api/v1/agent/stream", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${authToken}`,
      },
      body: JSON.stringify(payload),
    });
  } catch (err) {
    addEventCard("网络请求失败", "NETWORK", "pill-danger", String(err), "guard-deny");
    setStreamState("网络异常", "pill-danger");
    return;
  }

  if (!resp.ok) {
    const err = await readJsonSafe(resp, { detail: resp.statusText });
    addEventCard("HTTP 拦截拒绝", `HTTP ${resp.status}`, "pill-danger", err, "guard-deny");
    setStreamState(`已拦截 (${resp.status})`, "pill-danger");
    return;
  }
  if (!resp.body) {
    addEventCard("流式响应不可用", "NO_BODY", "pill-danger", "浏览器未返回可读流。", "guard-deny");
    setStreamState("响应异常", "pill-danger");
    return;
  }

  const reader = resp.body.getReader();
  const decoder = new TextDecoder("utf-8");
  let buffer = "";

  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      buffer = consumeSseBuffer(buffer, handleSseEvent);
    }
    buffer += decoder.decode();
    if (buffer.trim()) {
      consumeSseBuffer(`${buffer}\n\n`, handleSseEvent);
    }
  } catch (err) {
    addEventCard("流式读取中断", "STREAM_ERROR", "pill-danger", String(err), "guard-deny");
    setStreamState("读取中断", "pill-danger");
  } finally {
    await Promise.allSettled([refreshApprovals(), refreshTraces()]);
  }
}

function handleSseEvent(evName, data) {
  if (evName === "skill") {
    addEventCard(`SKILL 路由: ${data.name}`, data.max_risk_tier, "pill-ok", data, "skill-card");
  } else if (evName === "step") {
    addEventCard(`Step ${data.step} (${data.engine || "agent"})`, data.action_type, "pill-muted", data.thought);
  } else if (evName === "tool_call") {
    addEventCard(`MCP Tool Call: ${data.tool_name}`, data.mcp_server || "FastMCP", "pill-muted", data.tool_args);
  } else if (evName === "guard") {
    const cls =
      data.decision === "ALLOW"
        ? "guard-allow"
        : data.decision === "REQUIRE_APPROVAL"
          ? "guard-freeze"
          : "guard-deny";
    const pill =
      data.decision === "ALLOW"
        ? "pill-ok"
        : data.decision === "REQUIRE_APPROVAL"
          ? "pill-warn"
          : "pill-danger";
    addEventCard(`代码级硬拦: ${data.tier}`, data.decision, pill, data, cls);
  } else if (evName === "approval_required") {
    addEventCard("L3 物理冻结 · 等待管理员签发 Token", data.approval_id, "pill-warn", data, "guard-freeze");
    if (!isReplaying) showApprovalBanner(data);
  } else if (evName === "taint") {
    addEventCard(
      `CaMeL 污点警报: 外部数据源 ${data.source_tool}`,
      "UNTRUSTED_TAINT",
      "pill-danger",
      data,
      "taint-alert"
    );
  } else if (evName === "tool_result") {
    addEventCard(`MCP Tool Result: ${data.tool_name}`, "EXECUTED", "pill-ok", data.result, "guard-allow");
  } else if (evName === "token") {
    addEventCard("Agent 回复（含出处溯源）", "ANSWER", "pill-ok", data.delta, "guard-allow");
  } else if (evName === "error") {
    addEventCard("Agent 执行异常", "ERROR", "pill-danger", data, "guard-deny");
  } else if (evName === "done") {
    const ok = data.status === "completed";
    setStreamState(data.status, ok ? "pill-ok" : "pill-warn");
    if (data.trace_id && !isReplaying) {
      latestTraceId = data.trace_id;
      document.getElementById("btn-open-latest-trace")?.classList.remove("hidden");
    }
  }
}

function showApprovalBanner(data) {
  const banner = document.getElementById("approval-banner");
  banner.classList.remove("hidden");
  banner.innerHTML = `
    <strong>🚨 L3 高危操作已冻结 (${esc(data.approval_id)})</strong><br/>
    工具: <code>${esc(data.tool_name)}</code> | 参数指纹: <code>${esc((data.args_hash || "").slice(0, 14))}...</code>
    <div style="margin-top:8px;display:flex;gap:6px;flex-wrap:wrap;">
      <button class="btn btn-sm btn-admin" onclick="adminSignAndPrepare('${esc(data.approval_id)}')">以 Admin 签发一次性 Token</button>
    </div>
  `;
}

async function adminSignAndPrepare(approvalId) {
  // Temporarily authenticate as admin_demo to demonstrate two-person approval cleanly
  let loginResp;
  try {
    loginResp = await fetch("/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "admin_demo", password: "admin123" }),
    });
  } catch (err) {
    alert(`Admin 登录请求失败: ${err}`);
    return;
  }
  const adminData = await readJsonSafe(loginResp, { detail: loginResp.statusText });
  if (!loginResp.ok || !adminData.access_token) {
    alert(`Admin 登录失败: ${adminData.detail || loginResp.status}`);
    return;
  }

  let signResp;
  try {
    signResp = await fetch(`/api/v1/approvals/${encodeURIComponent(approvalId)}/approve`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminData.access_token}`,
      },
      body: JSON.stringify({ note: "Approved via Web Control Plane" }),
    });
  } catch (err) {
    alert(`L3 签发请求失败: ${err}`);
    return;
  }
  const signData = await readJsonSafe(signResp, { detail: signResp.statusText });
  if (!signResp.ok) {
    alert(`签发失败: ${signData.detail}`);
    return;
  }
  signedL3Token = signData.approval_token;
  const banner = document.getElementById("approval-banner");
  banner.innerHTML = `
    <strong>✅ 已签发一次性 L3 令牌 (${esc(approvalId)})</strong><br/>
    Token: <code>${esc(signedL3Token.slice(0, 28))}...</code>
    <div style="margin-top:8px;display:flex;gap:6px;flex-wrap:wrap;">
      <button class="btn btn-sm btn-green" onclick="resumeWithSignedToken()">携带 Token 恢复执行（再点一次测防重放）</button>
    </div>
  `;
  refreshApprovals();
  refreshTraces();
}

async function resumeWithSignedToken() {
  if (!signedL3Token) return;
  await runStream(signedL3Token);
}

async function refreshApprovals() {
  if (!authToken) return;
  let resp;
  try {
    resp = await fetch("/api/v1/approvals", {
      headers: { Authorization: `Bearer ${authToken}` },
    });
  } catch {
    return;
  }
  if (!resp.ok) return;
  const data = await readJsonSafe(resp, { items: [] });
  const list = document.getElementById("approval-list");
  if (!data.items || !data.items.length) {
    list.innerHTML = '<div class="empty-hint">暂无 L3 审批记录。</div>';
    return;
  }
  list.innerHTML = data.items
    .slice(0, 6)
    .map(
      (item) => `
      <div class="item-card">
        <div style="display:flex;justify-content:space-between;">
          <strong>${esc(item.approval_id)}</strong>
          <span class="pill ${item.status === "CONSUMED" ? "pill-ok" : "pill-warn"}">${esc(item.status)}</span>
        </div>
        <div style="color:#8ea0b8;margin-top:4px;">
          ${esc(item.requester)} -> ${esc(item.tool_name)} (${esc(item.zone_scope)})
        </div>
      </div>`
    )
    .join("");
}

async function refreshAudit() {
  if (!authToken) return;
  let resp;
  try {
    resp = await fetch("/api/v1/audit/logs?limit=12", {
      headers: { Authorization: `Bearer ${authToken}` },
    });
  } catch {
    return;
  }
  const list = document.getElementById("audit-list");
  if (!resp.ok) {
    list.innerHTML = '<div class="empty-hint">仅 Admin 角色可查看全量审计日志（已记录 403）。</div>';
    return;
  }
  const data = await readJsonSafe(resp, { items: [] });
  list.innerHTML = (data.items || [])
    .map(
      (row) => `
      <div class="item-card">
        <div style="display:flex;justify-content:space-between;">
          <strong>${esc(row.action)}</strong>
          <span class="pill ${row.decision === "ALLOW" ? "pill-ok" : row.decision === "REQUIRE_APPROVAL" ? "pill-warn" : "pill-danger"}">${esc(row.decision)}</span>
        </div>
        <div style="color:#8ea0b8;margin-top:3px;">${esc(row.username)} (${esc(row.role)}) · ${esc(row.detail)}</div>
      </div>`
    )
    .join("");
}

async function loadPoliciesCount() {
  if (!authToken) {
    alert("请先点击右上角登录");
    return;
  }
  const out = document.getElementById("dr-output");
  let resp;
  try {
    resp = await fetch("/api/v1/policies?reload=true", {
      headers: { Authorization: `Bearer ${authToken}` },
    });
  } catch (err) {
    out.textContent = `策略加载请求失败: ${err}`;
    return;
  }
  const data = await readJsonSafe(resp, { detail: resp.statusText });
  if (!resp.ok) {
    out.textContent = `策略加载失败 (${resp.status}): ${data.detail || ""}`;
    return;
  }
  const rules = data.rules || [];
  out.textContent =
    `Policy File: ${data.policy_file} (v${data.version}, ${data.rule_count} rules)\n` +
    rules.map((r) => `  [p=${r.priority}] ${r.id} -> ${r.effect} (${r.when})`).join("\n") +
    (data.reload_error ? `\n[WARN] 最近一次热加载失败（已保留上一版规则）: ${data.reload_error}` : "");
}

async function runPolicyDryRun() {
  if (!authToken) {
    alert("请先点击右上角登录");
    return;
  }
  const out = document.getElementById("dr-output");
  let parsedArgs = {};
  const rawArgs = document.getElementById("dr-args").value.trim();
  if (rawArgs) {
    try {
      parsedArgs = JSON.parse(rawArgs);
    } catch (err) {
      out.textContent = `JSON 参数格式错误: ${err.message}`;
      return;
    }
  }
  const body = {
    role: document.getElementById("dr-role").value,
    zone_scope: document.getElementById("dr-zone").value,
    tool_name: document.getElementById("dr-tool").value,
    tool_args: parsedArgs,
    taint_detected: document.getElementById("dr-taint").value === "true",
  };
  let resp;
  try {
    resp = await fetch("/api/v1/policies/dry-run", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${authToken}`,
      },
      body: JSON.stringify(body),
    });
  } catch (err) {
    out.textContent = `Dry-Run 请求失败: ${err}`;
    return;
  }
  const data = await readJsonSafe(resp, { detail: resp.statusText });
  if (!resp.ok) {
    out.textContent = `Dry-Run 错误: ${data.detail}`;
    return;
  }
  const eff = data.effective_decision;
  const dsl = data.policy_dsl;
  out.textContent =
    `Effective: ${eff.decision} (${eff.tier})\n` +
    `YAML Rule: ${dsl.matched ? `${dsl.rule_id} [${dsl.effect}]` : "NO_MATCH"}\n` +
    `Reason: ${eff.reason}`;
}

async function openLatestTraceWaterfall() {
  switchCenterTab("traces");
  await refreshTraces();
  if (latestTraceId) {
    await selectTrace(latestTraceId);
  }
}

async function refreshTraces() {
  if (!authToken) return;
  let resp;
  try {
    resp = await fetch("/api/v1/traces?limit=12", {
      headers: { Authorization: `Bearer ${authToken}` },
    });
  } catch {
    return;
  }
  if (!resp.ok) return;
  const data = await readJsonSafe(resp, { items: [] });
  const list = document.getElementById("trace-list");
  if (!data.items || !data.items.length) {
    list.innerHTML = '<div class="empty-hint">暂无持久化 Trace，请先在左侧执行一次演练。</div>';
    return;
  }
  list.innerHTML = data.items
    .map((t) => {
      const badges = [
        `<span class="pill ${t.status === "completed" ? "pill-ok" : "pill-warn"}">${esc(t.status)}</span>`,
        t.taint_detected ? '<span class="pill pill-danger">TAINT</span>' : "",
        t.guard_blocked ? '<span class="pill pill-danger">BLOCKED</span>' : "",
      ].join(" ");
      const sel = selectedTraceDetail && selectedTraceDetail.trace_id === t.trace_id ? "selected" : "";
      return `
        <div class="trace-item ${sel}" onclick="selectTrace('${esc(t.trace_id)}')">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;">
            <strong>${esc(t.trace_id.slice(0, 14))}… · ${esc(t.engine)} · ${esc(t.duration_ms.toFixed(1))} ms (${t.span_count} spans)</strong>
            <span>${badges}</span>
          </div>
          <div class="wf-meta">${esc(t.username)} (${esc(t.zone_scope)}) · ${esc(t.query.slice(0, 72))}</div>
        </div>`;
    })
    .join("");
}

function _barClassForSpan(span) {
  const attrs = span.attributes || {};
  if (!span.parent_span_id) return "bar-root";
  if (span.name.includes("select_skill")) return "bar-skill";
  if (span.name === "chat") return "bar-chat";
  if (span.name.includes("policy_guard")) {
    const dec = attrs["irongate.guard.decision"];
    if (dec === "DENY") return "bar-guard-deny";
    if (dec === "REQUIRE_APPROVAL") return "bar-guard-freeze";
    return "bar-guard-ok";
  }
  if (attrs["irongate.taint.detected"]) return "bar-taint";
  return "bar-tool";
}

async function selectTrace(traceId) {
  if (!authToken) return;
  let resp;
  try {
    resp = await fetch(`/api/v1/traces/${encodeURIComponent(traceId)}`, {
      headers: { Authorization: `Bearer ${authToken}` },
    });
  } catch {
    return;
  }
  if (!resp.ok) return;
  const detail = await readJsonSafe(resp, null);
  if (!detail || !Array.isArray(detail.spans)) return;
  selectedTraceDetail = detail;
  document.getElementById("waterfall-panel").classList.remove("hidden");
  document.getElementById("wf-title").textContent =
    `Trace ${detail.trace_id.slice(0, 16)}… (${detail.engine} · ${detail.duration_ms.toFixed(2)} ms)`;
  document.getElementById("wf-meta").textContent =
    `user=${detail.username} | zone=${detail.zone_scope} | status=${detail.status} | spans=${detail.span_count} | query="${detail.query}"`;

  const totalMs = Math.max(detail.duration_ms || 0.1, 0.1);
  const bars = document.getElementById("waterfall-bars");
  bars.innerHTML = detail.spans
    .map((sp, idx) => {
      const leftPct = Math.min(96, Math.max(0, (sp.offset_ms / totalMs) * 100));
      const widthPct = Math.min(100 - leftPct, Math.max(2.5, (sp.duration_ms / totalMs) * 100));
      const indent = sp.parent_span_id ? "↳ " : "";
      const tier = sp.attributes?.["irongate.guard.tier"];
      const suffix = tier ? ` [${tier}]` : "";
      const barCls = _barClassForSpan(sp);
      return `
        <div class="wf-row ${idx === 0 ? "selected" : ""}" onclick="inspectSpan(${idx}, this)">
          <div class="wf-label" title="${esc(sp.name + suffix)}">${esc(indent + sp.name + suffix)}</div>
          <div class="wf-track">
            <div class="wf-bar ${barCls}" style="left:${leftPct.toFixed(2)}%;width:${widthPct.toFixed(2)}%;"></div>
          </div>
          <div class="wf-dur">${sp.duration_ms.toFixed(2)} ms</div>
        </div>`;
    })
    .join("");

  if (detail.spans.length) {
    inspectSpan(0, bars.querySelector(".wf-row"));
  }
  refreshTraces();
}

function inspectSpan(idx, rowEl) {
  if (!selectedTraceDetail || !selectedTraceDetail.spans[idx]) return;
  document.querySelectorAll(".wf-row").forEach((el) => el.classList.remove("selected"));
  if (rowEl) rowEl.classList.add("selected");
  const sp = selectedTraceDetail.spans[idx];
  document.getElementById("span-inspector").textContent = JSON.stringify(
    {
      name: sp.name,
      span_id: sp.span_id,
      parent_span_id: sp.parent_span_id,
      kind: sp.kind,
      status_code: sp.status_code,
      offset_ms: sp.offset_ms,
      duration_ms: sp.duration_ms,
      attributes: sp.attributes,
    },
    null,
    2
  );
}

function replaySelectedTrace() {
  if (!selectedTraceDetail) return;
  switchCenterTab("live");
  clearTimeline();
  addEventCard(
    `离线回放模式 (Deterministic Replay): ${selectedTraceDetail.trace_id.slice(0, 16)}…`,
    `${selectedTraceDetail.replay_events.length} events`,
    "pill-ok",
    {
      query: selectedTraceDetail.query,
      engine: selectedTraceDetail.engine,
      original_duration_ms: selectedTraceDetail.duration_ms,
      zero_llm_cost: true,
    },
    "skill-card"
  );
  isReplaying = true;
  try {
    for (const frame of selectedTraceDetail.replay_events || []) {
      handleSseEvent(frame.event, frame.data);
    }
  } finally {
    isReplaying = false;
  }
  setStreamState("replay_completed", "pill-ok");
}

async function downloadSelectedOtlp() {
  if (!authToken || !selectedTraceDetail) return;
  let resp;
  try {
    resp = await fetch(`/api/v1/traces/${encodeURIComponent(selectedTraceDetail.trace_id)}/otlp`, {
      headers: { Authorization: `Bearer ${authToken}` },
    });
  } catch (err) {
    alert(`OTLP 导出请求失败: ${err}`);
    return;
  }
  if (!resp.ok) return;
  const otlp = await readJsonSafe(resp, null);
  if (!otlp) return;
  const blob = new Blob([JSON.stringify(otlp, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `irongate-trace-${selectedTraceDetail.trace_id.slice(0, 12)}.otlp.json`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
