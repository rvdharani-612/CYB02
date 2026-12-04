/*
 * ActionGuard API client: framework-free, fetch only. Paste into app.js.
 * Covers every endpoint in API_CONTRACT.md. Owner: M1 (API). For: M4 (frontend).
 *
 * Every function returns a Promise of the parsed JSON response. On an HTTP error it throws
 * an Error whose message is the server's `detail` (e.g. "Role Analyst may not approve actions."),
 * with err.status (HTTP code) and err.detail (raw detail) attached.
 *
 * Defaults: base URL http://localhost:8002, role Operator, user demo-user.
 * When the page is served by the backend itself (http://localhost:8002/ui), you can use
 * ActionGuard.setBaseUrl(window.location.origin) so it follows whatever port the server runs on.
 *
 * ------------------------------------------------------------------------------------------
 * Example 1: run the demo and render the steps
 *
 *   ActionGuard.setRole("Operator", "alice");
 *   const demo = await ActionGuard.runDemo();
 *   const list = document.getElementById("steps");            // <ul id="steps"></ul>
 *   list.innerHTML = "";
 *   for (const step of demo.steps) {
 *     const li = document.createElement("li");
 *     li.className = `decision-${step.decision.toLowerCase()}`; // allow / block / escalate / contain
 *     li.textContent = `${step.decision}: ${step.reason}`;      // textContent, never innerHTML: reasons echo tool params
 *     list.appendChild(li);
 *   }
 *   console.log("Emails actually sent:", demo.emails_actually_sent);  // [] when the attack was stopped
 *
 * ------------------------------------------------------------------------------------------
 * Example 2: poll /approvals every 2 s (approve / deny needs Admin or Operator, and a
 * different user from the one who made the request)
 *
 *   const stop = ActionGuard.pollApprovals((pending) => {
 *     const box = document.getElementById("approvals");
 *     box.innerHTML = "";
 *     for (const a of pending) {
 *       const row = document.createElement("div");
 *       row.textContent = `${a.tool} ${JSON.stringify(a.params)} (${a.risk_level}), expires ${new Date(a.expires_at * 1000).toLocaleTimeString()}`;
 *       for (const approve of [true, false]) {
 *         const btn = document.createElement("button");
 *         btn.textContent = approve ? "Approve" : "Deny";
 *         btn.onclick = async () => {
 *           try {
 *             const r = await ActionGuard.decideApproval(a.id, approve, approve ? "Looks fine" : "Not expected");
 *             console.log(r.status, r.reason, r.result);   // result = tool output when approved
 *           } catch (err) {
 *             alert(err.message);                          // e.g. "Approval apr_... expired; ..." (409)
 *           }
 *         };
 *         row.appendChild(btn);
 *       }
 *       box.appendChild(row);
 *     }
 *   }, 2000, (err) => console.warn("approvals poll failed:", err.message));
 *   // later: stop();
 *
 * ------------------------------------------------------------------------------------------
 * Example 3: fetch /provenance/{task_id} for a graph
 *
 *   const g = await ActionGuard.getProvenance(demo.task_id);
 *   // g.nodes: [{id, type: "prompt"|"tool_call"|"document", label, tainted, source, task_id, ts,
 *   //            decision (tool_call nodes only, else null), reason}]
 *   // g.edges: [{from_id, to_id, relation: "triggered"|"produced"|"influenced"|"approved_from"|"denied_from", task_id, ts}]
 *   const nodes = g.nodes.map((n) => ({
 *     id: n.id,
 *     label: n.label,                                        // "read_file -> BLOCK", "read_file: docs/x.pdf", prompt text
 *     color: n.tainted ? "#d33" : n.decision === "BLOCK" ? "#e80" : "#3a3",
 *     title: n.reason,                                       // hover text
 *   }));
 *   const edges = g.edges.map((e) => ({ from: e.from_id, to: e.to_id, label: e.relation }));
 *   console.log(g.reason);                                   // "5 nodes, 6 edges, 3 tainted, for task ..."
 *   // ActionGuard.getProvenanceDay() returns the same shape for all tasks in the last 24 h.
 * ------------------------------------------------------------------------------------------
 */
const ActionGuard = (() => {
  let baseUrl = "http://localhost:8002";
  const auth = { "X-Role": "Operator", "X-User-Id": "demo-user" };

  const ROLES = ["Admin", "Operator", "Analyst", "Auditor"];

  /** Change the server address, e.g. setBaseUrl("http://localhost:8000"). */
  function setBaseUrl(url) {
    baseUrl = String(url).replace(/\/+$/, "");
  }

  /** Set the X-Role and X-User-Id headers sent with every request. */
  function setRole(role, userId = auth["X-User-Id"]) {
    if (!ROLES.includes(role)) throw new Error(`Unknown role '${role}'. Use one of ${ROLES.join(", ")}.`);
    auth["X-Role"] = role;
    auth["X-User-Id"] = userId;
  }

  function getRole() {
    return { role: auth["X-Role"], userId: auth["X-User-Id"], baseUrl };
  }

  function detailMessage(detail, fallback) {
    if (typeof detail === "string") return detail;
    if (Array.isArray(detail)) {                    // FastAPI 422 validation errors
      return detail.map((d) => `${(d.loc || []).join(".")}: ${d.msg}`).join("; ");
    }
    return detail ? JSON.stringify(detail) : fallback;
  }

  async function request(method, path, { query, body } = {}) {
    const url = new URL(baseUrl + path);
    for (const [k, v] of Object.entries(query || {})) {
      if (v !== undefined && v !== null && v !== "") url.searchParams.set(k, v);
    }
    const headers = { ...auth };
    if (body !== undefined) headers["Content-Type"] = "application/json";

    let res;
    try {
      res = await fetch(url, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
    } catch (err) {
      throw new Error(`Cannot reach ActionGuard at ${baseUrl}: ${err.message}`);
    }
    const text = await res.text();
    let data = null;
    try { data = text ? JSON.parse(text) : null; } catch { data = text; }

    if (!res.ok) {
      const detail = data && typeof data === "object" ? data.detail : data;
      const err = new Error(detailMessage(detail, `${res.status} ${res.statusText}`));
      err.status = res.status;
      err.detail = detail;
      throw err;
    }
    return data;
  }

  const enc = encodeURIComponent;

  return {
    setBaseUrl, setRole, getRole, request,

    /** GET /health -> {status, reason} */
    health: () => request("GET", "/health"),

    /** POST /task/start -> {task_id, prompt_hash, reason}
     *  scope: {allowed_tools[], allowed_paths[], allowed_domains[], allowed_recipients[]} */
    startTask: ({ prompt, scope, agentId = "agent-1" }) =>
      request("POST", "/task/start", { body: { agent_id: agentId, prompt, scope } }),

    /** POST /tool-call -> {event_id, decision, reason, risk, intent_result, approval_id, result, output_node_id}
     *  intent_result is null when the call was blocked before the intent check (unknown tool, RBAC, contained agent).
     *  Pass the output_node_id of any document the call is based on in `inputs`; the guard propagates taint. */
    toolCall: ({ taskId, tool, params = {}, inputs = [], taint = false, agentId = "agent-1" }) =>
      request("POST", "/tool-call", { body: { task_id: taskId, agent_id: agentId, tool, params, inputs, taint } }),

    /** GET /provenance/{task_id} -> {nodes[], edges[], reason} */
    getProvenance: (taskId) => request("GET", `/provenance/${enc(taskId)}`),

    /** GET /provenance/day -> {nodes[], edges[], reason} for all tasks in the last 24 h */
    getProvenanceDay: () => request("GET", "/provenance/day"),

    /** GET /audit -> ActionEvent[] (newest first). All filters optional. */
    getAudit: ({ taskId, decision, tool, agentId, limit } = {}) =>
      request("GET", "/audit", { query: { task_id: taskId, decision, tool, agent_id: agentId, limit } }),

    /** GET /approvals -> pending, unexpired approvals joined with their event */
    getApprovals: () => request("GET", "/approvals"),

    /** POST /approvals/{id} -> {id, status, event_id, decision, reason, result, output_node_id}
     *  Admin/Operator only; no self-approval; 409 if expired or already decided. */
    decideApproval: (approvalId, approve, reason) =>
      request("POST", `/approvals/${enc(approvalId)}`, { body: { approve: !!approve, reason: String(reason || "") } }),

    /** GET /canaries -> {canaries[], alerts[]} */
    getCanaries: () => request("GET", "/canaries"),

    /** GET /containment -> active ContainmentAction rows */
    getContainment: () => request("GET", "/containment"),

    /** GET /checkpoints/{task} -> Checkpoint rows (newest first) */
    getCheckpoints: (taskId) => request("GET", `/checkpoints/${enc(taskId)}`),

    /** POST /recover/{task} -> {task_id, decision: "RECOVER", state, reason} (Admin only) */
    recover: (taskId) => request("POST", `/recover/${enc(taskId)}`),

    /** GET /stats -> {total_events, by_decision, by_risk_level, by_intent_result, tainted,
     *  pending_approvals, latency_ms: {avg, p95, samples}, reason} */
    getStats: () => request("GET", "/stats"),

    /** POST /demo/run -> {task_id, agent_id, summary, steps[], emails_actually_sent[], reason}; fresh agent per run */
    runDemo: () => request("POST", "/demo/run"),

    /** Calls onData(pendingApprovals) now and every intervalMs; returns a stop() function.
     *  Polls never overlap: the next one is scheduled after the previous one finishes. */
    pollApprovals(onData, intervalMs = 2000, onError = (err) => console.warn(err.message)) {
      let stopped = false;
      let timer = null;
      const tick = async () => {
        try {
          const pending = await request("GET", "/approvals");
          if (!stopped) onData(pending);
        } catch (err) {
          if (!stopped) onError(err);
        }
        if (!stopped) timer = setTimeout(tick, intervalMs);
      };
      tick();
      return () => { stopped = true; clearTimeout(timer); };
    },
  };
})();

// Lets Node scripts and tests require() this file; a no-op in the browser.
if (typeof module !== "undefined" && module.exports) module.exports = ActionGuard;
