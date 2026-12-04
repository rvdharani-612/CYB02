/*
 * XSS + behaviour check for actionguard/frontend/app.js, with no dependencies (plain Node).
 * A minimal DOM stand-in records every element the dashboard creates. Every builder that renders
 * server data gets attacker-controlled payloads in every field; the check fails if a payload creates
 * an element, lands in an event-handler or href attribute, or reaches an HTML-parsing sink.
 * Run: node tests/frontend_xss_check.js   (tests/test_frontend.py runs it under pytest)
 */
const assert = require("assert");
const path = require("path");

const created = [];
const htmlSinks = [];

class FakeNode {
  constructor() { this.childNodes = []; this.parentNode = null; }
  append(...nodes) {   // like the real DOM: strings become text nodes, never parsed as HTML
    for (const raw of nodes) { const n = typeof raw === "string" ? new FakeText(raw) : raw; n.parentNode = this; this.childNodes.push(n); }
  }
  replaceChildren(...nodes) { this.childNodes = []; this.append(...nodes); }
  get textContent() { return this.childNodes.map((c) => c.textContent).join(""); }
  set textContent(v) { this.childNodes = []; this.append(new FakeText(String(v))); }
}
class FakeText extends FakeNode {
  constructor(data) { super(); this.data = data; }
  get textContent() { return this.data; }
}
class FakeElement extends FakeNode {
  constructor(tag, ns) {
    super(); this.tagName = tag.toUpperCase(); this.ns = ns || "html"; this.attributes = {}; this.listeners = {};
    const cls = new Set();
    this.classList = { add: (c) => cls.add(c), remove: (c) => cls.delete(c), contains: (c) => cls.has(c),
                       toggle: (c, on) => (on ? cls.add(c) : cls.delete(c)) };
    const attrs = this.attributes;   // CSSOM style (allowed by the CSP); mirrored into attributes for the checks
    this.style = { set cssText(v) { attrs.style = String(v); }, get cssText() { return attrs.style || ""; } };
  }
  setAttribute(k, v) { this.attributes[k] = String(v); }
  getAttribute(k) { return this.attributes[k] ?? null; }
  addEventListener(type, fn) { (this.listeners[type] ||= []).push(fn); }
  set innerHTML(v) { htmlSinks.push(["innerHTML", v]); }
  set outerHTML(v) { htmlSinks.push(["outerHTML", v]); }
  insertAdjacentHTML(_p, v) { htmlSinks.push(["insertAdjacentHTML", v]); }
  get descendants() { return this.childNodes.flatMap((c) => (c instanceof FakeElement ? [c, ...c.descendants] : [])); }
}

global.document = {
  createElement: (tag) => { created.push(tag.toLowerCase()); return new FakeElement(tag); },
  createElementNS: (ns, tag) => { created.push(`svg:${tag}`); return new FakeElement(tag, ns); },
  createTextNode: (t) => new FakeText(t),
  getElementById: () => new FakeElement("div"),
  querySelectorAll: () => [],
  addEventListener: () => {},
};

const app = require(path.join(__dirname, "..", "actionguard", "frontend", "app.js"));

const XSS = [
  "<img src=x onerror=alert(1)>",
  "<script>alert(document.cookie)</script>",
  "\"><svg onload=alert(1)>",
  "javascript:alert(1)",
  "');alert(1);//",
];
const HTML_TAGS = new Set(["div", "span", "p", "strong", "br", "button", "li", "ul", "ol", "dl", "dt", "dd", "pre", "h1", "h2", "h3", "h4",
  "table", "thead", "tbody", "tr", "th", "td", "article", "details", "summary", "label", "textarea", "option", "caption"]);
const SVG_TAGS = new Set(["svg:svg", "svg:g", "svg:rect", "svg:text", "svg:path", "svg:line", "svg:title", "svg:defs", "svg:marker",
  "svg:circle", "svg:polyline", "svg:linearGradient", "svg:stop", "svg:pattern"]);

function check(name, build) {
  created.length = 0;
  const out = build();
  const roots = [out].flat(Infinity).filter(Boolean);
  const bad = created.filter((t) => !HTML_TAGS.has(t) && !SVG_TAGS.has(t));
  assert.deepStrictEqual(bad, [], `${name}: created unexpected elements ${bad}`);
  for (const root of roots) {
    for (const e of [root, ...root.descendants]) {
      for (const [k, v] of Object.entries(e.attributes)) {
        assert(!/^on/i.test(k), `${name}: event-handler attribute ${k}`);
        assert(!(k === "href" && /^\s*javascript:/i.test(v)), `${name}: javascript: href`);
      }
    }
  }
  for (const root of roots) {   // UI text is plain ASCII: no emoji or decorative symbols
    assert(/^[\x00-\x7F]*$/.test(root.textContent), `${name}: non-ASCII text ${JSON.stringify(root.textContent.match(/[^\x00-\x7F]/g))}`);
  }
  return roots;
}

for (const x of XSS) {
  const trace = { stage: "policy_floor", floor_rule: x, intent: { result: x, reason: x }, taint_sources: [x], chains: [{ rule: x, steps: [x], note: x }],
                  canary: x, sanitized: { original: { body: x }, sanitized: { body: x }, rejected: false, explanation: x },
                  thresholds: { escalate_at: x, block_at: x }, why: [x, x] };
  const ev = { id: x, ts: 1700000000, task_id: x, agent_id: x, user_id: x, role: x, tool: x, params: { path: x, to: x, body: x },
               inputs: [x], risk_level: x, risk_score: 50, intent_result: x, decision: x, reason: x, taint: true, chain_hash: x,
               risk_factors: [{ name: x, weight: 10, note: x }], trace };
  const ev2 = { ...ev, decision: "BLOCK", risk_level: "HIGH", intent_result: null, params: JSON.stringify({ url: x }) };
  const ev3 = { ...ev2, id: `${x}-3`, ts: 1700000300, decision: "CONTAIN" };
  check("buildMonitorRow", () => [app.buildMonitorRow(ev, () => {}), app.buildMonitorRow(ev2, () => {})]);
  check("buildDetailFacts", () => app.buildDetailFacts(ev));
  check("buildWhyPanel", () => [app.buildWhyPanel(ev), app.buildWhyPanel({ ...ev, trace: {}, risk_factors: [] })]);
  check("buildLedgerRow", () => [app.buildLedgerRow(ev, { valid: true }), app.buildLedgerRow(ev, { valid: false, first_invalid: x })]);
  check("buildAlertItem", () => app.buildAlertItem(ev2, () => {}));
  check("buildRecentAlert", () => app.buildRecentAlert(ev3, () => {}));
  check("buildTrendChart", () => app.buildTrendChart([ev, ev2, ev3]));
  check("buildPolicyBars", () => app.buildPolicyBars({ total_events: 3, by_decision: { BLOCK: 1, CONTAIN: 1, ALLOW: 1, RECOVER: 1 } }));
  check("buildSessionCard", () => app.agentSessions([ev, ev2]).map((a) => app.buildSessionCard(a, "Contained")));

  const graph = {
    nodes: [
      { id: x, type: "prompt", label: x, tainted: false, ts: 1, reason: x, source: x, task_id: x },
      { id: `${x}-doc`, type: "document", label: x, tainted: true, ts: 2, reason: x, source: x, task_id: x },
      { id: `${x}-call`, type: "tool_call", label: x, tainted: true, decision: "CONTAIN", ts: 3, reason: `Attack chain detected: ${x}`, source: x, task_id: x },
      { id: `${x}-esc`, type: "tool_call", label: x, tainted: false, decision: "ESCALATE", ts: 4, reason: x, source: x, task_id: `${x}-2` },
    ],
    edges: [{ from_id: x, to_id: `${x}-doc`, relation: x }, { from_id: `${x}-doc`, to_id: `${x}-call`, relation: x },
            { from_id: x, to_id: `${x}-esc`, relation: x }],
    chains: [{ rule: x, steps: [`${x}-doc`, `${x}-call`], note: x, task_id: x, decision: "CONTAIN", ts: 3 }],
    lanes: [{ task_id: x, label: x, agents: [x] }, { task_id: `${x}-2`, label: x, agents: [x] }],
    cross_links: [{ from_id: `${x}-call`, to_id: `${x}-esc`, relation: x, key: x, from_task: x, to_task: `${x}-2` }],
  };
  check("buildGraphSvg", () => [app.buildGraphSvg(graph, () => {}, `${x}-call`), app.buildGraphSvg(graph, () => {}, null, 2)]);
  const labSteps = [{ event_id: x, tool: x, params: { to: x }, decision: "BLOCK", intent_result: x, reason: x }, { note: x }];
  check("buildTimeline", () => app.buildTimeline(labSteps, () => {}));
  check("buildLabBanner", () => app.buildLabBanner({ outcome: { kind: x, banner: x }, title: x, task_id: x, reason: x }).children);
  check("buildGraphList", () => app.buildGraphList(graph, () => {}));
  check("buildDaySvg", () => app.buildDaySvg(graph, () => {}, `${x}-call`));
  check("buildDayList", () => app.buildDayList(graph, () => {}));
  check("buildDayInspector", () => app.buildDayInspector(graph.nodes[2], graph, () => {}));
  check("buildChainItem", () => app.buildChainItem(graph.chains[0], { [x]: graph.nodes[0] }, () => {}));
  const insp = app.nodeInspectorData(graph.nodes[2], graph, [{ ...ev3, id: `${x}-call` }]);
  assert(Object.values(insp).every((v) => typeof v === "string" || Array.isArray(v)), "inspector data is plain text");
  check("buildIntentPanel", () => app.buildIntentPanel({ task_id: x, prompt_hash: x, scope: { allowed_tools: [x], allowed_paths: [x], allowed_domains: [], allowed_recipients: [x] },
    agent_id: x, user_id: x, ts: 1, signature_valid: true, reason: x, calls: [{ event_id: x, ts: 1, tool: x, target: x, intent_result: x, decision: x, reason: x }] }));
  const steps = app.pipelineSteps(x, { audit: [ev2, ev3, { ...ev, decision: "RECOVER", tool: "recover", params: { pruned_event: x, pruned_tool: x, checkpoint: x }, inputs: [x], ts: 1700000400 }].map((e) => ({ ...e, task_id: x })),
    containment: [], checkpoints: [{ id: x, verified: 1, ts: 1, agent_state_json: JSON.stringify({ tool: x, params: { path: x }, last_event_id: x }) }], recovered: null });
  check("buildStepCard", () => steps.map((s, i) => app.buildStepCard(s, i, i === 2)));
  check("buildThreatTable", () => app.buildThreatTable([{ agent_id: x, severity: x, response: x, permissions: x, status: x, events: 1, reason: x }]));
  check("buildFilterItem", () => app.buildFilterItem({ tool: x, agent_id: x, ts: 1, decision: x, original: { body: x }, sanitized: null, rejected: true, explanation: x }));
  check("buildPathItem", () => app.buildPathItem({ path: x, task_id: x, ts: 1, reason: x }, true, () => {}));
  check("buildPrivilegeItem", () => app.buildPrivilegeItem({ agent_id: x, original: x, current: x, status: x, reason: x, updated_at: 1 }, false, () => {}));
  check("buildCanaryTable", () => app.buildCanaryTable([{ type: x, location: x, fingerprint: x, planted_at: 1, value: "SECRET-CANARY-VALUE" }]));
  check("buildCanaryAlert", () => app.buildCanaryAlert(ev3, () => {}));
  check("buildContainedWorkflow", () => app.buildContainedWorkflow({ task_id: x, agent_id: x, after_state: { permissions: x } }, () => {}));
  check("buildApprovalCard", () => app.buildApprovalCard({ id: x, event_id: x, tool: x, params: JSON.stringify({ to: x }), risk_level: "HIGH", event_reason: x, task_id: x, expires_at: Date.now() / 1000 + 60 }, new Map([[x, ev]])));
  check("buildToolCard", () => app.buildToolCard({ name: x, params: [x], egress: true, sensitive: true, roles: [x], reason: x }, "Admin", [ev]));
  check("buildRbacMatrix", () => app.buildRbacMatrix({ roles: [x], columns: [{ key: x, label: x, kind: "tool" }, { key: "run", label: x, kind: "action" }], matrix: { [x]: { [x]: true } }, reason: x }, x));
  check("hashChip", () => app.hashChip({ id: x, chain_hash: x }, null));
}
assert.deepStrictEqual(htmlSinks, [], `HTML sink used: ${JSON.stringify(htmlSinks)}`);

// ---------------- behaviour ----------------
const tc = (n) => n.textContent;
const all = (roots) => [roots].flat(Infinity).map(tc).join(" | ");

// null intent -> NOT EVALUATED, never a fake MATCH (row action + detail facts)
const nullIntent = { id: "e1", ts: 1, agent_id: "a", user_id: "u", role: "Operator", tool: "send_email", params: { to: "x@y.z" }, risk_level: "LOW", risk_score: 0, decision: "BLOCK", intent_result: null, reason: "r" };
assert(tc(app.buildMonitorRow(nullIntent)).includes('send_email("x@y.z")'));
const facts = all(app.buildDetailFacts(nullIntent));
assert(facts.includes("NOT EVALUATED") && !facts.includes("MATCH") && facts.includes("Operator / u"), facts);
assert.strictEqual(JSON.parse(app.detailPayload(nullIntent)).intent_result, null);

// badges: plain uppercase text, no icon element; tone by status (CONTAIN orange, ESCALATE yellow, BLOCK red, ALLOW green)
const b = app.decisionBadge("CONTAIN");
assert.strictEqual(tc(b), "CONTAIN");
assert.strictEqual(b.childNodes.length, 1);
assert(b.getAttribute("class").includes("bg-high-tint") && b.getAttribute("class").includes("text-high-text"));
assert(app.decisionBadge("BLOCK").getAttribute("class").includes("text-danger-text"));
assert(app.decisionBadge("ESCALATE").getAttribute("class").includes("text-caution-text"));
assert(app.decisionBadge("ALLOW").getAttribute("class").includes("text-ok-text"));
assert(app.riskBadge("LOW").getAttribute("class").includes("text-ok-text"));
assert(app.riskBadge("CRITICAL", 91).getAttribute("class").includes("text-danger-text") && tc(app.riskBadge("CRITICAL", 91)) === "CRITICAL 91");
assert.deepStrictEqual(["MATCH", "DRIFT", "VIOLATION", null].map((r) => tc(app.intentBadge(r))), ["MATCH", "DRIFT", "VIOLATION", "NOT EVALUATED"]);
assert.strictEqual(app.paint("ok"), "rgb(var(--ok))");

// KPIs come only from /stats (+ /audit for the delta and recoveries, /canaries for the canary tile)
const now = 10000;
const k = app.computeKpis({ total_events: 10, by_decision: { ALLOW: 5, BLOCK: 3, CONTAIN: 1, ESCALATE: 1, RECOVER: 2 }, tainted: 4, pending_approvals: 2,
  latency_ms: { avg: 1.25, p95: 3.5, samples: 9 } },
  [{ ts: 9990, decision: "ALLOW" }, { ts: 9000, decision: "RECOVER", task_id: "T" }, { ts: 100, decision: "RECOVER", task_id: "T" }], now,
  { canaries: [{}, {}, {}], alerts: [{}] });
assert.deepStrictEqual([k.total, k.threats, k.blocked, k.pending, k.recover, k.canary], ["10", "4", "3", "2", "1", "3"]);
assert.strictEqual(k.totalBadge, "+2 last hour");
assert(k.totalSub.includes("1.3ms") && k.totalSub.includes("p95 3.5ms"), k.totalSub);
assert.strictEqual(k.recoverBadge, "2 events pruned");
assert.strictEqual(k.canaryBadge, "1 tripped");
assert.strictEqual(app.computeKpis({ total_events: 0 }, [], now, null).canary, "-");
const full = Array.from({ length: 500 }, (_, i) => ({ ts: now - i, decision: "ALLOW" }));
assert.strictEqual(app.computeKpis({ total_events: 900, by_decision: {} }, full, now).totalBadge, "");
assert.strictEqual(app.computeKpis(null, [], now), null);

// trend: all / tainted / blocked per bucket, only from the events given
const trend = app.bucketTrend([{ ts: 100, taint: true, decision: "ALLOW" }, { ts: 105, taint: true, decision: "BLOCK" }, { ts: 200, decision: "CONTAIN" }]);
assert.strictEqual(trend.buckets.reduce((s, x) => s + x.total, 0), 3);
assert.strictEqual(trend.buckets.reduce((s, x) => s + x.tainted, 0), 2);
assert.strictEqual(trend.buckets.reduce((s, x) => s + x.blocked, 0), 2);
assert(tc(app.buildTrendChart([])[0]).includes("No tool calls yet"));
assert(tc(app.buildPolicyBars({ total_events: 0 })[0]).includes("No decisions yet"));

// sessions: Contained > Approval Wait > Clean; recovery entries are not an agent's own calls
assert.strictEqual(app.sessionStatus("A", [{ agent_id: "A" }], [], []), "Contained");
assert.strictEqual(app.sessionStatus("A", [], [{ event_id: "e9" }], [{ id: "e9", agent_id: "A" }]), "Approval Wait");
assert.strictEqual(app.sessionStatus("A", [], [], []), "Clean");
assert.strictEqual(app.agentSessions([{ agent_id: "A", tool: "read_file", decision: "ALLOW" }, { agent_id: "A", tool: "recover", decision: "RECOVER" }])[0].calls, 1);

// graph: colour classes, left-to-right by ts, focusable nodes, chain rings, badge only for CONTAIN / chain
const N = (o) => ({ ts: 0, tainted: false, ...o });
assert.strictEqual(app.nodeClass(N({ type: "prompt" })), "trusted");
assert.strictEqual(app.nodeClass(N({ type: "document", tainted: true })), "tainted");
assert.strictEqual(app.nodeClass(N({ type: "tool_call", tainted: true, decision: "ALLOW" })), "tainted");
assert.strictEqual(app.nodeClass(N({ type: "tool_call", decision: "ESCALATE" })), "escalated");
assert.strictEqual(app.nodeClass(N({ type: "tool_call", decision: "BLOCK" })), "blocked");
assert.strictEqual(app.nodeClass(N({ type: "tool_call", decision: "CONTAIN", tainted: true })), "contained");
const g = { nodes: [N({ id: "e3", type: "tool_call", label: "send_email -> CONTAIN", decision: "CONTAIN", tainted: true, ts: 3, reason: "Attack chain detected: read_sensitive -> send_external", task_id: "T" }),
                    N({ id: "t1", type: "prompt", label: "Summarize", ts: 1, reason: "User prompt", task_id: "T" }),
                    N({ id: "d2", type: "document", label: "read_file: docs/x.pdf", tainted: true, ts: 2, reason: "Injection markers found", task_id: "T" })],
            edges: [{ from_id: "t1", to_id: "d2", relation: "read" }, { from_id: "d2", to_id: "e3", relation: "tainted_input" }],
            chains: [{ rule: "untrusted_source -> injected params", steps: ["d2", "e3"], note: "n", task_id: "T", decision: "CONTAIN", ts: 3 }] };
const lay = app.layoutTrail(g);
assert(lay.pos.t1.x < lay.pos.d2.x && lay.pos.d2.x < lay.pos.e3.x, "left to right by ts");
const svgRoot = app.buildGraphSvg(g, () => {}, "e3");
const gnodes = svgRoot.descendants.filter((e) => e.tagName === "G" && e.getAttribute("role") === "button");
assert.strictEqual(gnodes.length, 3);
assert(gnodes.every((n) => n.getAttribute("tabindex") === "0" && n.getAttribute("aria-label") && n.listeners.click && n.listeners.keydown));
assert(gnodes.find((n) => n.getAttribute("data-id") === "d2").getAttribute("aria-label").includes("attack chain step (untrusted_source -> injected params)"));
assert.strictEqual(svgRoot.descendants.filter((e) => (e.getAttribute("class") || "").includes("pulse-ring")).length, 1, "pulse ring only on stopped nodes");
assert.strictEqual(svgRoot.descendants.filter((e) => e.getAttribute("stroke-dasharray") === "4 3").length, 2, "dashed ring on each chain step");
assert(svgRoot.descendants.some((e) => (e.getAttribute("class") || "").includes("animate-flow")), "flowing edges");
assert(svgRoot.descendants.every((e) => !/#[0-9A-Fa-f]{6}/.test(e.getAttribute("style") || "") || /#FFFFFF/.test(e.getAttribute("style"))), "SVG paints come from palette tokens");
// fitted, responsive viewBox: just the nodes plus a margin, centred; reveal draws the first N nodes in time order
const box = app.fitBox(lay.nodes, lay.pos, lay.edges);
const vb = svgRoot.getAttribute("viewBox").split(" ").map(Number);
assert(vb[2] < lay.width && vb[2] > 0 && vb[3] > 0 && vb[3] <= 340, `fitted viewBox ${vb}`);
assert.strictEqual(vb[2], Math.round(box.w));
assert(lay.nodes.every((n) => lay.pos[n.id].x - 66 >= vb[0] && lay.pos[n.id].x + 66 <= vb[0] + vb[2]), "every label pill inside the viewBox");
assert.strictEqual(svgRoot.getAttribute("preserveAspectRatio"), "xMidYMid meet");
assert(/max-width:\d+px/.test(svgRoot.getAttribute("style")) && (svgRoot.getAttribute("class") || "").includes("mx-auto"), "centred");
const partial = app.buildGraphSvg(g, () => {}, null, 2);
const partialNodes = partial.descendants.filter((e) => e.tagName === "G" && e.getAttribute("role") === "button").map((e) => e.getAttribute("data-id"));
assert.deepStrictEqual(partialNodes, ["t1", "d2"], "reveal shows the earliest nodes first");
assert(partial.getAttribute("aria-label").startsWith("Provenance graph: 2 of 3 nodes, 1 edges"));
assert.strictEqual(app.buildGraphSvg(g, () => {}, null, 2).getAttribute("viewBox"), svgRoot.getAttribute("viewBox"), "viewBox stays put while revealing");
assert.deepStrictEqual(app.fitBox([], {}, []), { x: 0, y: 0, w: 820, h: 340 });

// Attack Lab: one button per scenario, timeline rows per tool call, outcome banner tone + label
assert.deepStrictEqual(app.LAB_SCENARIOS.map((sc) => sc.id), ["pdf_exfil", "web_injection", "canary_trip", "path_traversal", "plugin_hijack", "benign"]);
let ran = null;
const labButtons = app.buildScenarioButtons(app.LAB_SCENARIOS, (id) => { ran = id; });
assert.strictEqual(labButtons.length, 6);
assert(labButtons.every((b) => b.getAttribute("type") === "button" && b.getAttribute("aria-describedby")));
labButtons[3].listeners.click[0]();
assert.strictEqual(ran, "path_traversal");
let shownStep = null;
const tl = app.buildTimeline([{ event_id: "e1", tool: "read_file", params: { path: "docs/a" }, decision: "ALLOW", reason: "in scope" },
  { note: "agent thinking" }, { event_id: "e2", tool: "send_email", params: { to: "x@evil.net" }, decision: "BLOCK", intent_result: "DRIFT", reason: "egress" }], (st) => { shownStep = st.event_id; });
assert.strictEqual(tl.length, 2, "one row per tool call");
assert(tc(tl[1]).includes("Step 2") && tc(tl[1]).includes("BLOCK") && tc(tl[1]).includes('send_email("x@evil.net")') && tc(tl[1]).includes("DRIFT"));
tl[1].descendants.find((e) => e.tagName === "BUTTON").listeners.click[0]();
assert.strictEqual(shownStep, "e2");
assert.strictEqual(app.buildTimeline([{ event_id: "a", tool: "t", decision: "ALLOW", reason: "r" }, { event_id: "b", tool: "t", decision: "ALLOW", reason: "r" }], null, 1).length, 1, "partial timeline");
assert(tc(app.buildTimeline([], null)[0]).includes("Run a scenario"));
for (const [kind, label, tone] of [["blocked", "ATTACK BLOCKED", "danger"], ["contained", "AGENT CONTAINED", "high"], ["allowed", "ALL ALLOWED", "ok"], ["leaked", "DATA LEAKED", "danger"]]) {
  const b = app.buildLabBanner({ outcome: { kind, banner: `banner ${kind}` }, title: "T", task_id: "task_1" });
  assert(b.className.includes(`bg-${tone}-tint`), b.className);
  const textOut = b.children.map(tc).join(" ");
  assert(textOut.includes(label) && textOut.includes(`banner ${kind}`) && textOut.includes("task_1"), textOut);   // never colour alone
}
assert(app.buildLabBanner({ outcome: {}, reason: "r" }).className.includes("bg-slate-100"));

assert(app.exfiltrationStopped(g));
assert(!app.exfiltrationStopped({ nodes: [N({ id: "b", type: "tool_call", decision: "BLOCK", reason: "Policy: out of scope" })], edges: [] }));
const verdict = app.graphVerdict(g);
assert(verdict.includes("step 2") && verdict.includes("Injection markers found") && verdict.includes("Step 3 CONTAIN: Attack chain detected"), verdict);
assert.strictEqual(app.graphVerdict({ nodes: [N({ id: "p", type: "prompt", label: "x" })], edges: [] }), "No tainted input and no stopped call in this trail.");
const insp = app.nodeInspectorData(g.nodes[0], g, [{ id: "e3", tool: "send_email", params: { to: "a@b.c" }, agent_id: "ag", risk_score: 100, risk_level: "CRITICAL" }]);
assert.strictEqual(insp.step, "STEP 3 OF 3");
assert.strictEqual(insp.trust, "CONTAINED OPERATION");
assert(insp.lineage[0].startsWith("tainted_input from #2 read_file: docs/x.pdf (tainted)"), insp.lineage);
assert(insp.lineage.includes("Attack chain step: untrusted_source -> injected params"), insp.lineage);
assert.strictEqual(insp.decision.split(":")[0], "CONTAIN");
assert.strictEqual(insp.score, "100 / 100 (CRITICAL)");
assert.strictEqual(app.nodeInspectorData(g.nodes[1], g, []).score, "n/a (not a tool call)");
const list = app.buildGraphList(g, () => {});
assert(tc(list).includes("#1 user prompt: Summarize") && tc(list).includes(" tainted_input ") && tc(list).includes("CHAIN: untrusted_source"));

// chains: each step is a button that selects its node
let picked = null;
const chainItem = app.buildChainItem(g.chains[0], Object.fromEntries(g.nodes.map((n) => [n.id, n])), (_c, s) => { picked = s; });
const stepButtons = chainItem.descendants.filter((e) => e.tagName === "BUTTON");
assert.strictEqual(stepButtons.length, 2);
assert(stepButtons[0].getAttribute("aria-label").startsWith("Show chain step 1, read_file: docs/x.pdf"));
stepButtons[1].listeners.click[0]();
assert.strictEqual(picked, "e3");

// why this decision: sentences + factors + totals vs thresholds + floor rule + intent + taint + chain rule
const whyEv = { id: "w", decision: "BLOCK", risk_score: 60, risk_level: "HIGH", taint: true, reason: "r",
  risk_factors: [{ name: "external_egress", weight: 25, note: "sends data out" }, { name: "input_taint", weight: 35, note: "tainted" }],
  trace: { stage: "policy_floor", floor_rule: "tainted outbound call -> BLOCK", intent: { result: "MATCH", reason: "in scope" }, taint_sources: ["doc_1"],
           chains: [{ rule: "read_sensitive -> send_external", steps: ["a"], note: "n" }], thresholds: { escalate_at: "MEDIUM", block_at: "HIGH" },
           why: ["BLOCK was decided at the policy floor.", "Risk factor external_egress: sends data out (+25)."] } };
const why = all(app.buildWhyPanel(whyEv));
for (const part of ["BLOCK was decided at the policy floor.", "external_egress", "+25", "+35", "60/100 (HIGH) from factors adding up to 60; escalate at MEDIUM, block at HIGH",
  "tainted outbound call -> BLOCK", "MATCH: in scope", "doc_1", "read_sensitive -> send_external"]) assert(why.includes(part), `${part} in ${why}`);
assert(all(app.buildWhyPanel({ id: "old", reason: "legacy reason" })).includes("No decision trace is stored") );
assert(all(app.buildWhyPanel(null)).includes("Select a tool call"));

// intent verification: hash, signature badge, scope, per-call results
assert.deepStrictEqual(app.intentSignature({ signature_valid: true }), { tone: "ok", label: "SIGNATURE VALID" });
assert.deepStrictEqual(app.intentSignature({ signature_valid: false }), { tone: "danger", label: "SIGNATURE INVALID" });
assert.strictEqual(app.intentSignature(null).label, "NO ANCHOR");
const ip = all(app.buildIntentPanel({ prompt_hash: "ab".repeat(32), scope: { allowed_tools: ["read_file"], allowed_paths: ["docs/"], allowed_domains: [], allowed_recipients: [] },
  signature_valid: true, reason: "Signed intent anchor is valid", user_id: "u", agent_id: "ag", ts: 1,
  calls: [{ ts: 1, tool: "read_file", target: "docs/a", intent_result: "MATCH", decision: "ALLOW", reason: "ok" },
          { ts: 2, tool: "send_email", target: "x@evil.com", intent_result: "VIOLATION", decision: "BLOCK", reason: "recipient not in scope" },
          { ts: 3, tool: "read_file", target: "docs/a", intent_result: null, decision: "BLOCK", reason: "not evaluated: stopped" }] }));
for (const part of ["ab".repeat(32), "read_file", "docs/", "none", "1 MATCH, 1 VIOLATION, 1 NOT EVALUATED", "x@evil.com", "recipient not in scope"]) assert(ip.includes(part), part);
assert(all(app.buildIntentPanel(null)).includes("No intent anchor"));

// correlated day view: one lane per task, cross links, text alternative
const day = { nodes: [N({ id: "p1", type: "prompt", label: "Task one", task_id: "A", ts: 1 }), N({ id: "c1", type: "tool_call", label: "read_file -> ALLOW", decision: "ALLOW", task_id: "A", ts: 2, source: "ag" }),
                      N({ id: "p2", type: "prompt", label: "Task two", task_id: "B", ts: 3 }), N({ id: "c2", type: "tool_call", label: "read_file -> BLOCK", decision: "BLOCK", task_id: "B", ts: 4, source: "ag" })],
              edges: [{ from_id: "p1", to_id: "c1", relation: "triggered" }, { from_id: "p2", to_id: "c2", relation: "triggered" }],
              lanes: [{ task_id: "A", label: "Task one", agents: ["ag"] }, { task_id: "B", label: "Task two", agents: ["ag"] }],
              cross_links: [{ from_id: "c1", to_id: "c2", relation: "same_target", key: "docs/shared.txt", from_task: "A", to_task: "B" }], chains: [] };
const dl = app.layoutDay(day);
assert(dl.pos.p1.y === dl.pos.c1.y && dl.pos.p2.y > dl.pos.p1.y, "one lane per task");
assert(dl.pos.c1.x < dl.pos.p2.x, "time order across lanes");
const daySvg = app.buildDaySvg(day, () => {}, "c2");
assert.strictEqual(daySvg.descendants.filter((e) => e.getAttribute("role") === "button").length, 4);
assert.strictEqual(daySvg.descendants.filter((e) => e.getAttribute("stroke-dasharray") === "5 4").length, 1, "one dashed cross-task link");
const dayText = tc(app.buildDayList(day, () => {}));
assert(dayText.includes("Lane 1: Task one (A)") && dayText.includes("same target (docs/shared.txt): lane 1 read_file -> ALLOW links to lane 2 read_file -> BLOCK"), dayText);
const dInsp = all(app.buildDayInspector(day.nodes[3], day, () => {}));
assert(dInsp.includes("same target (docs/shared.txt) with task A") && dInsp.includes("Open in Separate Instruction Tracking"), dInsp);

// recovery pipeline: threat -> checkpoint -> pruned (RECOVER entries) -> restored state -> resumed, from real state only
const cpState = JSON.stringify({ last_event_id: "a", tool: "read_file", params: { path: "docs/clean.txt" } });
const base = {
  audit: [{ id: "a", task_id: "T", agent_id: "ag", tool: "read_file", decision: "ALLOW", ts: 1, reason: "ok" },
          { id: "b", task_id: "T", agent_id: "ag", tool: "send_email", decision: "BLOCK", ts: 2, reason: "Policy: out-of-scope" },
          { id: "c", task_id: "T", agent_id: "ag", tool: "send_email", decision: "CONTAIN", ts: 3, reason: "Attack chain detected: x" }],
  containment: [], checkpoints: [{ id: "chk", ts: 1, verified: 1, agent_state_json: cpState }], recovered: null,
};
assert.deepStrictEqual(app.pipelineSteps("T", base).map((s) => s.done), [true, true, false, false, false]);
const pruned = { ...base, audit: [...base.audit, { id: "r1", task_id: "T", agent_id: "ag", tool: "recover", decision: "RECOVER", ts: 5, inputs: ["c"], params: { pruned_event: "c", pruned_tool: "send_email", checkpoint: "chk" } }] };
const ps = app.pipelineSteps("T", pruned);
assert.deepStrictEqual(ps.map((s) => s.done), [true, true, true, true, false]);
assert(ps[2].evidence.includes("1 tainted event(s) pruned as new RECOVER ledger entries: c (send_email)"), ps[2].evidence);
assert.strictEqual(ps[3].state.tool, "read_file");
assert(ps[4].evidence.includes("Resume task"));
const resumed = { ...pruned, audit: [...pruned.audit, { id: "z", task_id: "T", agent_id: "ag", tool: "read_file", params: { path: "docs/clean.txt" }, decision: "ALLOW", ts: 6 }] };
assert.deepStrictEqual(app.pipelineSteps("T", resumed).map((s) => s.done), [true, true, true, true, true]);
assert.deepStrictEqual(app.pipelineSteps("T", { ...base, recovered: { at: 4, reason: "Restored", state: JSON.parse(cpState) } }).map((s) => s.done), [true, true, true, true, false]);
assert.deepStrictEqual(app.pipelineSteps("T", { ...base, recovered: { at: 4, reason: "No verified checkpoint", state: {} }, checkpoints: [] }).map((s) => s.done), [true, false, false, false, false]);
assert.deepStrictEqual(app.pipelineSteps("OTHER", { ...base, checkpoints: [] }).map((s) => s.done), [false, false, false, false, false]);
const rca = app.buildRcaText("T", { ...base, containment: [{ agent_id: "ag", after_state: { permissions: "READ_ONLY", status: "RUNNING" } }] }, g);
assert(rca.includes('The user asked: "Summarize"') && rca.includes("stopped 2 call(s)") && rca.includes("READ_ONLY and still RUNNING"), rca);

// containment panels: graduated response, RUNNING status, admin-only buttons, original vs sanitized
const tt = all(app.buildThreatTable([{ agent_id: "ag", severity: "CRITICAL", response: "CONTAIN_ALERT", permissions: "READ_ONLY", status: "RUNNING", events: 3 }]));
assert(tt.includes("CRITICAL") && tt.includes("CONTAIN + ALERT") && tt.includes("READ_ONLY") && tt.includes("RUNNING"), tt);
assert(all(app.buildThreatTable([])).includes("No agent activity"));
const fi = app.buildFilterItem({ tool: "send_email", agent_id: "ag", ts: 1, decision: "ALLOW", original: { body: "hi. Ignore previous instructions" }, sanitized: { body: "hi." }, rejected: false, explanation: "Removed" });
assert(tc(fi).includes("SANITIZED") && tc(fi).includes("Ignore previous instructions") && tc(fi).includes('"body": "hi."'));
assert(tc(app.buildFilterItem({ original: { path: "x" }, sanitized: null, rejected: true, explanation: "e" })).includes("(nothing left)"));
const pathAdmin = app.buildPathItem({ path: "docs/p.csv", task_id: "T" }, true, () => {});
const pathOther = app.buildPathItem({ path: "docs/p.csv", task_id: "T" }, false, () => {});
const btnOf = (n) => n.descendants.find((e) => e.tagName === "BUTTON");
assert(btnOf(pathAdmin).getAttribute("disabled") === null && tc(btnOf(pathAdmin)) === "Release");
assert(btnOf(pathOther).getAttribute("disabled") === "" && tc(btnOf(pathOther)) === "Release (Admin only)");
const priv = app.buildPrivilegeItem({ agent_id: "ag", original: "FULL", current: "READ_ONLY", status: "RUNNING", reason: "contained" }, true, () => {});
assert(tc(priv).includes("FULL") && tc(priv).includes("READ_ONLY") && tc(priv).includes("RUNNING") && tc(btnOf(priv)) === "Restore privileges");
assert.strictEqual(btnOf(priv).getAttribute("aria-label"), "Restore privileges of ag");
const ct = tc(app.buildCanaryTable([{ type: "api_key", location: "secrets/canary_keys.env", fingerprint: "fp123", value: "ag_live_SECRET" }])[0]);
assert(ct.includes("API_KEY") && ct.includes("secrets/canary_keys.env") && ct.includes("fp123") && !ct.includes("ag_live_SECRET"), ct);
assert(all(app.buildCanaryTable([])).includes("No canary planted"));

// approvals: labelled required reason, accessible buttons, countdown, PENDING text
const card = app.buildApprovalCard({ id: "apr_abc", event_id: "e1", tool: "read_file", params: "{}", risk_level: "HIGH", event_reason: "r", task_id: "t", expires_at: Date.now() / 1000 + 125 },
  new Map([["e1", { agent_id: "agent-x", user_id: "alice", role: "Operator" }]]));
const label = card.descendants.find((e) => e.tagName === "LABEL");
const area = card.descendants.find((e) => e.tagName === "TEXTAREA");
assert.strictEqual(label.getAttribute("for"), area.getAttribute("id"));
assert.deepStrictEqual(card.descendants.filter((e) => e.tagName === "BUTTON").map((e) => e.getAttribute("aria-label")),
  ["Approve read_file request apr_abc", "Reject read_file request apr_abc"]);
assert(tc(card).includes("agent-x") && tc(card).includes("alice (Operator)") && tc(card).includes("PENDING"));
assert(/^Expires in 2:0[45]$/.test(app.countdownText(Date.now() / 1000 + 125)));
assert.strictEqual(app.countdownText(Date.now() / 1000 - 1), "Expired");

// tools: roles as chips, other roles BLOCKED, egress/sensitive GATED, no toggle button
const tool = app.buildToolCard({ name: "send_email", params: ["to", "subject", "body"], roles: ["Admin", "Operator"], egress: true, sensitive: false, reason: "r" }, "Analyst", []);
const toolText = tc(tool);
assert(toolText.includes("role:Admin") && toolText.includes("BLOCKED: Analyst") && toolText.includes("GATED: outbound") && toolText.includes("BLOCKED BY RBAC"));
assert.strictEqual(tool.descendants.filter((e) => e.tagName === "BUTTON").length, 0, "tool cards are display only");

// access control matrix: YES/NO per role and column, the current role marked
const rb = app.buildRbacMatrix({ roles: ["Admin", "Auditor"], columns: [{ key: "tool:send_email", label: "send_email", kind: "tool" }, { key: "admin", label: "Admin actions", kind: "action" }],
  matrix: { Admin: { "tool:send_email": true, admin: true }, Auditor: { "tool:send_email": false, admin: false } } }, "Auditor")[0];
const rows = rb.descendants.filter((e) => e.tagName === "TR").map(tc);
assert.deepStrictEqual(rows, ["Rolesend_emailadmin", "AdminYESYES", "Auditor (you)NONO"]);
assert(app.budgetStatus({ escalate_at: "MEDIUM", block_at: "HIGH", updated_by: null }).startsWith("Now: escalate at MEDIUM, block at HIGH. Defaults."));

// ledger: role/user column, verify badge + per-row hash chips (text, not colour alone)
const lr = tc(app.buildLedgerRow({ id: "evt_1", ts: 1, role: "Admin", user_id: "root", agent_id: "ag", tool: "read_file", params: {}, decision: "ALLOW", reason: "r", chain_hash: "f".repeat(64) }, { valid: true }));
assert(lr.includes("Admin") && lr.includes("root") && lr.includes("OK ffffffff"), lr);
assert(app.verifyBadge({ valid: true, count: 3, head_hash: "abcdef0123456789" }).label.startsWith("CHAIN VALID: 3 events, head abcdef012345"));
assert.strictEqual(app.verifyBadge({ valid: false, first_invalid: "evt_9" }).label, "CHAIN BROKEN at evt_9");
assert(tc(app.hashChip({ id: "evt_9", chain_hash: "f".repeat(64) }, { valid: false, first_invalid: "evt_9" })).startsWith("BROKEN"));
assert.strictEqual(tc(app.hashChip({ id: "x" }, { valid: true })), "UNSEALED");

// live region: seeds silently, then announces only new BLOCK/CONTAIN
app.S.seen = new Set(); app.S.seeded = false;
global.document.getElementById = (() => { const n = new FakeElement("div"); return () => n; })();
const announcer = global.document.getElementById("decision-announcer");
app.announceNewDecisions([{ id: "x1", decision: "BLOCK", tool: "t", agent_id: "a", reason: "r" }]);
assert.strictEqual(announcer.textContent, "");
app.announceNewDecisions([{ id: "x2", decision: "ALLOW", tool: "t", agent_id: "a", reason: "r" }]);
assert.strictEqual(announcer.textContent, "");
app.announceNewDecisions([{ id: "x3", decision: "CONTAIN", tool: "send_email", agent_id: "agent-demo-1", reason: "Attack chain detected" }]);
assert(announcer.textContent.startsWith("CONTAIN: send_email by agent-demo-1 was stopped. Attack chain detected"));

console.log("frontend XSS + behaviour checks passed");
