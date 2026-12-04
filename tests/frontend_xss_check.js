/*
 * XSS regression check for actionguard/frontend/app.js, with no dependencies (plain Node).
 * A minimal DOM stand-in records every element the app creates. Every render function is fed
 * attacker-controlled payloads; the check fails if a payload creates an element, sets an
 * attribute it shouldn't, or reaches innerHTML / outerHTML / insertAdjacentHTML.
 * Run: node tests/frontend_xss_check.js   (tests/test_frontend.py runs it under pytest)
 */
const assert = require("assert");
const path = require("path");

const created = [];          // every tag name createElement was asked for
const htmlSinks = [];        // any write to an HTML-parsing sink

class Node_ {
  constructor() { this.childNodes = []; this.parentNode = null; }
  append(...nodes) { for (const n of nodes) { n.parentNode = this; this.childNodes.push(n); } }
  replaceChildren(...nodes) { this.childNodes = []; this.append(...nodes); }
  get textContent() { return this.childNodes.map((c) => c.textContent).join(""); }
  set textContent(v) { this.childNodes = []; this.append(new Text_(String(v))); }
}
class Text_ extends Node_ {
  constructor(data) { super(); this.data = data; }
  get textContent() { return this.data; }
}
class Element_ extends Node_ {
  constructor(tag) {
    super(); this.tagName = tag.toUpperCase(); this.attributes = {}; this.listeners = {};
    this.className = ""; this.hidden = false; this.tabIndex = 0;
    const cls = new Set();
    this.classList = { add: (c) => cls.add(c), remove: (c) => cls.delete(c), contains: (c) => cls.has(c),
                       toggle: (c, on) => (on ? cls.add(c) : cls.delete(c)) };
  }
  setAttribute(k, v) { this.attributes[k] = String(v); }
  getAttribute(k) { return this.attributes[k] ?? null; }
  addEventListener(type, fn) { (this.listeners[type] ||= []).push(fn); }
  set innerHTML(v) { htmlSinks.push(["innerHTML", v]); }
  set outerHTML(v) { htmlSinks.push(["outerHTML", v]); }
  insertAdjacentHTML(_p, v) { htmlSinks.push(["insertAdjacentHTML", v]); }
  get descendants() { return this.childNodes.flatMap((c) => (c instanceof Element_ ? [c, ...c.descendants] : [])); }
}

const byId = {};
const ids = ["audit-body", "approvals-list", "canary-alerts", "canary-body", "containment-body", "recovery-list",
             "decision-announcer", "status-message", "audit-sample", "approvals-sample", "canaries-sample",
             "containment-sample", "recovery-sample"];
for (const id of ids) byId[id] = new Element_("div");

global.Node = Node_;
global.window = { location: { origin: "http://localhost:8002" } };
global.document = {
  createElement: (tag) => { created.push(tag.toLowerCase()); return new Element_(tag); },
  createTextNode: (t) => new Text_(t),
  getElementById: (id) => byId[id],
  querySelectorAll: () => [],
  addEventListener: () => {},
};

const app = require(path.join(__dirname, "..", "actionguard", "frontend", "app.js"));

// ---------------- payloads ----------------
const XSS = [
  "<img src=x onerror=alert(1)>",
  "<script>alert(document.cookie)</script>",
  "\"><svg onload=alert(1)>",
  "javascript:alert(1)",
  "');alert(1);//",
];
const ALLOWED_TAGS = new Set(["tr", "td", "span", "div", "h3", "p", "strong", "br", "button", "li", "em"]);

function check(name, render, data) {
  created.length = 0;
  render(data, false);
  const bad = created.filter((t) => !ALLOWED_TAGS.has(t));
  assert.deepStrictEqual(bad, [], `${name}: created unexpected elements ${bad}`);
  for (const root of Object.values(byId)) {
    for (const e of root.descendants) {
      for (const [k, v] of Object.entries(e.attributes)) {
        assert(!/^on/i.test(k), `${name}: inline handler attribute ${k}`);
        assert(!XSS.some((x) => v === x && !k.startsWith("aria-")), `${name}: payload in attribute ${k}=${v}`);
      }
    }
  }
}

for (const x of XSS) {
  const ev = { id: `evt_${x}`, ts: x, tool: x, decision: x, risk_level: x, intent_result: x, reason: x };
  check("renderAudit", app.renderAudit, [ev, { ...ev, id: "evt_2", decision: "BLOCK", intent_result: null }]);
  assert(byId["audit-body"].textContent.includes(x), "payload should be shown as text");
  check("renderApprovals", app.renderApprovals, [{ id: x, tool: x, risk_level: x, reason: x }]);
  check("renderCanaries", app.renderCanaries, { canaries: [{ location: x, type: x, tripped: true }], alerts: [{}] });
  check("renderContainment", app.renderContainment, [{ type: x, target: x, before_state: { s: x }, after_state: x }]);
  check("renderRecovery", app.renderRecovery, [{ ts: x, task_id: x, checkpoint_id: x, pruned_events: x }]);
}
assert.deepStrictEqual(htmlSinks, [], `HTML sink used: ${JSON.stringify(htmlSinks)}`);

// ---------------- behaviour ----------------
// intent_result null -> "Not evaluated", never a fake MATCH
app.renderAudit([{ id: "e1", tool: "send_email", decision: "BLOCK", risk_level: "LOW", intent_result: null, reason: "r" }]);
assert(byId["audit-body"].textContent.includes("Not evaluated"));
assert(!byId["audit-body"].textContent.includes("MATCH"));

// decision badge = icon (aria-hidden) + text label
const badge = app.decisionBadge("CONTAIN");
assert.strictEqual(badge.childNodes[0].getAttribute("aria-hidden"), "true");
assert.strictEqual(badge.childNodes[1].textContent, "CONTAIN");

// approval buttons carry string ids safely and have accessible names
app.renderApprovals([{ id: "apr_abc123", tool: "read_file", risk_level: "HIGH", reason: "r" }]);
const buttons = byId["approvals-list"].descendants.filter((e) => e.tagName === "BUTTON");
assert.deepStrictEqual(buttons.map((b) => b.getAttribute("aria-label")),
  ["Approve read_file request apr_abc123", "Deny read_file request apr_abc123"]);
assert(buttons.every((b) => b.listeners.click && b.listeners.click.length === 1));

// containment state objects are shown as JSON, not [object Object]
app.renderContainment([{ type: "quarantine_agent", target: "a", before_state: { status: "running" }, after_state: {} }]);
assert(!byId["containment-body"].textContent.includes("[object Object]"));
assert(byId["containment-body"].textContent.includes('{"status":"running"}'));

// live region: first load seeds silently, later BLOCK/CONTAIN events are announced
const announcer = byId["decision-announcer"];
app.announceNewDecisions([{ id: "x1", decision: "BLOCK", tool: "t", reason: "r" }]);   // seeded by renders above
assert.strictEqual(announcer.textContent, "BLOCK: t was stopped. r");
announcer.textContent = "";
app.announceNewDecisions([{ id: "x1", decision: "BLOCK", tool: "t", reason: "r" }]);   // already seen: silent
app.announceNewDecisions([{ id: "x2", decision: "ALLOW", tool: "t", reason: "r" }]);   // ALLOW: silent
assert.strictEqual(announcer.textContent, "");
app.announceNewDecisions([{ id: "x3", decision: "CONTAIN", tool: "send_email", reason: "Attack chain detected" }]);
assert(announcer.textContent.startsWith("CONTAIN: send_email was stopped. Attack chain detected"));

console.log("frontend XSS + behaviour checks passed");
