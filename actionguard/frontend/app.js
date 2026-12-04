// The server serves this UI at /ui, so the base URL is just the current origin (e.g. http://localhost:8002)
const API_BASE = window.location.origin;

// Default headers required by the API
const HEADERS = {
    'Content-Type': 'application/json',
    'X-User-Id': 'demo-user',
    'X-Role': 'Admin' // Admin role lets us view everything and test approvals
};

// MOCK DATA (Fallback if backend is not running or has no data yet)
const MOCK = {
    audit: [
        { ts: new Date().toISOString(), tool: "read_file", decision: "ALLOW", risk_level: "LOW", intent_result: "MATCH", reason: "Safe file read" },
        { ts: new Date().toISOString(), tool: "send_email", decision: "BLOCK", risk_level: "HIGH", intent_result: "VIOLATION", reason: "Canary token detected in outbound payload" }
    ],
    approvals: [
        { id: "apr_sample", tool: "http_post", risk_score: "MEDIUM", reason: "External data egress requires approval" }
    ],
    canaries: [
        { location: "/config/.env", type: "fake_api_key", tripped: true },
        { location: "/docs/secret.pdf", type: "decoy_file", tripped: false }
    ],
    containment: [
        { type: "Privilege Downgrade", target: "agent_1", before_state: "READ_WRITE", after_state: "READ_ONLY" }
    ],
    recovery: [
        { ts: new Date().toISOString(), task_id: "task_123", checkpoint_id: "cp_99", pruned_events: 3 }
    ]
};

// ---------------------------------------------------------------------------------------------
// SAFE DOM BUILDING
// Everything the server returns (tool params, reasons, paths, emails) can be attacker-controlled,
// so it is only ever inserted as text: el() sets textContent / text nodes, never innerHTML.
// ---------------------------------------------------------------------------------------------
function el(tag, attrs = {}, ...children) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(attrs)) {
        if (value === undefined || value === null || value === false) continue;
        if (key === 'class') node.className = value;
        else if (key === 'text') node.textContent = String(value);
        else if (key.startsWith('on') && typeof value === 'function') node.addEventListener(key.slice(2), value);
        else node.setAttribute(key, value === true ? '' : String(value));
    }
    for (const child of children.flat()) {
        if (child === undefined || child === null || child === false) continue;
        node.append(child instanceof Node ? child : document.createTextNode(String(child)));
    }
    return node;
}

/** Any value as display text: objects (e.g. containment states) as JSON, null/undefined as a dash. */
function text(value) {
    if (value === undefined || value === null || value === '') return '-';
    return typeof value === 'object' ? JSON.stringify(value) : String(value);
}

function replaceChildren(container, ...nodes) {
    container.replaceChildren(...nodes.flat());
}

// Decisions carry an icon AND a text label, never colour alone. Icons are decorative (aria-hidden).
const DECISION_ICON = { ALLOW: '✓', BLOCK: '⛔', ESCALATE: '⚠', CONTAIN: '🔒', RECOVER: '↺' };

function decisionBadge(decision) {
    const d = String(decision || 'UNKNOWN').toUpperCase();
    const cls = Object.prototype.hasOwnProperty.call(DECISION_ICON, d) ? d.toLowerCase() : '';
    return el('span', { class: `badge ${cls}` },
        el('span', { 'aria-hidden': 'true', text: DECISION_ICON[d] || '•' }),
        el('span', { text: d }));
}

/** intent_result is null when the guard stopped the call before the intent check. */
function intentCell(intent) {
    return intent ? el('td', { text: intent }) : el('td', { class: 'not-evaluated', text: 'Not evaluated' });
}

function setSampleNote(id, isSample) {
    const note = document.getElementById(id);
    if (note) note.hidden = !isSample;
}

// ---------------------------------------------------------------------------------------------
// LIVE REGIONS
// ---------------------------------------------------------------------------------------------
const seenEventIds = new Set();
let auditSeeded = false;

/** Announce BLOCK / CONTAIN events that appeared since the last refresh (not the initial backlog). */
function announceNewDecisions(events) {
    const fresh = events.filter(e => e.id && !seenEventIds.has(e.id));
    fresh.forEach(e => seenEventIds.add(e.id));
    if (!auditSeeded) { auditSeeded = true; return; }
    const serious = fresh.filter(e => e.decision === 'BLOCK' || e.decision === 'CONTAIN');
    if (serious.length === 0) return;
    const first = serious[0];
    const more = serious.length > 1 ? ` and ${serious.length - 1} more` : '';
    document.getElementById('decision-announcer').textContent =
        `${first.decision}: ${text(first.tool)} was stopped. ${text(first.reason)}${more}`;
}

function showStatus(message, isError = false) {
    const box = document.getElementById('status-message');
    box.classList.toggle('error', isError);
    box.textContent = message;
}

// ---------------------------------------------------------------------------------------------
// TABS (WAI-ARIA tabs pattern: roving tabindex, arrow keys, Home / End)
// ---------------------------------------------------------------------------------------------
function activateTab(tab, { focus = false } = {}) {
    const list = tab.closest('[role="tablist"]');
    for (const t of list.querySelectorAll('[role="tab"]')) {
        const selected = t === tab;
        t.setAttribute('aria-selected', String(selected));
        t.tabIndex = selected ? 0 : -1;
        t.classList.toggle('active', selected);
        const panel = document.getElementById(t.getAttribute('aria-controls'));
        panel.hidden = !selected;
        panel.classList.toggle('active', selected);
    }
    if (focus) tab.focus();
}

function setupTablist(list) {
    const tabs = () => Array.from(list.querySelectorAll('[role="tab"]'));
    list.addEventListener('click', (event) => {
        const tab = event.target.closest('[role="tab"]');
        if (tab) activateTab(tab);
    });
    list.addEventListener('keydown', (event) => {
        const all = tabs();
        const i = all.indexOf(document.activeElement);
        if (i < 0) return;
        const next = { ArrowRight: (i + 1) % all.length, ArrowLeft: (i - 1 + all.length) % all.length,
                       Home: 0, End: all.length - 1 }[event.key];
        if (next === undefined) return;
        event.preventDefault();
        activateTab(all[next], { focus: true });
    });
}

// Kept for compatibility with M4's original API: switchTab('audit') / switchProvTab('correlate').
function switchTab(tabId) { activateTab(document.getElementById(`tabbtn-${tabId}`)); }
function switchProvTab(tabId) { activateTab(document.getElementById(`subtab-${tabId}`)); }

// ---------------------------------------------------------------------------------------------
// RENDER FUNCTIONS
// ---------------------------------------------------------------------------------------------
function emptyRow(colspan, message) {
    return el('tr', {}, el('td', { colspan, text: message }));
}

function renderAudit(data, isSample = false) {
    const tbody = document.getElementById('audit-body');
    setSampleNote('audit-sample', isSample);
    if (!data || data.length === 0) { replaceChildren(tbody, emptyRow(6, 'No audit logs found.')); return; }
    if (!isSample) announceNewDecisions(data);
    replaceChildren(tbody, data.map(item => el('tr', {},
        el('td', { text: text(item.ts || item.timestamp) }),
        el('td', { text: text(item.tool) }),
        el('td', {}, decisionBadge(item.decision)),
        el('td', { text: text(item.risk_level) }),
        intentCell(item.intent_result),
        el('td', { text: text(item.reason) }),
    )));
}

function renderApprovals(data, isSample = false) {
    const container = document.getElementById('approvals-list');
    setSampleNote('approvals-sample', isSample);
    if (!data || data.length === 0) { replaceChildren(container, el('p', { text: 'No pending approvals.' })); return; }
    replaceChildren(container, data.map(item => {
        const tool = text(item.tool);
        const risk = text(item.risk_level || item.risk_score || item.risk?.level);
        return el('div', { class: 'card' },
            el('h3', {}, el('span', { 'aria-hidden': 'true', text: '⚠️ ' }), tool),
            el('p', {}, el('strong', { text: 'Risk:' }), ` ${risk}`, el('br'), text(item.reason)),
            el('div', { class: 'btn-group' },
                el('button', { type: 'button', class: 'btn btn-approve', text: 'Approve',
                               'aria-label': `Approve ${tool} request ${text(item.id)}`,
                               onclick: () => handleApproval(item.id, true, isSample) }),
                el('button', { type: 'button', class: 'btn btn-deny', text: 'Deny',
                               'aria-label': `Deny ${tool} request ${text(item.id)}`,
                               onclick: () => handleApproval(item.id, false, isSample) })));
    }));
}

function renderCanaries(data, isSample = false) {
    const alertDiv = document.getElementById('canary-alerts');
    const tbody = document.getElementById('canary-body');
    setSampleNote('canaries-sample', isSample);

    // Handle API shape {canaries: [], alerts: []} vs Array
    const canaries = Array.isArray(data) ? data : (data.canaries || []);
    const alerts = data.alerts || [];

    replaceChildren(alertDiv, alerts.length > 0
        ? el('div', { class: 'alert', role: 'alert' },
              el('span', { 'aria-hidden': 'true', text: '🚨 ' }), 'CRITICAL: Canary token tripped! Possible exfiltration.')
        : []);

    if (canaries.length === 0) { replaceChildren(tbody, emptyRow(3, 'No canaries planted.')); return; }
    replaceChildren(tbody, canaries.map(item => el('tr', {},
        el('td', { text: text(item.location) }),
        el('td', { text: text(item.type) }),
        el('td', { class: item.tripped ? 'status-bad' : 'status-ok' },
            el('span', { 'aria-hidden': 'true', text: item.tripped ? '⛔ ' : '✓ ' }),
            item.tripped ? 'TRIPPED' : 'Secure'),
    )));
}

function renderContainment(data, isSample = false) {
    const tbody = document.getElementById('containment-body');
    setSampleNote('containment-sample', isSample);
    if (!data || data.length === 0) { replaceChildren(tbody, emptyRow(4, 'No active containment.')); return; }
    replaceChildren(tbody, data.map(item => el('tr', {},
        el('td', { text: text(item.type) }),
        el('td', { text: text(item.target) }),
        el('td', { text: text(item.before_state) }),
        el('td', { class: 'after-state', text: text(item.after_state) }),
    )));
}

function renderRecovery(data, isSample = false) {
    const list = document.getElementById('recovery-list');
    setSampleNote('recovery-sample', isSample);
    if (!data || data.length === 0) { replaceChildren(list, el('li', { class: 'recovery-item', text: 'No recovery events.' })); return; }
    replaceChildren(list, data.map(item => el('li', { class: 'recovery-item' },
        el('strong', { text: text(item.ts) }), ' - Task ', el('em', { text: text(item.task_id || item.task) }),
        ' rewound to checkpoint ', el('em', { text: text(item.checkpoint_id || item.id) }), '.', el('br'),
        el('span', { class: 'muted', text: `Pruned ${Number(item.pruned_events) || 0} tainted events from chain of thought.` }),
    )));
}

// ---------------------------------------------------------------------------------------------
// API FETCHING (With Fallback to Mock; sample data is labelled as such on screen)
// ---------------------------------------------------------------------------------------------
async function fetchData(endpoint, mockData, renderFn) {
    try {
        const res = await fetch(`${API_BASE}${endpoint}`, { headers: HEADERS });
        if (!res.ok) throw new Error("Backend error");
        const data = await res.json();

        // If data is empty array, use mock data so UI doesn't look broken
        if (Array.isArray(data) && data.length === 0) {
            renderFn(mockData, true);
        } else {
            renderFn(data, false);
        }
    } catch (err) {
        console.warn(`Using mock data for ${endpoint} (Backend not ready or blocked)`);
        renderFn(mockData, true);
    }
}

async function errorDetail(res) {
    try {
        const body = await res.json();
        if (typeof body.detail === 'string') return body.detail;
        if (Array.isArray(body.detail)) return body.detail.map(d => d.msg).join('; ');
    } catch (_) { /* not JSON */ }
    return `${res.status} ${res.statusText}`;
}

// ---------------------------------------------------------------------------------------------
// INTERACTION HANDLERS
// ---------------------------------------------------------------------------------------------
async function handleApproval(id, approve, isSample = false) {
    const verb = approve ? 'approved' : 'denied';
    if (isSample) { showStatus(`Sample approval ${text(id)} ${verb} (no request sent).`); return; }
    try {
        const res = await fetch(`${API_BASE}/approvals/${encodeURIComponent(id)}`, {
            method: 'POST',
            headers: HEADERS,
            body: JSON.stringify({ approve: approve, reason: "Reviewed via UI" })
        });
        if (!res.ok) throw new Error(await errorDetail(res));
        const body = await res.json();
        showStatus(`Approval ${text(id)} ${verb}. ${text(body.reason)}`);
        loadAllData(); // Refresh
    } catch (err) {
        showStatus(`Approval ${text(id)} failed: ${err.message}`, true);
    }
}

// ---------------------------------------------------------------------------------------------
// INITIALIZE
// ---------------------------------------------------------------------------------------------
function loadAllData() {
    fetchData('/audit', MOCK.audit, renderAudit);
    fetchData('/approvals', MOCK.approvals, renderApprovals);
    fetchData('/canaries', MOCK.canaries, renderCanaries);
    fetchData('/containment', MOCK.containment, renderContainment);
    fetchData('/checkpoints/task_123', MOCK.recovery, renderRecovery);
}

document.addEventListener('DOMContentLoaded', () => {
    document.querySelectorAll('[role="tablist"]').forEach(setupTablist);
    loadAllData();
    // Set up auto-refresh every 5 seconds
    setInterval(loadAllData, 5000);
});

// Lets Node tests require() the render helpers; a no-op in the browser.
if (typeof module !== 'undefined' && module.exports) {
    module.exports = { el, text, decisionBadge, intentCell, renderAudit, renderApprovals, renderCanaries,
                       renderContainment, renderRecovery, announceNewDecisions, activateTab, MOCK };
}
