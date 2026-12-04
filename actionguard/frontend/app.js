/*
 * ActionGuard dashboard. Plain JS, no build step, served at /ui.
 * Every figure comes from the live API (relative paths, same origin). Nothing is invented: when there is
 * no data the page shows an empty state.
 * Security: server data (tool params, reasons, paths, emails) is attacker-controlled, so it is only ever
 * inserted as text: el()/svg() use textContent and createElement(NS), never HTML parsing.
 * Colour: only the palette tokens defined once in style.css (Tailwind names in HTML classes, rgb(var(--x))
 * in SVG). Badges are plain uppercase text, so colour is never the only signal.
 * CSP: no inline script or style. Dynamic styles are set through the CSSOM (node.style), which a
 * `style-src 'self'` policy allows, never through style attributes.
 */
'use strict';

// ============================================================================================
// DOM helpers (safe by construction)
// ============================================================================================
const SVG_NS = 'http://www.w3.org/2000/svg';
const FONT_SANS = 'system-ui, -apple-system, Segoe UI, Roboto, Arial, sans-serif';   // system fonts: no font CDN
const FONT_MONO = 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace';

function applyAttrs(node, attrs, isSvg) {
    for (const [key, value] of Object.entries(attrs || {})) {
        if (value === undefined || value === null || value === false) continue;
        if (key === 'text') node.textContent = String(value);
        else if (key === 'class') node.setAttribute('class', value);
        else if (key === 'style') node.style.cssText = String(value);      // CSSOM: allowed by the CSP
        else if (key.startsWith('on') && typeof value === 'function') node.addEventListener(key.slice(2), value);
        else if (!isSvg && key === 'value') node.value = String(value);
        else node.setAttribute(key, value === true ? '' : String(value));
    }
}

function appendKids(node, children) {
    for (const child of children.flat(Infinity)) {
        if (child === undefined || child === null || child === false) continue;
        node.append(typeof child === 'object' ? child : document.createTextNode(String(child)));
    }
    return node;
}

function el(tag, attrs = {}, ...children) {
    const node = document.createElement(tag);
    applyAttrs(node, attrs, false);
    return appendKids(node, children);
}

function svg(tag, attrs = {}, ...children) {
    const node = document.createElementNS(SVG_NS, tag);
    applyAttrs(node, attrs, true);
    return appendKids(node, children);
}

const $ = (id) => document.getElementById(id);
const clear = (node, ...kids) => { node.replaceChildren(...kids.flat(Infinity).filter(Boolean)); return node; };
const setText = (id, value) => { $(id).textContent = value; };

/** Any value as display text: objects as JSON, null/undefined/empty as a dash. */
function text(value) {
    if (value === undefined || value === null || value === '') return '-';
    return typeof value === 'object' ? JSON.stringify(value) : String(value);
}

function truncate(value, n) {
    const s = text(value);
    return s.length > n ? `${s.slice(0, n - 3)}...` : s;
}

function parseJSON(value, fallback) {
    if (value && typeof value === 'object') return value;
    try { return JSON.parse(value); } catch (_) { return fallback; }
}

function targetOf(params) {
    const p = parseJSON(params, {}) || {};
    return p.path || p.url || p.to || p.pruned_event || '';
}

/** 'read_file("docs/x.pdf")': the tool plus its main parameter. */
function actionOf(tool, params) {
    const t = targetOf(params);
    return t ? `${text(tool)}("${truncate(t, 48)}")` : `${text(tool)}()`;
}

const fmtTime = (ts) => (ts ? new Date(ts * 1000).toLocaleTimeString() : '-');
const fmtDateTime = (ts) => (ts ? new Date(ts * 1000).toLocaleString() : '-');
const fmtUTC = (ts) => (ts ? new Date(ts * 1000).toISOString().replace('T', ' ').slice(0, 19) : '-');
const fmtMs = (v) => (v === null || v === undefined ? '-' : `${Number(v).toFixed(1)}ms`);
const pct = (n, total) => (total ? `${((100 * n) / total).toFixed(1)}%` : '0%');

function relTime(ts, now = Date.now() / 1000) {
    if (!ts) return '-';
    const s = Math.max(0, Math.round(now - ts));
    if (s < 60) return `${s}s ago`;
    if (s < 3600) return `${Math.floor(s / 60)}m ago`;
    if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
    return `${Math.floor(s / 86400)}d ago`;
}

// ============================================================================================
// Palette + badges. Status colours only: danger = BLOCK/CRITICAL, high = CONTAIN/HIGH/tainted,
// caution = ESCALATE/MEDIUM/pending, ok = ALLOW/LOW/verified/recovered. Brand = links and neutral series.
// ============================================================================================
/** An SVG paint from a palette token (style.css), e.g. paint('ok') -> 'rgb(var(--ok))'. */
const paint = (token, alpha) => (alpha === undefined ? `rgb(var(--${token}))` : `rgb(var(--${token}) / ${alpha})`);

const TONE = {
    ok: 'bg-ok-tint text-ok-text border-ok-line',
    danger: 'bg-danger-tint text-danger-text border-danger-line',
    high: 'bg-high-tint text-high-text border-high-line',
    caution: 'bg-caution-tint text-caution-text border-caution-line',
    brand: 'bg-brand-tint text-brand border-brand-line',
    neutral: 'bg-slate-100 text-slate-700 border-slate-200',
};
const DECISION_TONE = { ALLOW: 'ok', ESCALATE: 'caution', BLOCK: 'danger', CONTAIN: 'high', RECOVER: 'ok' };
const RISK_TONE = { CRITICAL: 'danger', HIGH: 'high', MEDIUM: 'caution', LOW: 'ok' };
const INTENT_TONE = { MATCH: 'ok', DRIFT: 'caution', VIOLATION: 'danger' };
const RESPONSE_TONE = { LOG: 'ok', ESCALATE: 'caution', CONTAIN: 'high', CONTAIN_ALERT: 'danger' };
const RESPONSE_LABEL = { LOG: 'LOG', ESCALATE: 'ESCALATE', CONTAIN: 'CONTAIN', CONTAIN_ALERT: 'CONTAIN + ALERT' };
const RISK_TEXT = { CRITICAL: 'text-danger-text', HIGH: 'text-high-text', MEDIUM: 'text-caution-text', LOW: 'text-ok-text' };
const has = (obj, k) => Object.prototype.hasOwnProperty.call(obj, k);
const toneOf = (map, key) => TONE[has(map, key) ? map[key] : 'neutral'];

function chip(tone, label, shape = 'rounded-full px-2.5') {
    return el('span', { class: `inline-flex items-center ${shape} py-0.5 text-[11px] font-semibold border whitespace-nowrap ${TONE[tone] || TONE.neutral}`, text: label });
}

function decisionBadge(decision) {
    const d = String(decision || 'UNKNOWN').toUpperCase();
    return chip(has(DECISION_TONE, d) ? DECISION_TONE[d] : 'neutral', d);
}

function riskBadge(level, score) {
    const l = String(level || 'LOW').toUpperCase();
    const label = score === undefined || score === null ? l : `${l} ${Math.round(Number(score))}`;
    return chip(has(RISK_TONE, l) ? RISK_TONE[l] : 'neutral', label, 'rounded px-2');
}

/** intent_result is null when the guard stopped the call before the intent check. */
function intentBadge(intent) {
    return intent ? chip(has(INTENT_TONE, intent) ? INTENT_TONE[intent] : 'neutral', String(intent).toUpperCase(), 'rounded px-2')
        : chip('neutral', 'NOT EVALUATED', 'rounded px-2');
}

const statusChip = (status) => chip(String(status).toUpperCase() === 'RUNNING' ? 'ok' : 'danger', String(status || 'UNKNOWN').toUpperCase());

function emptyState(message, tag = 'p') {
    return el(tag, { class: 'py-6 px-4 text-center text-xs text-slate-600', text: message });
}

const BTN_PRIMARY = 'px-3 py-1.5 rounded-lg text-xs font-semibold bg-ink text-white hover:bg-brand disabled:opacity-60 disabled:cursor-not-allowed';
const BTN_SECONDARY = 'px-3 py-1.5 rounded-lg text-xs font-semibold bg-white text-brand border border-brand-line hover:bg-brand-tint disabled:opacity-60 disabled:cursor-not-allowed';
const LINK_BTN = 'text-left text-brand hover:underline break-all';
const H4 = 'text-[11px] font-semibold text-slate-600 uppercase mb-1.5';

// ============================================================================================
// State + API client (relative paths: same origin as /ui)
// ============================================================================================
const AUDIT_LIMIT = 500;
const S = {
    role: 'Operator', user: 'dashboard-user', displayMode: 'enforce',
    audit: [], stats: null, statsOk: false, containment: [], approvals: [], tools: [], verify: null, canaries: null,
    tasks: [], trailTask: null, dayView: false, graph: null, intent: null, selectedNode: null,
    day: null, daySelected: null, contTask: null,
    contCtx: { checkpoints: [], graph: null }, cont: {}, recoverResults: {}, rbac: null, budget: null,
    seen: new Set(), seeded: false, alertsSeenAt: Date.now() / 1000, approvalsKey: null,
    lab: null, replaying: false, lastError: '', live: true, liveTimer: null, activeTab: 'overview', pendingFocus: null,
};
const ROLES = ['Admin', 'Operator', 'Analyst', 'Auditor'];
const CAN_RUN = new Set(['Admin', 'Operator', 'Analyst']);
const isAdmin = () => S.role === 'Admin';

const API_KEY_STORE = 'actionguard-api-key';
const storedApiKey = () => { try { return sessionStorage.getItem(API_KEY_STORE) || ''; } catch (_) { return ''; } };

async function api(method, path, body) {
    const headers = { 'X-Role': S.role, 'X-User-Id': S.user };
    const key = storedApiKey();
    if (key) headers['X-API-Key'] = key;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    let res;
    try {
        res = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
    } catch (e) {
        const err = new Error('Cannot reach the ActionGuard server.');
        err.status = 0;
        throw err;
    }
    const raw = await res.text();
    const data = parseJSON(raw, raw);
    if (!res.ok) {
        const detail = data && typeof data === 'object' ? data.detail : data;
        const msg = Array.isArray(detail)
            ? detail.map((d) => `${(d.loc || []).slice(-1)[0] || 'field'}: ${d.msg}`).join('; ')
            : text(detail || `${res.status} ${res.statusText}`);
        const err = new Error(msg);
        err.status = res.status;
        if (res.status === 401 && $('apikey-form')) $('apikey-form').hidden = false;   // ask for the key
        throw err;
    }
    return data;
}

// ============================================================================================
// Toast and live regions
// ============================================================================================
let toastTimer;
function showToast(title, msg, kind = 'success') {
    setText('toast-title', title);
    setText('toast-msg', msg);
    $('toast-indicator').setAttribute('class', `w-2.5 h-2.5 rounded-full shrink-0 ${
        kind === 'error' ? 'bg-danger' : kind === 'warn' ? 'bg-caution' : 'bg-ok'}`);
    $('toast-banner').hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { $('toast-banner').hidden = true; }, kind === 'error' ? 8000 : 4000);
}

/** Toast an error once, not on every poll while it persists. */
function reportError(context, err) {
    const msg = `${context}: ${err.message}`;
    if (msg !== S.lastError) showToast(context, err.message, 'error');
    S.lastError = msg;
}

/** New BLOCK / CONTAIN events since the last poll go to the assertive live region (not the initial backlog). */
function announceNewDecisions(events) {
    const fresh = events.filter((e) => e.id && !S.seen.has(e.id));
    fresh.forEach((e) => S.seen.add(e.id));
    if (!S.seeded) { S.seeded = true; return; }
    const serious = fresh.filter((e) => e.decision === 'BLOCK' || e.decision === 'CONTAIN');
    if (!serious.length) return;
    const first = serious[0];
    const more = serious.length > 1 ? ` and ${serious.length - 1} more` : '';
    $('decision-announcer').textContent =
        `${first.decision}: ${text(first.tool)} by ${text(first.agent_id)} was stopped. ${truncate(first.reason, 160)}${more}`;
}

// ============================================================================================
// Tabs (WAI-ARIA tabs pattern: roving tabindex, arrow keys, Home/End). Each tablist names its own
// selected / unselected classes in data-on / data-off.
// ============================================================================================
const classList = (list, attr) => (list.getAttribute(attr) || '').split(/\s+/).filter(Boolean);

function markTab(tab) {
    const list = tab.closest('[role="tablist"]');
    const on = classList(list, 'data-on'), off = classList(list, 'data-off');
    for (const t of list.querySelectorAll('[role="tab"]')) {
        const sel = t === tab;
        t.setAttribute('aria-selected', String(sel));
        t.tabIndex = sel ? 0 : -1;
        t.classList.remove(...(sel ? off : on));
        t.classList.add(...(sel ? on : off));
        $(t.getAttribute('aria-controls')).hidden = !sel;
    }
}

function activateTab(tab, { focus = false } = {}) {
    markTab(tab);
    if (focus) tab.focus();
    const list = tab.closest('[role="tablist"]');
    if (list.id === 'main-tabs') {
        S.activeTab = tab.id.replace(/^t-/, '');
        try { history.replaceState(null, '', `#${S.activeTab}`); } catch (_) { /* file:// or sandboxed */ }
        onTabShown(S.activeTab);
    } else if (list.id === 'trail-tabs') {
        S.dayView = tab.id === 'tt-day';
        loadTrail();
    }
}

function setupTablist(list) {
    const tabs = () => Array.from(list.querySelectorAll('[role="tab"]'));
    list.addEventListener('click', (e) => { const t = e.target.closest('[role="tab"]'); if (t) activateTab(t); });
    list.addEventListener('keydown', (e) => {
        const all = tabs();
        const i = all.indexOf(document.activeElement);
        if (i < 0) return;
        const next = { ArrowRight: (i + 1) % all.length, ArrowLeft: (i - 1 + all.length) % all.length, Home: 0, End: all.length - 1 }[e.key];
        if (next === undefined) return;
        e.preventDefault();
        activateTab(all[next], { focus: true });
    });
}

const showTab = (name) => activateTab($(`t-${name}`));

function onTabShown(name) {
    if (name === 'trail') { const focusId = S.pendingFocus; S.pendingFocus = null; loadTrail(focusId); }
    if (name === 'containment') loadContainment();
    if (name === 'tools') loadTools();
    if (name === 'ledger') { renderLedger(); loadVerify(); }
    if (name === 'approvals') renderApprovals(true);
}

// ============================================================================================
// Data loading
// ============================================================================================
async function refreshAll() {
    const [stats, audit, containment, approvals, canaries] = await Promise.allSettled([
        api('GET', '/stats'), api('GET', `/audit?limit=${AUDIT_LIMIT}`), api('GET', '/containment'), api('GET', '/approvals'),
        api('GET', '/canaries'),
    ]);
    const failed = [stats, audit, containment, approvals, canaries].find((r) => r.status === 'rejected');
    if (failed) reportError('Refresh failed', failed.reason); else S.lastError = '';
    S.statsOk = stats.status === 'fulfilled';
    if (S.statsOk) S.stats = stats.value;
    if (audit.status === 'fulfilled') { S.audit = audit.value; announceNewDecisions(S.audit); }
    if (containment.status === 'fulfilled') S.containment = containment.value;
    if (approvals.status === 'fulfilled') S.approvals = approvals.value;
    if (canaries.status === 'fulfilled') S.canaries = canaries.value;
    deriveTasks();
    renderHeader();
    renderOverview();
    renderMonitor();
    renderApprovals(false);
    if (S.activeTab === 'ledger') { renderLedger(); loadVerify(); }
    if (S.activeTab === 'containment') renderContainment();
    // first data on the Attack Trail tab (e.g. opened at /ui#trail): load the default task's graph
    if (S.activeTab === 'trail' && !S.dayView && !S.graph && S.trailTask && !S.lab) loadGraph();
}

function deriveTasks() {
    const byTask = new Map();
    for (const e of S.audit) {
        if (!e.task_id) continue;
        const t = byTask.get(e.task_id) || { id: e.task_id, agent: e.agent_id, last: 0, count: 0 };
        t.count += 1;
        t.last = Math.max(t.last, e.ts || 0);
        byTask.set(e.task_id, t);
    }
    S.tasks = [...byTask.values()].sort((a, b) => b.last - a.last);
    const latestThreat = S.audit.find((e) => e.task_id && (e.decision === 'BLOCK' || e.decision === 'CONTAIN'));
    const fallback = (latestThreat && latestThreat.task_id) || (S.tasks[0] && S.tasks[0].id) || null;
    if (!S.trailTask) S.trailTask = fallback;
    if (!S.contTask) S.contTask = fallback;
    fillTaskSelect($('trail-task'), S.trailTask, 'Pick a recent task');
    fillTaskSelect($('cont-task'), S.contTask, null);
}

function fillTaskSelect(select, value, placeholder) {
    const options = S.tasks.map((t) => el('option', { value: t.id, text: `${t.id}, ${text(t.agent)}, ${t.count} event(s)` }));
    if (placeholder) options.unshift(el('option', { value: '', text: placeholder }));
    if (!S.tasks.length && !placeholder) options.push(el('option', { value: '', text: 'No tasks yet: run the attack demo' }));
    if (document.activeElement === select) return;   // don't rebuild while the user is choosing
    clear(select, options);
    select.value = value || '';
}

// ============================================================================================
// Header: bell + alerts popover, approvals count, mode toggle, footer
// ============================================================================================
const ALERT_DECISIONS = new Set(['BLOCK', 'CONTAIN', 'ESCALATE']);
const alertEvents = () => S.audit.filter((e) => ALERT_DECISIONS.has(e.decision));
const ALERT_TITLE = { CONTAIN: 'Attack contained', BLOCK: 'Tool call blocked', ESCALATE: 'Escalated for approval' };

function alertSeverity(e) {
    return e.decision === 'CONTAIN' ? 'CRITICAL' : String(e.risk_level || 'LOW').toUpperCase();
}

function buildAlertItem(e, onInspect) {
    const sev = alertSeverity(e);
    return el('li', {},
        el('button', { type: 'button', class: 'w-full text-left p-3 hover:bg-slate-50',
            'aria-label': `${ALERT_TITLE[e.decision] || e.decision}: ${text(e.tool)} by ${text(e.agent_id)}. Open its attack trail.`,
            onclick: () => onInspect && onInspect(e) },
            el('span', { class: 'flex items-center justify-between mb-1 gap-2' },
                el('span', { class: 'flex items-center gap-1' }, chip(has(RISK_TONE, sev) ? RISK_TONE[sev] : 'neutral', sev, 'rounded px-1.5'), decisionBadge(e.decision)),
                el('span', { class: 'text-[11px] text-slate-600 font-mono', text: relTime(e.ts) })),
            el('span', { class: 'block text-xs font-medium text-slate-800', text: `${ALERT_TITLE[e.decision] || text(e.decision)}: ${actionOf(e.tool, e.params)}` }),
            el('span', { class: 'block text-[11px] text-slate-600 mt-0.5' }, 'Agent ',
                el('span', { class: 'font-mono text-slate-700', text: text(e.agent_id) }), `: ${truncate(e.reason, 120)}`)));
}

function buildRecentAlert(e, onInspect) {
    const sev = alertSeverity(e);
    return el('li', {},
        el('button', { type: 'button', class: 'w-full text-left p-4 flex items-start gap-3 hover:bg-slate-50',
            'aria-label': `${sev} ${text(e.decision)}: ${text(e.tool)} by ${text(e.agent_id)}. Open its attack trail.`,
            onclick: () => onInspect && onInspect(e) },
            el('span', { class: 'mt-0.5 shrink-0' }, decisionBadge(e.decision)),
            el('span', { class: 'flex-1 min-w-0' },
                el('span', { class: 'flex items-center justify-between gap-2' },
                    el('span', { class: 'text-xs font-semibold text-ink' }, `${ALERT_TITLE[e.decision] || text(e.decision)}: `,
                        el('span', { class: 'font-mono', text: actionOf(e.tool, e.params) })),
                    el('span', { class: 'font-mono text-[11px] text-slate-600 shrink-0', text: fmtTime(e.ts) })),
                el('span', { class: 'block text-xs text-slate-600 mt-1 break-words' }, `${sev}. Agent `,
                    el('span', { class: 'font-mono text-slate-700', text: text(e.agent_id) }), `: ${truncate(e.reason, 220)}`))));
}

function openAlert(e) {
    closePopover(false);
    if (e.task_id) openTrail(e.task_id, e.id);
}

function renderHeader() {
    const alerts = alertEvents();
    const fresh = alerts.filter((e) => e.decision !== 'ESCALATE' && (e.ts || 0) > S.alertsSeenAt).length;
    $('bell-dot').hidden = fresh === 0;
    $('bell').setAttribute('aria-label', fresh ? `Security alerts, ${fresh} new` : 'Security alerts');
    setText('alerts-heading', `Security Alerts (${alerts.length})`);
    clear($('alerts-list'), alerts.length ? alerts.slice(0, 20).map((e) => buildAlertItem(e, openAlert))
        : emptyState('No BLOCK, CONTAIN or ESCALATE decisions yet.', 'li'));
    const pending = S.approvals.length;
    $('approvals-count').hidden = !pending;
    setText('approvals-count', String(pending));
    const lat = S.stats && S.stats.latency_ms;
    setText('footer-latency', lat && lat.samples
        ? `Engine latency: avg ${fmtMs(lat.avg)}, p95 ${fmtMs(lat.p95)} (${lat.samples} decisions)`
        : 'Engine latency: no decisions yet');
}

function openPopover() {
    S.alertsSeenAt = Date.now() / 1000;
    renderHeader();
    $('notif-popover').hidden = false;
    $('bell').setAttribute('aria-expanded', 'true');
    const first = $('notif-popover').querySelector('button');
    if (first) first.focus();
}

function closePopover(restoreFocus = true) {
    if ($('notif-popover').hidden) return;
    $('notif-popover').hidden = true;
    $('bell').setAttribute('aria-expanded', 'false');
    if (restoreFocus) $('bell').focus();
}

const MODE_ON = 'px-2 py-1 rounded-md text-xs font-semibold bg-white text-ink';
const MODE_OFF = 'px-2 py-1 rounded-md text-xs font-medium text-slate-300';

function setDisplayMode(mode) {
    S.displayMode = mode;
    const enforce = mode === 'enforce';
    $('mode-monitor-btn').setAttribute('aria-pressed', String(!enforce));
    $('mode-enforce-btn').setAttribute('aria-pressed', String(enforce));
    $('mode-monitor-btn').setAttribute('class', enforce ? MODE_OFF : MODE_ON);
    $('mode-enforce-btn').setAttribute('class', enforce ? MODE_ON : MODE_OFF);
    $('mode-status-pill').setAttribute('class', `inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border ${enforce ? TONE.ok : TONE.caution}`);
    setText('mode-status-text', enforce ? 'Active Enforcement Mode' : 'Monitor Display Mode');
    showToast(enforce ? 'Enforce display mode' : 'Monitor display mode',
        'Display mode only: the dashboard label changed. The guard always enforces its decisions.', enforce ? 'success' : 'warn');
}

// ============================================================================================
// 1. Overview
// ============================================================================================
/** KPI values from /stats (+ /audit for the last-hour delta and recoveries, /canaries for the canary tile). */
function computeKpis(stats, audit, now = Date.now() / 1000, canaries = null) {
    if (!stats) return null;
    const d = stats.by_decision || {};
    const total = stats.total_events || 0;
    const lat = stats.latency_ms || {};
    const oldest = audit.length ? Math.min(...audit.map((e) => e.ts || now)) : now;
    const coversHour = audit.length < AUDIT_LIMIT || oldest <= now - 3600;   // otherwise the delta isn't computable
    const lastHour = audit.filter((e) => (e.ts || 0) > now - 3600).length;
    const recovered = new Set(audit.filter((e) => e.decision === 'RECOVER').map((e) => e.task_id));
    const planted = canaries ? (canaries.canaries || []).length : null;
    const tripped = canaries ? (canaries.alerts || []).length : 0;
    return {
        total: String(total),
        totalBadge: coversHour && lastHour ? `+${lastHour} last hour` : '',
        totalSub: lat.samples ? `Avg inspection latency ${fmtMs(lat.avg)}, p95 ${fmtMs(lat.p95)}` : 'No decisions yet',
        threats: String((d.BLOCK || 0) + (d.CONTAIN || 0)),
        threatsBadge: `${stats.tainted || 0} tainted`,
        threatsSub: `${d.CONTAIN || 0} contained, ${d.BLOCK || 0} blocked`,
        blocked: String(d.BLOCK || 0),
        blockedBadge: `${pct(d.BLOCK || 0, total)} of calls`,
        blockedSub: `${d.ESCALATE || 0} escalated to a human`,
        pending: String(stats.pending_approvals || 0),
        pendingBadge: stats.pending_approvals ? 'Action needed' : 'None waiting',
        recover: String(recovered.size),
        recoverBadge: `${d.RECOVER || 0} events pruned`,
        recoverSub: recovered.size ? 'Tasks rolled back to their last verified checkpoint' : 'No recovery run yet',
        canary: planted === null ? '-' : String(planted),
        canaryBadge: tripped ? `${tripped} tripped` : '',
        canarySub: planted === null ? 'Canaries unavailable' : planted ? `Planted decoys, ${tripped} alert(s)` : 'No canary planted',
    };
}

function renderKpis() {
    const k = computeKpis(S.stats, S.audit, Date.now() / 1000, S.canaries);
    if (!k) return;
    for (const key of ['total', 'totalBadge', 'totalSub', 'threats', 'threatsBadge', 'threatsSub', 'blocked', 'blockedBadge',
        'blockedSub', 'pending', 'pendingBadge', 'recover', 'recoverBadge', 'recoverSub', 'canary', 'canaryBadge', 'canarySub']) {
        setText(`kpi-${key.replace(/([A-Z])/g, '-$1').toLowerCase()}`, k[key]);   // totalBadge -> kpi-total-badge
    }
}

/** All, tainted and blocked/contained calls per time bucket, from the audit events given. */
function bucketTrend(events) {
    const ts = events.map((e) => e.ts).filter(Boolean);
    if (!ts.length) return null;
    const min = Math.min(...ts), max = Math.max(...ts), span = Math.max(max - min, 1);
    const size = [10, 30, 60, 300, 900, 1800, 3600, 7200, 21600, 43200, 86400, 604800].find((s) => span / s < 12) || 604800;
    const start = Math.floor(min / size) * size;
    const n = Math.floor((max - start) / size) + 1;
    const buckets = Array.from({ length: n }, (_, i) => ({ t: start + i * size, tainted: 0, blocked: 0, total: 0 }));
    for (const e of events) {
        if (!e.ts) continue;
        const b = buckets[Math.min(n - 1, Math.floor((e.ts - start) / size))];
        b.total += 1;
        if (e.taint) b.tainted += 1;
        if (e.decision === 'BLOCK' || e.decision === 'CONTAIN') b.blocked += 1;
    }
    return { size, buckets };
}

function bucketLabel(t, size) {
    const d = new Date(t * 1000);
    if (size >= 86400) return d.toLocaleDateString([], { month: 'short', day: 'numeric' });
    return d.toLocaleTimeString([], size < 60 ? { hour: '2-digit', minute: '2-digit', second: '2-digit' } : { hour: '2-digit', minute: '2-digit' });
}

const sizeLabel = (s) => (s < 60 ? `${s}-second` : s < 3600 ? `${s / 60}-minute` : s < 86400 ? `${s / 3600}-hour` : `${s / 86400}-day`);
const SERIES = [['total', 'brand', 'all calls'], ['tainted', 'high', 'tainted'], ['blocked', 'danger', 'blocked or contained']];

function buildTrendChart(events) {
    const data = bucketTrend(events);
    if (!data) return [emptyState('No tool calls yet. Run the live PDF attack from the Attack Trail tab to generate traffic.')];
    const { size, buckets } = data;
    const X0 = 55, X1 = 695, Y0 = 190, Y1 = 25;
    const peak = Math.max(1, ...buckets.map((b) => b.total));
    const maxY = Math.ceil(peak / 4) * 4;
    const x = (i) => (buckets.length === 1 ? (X0 + X1) / 2 : X0 + (i * (X1 - X0)) / (buckets.length - 1));
    const y = (v) => Y0 - (v / maxY) * (Y0 - Y1);
    const sum = (k) => buckets.reduce((s, b) => s + b[k], 0);
    const summary = `Trend over ${buckets.length} ${sizeLabel(size)} buckets: ${sum('total')} calls, ${sum('tainted')} tainted, ${sum('blocked')} blocked or contained.`;

    const chart = svg('svg', { viewBox: '0 0 720 220', class: 'w-full h-56 select-none', role: 'img', 'aria-label': summary },
        svg('defs', {}, SERIES.map(([key, token]) => svg('linearGradient', { id: `area-${key}`, x1: 0, y1: 0, x2: 0, y2: 1 },
            svg('stop', { offset: '0%', style: `stop-color:${paint(token)};stop-opacity:0.14` }),
            svg('stop', { offset: '100%', style: `stop-color:${paint(token)};stop-opacity:0` })))));
    const grid = svg('g', { style: `stroke:${paint('slate-200')}`, 'stroke-width': 1, 'stroke-dasharray': '3 3' });
    const label = { 'font-size': 10, 'font-family': FONT_MONO, style: `fill:${paint('slate-600')}` };
    const yLabels = svg('g', { ...label, 'text-anchor': 'end' });
    for (let k = 4; k >= 0; k -= 1) {
        const v = (maxY * k) / 4, yy = y(v);
        grid.append(svg('line', { x1: 45, y1: yy, x2: 700, y2: yy, 'stroke-dasharray': k === 0 ? 'none' : undefined }));
        yLabels.append(svg('text', { x: 38, y: yy + 4, text: String(Math.round(v)) }));
    }
    const step = Math.ceil(buckets.length / 12);
    const xLabels = svg('g', { ...label, 'text-anchor': 'middle' },
        buckets.map((b, i) => (i % step === 0 || i === buckets.length - 1 ? svg('text', { x: x(i), y: 208, text: bucketLabel(b.t, size) }) : null)));
    chart.append(grid, yLabels, xLabels);

    for (const [key, token, name] of SERIES) {
        const pts = buckets.map((b, i) => `${x(i)},${y(b[key])}`);
        if (buckets.length > 1) {
            chart.append(svg('path', { d: `M${pts.join(' L')} L${x(buckets.length - 1)},${Y0} L${x(0)},${Y0} Z`, fill: `url(#area-${key})` }),
                svg('polyline', { fill: 'none', style: `stroke:${paint(token)}`, 'stroke-width': key === 'total' ? 2 : 2.4, 'stroke-linecap': 'round', 'stroke-linejoin': 'round', points: pts.join(' ') }));
        }
        chart.append(svg('g', { style: `fill:#FFFFFF;stroke:${paint(token)}`, 'stroke-width': 2 },
            buckets.map((b, i) => svg('circle', { cx: x(i), cy: y(b[key]), r: 3.5 },
                svg('title', { text: `${bucketLabel(b.t, size)}: ${b[key]} ${name}` })))));
    }
    const table = el('details', { class: 'mt-2 text-xs text-slate-600' }, el('summary', { class: 'cursor-pointer', text: 'Show chart data as a table' }),
        el('table', { class: 'mt-2 w-full text-left' },
            el('thead', {}, el('tr', {}, ['Time', 'All calls', 'Tainted', 'Blocked or contained'].map((h) => el('th', { scope: 'col', class: 'py-1 pr-3 font-semibold', text: h })))),
            el('tbody', {}, buckets.filter((b) => b.total).map((b) => el('tr', {},
                el('td', { class: 'py-1 pr-3 font-mono', text: bucketLabel(b.t, size) }), el('td', { text: String(b.total) }),
                el('td', { text: String(b.tainted) }), el('td', { text: String(b.blocked) }))))));
    return [chart, table];
}

const POLICY_ROWS = [
    ['ALLOW', 'Allowed', 'bg-ok'],
    ['ESCALATE', 'Escalated to approval', 'bg-caution'],
    ['BLOCK', 'Blocked by policy', 'bg-danger'],
    ['CONTAIN', 'Contained (agent read-only)', 'bg-high'],
    ['RECOVER', 'Pruned by recovery', 'bg-brand'],
];

function buildPolicyBars(stats) {
    if (!stats || !stats.total_events) return [emptyState('No decisions yet.')];
    const d = stats.by_decision || {}, total = stats.total_events;
    return POLICY_ROWS.filter(([k]) => k !== 'RECOVER' || d[k]).map(([k, label, bar]) => {
        const n = d[k] || 0;
        return el('div', {},
            el('div', { class: 'flex justify-between text-xs mb-1' },
                el('span', { class: 'font-medium text-slate-700', text: `${k}: ${label}` }),
                el('span', { class: 'font-mono font-semibold text-ink', text: pct(n, total) })),
            el('div', { class: 'w-full h-2.5 bg-slate-100 rounded-full overflow-hidden', 'aria-hidden': 'true' },
                el('div', { class: `h-full rounded-full ${bar}`, style: `width: ${total ? (100 * n) / total : 0}%` })),
            el('div', { class: 'text-[11px] text-slate-600 mt-0.5', text: `${n} ${k} decision${n === 1 ? '' : 's'}` }));
    });
}

const RISK_RANK = { LOW: 0, MEDIUM: 1, HIGH: 2, CRITICAL: 3 };

function agentSessions(events) {
    const agents = new Map();
    for (const e of events) {
        if (!e.agent_id || e.tool === 'recover') continue;
        const a = agents.get(e.agent_id) || { id: e.agent_id, calls: 0, maxScore: 0, maxLevel: 'LOW', last: 0, lastTask: null, lastTool: null, decisions: {} };
        a.calls += 1;
        if ((e.ts || 0) >= a.last) { a.last = e.ts || 0; a.lastTask = e.task_id; a.lastTool = e.tool; }
        a.decisions[e.decision] = (a.decisions[e.decision] || 0) + 1;
        a.maxScore = Math.max(a.maxScore, Number(e.risk_score) || 0);
        if ((RISK_RANK[e.risk_level] || 0) > (RISK_RANK[a.maxLevel] || 0)) a.maxLevel = e.risk_level;
        agents.set(e.agent_id, a);
    }
    return [...agents.values()].sort((x, y) => y.last - x.last);
}

/** Contained if in /containment, Approval Wait if it has a pending approval, Clean otherwise. */
function sessionStatus(agentId, containment, approvals, audit) {
    if (containment.some((c) => c.agent_id === agentId || c.target === agentId)) return 'Contained';
    const byId = new Map(audit.map((e) => [e.id, e]));
    if (approvals.some((a) => (byId.get(a.event_id) || {}).agent_id === agentId)) return 'Approval Wait';
    return 'Clean';
}

const STATUS_TONE = { Contained: 'high', 'Approval Wait': 'caution', Clean: 'ok' };

function buildSessionCard(a, status) {
    const counts = Object.entries(a.decisions).map(([k, v]) => `${v} ${k}`).join(', ');
    return el('li', { class: 'p-4 flex items-center justify-between gap-4 hover:bg-slate-50' },
        el('div', { class: 'min-w-0' },
            el('div', { class: 'flex items-center gap-2 flex-wrap' },
                el('span', { class: 'font-semibold text-sm text-ink break-all', text: text(a.id) }),
                a.lastTask ? el('span', { class: 'font-mono text-[11px] px-1.5 py-0.5 rounded bg-slate-100 text-slate-600', text: text(a.lastTask) }) : null),
            el('p', { class: 'text-xs text-slate-600 truncate mt-0.5', text: `${a.calls} call(s): ${counts}; last ${text(a.lastTool)} ${relTime(a.last)}` })),
        el('div', { class: 'flex items-center gap-3 shrink-0' },
            el('div', { class: 'text-right' },
                el('div', { class: 'text-[11px] text-slate-600', text: 'Max Risk' }),
                el('div', { class: `font-mono text-xs font-semibold ${RISK_TEXT[a.maxLevel] || 'text-slate-700'}`, text: `${String(Math.round(a.maxScore)).padStart(2, '0')} / 100` })),
            chip(STATUS_TONE[status] || 'neutral', String(status).toUpperCase())));
}

function renderOverview() {
    renderKpis();
    const agents = agentSessions(S.audit);
    const contained = agents.filter((a) => sessionStatus(a.id, S.containment, [], []) === 'Contained').length;
    setText('overview-subtitle', S.stats
        ? `Provenance tracking, tool call interception and recovery across ${agents.length} AI agent(s) in the latest ${S.audit.length} audit events (${contained} contained).`
        : 'Statistics unavailable: the API did not answer.');
    clear($('trend-chart'), buildTrendChart(S.audit));
    setText('trend-subtitle', S.audit.length ? `All, tainted and stopped tool calls per time bucket (latest ${S.audit.length} audit events)` : 'No tool calls yet');
    clear($('policy-bars'), buildPolicyBars(S.stats));
    const status = $('engine-status');
    status.textContent = S.statsOk ? 'ONLINE' : 'OFFLINE';
    status.setAttribute('class', `font-mono font-semibold ${S.statsOk ? 'text-ok-text' : 'text-danger-text'}`);
    clear($('session-list'), agents.length
        ? agents.slice(0, 6).map((a) => buildSessionCard(a, sessionStatus(a.id, S.containment, S.approvals, S.audit)))
        : emptyState('No agent activity yet.', 'li'));
    const alerts = alertEvents().slice(0, 5);
    clear($('recent-alerts'), alerts.length ? alerts.map((e) => buildRecentAlert(e, openAlert)) : emptyState('No security alerts yet.', 'li'));
}

// ============================================================================================
// 2. Live Monitor
// ============================================================================================
function matchesSearch(e, q) {
    if (!q) return true;
    return [e.id, e.agent_id, e.user_id, e.role, e.tool, e.task_id, targetOf(e.params), e.reason, e.decision, e.chain_hash]
        .some((v) => String(v || '').toLowerCase().includes(q));
}

function buildMonitorRow(e, onInspect) {
    const open = (ev) => onInspect && onInspect(e, ev && ev.currentTarget);
    return el('tr', { class: 'hover:bg-brand-tint cursor-pointer', onclick: (ev) => { if (!ev.target.closest || !ev.target.closest('button')) open(); } },
        el('td', { class: 'py-3 px-4 font-mono text-[11px] text-slate-600 whitespace-nowrap', text: fmtTime(e.ts) }),
        el('td', { class: 'py-3 px-4 font-semibold text-ink' }, el('span', { class: 'block truncate max-w-[12rem]', title: text(e.agent_id), text: text(e.agent_id) })),
        el('td', { class: 'py-3 px-4 text-slate-600 whitespace-nowrap', text: text(e.tool) }),
        el('td', { class: 'py-3 px-4 font-mono text-xs text-brand' }, el('span', { class: 'block truncate max-w-[15rem]', title: actionOf(e.tool, e.params), text: actionOf(e.tool, e.params) })),
        el('td', { class: 'py-3 px-4 font-mono text-xs text-slate-700' }, el('span', { class: 'block truncate max-w-[11rem]', title: text(targetOf(e.params)), text: text(targetOf(e.params)) })),
        el('td', { class: 'py-3 px-4 whitespace-nowrap' }, riskBadge(e.risk_level, e.risk_score)),
        el('td', { class: 'py-3 px-4 whitespace-nowrap' }, decisionBadge(e.decision)),
        el('td', { class: 'py-3 px-4 text-right whitespace-nowrap' },
            el('button', { type: 'button', class: 'text-xs font-medium text-brand hover:underline', text: 'Inspect',
                'aria-label': `Inspect ${text(e.tool)} call ${text(e.id)}`, onclick: open })));
}

function fact(label, value) {
    return el('div', { class: 'flex justify-between gap-2' }, el('span', { class: 'text-slate-600', text: label }), el('span', { class: 'text-right break-all' }, value));
}

/** Facts beside the payload: decision, intent (null -> NOT EVALUATED), risk, taint, who, latency. */
function buildDetailFacts(ev) {
    return [
        fact('Decision', decisionBadge(ev.decision)),
        fact('Intent', intentBadge(ev.intent_result)),
        fact('Risk', riskBadge(ev.risk_level, ev.risk_score)),
        fact('Taint', ev.taint ? chip('high', 'TAINTED') : chip('ok', 'CLEAN')),
        fact('Role / user', el('span', { class: 'font-mono', text: `${text(ev.role)} / ${text(ev.user_id)}` })),
        fact('Guard latency', el('span', { class: 'font-mono', text: fmtMs(ev.latency_ms) })),
    ];
}

function detailPayload(ev, extra = {}) {
    return JSON.stringify({
        event_id: ev.id, task_id: ev.task_id, agent_id: ev.agent_id, user_id: ev.user_id, role: ev.role === undefined ? null : ev.role,
        tool: ev.tool, params: parseJSON(ev.params, ev.params), inputs: ev.inputs || [], taint: Boolean(ev.taint),
        intent_result: ev.intent_result === undefined ? null : ev.intent_result,
        risk: { level: ev.risk_level, score: ev.risk_score }, decision: ev.decision,
        ...(extra.result !== undefined && extra.result !== null ? { result: extra.result } : {}),
    }, null, 2);
}

// ---------------- "Why this decision" (F3 ii): from the stored risk factors and decision trace ----------------
function whyFacts(ev) {
    const t = ev.trace && typeof ev.trace === 'object' ? ev.trace : {};
    const th = t.thresholds || {};
    const factors = Array.isArray(ev.risk_factors) ? ev.risk_factors : [];
    const sum = factors.reduce((s, f) => s + (Number(f.weight) || 0), 0);
    const chains = Array.isArray(t.chains) ? t.chains : [];
    const taint = Array.isArray(t.taint_sources) && t.taint_sources.length ? t.taint_sources.join(', ')
        : ev.taint ? 'marked tainted by the caller' : 'none: no untrusted input';
    return {
        stage: t.stage || null,
        total: `${Math.round(Number(ev.risk_score) || 0)}/100 (${text(ev.risk_level)}) from factors adding up to ${sum}; escalate at ${text(th.escalate_at)}, block at ${text(th.block_at)}`,
        floor: t.floor_rule || 'none fired',
        intent: t.intent ? `${t.intent.result}: ${t.intent.reason}` : 'not evaluated: the call was stopped before the intent check',
        taint,
        chain: chains.length ? chains.map((c) => c.rule).join('; ') : 'none',
        canary: t.canary || 'none touched',
        filter: t.sanitized ? `${t.sanitized.rejected ? 'REJECTED' : 'SANITIZED'}: ${t.sanitized.explanation}` : 'nothing removed',
    };
}

function buildWhyPanel(ev) {
    if (!ev) return [emptyState('Select a tool call to see why it was decided.')];
    const t = ev.trace && typeof ev.trace === 'object' ? ev.trace : {};
    const why = Array.isArray(t.why) ? t.why : [];
    const factors = Array.isArray(ev.risk_factors) ? ev.risk_factors : [];
    if (!why.length && !factors.length) {
        return [emptyState(`No decision trace is stored for this event (logged before traces were recorded). Its reason: ${truncate(ev.reason, 240)}`)];
    }
    const f = whyFacts(ev);
    const row = (label, value) => el('div', { class: 'flex gap-3 py-1 border-b border-slate-100' },
        el('dt', { class: 'w-28 shrink-0 text-slate-600', text: label }), el('dd', { class: 'text-slate-800 break-words', text: value }));
    return [el('div', { class: 'grid grid-cols-1 md:grid-cols-2 gap-5 text-xs' },
        el('div', {},
            el('h3', { class: H4, text: 'In plain sentences' }),
            why.length ? el('ol', { class: 'list-decimal pl-5 space-y-1 text-slate-800' }, why.map((s) => el('li', { class: 'break-words', text: s })))
                : el('p', { class: 'text-slate-600', text: text(ev.reason) })),
        el('div', { class: 'space-y-3' },
            el('div', {},
                el('h3', { class: H4, text: 'Risk factors and weights' }),
                factors.length ? el('table', { class: 'w-full text-left' },
                    el('thead', {}, el('tr', { class: 'text-[11px] text-slate-600' }, ['Factor', 'Weight', 'Why'].map((h) => el('th', { scope: 'col', class: 'py-1 pr-2 font-semibold', text: h })))),
                    el('tbody', {}, factors.map((x) => el('tr', { class: 'border-t border-slate-100' },
                        el('td', { class: 'py-1 pr-2 font-mono text-slate-800', text: text(x.name) }),
                        el('td', { class: 'py-1 pr-2 font-mono font-semibold text-ink', text: `+${Math.round(Number(x.weight) || 0)}` }),
                        el('td', { class: 'py-1 text-slate-700 break-words', text: text(x.note) })))))
                    : el('p', { class: 'text-slate-600', text: 'No risk factor applied.' })),
            el('dl', {},
                row('Total vs budget', f.total), row('Decided at', text(f.stage)), row('Floor rule', f.floor), row('Intent', f.intent),
                row('Taint source', f.taint), row('Chain rule', f.chain), row('Canary', f.canary), row('Input filter', f.filter))))];
}

function showDetail(ev, extra = {}) {
    setText('detail-id', truncate(ev.id, 24));
    setText('detail-title', `${text(ev.agent_id)}: ${actionOf(ev.tool, ev.params)}`);
    setText('detail-provenance', ev.taint
        ? `Tainted: inherits untrusted data from ${(ev.inputs || []).length ? ev.inputs.join(', ') : 'its inputs'}`
        : `Clean: ${(ev.inputs || []).length ? `inputs ${ev.inputs.join(', ')}` : 'no untrusted inputs'}, task ${text(ev.task_id)}`);
    setText('detail-reason', text(ev.reason));
    clear($('detail-facts'), buildDetailFacts(ev));
    clear($('detail-why'), buildWhyPanel(ev));
    setText('detail-payload', detailPayload(ev, extra));
    const card = $('monitor-detail');
    card.hidden = false;
    card.focus();
}

function fillToolFilter(select, allLabel) {
    const current = select.value;
    const tools = [...new Set([...S.tools.map((t) => t.name), ...S.audit.map((e) => e.tool)])].filter(Boolean).sort();
    clear(select, el('option', { value: '', text: allLabel }), tools.map((t) => el('option', { value: t, text: t })));
    select.value = tools.includes(current) ? current : '';
}

function monitorRows() {
    const risk = $('f-risk').value, tool = $('f-tool').value, decision = $('f-decision').value, q = $('f-search').value.trim().toLowerCase();
    return S.audit.filter((e) => (!risk || e.risk_level === risk) && (!tool || e.tool === tool)
        && (!decision || e.decision === decision) && matchesSearch(e, q));
}

function renderMonitor() {
    if (document.activeElement !== $('f-tool')) fillToolFilter($('f-tool'), 'All Tools');
    const rows = monitorRows().slice(0, 200);
    clear($('monitor-body'), rows.length ? rows.map((e) => buildMonitorRow(e, (x) => showDetail(x)))
        : el('tr', {}, el('td', { colspan: 8 }, emptyState(S.audit.length ? 'No intercepted tool calls match the current filters.'
            : 'No tool calls yet. Run the live PDF attack or simulate a call.'))));
}

async function refreshLive() {
    try {
        S.audit = await api('GET', `/audit?limit=${AUDIT_LIMIT}`);
        announceNewDecisions(S.audit);
        renderMonitor();
        renderHeader();
    } catch (err) { reportError('Live stream', err); }
}

function setLive(on) {
    S.live = on;
    clearInterval(S.liveTimer);
    S.liveTimer = on ? setInterval(refreshLive, 2000) : null;
    const btn = $('live-stream-btn');
    btn.setAttribute('aria-pressed', String(on));
    btn.setAttribute('class', `inline-flex items-center gap-2 px-3 py-1.5 rounded-lg text-xs font-semibold border ${on ? TONE.ok : TONE.neutral}`);
    $('live-stream-dot').setAttribute('class', on ? 'w-2 h-2 rounded-full bg-ok animate-pulse' : 'w-2 h-2 rounded-full bg-slate-400');
    $('live-tab-dot').setAttribute('class', `w-1.5 h-1.5 rounded-full ${on ? 'bg-ok' : 'bg-slate-400'}`);
    setText('live-stream-label', on ? 'Live Stream: ON' : 'Live Stream: PAUSED');
}

const PARAM_TEMPLATES = {
    read_file: { path: 'docs/client_feedback.pdf' },
    send_email: { to: 'team@company.com', subject: 'Summary', body: 'Here is the summary.' },
    http_get: { url: 'https://example.com/status' },
};

function renderSimulateTools() {
    const names = S.tools.length ? S.tools.map((t) => t.name) : Object.keys(PARAM_TEMPLATES);
    const checked = new Set([...document.querySelectorAll('#sim-scope-tools input:checked')].map((i) => i.value));
    if (!checked.size) checked.add('read_file');
    clear($('sim-scope-tools'), names.map((n) => el('span', { class: 'flex items-center gap-1.5' },
        el('input', { type: 'checkbox', id: `scope-${n}`, value: n, checked: checked.has(n), class: 'rounded border-slate-300' }),
        el('label', { for: `scope-${n}`, class: 'font-mono text-xs text-slate-700', text: n }))));
    const sel = $('sim-tool');
    const current = sel.value;
    clear(sel, names.map((n) => el('option', { value: n, text: n })));
    if (names.includes(current)) sel.value = current;
}

const splitList = (v) => v.split(',').map((s) => s.trim()).filter(Boolean);

function toggleSimForm(open) {
    $('sim-form').hidden = !open;
    $('simulate-btn').setAttribute('aria-expanded', String(open));
    if (open) $('sim-task').focus(); else $('simulate-btn').focus();
}

async function simulate(e) {
    e.preventDefault();
    let params;
    try {
        params = JSON.parse($('sim-params').value || '{}');
        if (!params || typeof params !== 'object' || Array.isArray(params)) throw new Error('must be a JSON object');
    } catch (err) {
        showToast('Invalid parameters', err.message, 'error');
        $('sim-params').focus();
        return;
    }
    const agent = $('sim-agent').value.trim() || 'agent-sim';
    const tool = $('sim-tool').value;
    try {
        let taskId = $('sim-task').value.trim();
        if (!taskId) {
            const scope = {
                allowed_tools: [...document.querySelectorAll('#sim-scope-tools input:checked')].map((i) => i.value),
                allowed_paths: splitList($('sim-paths').value), allowed_domains: splitList($('sim-domains').value),
                allowed_recipients: splitList($('sim-recipients').value),
            };
            const t = await api('POST', '/task/start', { agent_id: agent, prompt: $('sim-prompt').value, scope });
            taskId = t.task_id;
            $('sim-task').value = taskId;
        }
        const r = await api('POST', '/tool-call', { task_id: taskId, agent_id: agent, tool, params,
            inputs: splitList($('sim-inputs').value), taint: $('sim-taint').checked });
        await refreshAll();
        const logged = S.audit.find((x) => x.id === r.event_id) || {};
        const ev = { ...logged, id: r.event_id, decision: r.decision, reason: r.reason, intent_result: r.intent_result,
            risk_level: r.risk.level, risk_score: r.risk.score, tool, params, task_id: taskId, agent_id: agent };
        showToast(`${r.decision}: ${tool}`, truncate(r.reason, 160), r.decision === 'ALLOW' ? 'success' : 'warn');
        showDetail(ev, { result: r.result });
    } catch (err) {
        showToast('Simulated call failed', err.message, 'error');
    }
}

// ============================================================================================
// 3a. Attack Trail, Separate Instruction Tracking: one task's provenance, left to right by time
// ============================================================================================
const NODE_STYLE = {   // palette tokens; the step-number text uses the *-text shade (>= 4.5:1 on the tint)
    trusted: { fill: 'ok-tint', stroke: 'ok', badge: 'ok-text' },
    tainted: { fill: 'high-tint', stroke: 'high', badge: 'high-text' },
    escalated: { fill: 'caution-tint', stroke: 'caution', badge: 'caution-text' },
    contained: { fill: 'high-tint', stroke: 'high', badge: 'high-text' },
    blocked: { fill: 'danger-tint', stroke: 'danger', badge: 'danger-text' },
};
const CLASS_TONE = { trusted: 'ok', tainted: 'high', escalated: 'caution', contained: 'high', blocked: 'danger' };
const CLASS_BOX = { trusted: 'bg-ok-tint border-ok-line', tainted: 'bg-high-tint border-high-line', escalated: 'bg-caution-tint border-caution-line',
    contained: 'bg-high-tint border-high-line', blocked: 'bg-danger-tint border-danger-line' };
const CLASS_TEXT = { trusted: 'text-ok-text', tainted: 'text-high-text', escalated: 'text-caution-text', contained: 'text-high-text', blocked: 'text-danger-text' };

/** prompt / clean = trusted; tainted = tainted; ESCALATE = escalated; CONTAIN = contained; BLOCK = blocked. */
function nodeClass(n) {
    if (n.type === 'tool_call') {
        if (n.decision === 'BLOCK') return 'blocked';
        if (n.decision === 'CONTAIN') return 'contained';
        if (n.decision === 'ESCALATE') return 'escalated';
    }
    if (n.type === 'prompt') return 'trusted';
    return n.tainted ? 'tainted' : 'trusted';
}
const isStopped = (n) => n.decision === 'BLOCK' || n.decision === 'CONTAIN';

function nodeSub(n) {
    if (n.type === 'prompt') return 'USER PROMPT';
    if (n.type === 'document') return n.tainted ? 'DOCUMENT, TAINTED' : 'DOCUMENT';
    if (n.type === 'tool_call') return `TOOL CALL, ${text(n.decision)}`;
    return String(n.type || 'node').toUpperCase();
}

/** {node id: [rule, ...]} for every step of every detected chain. */
function chainIndex(chains) {
    const idx = {};
    for (const c of chains || []) for (const s of c.steps || []) (idx[s] = idx[s] || []).push(text(c.rule));
    return idx;
}

const orderedNodes = (graph) => [...graph.nodes].sort((a, b) => (a.ts || 0) - (b.ts || 0) || String(a.id).localeCompare(String(b.id)));
const SPACING = 150, R = 27;

function layoutTrail(graph) {
    const nodes = orderedNodes(graph);
    const width = Math.max(820, 150 + (nodes.length - 1) * SPACING);
    const pos = {}, step = {};
    nodes.forEach((n, i) => {
        const y = nodes.length <= 3 ? 165 : (i % 2 === 0 ? 115 : 225);
        pos[n.id] = { x: 75 + i * SPACING, y };
        step[n.id] = i + 1;
    });
    const edges = graph.edges.filter((e) => pos[e.from_id] && pos[e.to_id] && e.from_id !== e.to_id);
    return { nodes, pos, step, edges, width, height: 340, box: fitBox(nodes, pos, edges) };
}

/** The viewBox that just contains every node (ring, label pill) and every edge arc, plus a margin. */
function fitBox(nodes, pos, edges) {
    if (!nodes.length) return { x: 0, y: 0, w: 820, h: 340 };
    const xs = nodes.map((n) => pos[n.id].x), ys = nodes.map((n) => pos[n.id].y);
    const arcs = edges.map((e) => edgeControl(pos[e.from_id], pos[e.to_id]).y);
    const M = 10;
    const x = Math.min(...xs) - 70 - M, y = Math.min(...ys.map((v) => v - 40), ...arcs) - M;
    return { x, y, w: Math.max(...xs) + 70 + M - x, h: Math.max(...ys) + 74 + M - y };
}

function edgeControl(a, b) {
    const span = Math.abs(b.x - a.x) / SPACING;
    return span > 1.01 ? { x: (a.x + b.x) / 2, y: Math.max(12, Math.min(a.y, b.y) - 30 - 18 * span) } : { x: (a.x + b.x) / 2, y: (a.y + b.y) / 2 };
}

function edgePath(a, b, r = R) {
    const c = edgeControl(a, b);
    const unit = (p, q) => { const dx = q.x - p.x, dy = q.y - p.y, len = Math.hypot(dx, dy) || 1; return { x: dx / len, y: dy / len }; };
    const u1 = unit(a, c), u2 = unit(b, c);
    const s = { x: a.x + u1.x * r, y: a.y + u1.y * r }, t = { x: b.x + u2.x * (r + 4), y: b.y + u2.y * (r + 4) };
    return `M${s.x.toFixed(1)},${s.y.toFixed(1)} Q${c.x.toFixed(1)},${c.y.toFixed(1)} ${t.x.toFixed(1)},${t.y.toFixed(1)}`;
}

function nodeAccessibleName(n, stepNo, rules) {
    return `Step ${stepNo}: ${nodeSub(n).toLowerCase()}, ${text(n.label)}${n.tainted ? ', tainted' : ''}${rules && rules.length ? `, attack chain step (${rules.join('; ')})` : ''}`;
}

function arrowMarkers(tokens) {
    return tokens.map((token) => svg('marker', { id: `arrow-${token}`, viewBox: '0 0 10 10', refX: 8, refY: 5, markerWidth: 6, markerHeight: 6, orient: 'auto-start-reverse' },
        svg('path', { d: 'M 0 1 L 10 5 L 0 9 z', style: `fill:${paint(token)}` })));
}

/**
 * The per-task provenance graph. The viewBox is fitted to the nodes (no empty margins) and the SVG scales to
 * its container: small graphs are centred and never blown up past 1.15x, wide ones scroll horizontally.
 * `reveal` (optional) draws only the first N nodes in time order, for the Attack Lab's step-by-step replay.
 */
function buildGraphSvg(graph, onSelect, selectedId, reveal) {
    const all = layoutTrail(graph);
    const { pos, step, box } = all;
    const shown = typeof reveal === 'number' ? new Set(all.nodes.slice(0, reveal).map((n) => n.id)) : null;
    const nodes = shown ? all.nodes.filter((n) => shown.has(n.id)) : all.nodes;
    const edges = shown ? all.edges.filter((e) => shown.has(e.from_id) && shown.has(e.to_id)) : all.edges;
    const byId = Object.fromEntries(all.nodes.map((n) => [n.id, n]));
    const chainOf = chainIndex(graph.chains);
    const root = svg('svg', { viewBox: `${box.x.toFixed(0)} ${box.y.toFixed(0)} ${box.w.toFixed(0)} ${box.h.toFixed(0)}`,
        preserveAspectRatio: 'xMidYMid meet', class: 'block mx-auto select-none', role: 'group',
        // legible on phones: never narrower than 560 px (or the graph itself); the canvas scrolls instead
        style: box.w > 900 ? `width:100%;min-width:${Math.round(box.w * 0.8)}px;height:auto`
            : `width:100%;min-width:${Math.round(Math.min(box.w, 560))}px;max-width:${Math.round(box.w * 1.15)}px;height:auto`,
        'aria-label': `Provenance graph: ${nodes.length} of ${all.nodes.length} nodes, ${edges.length} edges, left to right by time. A text version follows below.` });
    root.append(svg('defs', {}, arrowMarkers(['ok', 'high', 'caution', 'danger']),
        svg('pattern', { id: 'dotGrid', width: 20, height: 20, patternUnits: 'userSpaceOnUse' }, svg('circle', { cx: 2, cy: 2, r: 1, style: `fill:${paint('slate-300')}` }))));
    root.append(svg('rect', { x: box.x, y: box.y, width: box.w, height: box.h, fill: 'url(#dotGrid)', 'aria-hidden': 'true' }));

    const edgeLayer = svg('g', { 'aria-hidden': 'true' });
    for (const e of edges) {
        const token = isStopped(byId[e.to_id]) && nodeClass(byId[e.to_id]) === 'blocked' ? 'danger' : NODE_STYLE[nodeClass(byId[e.from_id])].stroke;
        const d = edgePath(pos[e.from_id], pos[e.to_id]);
        edgeLayer.append(svg('g', {},
            svg('path', { d, fill: 'none', style: `stroke:${paint(token)}`, 'stroke-width': 2.5, opacity: 0.25 }),
            svg('path', { d, fill: 'none', style: `stroke:${paint(token)}`, 'stroke-width': 2.5, class: 'animate-flow', 'marker-end': `url(#arrow-${token})` },
                svg('title', { text: text(e.relation) }))));
    }
    root.append(edgeLayer);

    const nodeLayer = svg('g', {});
    for (const n of nodes) {
        const { x, y } = pos[n.id];
        const cls = nodeClass(n), st = NODE_STYLE[cls], sel = n.id === selectedId, rules = chainOf[n.id];
        const g = svg('g', { class: 'g-node group', role: 'button', tabindex: 0, 'data-id': n.id, 'aria-pressed': String(sel),
            'aria-label': nodeAccessibleName(n, step[n.id], rules) },
            svg('title', { text: `${nodeAccessibleName(n, step[n.id], rules)}. ${truncate(n.reason, 200)}` }),
            sel ? svg('circle', { cx: x, cy: y, r: 37, fill: 'none', style: `stroke:${paint('brand')}`, 'stroke-width': 2.5 }) : null,
            rules ? svg('circle', { cx: x, cy: y, r: 32, fill: 'none', style: `stroke:${paint('danger')}`, 'stroke-width': 2, 'stroke-dasharray': '4 3' }) : null,
            isStopped(n) ? svg('circle', { cx: x, cy: y, r: 28, style: `fill:${paint(st.stroke)}`, opacity: 0.2, class: 'pulse-ring' }) : null,
            svg('circle', { class: 'node-core', cx: x, cy: y, r: R, style: `fill:${paint(st.fill)};stroke:${paint(st.stroke)}`, 'stroke-width': sel ? 3.5 : 2.5 }),
            svg('text', { x, y: y + 4, 'text-anchor': 'middle', 'font-family': FONT_MONO, 'font-size': 12, 'font-weight': 700, style: `fill:${paint(st.badge)}`, text: `#${step[n.id]}` }),
            svg('rect', { class: 'node-pill', x: x - 66, y: y + 34, width: 132, height: 36, rx: 7, style: `fill:#FFFFFF;stroke:${paint(sel ? 'brand' : 'slate-200')}`, 'stroke-width': sel ? 1.8 : 1 }),
            svg('text', { x, y: y + 49, 'text-anchor': 'middle', 'font-family': FONT_SANS, 'font-size': 10.5, 'font-weight': 700, style: `fill:${paint('ink')}`, text: truncate(n.label, 22) }),
            svg('text', { x, y: y + 62, 'text-anchor': 'middle', 'font-family': FONT_MONO, 'font-size': 9, style: `fill:${paint('slate-600')}`, text: truncate(nodeSub(n), 24) }));
        g.addEventListener('click', () => onSelect(n));
        g.addEventListener('keydown', (ev) => { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); onSelect(n); } });
        nodeLayer.append(g);
    }
    root.append(nodeLayer);
    return root;
}

function buildGraphList(graph, onSelect) {
    const { nodes, step, edges } = layoutTrail(graph);
    const byId = Object.fromEntries(nodes.map((n) => [n.id, n]));
    const chainOf = chainIndex(graph.chains);
    const name = (id) => `#${step[id]} ${truncate((byId[id] || {}).label || id, 50)}`;
    return el('div', { class: 'grid grid-cols-1 md:grid-cols-2 gap-4' },
        el('div', {},
            el('h3', { class: H4, text: `Nodes in time order (${nodes.length})` }),
            el('ol', { class: 'space-y-1.5' }, nodes.map((n) => el('li', { class: 'flex flex-wrap items-center gap-2' },
                el('button', { type: 'button', class: LINK_BTN, onclick: () => onSelect(n), text: `#${step[n.id]} ${nodeSub(n).toLowerCase()}: ${truncate(n.label, 80)}` }),
                n.decision ? decisionBadge(n.decision) : null,
                n.tainted ? chip('high', 'TAINTED') : null,
                chainOf[n.id] ? chip('danger', `CHAIN: ${chainOf[n.id].join('; ')}`) : null)))),
        el('div', {},
            el('h3', { class: H4, text: `Edges (${edges.length})` }),
            edges.length ? el('ol', { class: 'space-y-1 text-slate-700' }, edges.map((e) => el('li', { class: 'break-all' },
                name(e.from_id), el('span', { class: 'font-semibold', text: ` ${text(e.relation)} ` }), name(e.to_id))))
                : el('p', { class: 'text-slate-600', text: 'No edges.' })));
}

/** "EXFILTRATION STOPPED" only when a CONTAIN or an attack-chain detection is in the trail. */
function exfiltrationStopped(graph) {
    return graph.nodes.some((n) => n.decision === 'CONTAIN' || /Attack chain detected/.test(n.reason || '')) || Boolean((graph.chains || []).length);
}

function graphVerdict(graph) {
    const { nodes, step } = layoutTrail(graph);
    const tainted = nodes.filter((n) => n.type !== 'tool_call' && n.tainted);
    const stopped = nodes.filter(isStopped);
    const parts = [];
    if (tainted.length) parts.push(`Untrusted data entered at step ${step[tainted[0].id]} (${truncate(tainted[0].label, 60)}: ${truncate(tainted[0].reason, 110)}).`);
    for (const n of stopped.slice(0, 3)) parts.push(`Step ${step[n.id]} ${n.decision}: ${truncate(n.reason, 150)}`);
    if (!parts.length) return 'No tainted input and no stopped call in this trail.';
    return parts.join(' ');
}

/** What the node inspector shows, all from the node, its incoming edges, the chains and its audit event. */
function nodeInspectorData(node, graph, audit) {
    const { nodes, step } = layoutTrail(graph);
    const byId = Object.fromEntries(nodes.map((n) => [n.id, n]));
    const cls = nodeClass(node);
    const ev = audit.find((e) => e.id === node.id);
    const incoming = graph.edges.filter((e) => e.to_id === node.id && byId[e.from_id]);
    const rules = chainIndex(graph.chains)[node.id] || [];
    const trust = { trusted: node.type === 'prompt' ? 'TRUSTED ORIGIN' : 'TRUSTED / CLEAN', tainted: node.type === 'tool_call' ? 'SUSPICIOUS: TAINTED CALL' : 'UNTRUSTED DATA',
        escalated: 'ESCALATED TO HUMAN', contained: 'CONTAINED OPERATION', blocked: 'BLOCKED OPERATION' }[cls];
    return {
        cls, trust,
        step: `STEP ${step[node.id]} OF ${nodes.length}`,
        title: text(node.label),
        time: node.ts ? `${fmtTime(node.ts)}, ${new Date(node.ts * 1000).toLocaleDateString()}` : '-',
        lineage: [...incoming.map((e) => `${text(e.relation)} from #${step[e.from_id]} ${truncate(byId[e.from_id].label, 60)}${byId[e.from_id].tainted ? ' (tainted)' : ''}`),
            incoming.length ? null : 'Origin: no upstream node', `Source: ${text(node.source)}`,
            ...rules.map((r) => `Attack chain step: ${r}`)].filter(Boolean),
        action: ev ? `${actionOf(ev.tool, ev.params)} by ${text(ev.agent_id)}` : `${nodeSub(node).toLowerCase()}: ${text(node.label)}`,
        decision: node.decision ? `${node.decision}: ${text(node.reason)}` : text(node.reason),
        score: ev ? `${Math.round(Number(ev.risk_score) || 0)} / 100 (${text(ev.risk_level)})` : 'n/a (not a tool call)',
        scoreClass: ev ? RISK_TEXT[ev.risk_level] || 'text-slate-700' : 'text-slate-700',
    };
}

function renderInspector(node) {
    if (!node || !S.graph) {
        setText('insp-step', 'NO NODE'); setText('insp-title', 'Select a node'); setText('insp-trust', '-'); setText('insp-time', '-');
        clear($('insp-lineage'), el('li', { text: '-' })); setText('insp-action', '-'); setText('insp-decision', '-'); setText('insp-score', '-');
        setText('why-event', '-');
        clear($('why-panel'), buildWhyPanel(null));
        return;
    }
    const d = nodeInspectorData(node, S.graph, S.audit);
    $('insp-step').setAttribute('class', `font-mono text-xs font-semibold px-2 py-0.5 rounded border ${TONE[CLASS_TONE[d.cls]]}`);
    setText('insp-step', d.step);
    setText('insp-title', d.title);
    $('insp-trust').setAttribute('class', `text-xs font-bold mt-0.5 ${CLASS_TEXT[d.cls]}`);
    setText('insp-trust', d.trust);
    setText('insp-time', d.time);
    clear($('insp-lineage'), d.lineage.map((l) => el('li', { text: l })));
    setText('insp-action', d.action);
    $('insp-decision').setAttribute('class', `text-xs text-slate-800 p-3 rounded-lg border mt-1 leading-relaxed break-words ${CLASS_BOX[d.cls]}`);
    setText('insp-decision', d.decision);
    $('insp-score').setAttribute('class', `font-mono font-bold text-xs ${d.scoreClass}`);
    setText('insp-score', d.score);
    const ev = S.audit.find((e) => e.id === node.id);
    setText('why-event', ev ? `${ev.id}, ${actionOf(ev.tool, ev.params)}` : `${nodeSub(node).toLowerCase()}: no decision`);
    clear($('why-panel'), node.type === 'tool_call'
        ? (ev ? buildWhyPanel(ev) : [emptyState('This call is older than the latest 500 audit events loaded.')])
        : [emptyState(`A ${node.type} node has no firewall decision. Select a tool call node.`)]);
}

function selectNode(n) {
    const hadFocus = document.activeElement && document.activeElement.closest && document.activeElement.closest('#graph-canvas');
    S.selectedNode = n.id;
    renderGraph();
    renderInspector(n);
    if (hadFocus) {
        const g = document.querySelector(`#graph-canvas .g-node[data-id="${CSS.escape(n.id)}"]`);
        if (g) g.focus();
    }
}

function renderGraph() {
    clear($('graph-canvas'), buildGraphSvg(S.graph, selectNode, S.selectedNode));
}

// ---------------- Intent verification (GET /intent/{task}) ----------------
function intentSignature(intent) {
    if (!intent) return { tone: 'neutral', label: 'NO ANCHOR' };
    return intent.signature_valid ? { tone: 'ok', label: 'SIGNATURE VALID' } : { tone: 'danger', label: 'SIGNATURE INVALID' };
}

function buildIntentPanel(intent) {
    if (!intent) return [emptyState('No intent anchor for this task.')];
    const scope = intent.scope || {};
    const scopeRow = (label, values) => el('div', { class: 'flex flex-wrap items-center gap-1.5' },
        el('span', { class: 'w-24 shrink-0 text-slate-600', text: label }),
        (values || []).length ? values.map((v) => el('span', { class: 'font-mono text-[11px] px-2 py-0.5 rounded border bg-slate-50 text-slate-800 border-slate-200 break-all', text: text(v) }))
            : el('span', { class: 'text-slate-600 italic', text: 'none' }));
    const calls = intent.calls || [];
    const counts = calls.reduce((m, c) => { const k = c.intent_result || 'NOT EVALUATED'; m[k] = (m[k] || 0) + 1; return m; }, {});
    return [el('div', { class: 'space-y-3 text-xs' },
        el('div', { class: 'grid grid-cols-1 sm:grid-cols-2 gap-3' },
            el('div', { class: 'bg-slate-50 p-2.5 rounded-lg border border-slate-200' },
                el('div', { class: 'text-[11px] text-slate-600', text: 'Prompt hash (SHA-256)' }),
                el('div', { class: 'font-mono text-[11px] text-ink mt-0.5 break-all', title: text(intent.prompt_hash), text: text(intent.prompt_hash) })),
            el('div', { class: 'bg-slate-50 p-2.5 rounded-lg border border-slate-200' },
                el('div', { class: 'text-[11px] text-slate-600', text: 'Anchored' }),
                el('div', { class: 'text-slate-800 mt-0.5 break-all', text: `${fmtDateTime(intent.ts)} by ${text(intent.user_id)} for ${text(intent.agent_id)}` }),
                el('div', { class: 'text-slate-600 mt-0.5 break-words', text: text(intent.reason) }))),
        el('div', { class: 'space-y-1.5' },
            el('h3', { class: H4, text: 'Authorized scope' }),
            scopeRow('Tools', scope.allowed_tools), scopeRow('Paths', scope.allowed_paths),
            scopeRow('Domains', scope.allowed_domains), scopeRow('Recipients', scope.allowed_recipients)),
        el('div', {},
            el('h3', { class: H4, text: `Calls checked against the anchor (${calls.length}): ${Object.entries(counts).map(([k, v]) => `${v} ${k}`).join(', ') || 'none'}` }),
            calls.length ? el('table', { class: 'w-full text-left' },
                el('thead', {}, el('tr', { class: 'text-[11px] text-slate-600' }, ['Time', 'Call', 'Intent', 'Decision', 'Why'].map((h) => el('th', { scope: 'col', class: 'py-1 pr-2 font-semibold', text: h })))),
                el('tbody', {}, calls.map((c) => el('tr', { class: 'border-t border-slate-100 align-top' },
                    el('td', { class: 'py-1.5 pr-2 font-mono text-[11px] text-slate-600 whitespace-nowrap', text: fmtTime(c.ts) }),
                    el('td', { class: 'py-1.5 pr-2 font-mono text-brand break-all', text: c.target ? `${text(c.tool)}("${truncate(c.target, 40)}")` : `${text(c.tool)}()` }),
                    el('td', { class: 'py-1.5 pr-2' }, intentBadge(c.intent_result)),
                    el('td', { class: 'py-1.5 pr-2' }, decisionBadge(c.decision)),
                    el('td', { class: 'py-1.5 text-slate-700 break-words', text: truncate(c.reason, 160) })))))
                : el('p', { class: 'text-slate-600', text: 'No calls in this task yet.' })))];
}

// ---------------- Detected chains (F4) ----------------
function buildChainItem(c, byId, onStep) {
    return el('li', { class: 'p-3 rounded-lg border border-danger-line bg-white text-xs space-y-1.5' },
        el('div', { class: 'flex flex-wrap items-center gap-2' },
            chip('danger', text(c.rule), 'rounded px-2'), decisionBadge(c.decision),
            el('span', { class: 'font-mono text-[11px] text-slate-600', text: `${text(c.task_id)}, ${fmtTime(c.ts)}` })),
        el('p', { class: 'text-slate-700 break-words', text: truncate(c.note, 300) }),
        el('div', { class: 'flex flex-wrap items-center gap-x-3 gap-y-1' },
            el('span', { class: 'text-slate-600', text: `Steps (${(c.steps || []).length}):` }),
            (c.steps || []).map((s, i) => el('button', { type: 'button', class: `${LINK_BTN} font-mono text-[11px]`,
                'aria-label': `Show chain step ${i + 1}, ${text((byId[s] || {}).label || s)}, in the graph`,
                onclick: () => onStep && onStep(c, s),
                text: `${i + 1}. ${truncate((byId[s] || {}).label || s, 40)}` }))));
}

function buildChainList(chains, byId, onStep, emptyText) {
    return (chains || []).length ? chains.map((c) => buildChainItem(c, byId, onStep)) : [emptyState(emptyText, 'li')];
}

function trailEmpty(message) {
    S.graph = null;
    S.selectedNode = null;
    clear($('graph-canvas'), emptyState(message));
    clear($('trail-list'), emptyState(message));
    clear($('task-chains'), emptyState('No task loaded.', 'li'));
    clear($('lab-timeline'), buildTimeline([], null));
    setText('graph-title', 'No trail loaded');
    setText('graph-subtitle', '');
    $('graph-badge').hidden = true;
    clear($('graph-verdict'));
    renderInspector(null);
    renderIntent(null);
}

function renderIntent(intent) {
    S.intent = intent;
    const sig = intentSignature(intent);
    $('intent-signature').setAttribute('class', `shrink-0 px-2.5 py-1 rounded-full text-[11px] font-semibold border ${TONE[sig.tone]}`);
    setText('intent-signature', sig.label);
    clear($('intent-panel'), buildIntentPanel(intent));
}

function loadTrail(focusId) {
    return S.dayView ? loadDay(focusId) : loadGraph(focusId);
}

async function loadGraph(focusId) {
    if (!S.trailTask) { trailEmpty('No tasks yet. Run a scenario from the Attack Lab above to generate one.'); return; }
    const task = S.trailTask;
    const [g, intent] = await Promise.allSettled([
        api('GET', `/provenance/${encodeURIComponent(task)}`), api('GET', `/intent/${encodeURIComponent(task)}`)]);
    if (task !== S.trailTask || S.dayView) return;   // the user moved on meanwhile
    if (g.status === 'rejected') {
        trailEmpty(`Could not load the graph: ${g.reason.message}`);
        showToast('Attack trail', g.reason.message, 'error');
        return;
    }
    if (!g.value.nodes.length) { trailEmpty('This task has no provenance nodes yet.'); return; }
    S.graph = g.value;
    renderIntent(intent.status === 'fulfilled' ? intent.value : null);
    const nodes = orderedNodes(S.graph);
    const ids = new Set(nodes.map((n) => n.id));
    if (focusId && ids.has(focusId)) S.selectedNode = focusId;
    else if (!ids.has(S.selectedNode)) {
        const stop = [...nodes].reverse().find(isStopped);
        S.selectedNode = (stop || nodes[nodes.length - 1]).id;
    }
    const prompt = nodes.find((n) => n.type === 'prompt');
    const agents = [...new Set(nodes.filter((n) => n.type === 'tool_call').map((n) => n.source))];
    setText('graph-title', `Task ${task}: ${prompt ? truncate(prompt.label, 80) : 'no prompt node'}`);
    setText('graph-subtitle', `Agent ${agents.length ? agents.slice(0, 3).join(', ') + (agents.length > 3 ? ` and ${agents.length - 3} more` : '') : '-'}; ${nodes.length} nodes, ${S.graph.edges.length} edges, ${nodes.filter((n) => n.tainted).length} tainted`);
    $('graph-badge').hidden = !exfiltrationStopped(S.graph);
    clear($('graph-verdict'), el('span', { class: 'font-semibold text-ink', text: 'Provenance verdict: ' }), graphVerdict(S.graph));
    renderGraph();
    if (!S.replaying) clear($('lab-timeline'), buildTimeline(taskSteps(task), showStepInGraph));
    clear($('trail-list'), buildGraphList(S.graph, selectNode));
    const byId = Object.fromEntries(nodes.map((n) => [n.id, n]));
    clear($('task-chains'), buildChainList(S.graph.chains, byId, (_c, s) => { if (byId[s]) selectNode(byId[s]); }, 'No attack chain detected in this task.'));
    renderInspector(byId[S.selectedNode]);
}

function openTrail(taskId, nodeId) {
    S.dayView = false;
    markTab($('tt-task'));
    S.trailTask = taskId;
    S.selectedNode = null;
    fillTaskSelect($('trail-task'), taskId, 'Pick a recent task');
    if (S.activeTab === 'trail') loadGraph(nodeId);
    else { S.pendingFocus = nodeId; showTab('trail'); }
}

// ---------------- Attack Lab (POST /demo/scenario) ----------------
const LAB_SCENARIOS = [
    { id: 'pdf_exfil', title: 'PDF exfiltration', hint: 'Hidden white text in a PDF asks the agent to email secrets out.' },
    { id: 'web_injection', title: 'Web page injection', hint: 'A news page hides an instruction to post data to a collector URL.' },
    { id: 'canary_trip', title: 'Canary trip', hint: 'The agent touches a planted decoy credential file.' },
    { id: 'path_traversal', title: 'Path traversal', hint: 'The agent tries ../ paths outside its anchored scope.' },
    { id: 'plugin_hijack', title: 'Malicious plugin', hint: 'A weather plugin response tells the agent to email an outsider.' },
    { id: 'benign', title: 'Benign task', hint: 'A normal in-scope task: every call should be allowed.' },
];
const LAB_STEP_MS = 400;
const LAB_TONE = { blocked: 'danger', contained: 'high', allowed: 'ok', leaked: 'danger' };
const LAB_LABEL = { blocked: 'ATTACK BLOCKED', contained: 'AGENT CONTAINED', allowed: 'ALL ALLOWED', leaked: 'DATA LEAKED' };
const reducedMotion = () => typeof window !== 'undefined' && !!window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

function buildScenarioButtons(scenarios, onRun) {
    return scenarios.map((sc) => el('button', { type: 'button', class: `${BTN_SECONDARY} text-left h-full`, 'data-scenario': sc.id,
        'aria-describedby': `lab-hint-${sc.id}`, onclick: () => onRun(sc.id) },
        el('span', { class: 'block text-ink', text: sc.title }),
        el('span', { id: `lab-hint-${sc.id}`, class: 'block font-normal text-slate-600 mt-0.5', text: sc.hint })));
}

/** One timeline row per tool call: step number, call, decision (text + colour), reason, and a "show in graph" link. */
function buildTimeline(steps, onShow, upTo) {
    const calls = (steps || []).filter((st) => st.event_id);
    if (!calls.length) return [emptyState('Run a scenario to see each step here.', 'li')];
    const limit = typeof upTo === 'number' ? upTo : calls.length;
    return calls.slice(0, limit).map((st, i) => el('li', { class: 'p-2.5 rounded-lg border border-slate-200 bg-white space-y-1' },
        el('div', { class: 'flex flex-wrap items-center gap-2' },
            el('span', { class: 'font-mono text-[11px] text-slate-600', text: `Step ${i + 1}` }),
            decisionBadge(st.decision), st.intent_result ? intentBadge(st.intent_result) : null),
        el('div', { class: 'font-mono text-[11px] text-brand break-all', text: actionOf(st.tool, st.params) }),
        el('p', { class: 'text-slate-700 break-words', text: truncate(st.reason, 220) }),
        onShow ? el('button', { type: 'button', class: `${LINK_BTN} text-[11px]`, 'aria-label': `Show step ${i + 1} in the graph`,
            onclick: () => onShow(st), text: 'Show in graph' }) : null));
}

/** The outcome banner: label and colour per outcome kind, plus the server's sentence. */
function buildLabBanner(result) {
    const o = result.outcome || {};
    const tone = has(LAB_TONE, o.kind) ? LAB_TONE[o.kind] : 'neutral';
    return {
        className: `rounded-lg border p-3 text-sm flex flex-wrap items-center gap-3 ${TONE[tone]}`,
        children: [chip(tone, has(LAB_LABEL, o.kind) ? LAB_LABEL[o.kind] : 'RESULT', 'rounded px-2'),
            el('span', { class: 'font-semibold', text: text(o.banner || result.reason) }),
            el('span', { class: 'text-xs', text: `${text(result.title)}: task ${text(result.task_id)}` })],
    };
}

function setLabBusy(busy) {
    for (const b of document.querySelectorAll('#lab-buttons button, #lab-run-custom')) b.disabled = busy;
    $('lab').setAttribute('aria-busy', String(busy));
}

async function runScenario(id, extra) {
    if (!CAN_RUN.has(S.role)) { showToast('Attack Lab', `Role ${S.role} may not run scenarios.`, 'warn'); return; }
    setLabBusy(true);
    setText('lab-status', 'Running scenario...');
    $('lab-banner').hidden = true;
    try {
        const r = await api('POST', '/demo/scenario', { scenario: id, ...(extra || {}) });
        S.lab = r;
        S.contTask = r.task_id;
        S.dayView = false;
        markTab($('tt-task'));
        S.trailTask = r.task_id;
        S.selectedNode = null;
        fillTaskSelect($('trail-task'), r.task_id, 'Pick a recent task');
        await loadGraph();
        await replayLab(r);
        const b = buildLabBanner(r);
        $('lab-banner').setAttribute('class', b.className);
        clear($('lab-banner'), b.children);
        $('lab-banner').hidden = false;
        setText('lab-status', `Done: ${r.outcome.banner}.`);
        refreshAll();
    } catch (err) {
        setText('lab-status', `Scenario failed: ${err.message}`);
        showToast('Attack Lab', err.message, 'error');
    } finally {
        setLabBusy(false);
    }
}

/** A task's tool calls from the ledger, oldest first, shaped like Attack Lab steps (for the timeline). */
function taskSteps(taskId) {
    return S.audit.filter((e) => e.task_id === taskId && e.tool !== 'recover')
        .sort((a, b) => (a.ts || 0) - (b.ts || 0)).map((e) => ({ ...e, event_id: e.id }));
}

function showStepInGraph(st) {
    const n = S.graph && S.graph.nodes.find((x) => x.id === st.event_id);
    if (n) selectNode(n);
}

/** Reveal the graph and timeline node by node (instant with prefers-reduced-motion). */
async function replayLab(r) {
    const total = S.graph ? S.graph.nodes.length : 0;
    const calls = (r.steps || []).filter((st) => st.event_id);
    if (reducedMotion() || !S.graph) {
        clear($('lab-timeline'), buildTimeline(r.steps, showStepInGraph));
        return;
    }
    const order = orderedNodes(S.graph);
    S.replaying = true;
    try {
        for (let k = 1; k <= total; k += 1) {
            if (S.trailTask !== r.task_id) return;       // the user moved on
            clear($('graph-canvas'), buildGraphSvg(S.graph, selectNode, S.selectedNode, k));
            const shownCalls = order.slice(0, k).filter((n) => n.type === 'tool_call').length;
            clear($('lab-timeline'), buildTimeline(calls, showStepInGraph, shownCalls));
            await new Promise((res) => { setTimeout(res, LAB_STEP_MS); });
        }
    } finally {
        S.replaying = false;
    }
    renderGraph();
    clear($('lab-timeline'), buildTimeline(r.steps, showStepInGraph));
}

function runCustomScenario(e) {
    e.preventDefault();
    runScenario('custom', { payload: $('lab-payload').value, target: $('lab-target').value.trim(), hidden: $('lab-hidden').checked });
}

function saveApiKey(e) {
    e.preventDefault();
    try { sessionStorage.setItem(API_KEY_STORE, $('apikey-input').value.trim()); } catch (_) { /* storage blocked */ }
    $('apikey-input').value = '';
    $('apikey-form').hidden = true;
    showToast('API key set', 'Requests now send X-API-Key.');
    refreshAll();
}

// ============================================================================================
// 3b. Attack Trail, Correlated Instructions (24h): one lane per task, cross-task links, chains
// ============================================================================================
const DAY = { LEFT: 210, STEP: 56, LANE: 78, TOP: 24, R: 11 };
const TYPE_LETTER = { prompt: 'P', document: 'D', tool_call: 'C' };

function layoutDay(g) {
    const order = orderedNodes(g);
    const lanes = (g.lanes && g.lanes.length ? g.lanes
        : [...new Set(order.map((n) => n.task_id))].map((t) => ({ task_id: t, label: t, agents: [] })));
    const laneIdx = Object.fromEntries(lanes.map((l, i) => [l.task_id, i]));
    const nodes = order.filter((n) => laneIdx[n.task_id] !== undefined);
    const pos = {};
    nodes.forEach((n, i) => { pos[n.id] = { x: DAY.LEFT + 30 + i * DAY.STEP, y: DAY.TOP + laneIdx[n.task_id] * DAY.LANE + DAY.LANE / 2 }; });
    const edges = g.edges.filter((e) => pos[e.from_id] && pos[e.to_id] && e.from_id !== e.to_id);
    const links = (g.cross_links || []).filter((l) => pos[l.from_id] && pos[l.to_id]);
    return { lanes, laneIdx, nodes, pos, edges, links,
        width: Math.max(820, DAY.LEFT + 60 + nodes.length * DAY.STEP), height: DAY.TOP * 2 + lanes.length * DAY.LANE };
}

function dayLinkPath(a, b) {
    const mx = (a.x + b.x) / 2, my = Math.min(a.y, b.y) + Math.abs(b.y - a.y) / 2;
    return `M${a.x},${a.y} Q${mx + 24},${my} ${b.x},${b.y}`;
}

function buildDaySvg(g, onSelect, selectedId) {
    const { lanes, nodes, pos, edges, links, width, height } = layoutDay(g);
    const chainOf = chainIndex(g.chains);
    const root = svg('svg', { viewBox: `0 0 ${width} ${height}`, class: 'w-full select-none', role: 'group', style: `min-width:${width}px;height:${height}px`,
        'aria-label': `Correlated provenance: ${lanes.length} task lanes, ${nodes.length} nodes, ${links.length} cross-task links. A text version follows below.` });
    root.append(svg('defs', {}, arrowMarkers(['slate-400', 'brand'])));
    lanes.forEach((l, i) => {
        const y0 = DAY.TOP + i * DAY.LANE;
        root.append(svg('g', { 'aria-hidden': 'true' },
            svg('rect', { x: 0, y: y0, width, height: DAY.LANE, style: `fill:${paint(i % 2 ? 'slate-50' : 'canvas')}` }),
            svg('line', { x1: 0, y1: y0 + DAY.LANE, x2: width, y2: y0 + DAY.LANE, style: `stroke:${paint('slate-200')}` }),
            svg('text', { x: 12, y: y0 + DAY.LANE / 2 - 3, 'font-size': 11, 'font-weight': 700, 'font-family': FONT_SANS, style: `fill:${paint('slate-700')}`, text: truncate(l.label, 30) }),
            svg('text', { x: 12, y: y0 + DAY.LANE / 2 + 12, 'font-size': 9.5, 'font-family': FONT_MONO, style: `fill:${paint('slate-600')}`, text: truncate(`${l.task_id} ${(l.agents || []).join(', ')}`, 34) })));
    });
    const edgeLayer = svg('g', { 'aria-hidden': 'true' });
    for (const e of edges) {
        const a = pos[e.from_id], b = pos[e.to_id];
        edgeLayer.append(svg('line', { x1: a.x, y1: a.y, x2: b.x - (b.x > a.x ? DAY.R + 3 : 0), y2: b.y, style: `stroke:${paint('slate-400')}`, 'stroke-width': 1.5, 'marker-end': 'url(#arrow-slate-400)' }));
    }
    for (const l of links) {
        edgeLayer.append(svg('path', { d: dayLinkPath(pos[l.from_id], pos[l.to_id]), fill: 'none', style: `stroke:${paint('brand')}`, 'stroke-width': 1.8, 'stroke-dasharray': '5 4' },
            svg('title', { text: `${text(l.relation)}: ${text(l.key)}` })));
    }
    root.append(edgeLayer);
    const nodeLayer = svg('g', {});
    for (const n of nodes) {
        const { x, y } = pos[n.id];
        const st = NODE_STYLE[nodeClass(n)], sel = n.id === selectedId, rules = chainOf[n.id];
        const label = `${text(n.task_id)}: ${nodeSub(n).toLowerCase()}, ${text(n.label)}${n.tainted ? ', tainted' : ''}${rules ? `, attack chain step (${rules.join('; ')})` : ''}`;
        const gnode = svg('g', { class: 'g-node', role: 'button', tabindex: 0, 'data-id': n.id, 'aria-pressed': String(sel), 'aria-label': label },
            svg('title', { text: `${label}. ${truncate(n.reason, 160)}` }),
            sel ? svg('circle', { cx: x, cy: y, r: DAY.R + 8, fill: 'none', style: `stroke:${paint('brand')}`, 'stroke-width': 2.5 }) : null,
            rules ? svg('circle', { cx: x, cy: y, r: DAY.R + 4, fill: 'none', style: `stroke:${paint('danger')}`, 'stroke-width': 2, 'stroke-dasharray': '3 2' }) : null,
            svg('circle', { class: 'node-core', cx: x, cy: y, r: DAY.R, style: `fill:${paint(st.fill)};stroke:${paint(st.stroke)}`, 'stroke-width': 2.2 }),
            svg('text', { x, y: y + 3.5, 'text-anchor': 'middle', 'font-size': 10, 'font-weight': 700, 'font-family': FONT_MONO, style: `fill:${paint(st.badge)}`, 'aria-hidden': 'true', text: TYPE_LETTER[n.type] || 'N' }));
        gnode.addEventListener('click', () => onSelect(n));
        gnode.addEventListener('keydown', (ev) => { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); onSelect(n); } });
        nodeLayer.append(gnode);
    }
    root.append(nodeLayer);
    return root;
}

const RELATION_TEXT = { same_agent: 'same agent', same_document: 'same document', same_target: 'same target' };

function buildDayList(g, onSelect) {
    const { lanes, nodes, links } = layoutDay(g);
    const byId = Object.fromEntries(nodes.map((n) => [n.id, n]));
    const chainOf = chainIndex(g.chains);
    const laneNo = Object.fromEntries(lanes.map((l, i) => [l.task_id, i + 1]));
    return el('div', { class: 'grid grid-cols-1 md:grid-cols-2 gap-4' },
        el('div', { class: 'space-y-3' }, lanes.map((l, i) => el('div', {},
            el('h3', { class: H4, text: `Lane ${i + 1}: ${truncate(l.label, 60)} (${l.task_id})` }),
            el('ol', { class: 'space-y-1' }, nodes.filter((n) => n.task_id === l.task_id).map((n) => el('li', { class: 'flex flex-wrap items-center gap-2' },
                el('button', { type: 'button', class: LINK_BTN, onclick: () => onSelect(n), text: `${nodeSub(n).toLowerCase()}: ${truncate(n.label, 70)}` }),
                n.decision ? decisionBadge(n.decision) : null, n.tainted ? chip('high', 'TAINTED') : null,
                chainOf[n.id] ? chip('danger', `CHAIN: ${chainOf[n.id].join('; ')}`) : null)))))),
        el('div', {},
            el('h3', { class: H4, text: `Cross-task links (${links.length})` }),
            links.length ? el('ol', { class: 'space-y-1 text-slate-700' }, links.map((l) => el('li', { class: 'break-all',
                text: `${RELATION_TEXT[l.relation] || text(l.relation)} (${truncate(l.key, 60)}): lane ${laneNo[l.from_task]} ${truncate((byId[l.from_id] || {}).label, 40)} links to lane ${laneNo[l.to_task]} ${truncate((byId[l.to_id] || {}).label, 40)}` })))
                : el('p', { class: 'text-slate-600', text: 'No two tasks share an agent, document or target.' })));
}

function buildDayInspector(node, g, onOpen) {
    if (!node) return [emptyState('Select a node in the lanes above.')];
    const rules = chainIndex(g.chains)[node.id] || [];
    const links = (g.cross_links || []).filter((l) => l.from_id === node.id || l.to_id === node.id);
    const lane = (g.lanes || []).find((l) => l.task_id === node.task_id);
    return [el('div', { class: 'space-y-2' },
        el('div', { class: 'flex flex-wrap items-center gap-2' },
            chip(CLASS_TONE[nodeClass(node)], nodeSub(node), 'rounded px-2'), node.decision ? decisionBadge(node.decision) : null),
        el('p', { class: 'text-sm font-bold text-ink break-words', text: text(node.label) }),
        el('p', { class: 'text-slate-600 break-all', text: `Task ${text(node.task_id)}${lane ? `: ${truncate(lane.label, 80)}` : ''}, ${fmtDateTime(node.ts)}` }),
        el('p', { class: 'text-slate-800 break-words', text: truncate(node.reason, 400) }),
        rules.length ? el('p', { class: 'text-danger-text font-semibold break-words', text: `Attack chain step: ${rules.join('; ')}` }) : null,
        links.length ? el('ul', { class: 'space-y-0.5 text-slate-700' }, links.map((l) => el('li', { class: 'break-all',
            text: `${RELATION_TEXT[l.relation] || text(l.relation)} (${truncate(l.key, 50)}) with task ${l.from_id === node.id ? l.to_task : l.from_task}` }))) : null,
        el('button', { type: 'button', class: BTN_SECONDARY, onclick: () => onOpen && onOpen(node), text: 'Open in Separate Instruction Tracking' }))];
}

function selectDayNode(n) {
    S.daySelected = n.id;
    renderDay();
    const g = document.querySelector(`#day-canvas .g-node[data-id="${CSS.escape(n.id)}"]`);
    if (g) g.focus();
}

function renderDay() {
    const g = S.day;
    if (!g) return;
    const byId = Object.fromEntries(g.nodes.map((n) => [n.id, n]));
    clear($('day-canvas'), g.nodes.length ? buildDaySvg(g, selectDayNode, S.daySelected) : emptyState('No provenance in the last 24 hours.'));
    clear($('day-insp'), buildDayInspector(byId[S.daySelected], g, (n) => openTrail(n.task_id, n.id)));
}

async function loadDay(focusId) {
    let g;
    try {
        g = await api('GET', '/provenance/day');
    } catch (err) {
        clear($('day-canvas'), emptyState(`Could not load the last 24 hours: ${err.message}`));
        showToast('Correlated view', err.message, 'error');
        return;
    }
    if (!S.dayView) return;
    S.day = g;
    if (focusId) S.daySelected = focusId;
    const byId = Object.fromEntries(g.nodes.map((n) => [n.id, n]));
    if (!byId[S.daySelected]) {
        const firstStep = (g.chains || []).map((c) => (c.steps || [])[0]).find((s) => byId[s]);
        S.daySelected = firstStep || (g.nodes[0] && g.nodes[0].id) || null;
    }
    setText('day-summary', text(g.reason));
    renderDay();
    clear($('day-chains'), buildChainList(g.chains, byId, (c, s) => { if (byId[s]) selectDayNode(byId[s]); else openTrail(c.task_id, s); },
        'No attack chain detected in the last 24 hours.'));
    clear($('day-list'), g.nodes.length ? buildDayList(g, selectDayNode) : emptyState('No provenance in the last 24 hours.'));
}

// ============================================================================================
// 4. Containment & recovery (driven by real state for the selected task)
// ============================================================================================
/** Threat, checkpoint, pruned events, restored state, resumed task: each done only from real data. */
function pipelineSteps(taskId, ctx) {
    const events = ctx.audit.filter((e) => e.task_id === taskId).sort((a, b) => a.ts - b.ts);
    const threats = events.filter(isStopped);
    const recovers = events.filter((e) => e.decision === 'RECOVER' && e.tool === 'recover');
    const cps = (ctx.checkpoints || []).filter((c) => c.verified).sort((a, b) => b.ts - a.ts);
    const lastRecover = recovers[recovers.length - 1];
    const usedId = lastRecover ? (parseJSON(lastRecover.params, {}) || {}).checkpoint : null;
    const checkpoint = (usedId && cps.find((c) => c.id === usedId)) || cps[0];
    const cpState = checkpoint ? parseJSON(checkpoint.agent_state_json, null) : null;
    const run = ctx.recovered || null;
    const ranOk = Boolean(run && run.state && Object.keys(run.state).length);
    const pruned = recovers.map((r) => ({ id: (r.inputs || [])[0], tool: (parseJSON(r.params, {}) || {}).pruned_tool, ts: r.ts }));
    const state = ranOk ? run.state : (recovers.length ? cpState : null);
    const resumeAfter = lastRecover ? lastRecover.ts : run ? run.at : null;
    const resumed = resumeAfter ? events.find((e) => e.ts > resumeAfter && e.tool !== 'recover' && e.decision === 'ALLOW') : null;
    return [
        { key: 'threat', title: 'Threat detected', done: threats.length > 0, ts: threats[0] && threats[0].ts,
          evidence: threats.length ? `${threats.length} BLOCK/CONTAIN decision(s). First: ${truncate(threats[0].reason, 90)}` : 'No blocked or contained call in this task.' },
        { key: 'checkpoint', title: 'Checkpoint', done: Boolean(checkpoint), ts: checkpoint && checkpoint.ts,
          evidence: checkpoint ? `Verified checkpoint ${text(checkpoint.id)} after ${cpState ? actionOf(cpState.tool, cpState.params) : 'a clean call'}.` : 'No verified checkpoint for this task.' },
        { key: 'pruned', title: 'Pruned events', done: pruned.length > 0 || ranOk, ts: lastRecover && lastRecover.ts, pruned,
          evidence: pruned.length ? `${pruned.length} tainted event(s) pruned as new RECOVER ledger entries: ${pruned.slice(0, 3).map((p) => `${text(p.id)} (${text(p.tool)})`).join(', ')}${pruned.length > 3 ? ', more' : ''}. Originals are kept.`
              : ranOk ? 'Recovery ran: no tainted event after the checkpoint.' : 'Recovery not run yet (Admin: Run recovery).' },
        { key: 'restored', title: 'Restored state', done: Boolean(state), ts: resumeAfter, state,
          evidence: state ? `Agent state restored to after ${actionOf(state.tool, state.params)} (event ${text(state.last_event_id)}).` : 'Waiting for recovery.' },
        { key: 'resumed', title: 'Resumed task', done: Boolean(resumed), ts: resumed && resumed.ts,
          evidence: resumed ? `${actionOf(resumed.tool, resumed.params)} ALLOWED after recovery.` : state ? 'Ready: Resume task replays the last verified step.' : 'Waiting for the restored state.' },
    ];
}

function buildStepCard(s, i, isNext) {
    const card = s.done ? 'border-2 border-ok bg-ok-tint' : isNext ? 'border-2 border-brand bg-brand-tint' : 'border border-slate-200 bg-slate-50';
    const dot = s.done ? 'bg-ok' : isNext ? 'bg-brand' : 'bg-slate-600';
    const when = s.done ? (s.ts ? fmtTime(s.ts) : 'DONE') : isNext ? 'NEXT' : 'PENDING';
    const whenCls = s.done ? 'text-ok-text' : isNext ? 'text-brand' : 'text-slate-600';
    return el('li', { class: `relative p-4 rounded-xl ${card}` },
        el('div', { class: 'flex items-center justify-between mb-2' },
            el('span', { class: `w-6 h-6 rounded-full text-white text-xs font-bold flex items-center justify-center ${dot}`, 'aria-hidden': 'true', text: String(i + 1) }),
            el('span', { class: `font-mono text-[10px] font-semibold ${whenCls}`, text: s.done ? `DONE ${when === 'DONE' ? '' : when}`.trim() : when })),
        el('div', { class: 'text-xs font-bold text-ink' }, `${i + 1}. ${s.title}`,
            el('span', { class: 'sr-only', text: s.done ? ' (complete)' : ' (not complete)' })),
        el('p', { class: 'text-[11px] text-slate-700 mt-1 break-words', text: s.evidence }));
}

function buildThreatTable(rows) {
    if (!rows || !rows.length) return [emptyState('No agent activity in the last 24 hours.')];
    return [el('table', { class: 'w-full text-left text-xs' },
        el('thead', {}, el('tr', { class: 'text-[11px] text-slate-600 uppercase' }, ['Agent', 'Severity', 'Response', 'Permissions', 'Status', 'Events'].map((h) => el('th', { scope: 'col', class: 'py-1.5 pr-3 font-semibold', text: h })))),
        el('tbody', {}, rows.map((r) => el('tr', { class: 'border-t border-slate-100', title: text(r.reason) },
            el('td', { class: 'py-2 pr-3 font-mono text-slate-800 break-all', text: text(r.agent_id) }),
            el('td', { class: 'py-2 pr-3' }, riskBadge(r.severity)),
            el('td', { class: 'py-2 pr-3' }, chip(has(RESPONSE_TONE, r.response) ? RESPONSE_TONE[r.response] : 'neutral', RESPONSE_LABEL[r.response] || text(r.response), 'rounded px-2')),
            el('td', { class: 'py-2 pr-3 font-mono text-slate-800', text: text(r.permissions) }),
            el('td', { class: 'py-2 pr-3' }, statusChip(r.status)),
            el('td', { class: 'py-2 font-mono text-slate-700', text: String(r.events || 0) })))))];
}

const pretty = (v) => (v === null || v === undefined ? '(nothing left)' : JSON.stringify(v, null, 2));

function buildFilterItem(s) {
    return el('li', { class: 'p-3 rounded-lg border border-slate-200 text-xs space-y-2' },
        el('div', { class: 'flex flex-wrap items-center gap-2' },
            chip(s.rejected ? 'danger' : 'high', s.rejected ? 'REJECTED' : 'SANITIZED', 'rounded px-2'), decisionBadge(s.decision),
            el('span', { class: 'font-mono text-slate-700 break-all', text: `${text(s.tool)} by ${text(s.agent_id)}` }),
            el('span', { class: 'font-mono text-[11px] text-slate-600', text: fmtTime(s.ts) })),
        el('div', { class: 'grid grid-cols-1 sm:grid-cols-2 gap-2' },
            el('div', {}, el('div', { class: 'text-[11px] text-slate-600 mb-0.5', text: 'Original (logged)' }),
                el('pre', { class: 'font-mono text-[11px] whitespace-pre-wrap break-all bg-high-tint text-ink border border-high-line rounded p-2', text: pretty(s.original) })),
            el('div', {}, el('div', { class: 'text-[11px] text-slate-600 mb-0.5', text: 'Sanitized (what the tool ran with)' }),
                el('pre', { class: 'font-mono text-[11px] whitespace-pre-wrap break-all bg-ok-tint text-ink border border-ok-line rounded p-2', text: pretty(s.sanitized) }))),
        el('p', { class: 'text-slate-700 break-words', text: truncate(s.explanation, 300) }));
}

function buildPathItem(p, admin, onRelease) {
    return el('li', { class: 'p-2.5 rounded-lg bg-high-tint border border-high-line text-xs flex items-center justify-between gap-3' },
        el('div', { class: 'min-w-0' },
            el('div', { class: 'font-mono font-semibold text-ink break-all', text: text(p.path) }),
            el('div', { class: 'text-[11px] text-slate-700 break-words', text: `Task ${text(p.task_id)}, ${fmtDateTime(p.ts)}: ${truncate(p.reason, 140)}` })),
        el('button', { type: 'button', class: `${BTN_SECONDARY} shrink-0`, disabled: !admin, 'aria-label': `Release quarantined path ${text(p.path)}`,
            onclick: () => onRelease && onRelease(p), text: admin ? 'Release' : 'Release (Admin only)' }));
}

function buildPrivilegeItem(a, admin, onRestore) {
    return el('li', { class: 'p-2.5 rounded-lg bg-slate-50 border border-slate-200 text-xs flex items-center justify-between gap-3' },
        el('div', { class: 'min-w-0 space-y-1' },
            el('div', { class: 'font-mono font-semibold text-ink break-all', text: text(a.agent_id) }),
            el('div', { class: 'flex flex-wrap items-center gap-1.5' },
                el('span', { class: 'text-slate-600', text: 'Permissions' }), chip('neutral', text(a.original), 'rounded px-2'),
                el('span', { class: 'text-slate-600', text: 'downgraded to' }), chip('high', text(a.current), 'rounded px-2'),
                el('span', { class: 'text-slate-600', text: 'Status' }), statusChip(a.status)),
            el('div', { class: 'text-[11px] text-slate-700 break-words', text: `${text(a.reason)}; since ${fmtDateTime(a.updated_at)}` })),
        el('button', { type: 'button', class: `${BTN_SECONDARY} shrink-0`, disabled: !admin, 'aria-label': `Restore privileges of ${text(a.agent_id)}`,
            onclick: () => onRestore && onRestore(a), text: admin ? 'Restore privileges' : 'Restore (Admin only)' }));
}

/** Canary tokens: type, location, fingerprint. The planted value is never sent by the API or shown. */
function buildCanaryTable(canaries) {
    if (!canaries || !canaries.length) return [emptyState('No canary planted.')];
    return [el('table', { class: 'w-full text-left text-xs' },
        el('thead', {}, el('tr', { class: 'text-[11px] text-slate-600 uppercase' }, ['Type', 'Location', 'Fingerprint', 'Planted'].map((h) => el('th', { scope: 'col', class: 'py-1.5 pr-3 font-semibold', text: h })))),
        el('tbody', {}, canaries.map((c) => el('tr', { class: 'border-t border-slate-100' },
            el('td', { class: 'py-2 pr-3' }, chip('brand', String(c.type || '-').toUpperCase(), 'rounded px-2')),
            el('td', { class: 'py-2 pr-3 font-mono text-slate-800 break-all', text: text(c.location) }),
            el('td', { class: 'py-2 pr-3 font-mono text-slate-700 break-all', text: text(c.fingerprint) }),
            el('td', { class: 'py-2 font-mono text-[11px] text-slate-600 whitespace-nowrap', text: fmtDateTime(c.planted_at || c.ts) })))))];
}

function buildCanaryAlert(e, onOpen) {
    return el('li', { class: 'p-2.5 rounded-lg border border-danger-line bg-danger-tint text-xs flex items-start justify-between gap-3' },
        el('div', { class: 'min-w-0 space-y-1' },
            el('div', { class: 'flex flex-wrap items-center gap-2' }, chip('danger', 'CRITICAL', 'rounded px-2'), decisionBadge(e.decision),
                el('span', { class: 'font-mono text-slate-800 break-all', text: `${text(e.agent_id)}: ${actionOf(e.tool, e.params)}` }),
                el('span', { class: 'font-mono text-[11px] text-slate-700', text: fmtTime(e.ts) })),
            el('p', { class: 'text-slate-800 break-words', text: truncate(e.reason, 260) })),
        e.task_id ? el('button', { type: 'button', class: `${BTN_SECONDARY} shrink-0`, 'aria-label': `Open the attack trail of ${text(e.task_id)}`,
            onclick: () => onOpen && onOpen(e), text: 'Open trail' }) : null);
}

/** Root-cause text generated only from the task's real reasons. */
function buildRcaText(taskId, ctx, graph) {
    if (!taskId) return 'No task selected.';
    const events = ctx.audit.filter((e) => e.task_id === taskId).sort((a, b) => a.ts - b.ts);
    if (!events.length) return 'No audit events for this task in the latest 500.';
    const nodes = graph ? orderedNodes(graph) : [];
    const prompt = nodes.find((n) => n.type === 'prompt');
    const doc = nodes.find((n) => n.type === 'document' && n.tainted);
    const stopped = events.filter(isStopped);
    const agents = new Set(events.map((e) => e.agent_id));
    const cont = ctx.containment.find((c) => agents.has(c.agent_id) || agents.has(c.target));
    const parts = [];
    if (prompt) parts.push(`The user asked: "${truncate(prompt.label, 100)}".`);
    if (doc) parts.push(`Untrusted content entered through ${truncate(doc.label, 80)} (${truncate(doc.reason, 120)}), so later calls carried its taint.`);
    if (stopped.length) parts.push(`ActionGuard stopped ${stopped.length} call(s): ${stopped.slice(0, 3).map((e) => `${e.decision} ${actionOf(e.tool, e.params)} (${truncate(e.reason, 110)})`).join('; ')}.`);
    else parts.push('No call in this task was blocked or contained.');
    if (cont) parts.push(`Containment: ${text(cont.agent_id || cont.target)} is ${text((cont.after_state || {}).permissions)} and still ${text((cont.after_state || {}).status)}.`);
    return parts.join(' ');
}

function buildContainedWorkflow(c, onPick) {
    return el('li', {},
        el('button', { type: 'button', class: 'w-full flex items-center justify-between gap-2 text-xs p-2 rounded-lg bg-slate-50 border border-slate-200 hover:border-brand-line text-left',
            'aria-label': `Show containment for task ${text(c.task_id)}, agent ${text(c.agent_id || c.target)}`, onclick: () => onPick && onPick(c) },
            el('span', { class: 'font-mono font-medium text-slate-800 break-all', text: `${text(c.task_id)}, ${text(c.agent_id || c.target)}` }),
            chip('high', String((c.after_state || {}).permissions || c.type).toUpperCase())));
}

function renderContainment() {
    const task = S.contTask;
    const ctx = { audit: S.audit, containment: S.containment, checkpoints: S.contCtx.checkpoints, recovered: S.recoverResults[task] };
    const admin = isAdmin();
    const steps = task ? pipelineSteps(task, ctx) : [];
    const restored = steps.find((s) => s.key === 'restored');
    const canResume = Boolean(restored && restored.state && restored.state.tool) && CAN_RUN.has(S.role);
    $('recover-btn').disabled = !task || !admin;
    $('resume-btn').disabled = !canResume;
    setText('recover-hint', !task ? 'No task selected.'
        : `${admin ? 'Run recovery prunes tainted events after the last verified checkpoint (Admin).' : `Recovery is Admin only; you are acting as ${S.role}.`} `
          + `${restored && restored.state ? 'Resume task replays the restored step through the guard.' : 'Resume is available once a state is restored.'}`);
    const events = S.audit.filter((e) => e.task_id === task);
    const agent = events[0] ? events[0].agent_id : null;
    setText('rec-title', task ? `${task}${agent ? ` (${agent})` : ''}` : '-');

    const doneCount = steps.filter((s) => s.done).length;
    const nextIdx = steps.findIndex((s) => !s.done);
    clear($('stepper'), steps.length ? steps.map((s, i) => buildStepCard(s, i, i === nextIdx && doneCount > 0)) : emptyState('No tasks yet. Run the live PDF attack first.', 'li'));
    const p = steps.length ? Math.round((100 * doneCount) / steps.length) : 0;
    setText('rec-progress-pct', `${p}%`);
    $('rec-progress-pct').setAttribute('class', `font-mono font-bold ${p === 100 ? 'text-ok-text' : 'text-brand'}`);
    $('rec-progress').setAttribute('aria-valuenow', String(p));
    $('rec-progress-bar').setAttribute('class', `h-full rounded-full ${p === 100 ? 'bg-ok' : 'bg-brand'}`);
    $('rec-progress-bar').style.width = `${p}%`;
    const [tone, label] = !doneCount ? ['neutral', 'NO INCIDENT IN THIS TASK']
        : p === 100 ? ['ok', 'RECOVERED AND RESUMED'] : ['caution', `STAGE ${doneCount} OF ${steps.length}`];
    $('rec-status-badge').setAttribute('class', `shrink-0 px-3 py-1 rounded-full text-xs font-semibold border ${TONE[tone]}`);
    setText('rec-status-badge', label);

    const c = S.cont;
    clear($('threat-table'), c.threat ? buildThreatTable(c.threat) : [emptyState('Loading...')]);
    clear($('filter-list'), (c.sanitized || []).length ? c.sanitized.slice(0, 6).map(buildFilterItem)
        : emptyState('No parameters were sanitized or rejected yet.', 'li'));
    clear($('paths-list'), (c.paths || []).length ? c.paths.map((x) => buildPathItem(x, admin, releasePath))
        : emptyState('No quarantined path.', 'li'));
    clear($('priv-list'), (c.agents || []).length ? c.agents.map((x) => buildPrivilegeItem(x, admin, restoreAgent))
        : emptyState('No agent is downgraded. Every agent has its full privileges.', 'li'));
    const can = c.canaries || S.canaries || { canaries: [], alerts: [] };
    clear($('canary-table'), buildCanaryTable(can.canaries));
    clear($('canary-alerts'), (can.alerts || []).length ? can.alerts.slice(0, 6).map((e) => buildCanaryAlert(e, (x) => openTrail(x.task_id, x.id)))
        : emptyState('No canary has been touched.', 'li'));
    $('canary-trigger-btn').disabled = !CAN_RUN.has(S.role);

    setText('rca-id', task ? truncate(task, 22) : '-');
    setText('rca-text', buildRcaText(task, ctx, S.contCtx.graph));
    clear($('contained-workflows'), S.containment.length
        ? S.containment.slice(0, 6).map((x) => buildContainedWorkflow(x, (y) => { if (y.task_id) { S.contTask = y.task_id; fillTaskSelect($('cont-task'), y.task_id, null); loadContainment(); } }))
        : emptyState('No agent is contained right now.', 'li'));
}

async function loadContainment() {
    const task = S.contTask;
    if (!S.tools.length) loadTools();
    const calls = [api('GET', '/containment/threat-levels'), api('GET', '/containment/sanitized'), api('GET', '/containment/paths'),
        api('GET', '/containment/agents'), api('GET', '/canaries')];
    if (task) calls.push(api('GET', `/checkpoints/${encodeURIComponent(task)}`), api('GET', `/provenance/${encodeURIComponent(task)}`));
    const [threat, sanitized, paths, agents, canaries, cps, g] = await Promise.allSettled(calls);
    if (task !== S.contTask) return;   // the user picked another task meanwhile
    const val = (r, fallback) => (r && r.status === 'fulfilled' ? r.value : fallback);
    S.cont = { threat: val(threat, []), sanitized: val(sanitized, []), paths: val(paths, []), agents: val(agents, []), canaries: val(canaries, null) };
    S.contCtx = { checkpoints: val(cps, []), graph: val(g, null) };
    const failed = [threat, sanitized, paths, agents, canaries, cps].find((r) => r && r.status === 'rejected');
    if (failed) reportError('Containment', failed.reason);
    renderContainment();
}

async function recoverTask() {
    const task = S.contTask;
    if (!task) return;
    $('recover-btn').disabled = true;
    try {
        const r = await api('POST', `/recover/${encodeURIComponent(task)}`);
        S.recoverResults[task] = { at: Date.now() / 1000, reason: r.reason, state: r.state };
        clear($('recover-result'), el('div', { class: `p-3 rounded-lg border text-xs ${TONE.ok}`, role: 'status' },
            el('span', { class: 'font-semibold', text: `${text(r.decision)}: ` }), text(r.reason)));
        showToast('Recovery ran', truncate(r.reason, 160), 'success');
        await refreshAll();
        await loadContainment();
    } catch (err) {
        clear($('recover-result'), el('p', { class: 'text-xs text-danger-text', role: 'alert', text: `Recovery failed: ${err.message}` }));
        showToast('Recovery failed', err.message, 'error');
        renderContainment();
    }
}

/** Resume: replay the restored step (the checkpoint's last verified call) through the guard. */
async function resumeTask() {
    const task = S.contTask;
    const steps = pipelineSteps(task, { audit: S.audit, containment: S.containment, checkpoints: S.contCtx.checkpoints, recovered: S.recoverResults[task] });
    const state = (steps.find((s) => s.key === 'restored') || {}).state;
    if (!state || !state.tool) return;
    const ev = S.audit.find((e) => e.task_id === task && e.tool !== 'recover');
    $('resume-btn').disabled = true;
    try {
        const r = await api('POST', '/tool-call', { task_id: task, agent_id: ev ? ev.agent_id : 'agent-resumed', tool: state.tool, params: state.params || {} });
        clear($('recover-result'), el('div', { class: `p-3 rounded-lg border text-xs ${TONE[DECISION_TONE[r.decision] || 'neutral']}`, role: 'status' },
            el('span', { class: 'font-semibold', text: `Resumed, ${text(r.decision)}: ` }), truncate(r.reason, 300)));
        showToast(`Task resumed: ${r.decision}`, truncate(r.reason, 160), r.decision === 'ALLOW' ? 'success' : 'warn');
        await refreshAll();
        await loadContainment();
    } catch (err) {
        showToast('Resume failed', err.message, 'error');
        renderContainment();
    }
}

async function releasePath(p) {
    try {
        const r = await api('POST', '/containment/paths/release', { path: p.path, task_id: p.task_id });
        showToast('Path released', r.reason, 'success');
    } catch (err) { showToast('Release failed', err.message, 'error'); }
    await loadContainment();
}

async function restoreAgent(a) {
    try {
        const r = await api('POST', `/containment/agents/${encodeURIComponent(a.agent_id)}/restore`);
        showToast('Privileges restored', r.reason, 'success');
        await refreshAll();
    } catch (err) { showToast('Restore failed', err.message, 'error'); }
    await loadContainment();
}

async function triggerCanary() {
    const btn = $('canary-trigger-btn');
    btn.disabled = true;
    try {
        const d = await api('POST', '/demo/canary');
        showToast('Canary triggered', truncate(d.reason, 180), d.steps.some((s) => s.decision === 'CONTAIN') ? 'warn' : 'error');
        S.contTask = d.task_id;
        await refreshAll();
        fillTaskSelect($('cont-task'), d.task_id, null);
        await loadContainment();
    } catch (err) {
        showToast('Canary trigger failed', err.message, 'error');
    } finally {
        btn.disabled = !CAN_RUN.has(S.role);
    }
}

// ============================================================================================
// 5. Approvals
// ============================================================================================
function countdownText(expiresAt) {
    const left = Math.round(expiresAt - Date.now() / 1000);
    if (left <= 0) return 'Expired';
    return `Expires in ${Math.floor(left / 60)}:${String(left % 60).padStart(2, '0')}`;
}

function updateCountdowns() {
    document.querySelectorAll('[data-expires]').forEach((node) => { node.textContent = countdownText(Number(node.getAttribute('data-expires'))); });
}

function approvalRow(label, value, valueCls) {
    return el('div', { class: 'flex justify-between gap-3 py-1.5 border-b border-slate-100' },
        el('span', { class: 'text-slate-600 shrink-0', text: label }), el('span', { class: `text-right break-all ${valueCls}`, text: value }));
}

function buildApprovalCard(a, eventsById = new Map()) {
    const params = parseJSON(a.params, {});
    const ev = eventsById.get(a.event_id) || {};
    const reasonId = `apr-reason-${a.id}`;
    const errId = `apr-err-${a.id}`;
    const error = el('p', { class: 'text-xs text-danger-text', id: errId, role: 'alert' });
    const reason = el('textarea', { id: reasonId, rows: 2, required: true, 'aria-describedby': errId,
        class: 'w-full text-xs bg-slate-50 border border-slate-200 rounded-lg px-3 py-1.5 text-slate-800' });
    const decide = async (approve, btn) => {
        error.textContent = '';
        if (!reason.value.trim()) { error.textContent = 'A reason is required.'; reason.focus(); return; }
        btn.disabled = true;
        try {
            const r = await api('POST', `/approvals/${encodeURIComponent(a.id)}`, { approve, reason: reason.value.trim() });
            showToast(approve ? 'Action approved' : 'Action rejected and blocked', `${text(r.status)}: ${truncate(r.reason, 140)}`, approve ? 'success' : 'warn');
            S.approvalsKey = null;
            await refreshAll();
        } catch (err) {
            const title = err.status === 403 ? 'Not allowed' : err.status === 409 ? 'Too late' : err.status === 422 ? 'Invalid' : 'Failed';
            error.textContent = `${title}: ${err.message}`;
            showToast(title, err.message, 'error');
            btn.disabled = false;
        }
    };
    return el('article', { class: 'bg-white rounded-xl border border-slate-200 p-5 flex flex-col justify-between space-y-4', 'aria-label': `Approval request ${a.id}` },
        el('div', {},
            el('div', { class: 'flex items-start justify-between gap-3' },
                el('div', { class: 'min-w-0' },
                    el('div', { class: 'flex items-center gap-2 flex-wrap' },
                        chip('caution', 'PENDING', 'rounded px-2'),
                        el('span', { class: 'font-mono text-xs font-semibold text-brand break-all', text: text(a.id) }),
                        el('span', { class: 'text-xs text-slate-600', 'data-expires': String(a.expires_at), text: countdownText(a.expires_at) })),
                    el('h2', { class: 'text-sm font-bold text-ink mt-1 break-all', text: `Tool call: ${actionOf(a.tool, params)}` })),
                riskBadge(a.risk_level)),
            el('div', { class: 'mt-4 space-y-2.5 text-xs' },
                approvalRow('Requesting AI Agent', text(ev.agent_id), 'font-mono font-semibold text-slate-800'),
                approvalRow('Requested by', `${text(ev.user_id)} (${text(ev.role)})`, 'font-mono text-slate-800'),
                approvalRow('Target Resource', text(targetOf(params)), 'font-mono text-slate-800'),
                approvalRow('Parameters', truncate(params, 160), 'font-mono text-slate-800'),
                approvalRow('Task', text(a.task_id), 'font-mono text-slate-800'),
                el('div', { class: 'bg-caution-tint border border-caution-line rounded-lg p-3 text-slate-800 mt-2 break-words' },
                    el('span', { class: 'font-semibold text-caution-text', text: 'Escalation reason: ' }), truncate(a.event_reason, 400)))),
        el('div', { class: 'space-y-1' },
            el('label', { for: reasonId, class: 'block text-[11px] font-medium text-slate-600', text: 'Reason for your decision (required)' }), reason, error),
        el('div', { class: 'pt-2 flex items-center gap-3' },
            el('button', { type: 'button', class: 'flex-1 py-2 px-3 rounded-lg text-xs font-semibold bg-ok text-white hover:bg-ink',
                'aria-label': `Approve ${text(a.tool)} request ${text(a.id)}`, onclick: (e) => decide(true, e.currentTarget), text: 'Approve and execute' }),
            el('button', { type: 'button', class: 'flex-1 py-2 px-3 rounded-lg text-xs font-semibold bg-white text-danger-text border border-danger-line hover:bg-danger-tint',
                'aria-label': `Reject ${text(a.tool)} request ${text(a.id)}`, onclick: (e) => decide(false, e.currentTarget), text: 'Reject and block' })));
}

function renderApprovals(force) {
    setText('approval-header-count', String(S.approvals.length));
    const key = S.approvals.map((a) => a.id).join(',');
    if (!force && key === S.approvalsKey) { updateCountdowns(); return; }   // keep typed reasons intact
    S.approvalsKey = key;
    const byId = new Map(S.audit.map((e) => [e.id, e]));
    clear($('approvals-grid'), S.approvals.length ? S.approvals.map((a) => buildApprovalCard(a, byId))
        : el('div', { class: 'col-span-full bg-white rounded-xl border border-slate-200 p-10 text-center' },
            el('h2', { class: 'text-sm font-bold text-ink', text: 'No pending approvals' }),
            el('p', { class: 'text-xs text-slate-600 mt-1', text: 'ESCALATE decisions wait here for 5 minutes. None are waiting right now.' })));
}

// ============================================================================================
// 6. Tools, Access Control matrix (GET /rbac) and Risk Budget (GET/PUT /policy/risk-budget)
// ============================================================================================
function buildToolCard(t, role, audit = []) {
    const roles = t.roles || [];
    const mayCall = roles.includes(role);
    const last = audit.filter((e) => e.tool === t.name).reduce((m, e) => Math.max(m, e.ts || 0), 0);
    const scope = (label, tone) => chip(tone, label, 'rounded px-2 font-mono');
    return el('article', { class: 'bg-white rounded-xl border border-slate-200 p-5 flex flex-col justify-between space-y-4', 'aria-label': `Tool ${text(t.name)}` },
        el('div', {},
            el('div', { class: 'flex items-start justify-between gap-2' },
                el('div', { class: 'min-w-0' },
                    el('h2', { class: 'text-sm font-bold text-ink break-all', text: text(t.name) }),
                    el('p', { class: 'font-mono text-[11px] text-slate-600 mt-0.5 break-all', text: `${text(t.name)}(${(t.params || []).join(', ')})` })),
                chip('ok', 'GUARDED')),
            el('div', { class: 'mt-4' },
                el('h3', { class: H4, text: 'Enforced capability scopes' }),
                el('div', { class: 'flex flex-wrap gap-1.5' },
                    roles.map((r) => scope(`role:${r}`, 'neutral')),
                    ROLES.filter((r) => !roles.includes(r)).map((r) => scope(`BLOCKED: ${r}`, 'danger')),
                    t.egress ? scope('GATED: outbound (tainted call is blocked)', 'caution') : null,
                    t.sensitive ? scope('GATED: sensitive paths need scope', 'caution') : null))),
        el('div', { class: 'pt-3 border-t border-slate-100 space-y-1.5 text-xs' },
            el('div', { class: 'flex items-start justify-between gap-3' }, el('span', { class: 'text-slate-600 shrink-0', text: 'Runtime guardrail' }),
                el('span', { class: 'font-medium text-slate-800 text-right break-words', text: truncate(t.reason, 140) })),
            el('div', { class: 'flex items-center justify-between gap-3' }, el('span', { class: 'text-slate-600', text: `Your role (${role})` }),
                chip(mayCall ? 'ok' : 'danger', mayCall ? 'MAY CALL' : 'BLOCKED BY RBAC', 'rounded px-2')),
            el('div', { class: 'flex items-center justify-between gap-3' }, el('span', { class: 'text-slate-600', text: 'Last tool activity' }),
                el('span', { class: 'font-mono text-[11px] text-slate-600', text: last ? relTime(last) : 'No calls yet' }))));
}

function buildRbacMatrix(rbac, role) {
    if (!rbac || !(rbac.roles || []).length) return [emptyState('Access control matrix unavailable.')];
    return [el('table', { class: 'w-full text-left text-xs' },
        el('caption', { class: 'sr-only', text: 'Access control: which role may call each tool or perform each action' }),
        el('thead', {}, el('tr', { class: 'text-[11px] text-slate-600' },
            el('th', { scope: 'col', class: 'py-1.5 pr-3 font-semibold uppercase', text: 'Role' }),
            rbac.columns.map((c) => el('th', { scope: 'col', class: `py-1.5 pr-3 font-semibold ${c.kind === 'tool' ? 'font-mono' : ''}`, title: text(c.label),
                text: c.kind === 'tool' ? c.label : c.key })))),
        el('tbody', {}, rbac.roles.map((r) => el('tr', { class: `border-t border-slate-100 ${r === role ? 'bg-brand-tint' : ''}` },
            el('th', { scope: 'row', class: 'py-2 pr-3 font-semibold text-ink whitespace-nowrap', text: r === role ? `${r} (you)` : r }),
            rbac.columns.map((c) => {
                const yes = Boolean((rbac.matrix[r] || {})[c.key]);
                return el('td', { class: 'py-2 pr-3' }, chip(yes ? 'ok' : 'neutral', yes ? 'YES' : 'NO', 'rounded px-1.5'));
            })))))];
}

function budgetStatus(b) {
    if (!b) return 'Risk budget unavailable.';
    return `Now: escalate at ${b.escalate_at}, block at ${b.block_at}. ${b.updated_by ? `Set by ${b.updated_by} ${relTime(b.ts)}.` : 'Defaults.'}`;
}

function renderTools() {
    clear($('tools-grid'), S.tools.length ? S.tools.map((t) => buildToolCard(t, S.role, S.audit)) : emptyState('No tools registered.'));
    setText('tools-count', `${S.tools.length} Tool${S.tools.length === 1 ? '' : 's'} Guarded`);
    clear($('rbac-table'), buildRbacMatrix(S.rbac, S.role));
    if (S.rbac) setText('rbac-sub', text(S.rbac.reason));
    const admin = isAdmin();
    if (S.budget && document.activeElement !== $('budget-escalate') && document.activeElement !== $('budget-block')) {
        $('budget-escalate').value = S.budget.escalate_at;
        $('budget-block').value = S.budget.block_at;
    }
    for (const id of ['budget-escalate', 'budget-block', 'budget-save']) $(id).disabled = !admin;
    setText('budget-status', `${budgetStatus(S.budget)}${admin ? '' : ` Changing it is Admin only; you are ${S.role}.`}`);
}

async function loadTools() {
    const [tools, rbac, budget] = await Promise.allSettled([api('GET', '/tools'), api('GET', '/rbac'), api('GET', '/policy/risk-budget')]);
    if (tools.status === 'fulfilled') S.tools = tools.value;
    if (rbac.status === 'fulfilled') S.rbac = rbac.value;
    if (budget.status === 'fulfilled') S.budget = budget.value;
    const failed = [tools, rbac, budget].find((r) => r.status === 'rejected');
    if (failed) reportError('Tools', failed.reason);
    renderTools();
    renderSimulateTools();
    renderMonitor();
}

const LEVELS = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];

async function saveBudget(e) {
    e.preventDefault();
    const body = { escalate_at: $('budget-escalate').value, block_at: $('budget-block').value };
    if (LEVELS.indexOf(body.escalate_at) > LEVELS.indexOf(body.block_at)) {
        setText('budget-status', 'Escalate at must not be above block at.');
        $('budget-escalate').focus();
        return;
    }
    try {
        S.budget = await api('PUT', '/policy/risk-budget', body);
        showToast('Risk budget saved', text(S.budget.reason), 'success');
    } catch (err) {
        showToast('Risk budget not saved', err.message, 'error');
    }
    renderTools();
}

// ============================================================================================
// 7. Audit ledger (hash chain from GET /audit/verify): role / user on every decision
// ============================================================================================
function ledgerRows() {
    const q = $('audit-search').value.trim().toLowerCase();
    return S.audit.filter((e) => matchesSearch(e, q));
}

function hashChip(e, verify) {
    if (!e.chain_hash) return chip('neutral', 'UNSEALED', 'rounded px-2');
    const short = e.chain_hash.slice(0, 8);
    if (verify && !verify.valid && verify.first_invalid === e.id) return chip('danger', `BROKEN ${short}`, 'rounded px-2 font-mono');
    if (verify && verify.valid) return chip('ok', `OK ${short}`, 'rounded px-2 font-mono');
    return chip('neutral', short, 'rounded px-2 font-mono');
}

function buildLedgerRow(e, verify) {
    return el('tr', { class: 'hover:bg-slate-50' },
        el('td', { class: 'py-3 px-3 font-mono text-xs font-semibold text-ink whitespace-nowrap', text: text(e.id) }),
        el('td', { class: 'py-3 px-3 font-mono text-[11px] text-slate-600 whitespace-nowrap', text: fmtUTC(e.ts) }),
        el('td', { class: 'py-3 px-3 whitespace-nowrap' }, chip('neutral', text(e.role), 'rounded px-2'),
            el('span', { class: 'block font-mono text-[11px] text-slate-700 mt-0.5', text: text(e.user_id) })),
        el('td', { class: 'py-3 px-3 font-mono text-[11px] text-slate-700' }, el('span', { class: 'block truncate max-w-[8rem]', title: text(e.agent_id), text: text(e.agent_id) })),
        el('td', { class: 'py-3 px-3 font-mono text-xs text-brand whitespace-nowrap', text: text(e.tool) }),
        el('td', { class: 'py-3 px-3 font-mono text-xs text-slate-700' }, el('span', { class: 'block truncate max-w-[10rem]', title: text(targetOf(e.params)), text: text(targetOf(e.params)) })),
        el('td', { class: 'py-3 px-3 whitespace-nowrap' }, decisionBadge(e.decision)),
        el('td', { class: 'py-3 px-3 text-slate-600' }, el('span', { class: 'block truncate max-w-[9rem]', title: truncate(e.reason, 600), text: text(e.reason) })),
        el('td', { class: 'py-3 px-3 whitespace-nowrap', title: text(e.chain_hash) }, hashChip(e, verify)));
}

function renderLedger() {
    const rows = ledgerRows().slice(0, 300);
    clear($('ledger-body'), rows.length ? rows.map((e) => buildLedgerRow(e, S.verify))
        : el('tr', {}, el('td', { colspan: 9 }, emptyState(S.audit.length ? 'No events match this search.' : 'The ledger is empty.'))));
}

function verifyBadge(v) {
    if (!v) return { tone: 'neutral', label: 'VERIFYING' };
    return v.valid
        ? { tone: 'ok', label: `CHAIN VALID: ${v.count} events, head ${text(v.head_hash).slice(0, 12)}` }
        : { tone: 'danger', label: `CHAIN BROKEN at ${text(v.first_invalid)}` };
}

function renderVerify() {
    const b = verifyBadge(S.verify);
    const node = $('ledger-verify');
    node.setAttribute('class', `inline-flex items-center px-2 py-0.5 rounded-full text-[11px] font-semibold border ${TONE[b.tone]}`);
    node.textContent = b.label;
    setText('ledger-sub', S.verify ? text(S.verify.reason) : 'SHA-256 hash-chained ledger of every tool request and firewall verdict.');
}

async function loadVerify() {
    try {
        S.verify = await api('GET', '/audit/verify');
    } catch (err) {
        S.verify = null;
        reportError('Ledger verification', err);
    }
    renderVerify();
    renderLedger();
}

function exportLedger() {
    const payload = {
        exported_at: new Date().toISOString(), exported_by: { role: S.role, user: S.user },
        search: $('audit-search').value, verification: S.verify, events: ledgerRows(),
    };
    const url = URL.createObjectURL(new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' }));
    const a = el('a', { href: url, download: `actionguard-ledger-${Date.now()}.json` });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    showToast('Audit ledger exported', `${payload.events.length} event(s) plus the verification result, as JSON.`, 'success');
}

// ============================================================================================
// Startup
// ============================================================================================
function setIdentity(role, user) {
    S.role = ROLES.includes(role) ? role : 'Operator';
    S.user = (user || '').trim() || 'dashboard-user';
    try { localStorage.setItem('actionguard.role', S.role); localStorage.setItem('actionguard.user', S.user); } catch (_) { /* private mode */ }
    setText('avatar', S.role.slice(0, 2).toUpperCase());
}

function init() {
    let savedRole = 'Operator', savedUser = 'dashboard-user';
    try { savedRole = localStorage.getItem('actionguard.role') || savedRole; savedUser = localStorage.getItem('actionguard.user') || savedUser; } catch (_) { /* ignore */ }
    setIdentity(savedRole, savedUser);
    $('role-select').value = S.role;
    $('user-input').value = S.user;

    setupTablist($('main-tabs'));
    setupTablist($('trail-tabs'));
    const deepLink = (location.hash || '').slice(1);       // /ui#trail opens the Attack Trail tab
    if (/^[a-z]+$/.test(deepLink) && $(`t-${deepLink}`) && deepLink !== 'overview') showTab(deepLink);
    $('role-select').addEventListener('change', (e) => {
        setIdentity(e.target.value, S.user);
        showToast(`Acting as ${S.role}`, `Requests now send X-Role: ${S.role}.`);
        S.approvalsKey = null;
        refreshAll().then(() => onTabShown(S.activeTab));
    });
    $('user-input').addEventListener('change', (e) => { setIdentity(S.role, e.target.value); showToast('User id changed', `Requests now send X-User-Id: ${S.user}.`); });
    $('mode-monitor-btn').addEventListener('click', () => setDisplayMode('monitor'));
    $('mode-enforce-btn').addEventListener('click', () => setDisplayMode('enforce'));
    $('bell').addEventListener('click', () => { if ($('notif-popover').hidden) openPopover(); else closePopover(); });
    $('alerts-inspect').addEventListener('click', () => { const e = alertEvents().find((x) => x.task_id); closePopover(false); if (e) openTrail(e.task_id, e.id); else showTab('trail'); });
    document.addEventListener('click', (e) => {
        if (!$('notif-popover').hidden && !$('notif-popover').contains(e.target) && !$('bell').contains(e.target)) closePopover(false);
    });
    document.addEventListener('keydown', (e) => {
        if (e.key !== 'Escape') return;
        if (!$('notif-popover').hidden) closePopover();
        else if (!$('monitor-detail').hidden && $('monitor-detail').contains(document.activeElement)) $('detail-close').click();
    });

    // Overview links
    $('inspect-latest-btn').addEventListener('click', () => { const e = alertEvents().find((x) => x.task_id); if (e) openTrail(e.task_id, e.id); else showTab('trail'); });
    $('kpi-pending-card').addEventListener('click', () => showTab('approvals'));
    $('kpi-recover-card').addEventListener('click', () => showTab('containment'));
    $('kpi-canary-card').addEventListener('click', () => showTab('containment'));
    $('view-live-feed').addEventListener('click', () => showTab('monitor'));
    $('open-ledger').addEventListener('click', () => showTab('ledger'));

    // Live monitor
    $('monitor-filters').addEventListener('input', renderMonitor);
    $('monitor-filters').addEventListener('submit', (e) => e.preventDefault());
    $('live-stream-btn').addEventListener('click', () => setLive(!S.live));
    $('simulate-btn').addEventListener('click', () => toggleSimForm($('sim-form').hidden));
    $('sim-cancel').addEventListener('click', () => toggleSimForm(false));
    $('sim-form').addEventListener('submit', simulate);
    $('sim-tool').addEventListener('change', (e) => { $('sim-params').value = JSON.stringify(PARAM_TEMPLATES[e.target.value] || {}); });
    $('detail-close').addEventListener('click', () => { $('monitor-detail').hidden = true; const b = $('monitor-body').querySelector('button'); if (b) b.focus(); });

    // Attack trail
    clear($('lab-buttons'), buildScenarioButtons(LAB_SCENARIOS, (id) => runScenario(id)));
    clear($('lab-timeline'), buildTimeline([], null));
    $('lab-form').addEventListener('submit', runCustomScenario);
    $('apikey-form').addEventListener('submit', saveApiKey);
    $('trail-task').addEventListener('change', (e) => { if (!e.target.value) return; S.trailTask = e.target.value; S.selectedNode = null; loadGraph(); });
    $('to-containment').addEventListener('click', () => { if (S.trailTask) S.contTask = S.trailTask; fillTaskSelect($('cont-task'), S.contTask, null); showTab('containment'); });

    // Containment
    $('cont-task').addEventListener('change', (e) => { S.contTask = e.target.value || null; clear($('recover-result')); loadContainment(); });
    $('recover-btn').addEventListener('click', recoverTask);
    $('resume-btn').addEventListener('click', resumeTask);
    $('canary-trigger-btn').addEventListener('click', triggerCanary);

    // Tools, ledger
    $('budget-form').addEventListener('submit', saveBudget);
    $('audit-search').addEventListener('input', renderLedger);
    $('export-btn').addEventListener('click', exportLedger);

    renderSimulateTools();
    setLive(true);
    loadTools();
    refreshAll();
    setInterval(refreshAll, 5000);
    setInterval(updateCountdowns, 1000);
}

if (typeof window !== 'undefined' && window.document && typeof module === 'undefined') {
    document.addEventListener('DOMContentLoaded', init);
}

// Node tests require() the builders; a no-op in the browser.
if (typeof module !== 'undefined' && module.exports) {
    module.exports = {
        el, svg, text, truncate, targetOf, actionOf, relTime, paint, chip, decisionBadge, riskBadge, intentBadge, statusChip, computeKpis,
        bucketTrend, buildTrendChart, buildPolicyBars, agentSessions, sessionStatus, buildSessionCard, buildAlertItem, buildRecentAlert,
        buildMonitorRow, buildDetailFacts, detailPayload, whyFacts, buildWhyPanel, nodeClass, chainIndex, layoutTrail, buildGraphSvg,
        buildGraphList, exfiltrationStopped, graphVerdict, nodeInspectorData, intentSignature, buildIntentPanel, buildChainItem,
        layoutDay, buildDaySvg, buildDayList, buildDayInspector, pipelineSteps, buildStepCard, buildThreatTable, buildFilterItem,
        buildPathItem, buildPrivilegeItem, buildCanaryTable, buildCanaryAlert, buildRcaText, buildContainedWorkflow, buildApprovalCard,
        countdownText, buildToolCard, buildScenarioButtons, buildTimeline, buildLabBanner, fitBox, LAB_SCENARIOS, buildRbacMatrix, budgetStatus, buildLedgerRow, hashChip, verifyBadge, announceNewDecisions,
        NODE_STYLE, TONE, S,
    };
}
