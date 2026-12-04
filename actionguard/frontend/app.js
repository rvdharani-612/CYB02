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
        { id: 1, tool: "http_post", risk_score: "MEDIUM", reason: "External data egress requires approval" }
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

// TAB SWITCHING LOGIC
function switchTab(tabId, event) {
    document.querySelectorAll('.tab-panel').forEach(el => el.classList.remove('active'));
    document.querySelectorAll('.tab-btn').forEach(el => el.classList.remove('active'));
    document.getElementById(`tab-${tabId}`).classList.add('active');
    if(event) event.target.classList.add('active');
}

function switchProvTab(tabId, event) {
    document.querySelectorAll('.sub-panel').forEach(el => el.classList.remove('active'));
    document.querySelectorAll('.sub-tab-btn').forEach(el => el.classList.remove('active'));
    document.getElementById(`prov-${tabId}`).classList.add('active');
    if(event) event.target.classList.add('active');
}

// RENDER FUNCTIONS
function renderAudit(data) {
    const tbody = document.getElementById('audit-body');
    if(!data || data.length === 0) { tbody.innerHTML = '<tr><td colspan="6">No audit logs found.</td></tr>'; return; }
    tbody.innerHTML = data.map(item => `
        <tr>
            <td>${item.ts || item.timestamp}</td>
            <td>${item.tool}</td>
            <td><span class="badge ${(item.decision||'').toLowerCase()}">${item.decision}</span></td>
            <td>${item.risk_level || 'LOW'}</td>
            <td>${item.intent_result || 'MATCH'}</td>
            <td>${item.reason}</td>
        </tr>
    `).join('');
}

function renderApprovals(data) {
    const container = document.getElementById('approvals-list');
    if (!data || data.length === 0) { container.innerHTML = '<p>No pending approvals.</p>'; return; }
    container.innerHTML = data.map(item => `
        <div class="card">
            <h3>⚠️ ${item.tool}</h3>
            <p><strong>Risk:</strong> ${item.risk_score || item.risk?.level}<br>${item.reason}</p>
            <div class="btn-group">
                <button class="btn btn-approve" onclick="handleApproval(${item.id}, true)">Approve</button>
                <button class="btn btn-deny" onclick="handleApproval(${item.id}, false)">Deny</button>
            </div>
        </div>
    `).join('');
}

function renderCanaries(data) {
    const alertDiv = document.getElementById('canary-alerts');
    const tbody = document.getElementById('canary-body');
    
    // Handle API shape {canaries: [], alerts: []} vs Array
    const canaries = data.canaries || data;
    const alerts = data.alerts || [];
    
    alertDiv.innerHTML = alerts.length > 0 
        ? `<div class="alert">🚨 CRITICAL: Canary token tripped! Possible exfiltration.</div>` 
        : '';

    tbody.innerHTML = canaries.map(item => `
        <tr>
            <td>${item.location}</td>
            <td>${item.type}</td>
            <td style="color: ${item.tripped ? 'var(--danger)' : 'var(--success)'}">
                ${item.tripped ? 'TRIPPED' : 'Secure'}
            </td>
        </tr>
    `).join('');
}

function renderContainment(data) {
    const tbody = document.getElementById('containment-body');
    if(!data || data.length === 0) { tbody.innerHTML = '<tr><td colspan="4">No active containment.</td></tr>'; return; }
    tbody.innerHTML = data.map(item => `
        <tr>
            <td>${item.type}</td>
            <td>${item.target}</td>
            <td>${item.before_state}</td>
            <td style="color: var(--warning)">${item.after_state}</td>
        </tr>
    `).join('');
}

function renderRecovery(data) {
    const list = document.getElementById('recovery-list');
    if(!data || data.length === 0) { list.innerHTML = '<li>No recovery events.</li>'; return; }
    list.innerHTML = data.map(item => `
        <li style="margin-bottom: 10px; background: var(--surface); padding: 15px; border-radius: 6px;">
            <strong>${item.ts}</strong> - Task <em>${item.task_id || item.task}</em> rewound to checkpoint <em>${item.checkpoint_id || item.id}</em>.<br>
            <span style="color: var(--text-muted); font-size: 0.9rem;">Pruned ${item.pruned_events || 0} tainted events from chain of thought.</span>
        </li>
    `).join('');
}

// API FETCHING (With Fallback to Mock)
async function fetchData(endpoint, mockData, renderFn) {
    try {
        const res = await fetch(`${API_BASE}${endpoint}`, { headers: HEADERS });
        if (!res.ok) throw new Error("Backend error");
        const data = await res.json();
        
        // If data is empty array or empty object, use mock data so UI doesn't look broken
        if (Array.isArray(data) && data.length === 0) {
            renderFn(mockData);
        } else {
            renderFn(data);
        }
    } catch (err) {
        console.warn(`Using mock data for ${endpoint} (Backend not ready or blocked)`);
        renderFn(mockData);
    }
}

// INTERACTION HANDLERS
async function handleApproval(id, approve) {
    try {
        const res = await fetch(`${API_BASE}/approvals/${id}`, { 
            method: 'POST', 
            headers: HEADERS,
            body: JSON.stringify({ approve: approve, reason: "Reviewed via UI" }) 
        });
        if(!res.ok) throw new Error("Failed");
        alert(`Approval ${id} ${approve ? 'granted' : 'denied'}.`);
        loadAllData(); // Refresh
    } catch (err) {
        alert(`Mock: Approval ${id} ${approve ? 'granted' : 'denied'}.`);
    }
}

// INITIALIZE
function loadAllData() {
    fetchData('/audit', MOCK.audit, renderAudit);
    fetchData('/approvals', MOCK.approvals, renderApprovals);
    fetchData('/canaries', MOCK.canaries, renderCanaries);
    fetchData('/containment', MOCK.containment, renderContainment);
    fetchData('/checkpoints/task_123', MOCK.recovery, renderRecovery);
}

document.addEventListener('DOMContentLoaded', () => {
    loadAllData();
    // Set up auto-refresh every 5 seconds
    setInterval(loadAllData, 5000);
});