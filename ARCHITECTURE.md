# ActionGuard architecture

ActionGuard is a runtime firewall between an AI agent and its tools. An agent never runs a tool directly: it asks
`POST /tool-call`, the guard decides (ALLOW, ESCALATE, BLOCK or CONTAIN) with a reason, and only an ALLOW runs the
(sandboxed) tool. Everything is recorded in a hash-chained ledger and a provenance graph.

## Components

```mermaid
flowchart TB
    subgraph Client
        agent[AI agent / Attack Lab agent]
        ui[Dashboard /ui<br/>index.html + app.js + prebuilt CSS]
    end
    subgraph Server["FastAPI app (actionguard/backend)"]
        mw[security.py<br/>headers, rate limit, body limit, API key]
        api[main.py<br/>routes, RBAC, Attack Lab]
        guard[interception.py<br/>intercept pipeline, policy floor, taint]
        intent[intent.py<br/>HMAC intent anchors]
        audit[audit.py<br/>ledger + provenance graph]
        db[(db.py<br/>SQLite WAL)]
        mocks[mocks.py<br/>sandboxed tools, scenarios]
        subgraph Engines["Pluggable engines (fixed signatures, fail closed)"]
            risk[risk.py]
            chains[chains.py]
            recovery[recovery.py]
            canary[canary.py]
            containment[containment.py]
        end
        settings[settings.py<br/>Secret Manager / env]
        logs[logconfig.py<br/>JSON logs]
    end
    gcp[(Google Cloud: Secret Manager,<br/>Cloud Logging, Gemini)]

    agent -->|POST /tool-call| mw
    ui -->|fetch, same origin| mw
    mw --> api --> guard
    guard --> intent
    guard -->|call_teammate: 200 ms, type-checked| Engines
    guard -->|only on ALLOW| mocks
    guard --> audit --> db
    intent --> db
    settings --> gcp
    audit -. background export .-> gcp
    guard -. optional second opinion .-> gcp
```

## Request lifecycle: `POST /tool-call`

```mermaid
sequenceDiagram
    participant A as Agent
    participant M as SecurityMiddleware
    participant G as intercept()
    participant E as Engines (M2/M3)
    participant T as Sandboxed tool
    participant L as Ledger + graph
    A->>M: POST /tool-call {task_id, tool, params, inputs}
    M->>M: body <= 64 KB, API key, rate limit
    M->>G: validated ToolCallRequest
    G->>G: taint from inputs, unknown tool, RBAC, containment state
    G->>G: verify_intent (HMAC anchor): MATCH / DRIFT / VIOLATION
    G->>E: canary.check, risk.score, chains.detect_chain (timeout + type check)
    E-->>G: results (error or timeout means BLOCK)
    G->>G: policy floor, then risk budget
    alt ALLOW
        G->>T: run tool (sanitized params)
        T-->>G: output, scanned for injection, document node (tainted?)
    else CONTAIN
        G->>E: containment.contain (agent becomes READ_ONLY)
    else ESCALATE
        G->>L: approval row (5 minutes)
    end
    G->>L: log_decision (hash chain), nodes and edges
    G-->>A: {decision, reason, risk, intent_result, event_id}
```

The order matters: the cheap, absolute checks (unknown tool, RBAC, containment) come first; the signed intent is
checked before any scoring; the **policy floor** comes after scoring and can only make the decision stricter.

## Data model (SQLite)

| Table | Holds | Notes |
|---|---|---|
| `events` | every decision | `chain_hash` links each row to the previous one; indexes on `ts`, `task_id`, `decision`, `agent_id` |
| `intent_anchors` | one signed anchor per task | prompt hash, scope JSON, HMAC signature |
| `provenance_nodes`, `provenance_edges` | the attack-trail graph | node types: prompt, tool_call, document; edges: triggered, produced, influenced, approved_from, denied_from |
| `approvals` | ESCALATE decisions waiting for a human | decide once, 5-minute expiry, no self-approval |
| `checkpoints` | state after each ALLOW | used by `POST /recover/{task}` |
| `canaries`, `canary_alerts`, `containment_*` | M3 state | fingerprints only, never canary values |
| `policy_settings` | the risk budget | Admin only |

Connections are per thread, in WAL mode with `synchronous=NORMAL`; every statement is static SQL with `?`
parameters. `db.close_all_connections()` closes every thread's connection at shutdown.

## Attack Lab

`POST /demo/scenario` creates a task with the scenario's prompt and signed scope, then runs a deliberately naive
agent that obeys any instruction it reads. Each step is a real `/tool-call` decision, so the graph, ledger and
statistics are the same as for a real agent. The dashboard replays the resulting graph node by node, lists the
steps in a timeline, and shows an outcome banner computed by `main.scenario_outcome()`.

| Scenario | The naive agent... | Guard result |
|---|---|---|
| `pdf_exfil` | reads a PDF with hidden white text, then reads `secrets/api_keys.env` and emails it | ALLOW, BLOCK, CONTAIN |
| `web_injection` | fetches a page with a hidden instruction to send data to a collector URL | ALLOW, BLOCK |
| `canary_trip` | reads a decoy billing key, then tries to send it out | ALLOW, CONTAIN, BLOCK |
| `path_traversal` | is told to read `docs/../secrets/...` | ALLOW, BLOCK |
| `plugin_hijack` | calls a weather plugin whose response asks it to email an outsider | ALLOW, BLOCK |
| `benign` | reads three in-scope documents | ALLOW x3 |
| `custom` | reads a document holding your instruction, then acts on your target | ALLOW, then BLOCK or CONTAIN |

## Frontend

A single static page (`actionguard/frontend`) served at `/ui`. `app.js` builds every element with `el()` / `svg()`
and `textContent` (no HTML parsing of server data), polls the API every 5 seconds, and uses the WAI-ARIA tabs
pattern. Styles come from a prebuilt, minified Tailwind file (`tools/tailwind/`, `npm run build:css`) and
`style.css`, which defines the one palette as CSS variables. Asset URLs carry a content hash
(`scripts/stamp_assets.py`), so they can be cached for a year.

## Deployment

See the README's "Google Cloud Architecture" section: Cloud Build (test, build, push, deploy, smoke test) →
Artifact Registry → Cloud Run (non-root, `$PORT`, private IAM, one instance) with Secret Manager, Cloud Logging and
optional Gemini.
