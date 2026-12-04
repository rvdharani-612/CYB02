# ActionGuard: Runtime Security Firewall for Autonomous AI Agents

## Run
From the repo root:
```
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
cd actionguard/backend && ../../.venv/bin/uvicorn main:app --port 8002 --reload
```
- M4's frontend: http://localhost:8002/ui. There is no `/docs` page (it would load scripts from a CDN, which the
  Content-Security-Policy forbids); this file is the API reference.
- Any free port works (the examples use 8002); pass the same base URL to the clients below.
- SQLite database: `actionguard/data/actionguard.db` (git-ignored). Set `ACTIONGUARD_DB` to use another file.
  New tables and columns are added on startup.

**Demo** (server must be running):
```
python3 scripts/demo_cli.py                           # coloured table + /stats + provenance edges
python3 scripts/demo_cli.py http://localhost:8000     # other base URL; --no-color for plain text
curl -X POST localhost:8002/demo/run                # raw JSON
```

**Tests:** `.venv/bin/pip install -r requirements-dev.txt`, then
`make test` (ruff, mypy --strict, bandit, pip-audit, then pytest with `--cov-fail-under=96`). No server is needed,
and every test uses its own temp database. CI runs the same checks on Python 3.12 and 3.13 (`.github/workflows/tests.yml`).

**Frontend client:** M4, use `examples/api_client.js` (fetch-based, one function per endpoint, usage examples at
the top). Paste it into `app.js`; with the page served from `/ui`, call `ActionGuard.setBaseUrl(location.origin)`.

**Auth:** every request sends the headers `X-User-Id` and `X-Role` (Admin | Operator | Analyst | Auditor).
They are trusted as sent: this is demo RBAC, not authentication. Missing headers default to `demo-user` / `Operator`.
An unknown role gets 403. `X-User-Id` and `X-Role` are at most 128 characters (422).

**API key (optional):** when `ACTIONGUARD_API_KEY` (or the Secret Manager secret `actionguard-api-key`) is set,
every route except `/health` and `/ui` needs `X-API-Key: <key>` (constant-time compare); otherwise 401 with
`WWW-Authenticate: ApiKey header="X-API-Key"`.

**HTTP limits and headers** (`security.py`), every rejection is JSON `{detail, reason}`:
| Limit | Response |
|---|---|
| Request body over 64 KB (`ACTIONGUARD_MAX_BODY`), declared or streamed | 413 |
| More than 120 requests per 60 s per client IP (`ACTIONGUARD_RATE_LIMIT`) on non-GET `/tool-call`, `/demo/*`, `/approvals/*`, `/recover/*` | 429 with `Retry-After` |
| Ids over 128 characters; `params` over 32 keys, a value over 8192 characters, or over 16 KB as JSON; over 64 `inputs`; prompt over 4000 characters; a scope list over 50 items of 256 characters; approval reason over 1000 characters | 422 |

Every response carries `Content-Security-Policy` (no `unsafe-inline`), `X-Content-Type-Options: nosniff`,
`X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, `Cross-Origin-Opener-Policy` and
`Cross-Origin-Resource-Policy` (plus HSTS behind HTTPS). `Cache-Control`: API `no-store`; `/ui` `no-cache`;
`/ui` assets with `?v=` a year, immutable. Responses over 1 KB are gzipped when the client accepts it.

## Architecture: interception pipeline
```
 agent ──POST /tool-call──▶ intercept()                                      (interception.py)
                              │
   taint propagation ◀────────┤ any input node tainted? -> taint=true
                              ▼
   unknown tool? ──────────────────────────────────────────────▶ BLOCK
   RBAC: role may call tool? ─────────────── no ──────────────▶ BLOCK
   containment.is_contained (M3) ── yes ─▶ authorize_operation (M3): write/send or quarantined path ▶ BLOCK
                                    allowed but tool is http_get / send_email (egress) ─────────────▶ BLOCK
                                    otherwise (safe read): READ_ONLY agent continues below
   verify_intent: signed anchor vs tool/path/url/recipient ──▶ MATCH | DRIFT | VIOLATION
   canary.check (M3) ─────────────────────── hit ─────────────▶ CONTAIN ─▶ containment.contain (M3)
   risk.score (M2) + chains.detect_chain (M2) ─ chain ────────▶ CONTAIN ─▶ containment.contain (M3)
     (each teammate call: 200 ms timeout + return-type check; error / timeout / bad type ▶ BLOCK)
   policy floor (sensitive + DRIFT, tainted + sensitive, tainted egress) ▶ BLOCK (or ESCALATE)
   risk-based decision ──────────────────────────────────────▶ BLOCK | ESCALATE | ALLOW
                              │
                              ▼
   ESCALATE ─▶ approval row (5 min) ─▶ POST /approvals/{id} ─▶ new ALLOW (runs tool) or BLOCK event
   ALLOW    ─▶ run mock tool ─▶ recovery.save_checkpoint (M2)
   always   ─▶ audit.log_decision (events + latency_ms) ─▶ provenance nodes/edges ─▶ response with reason
```

## API contract (M1 owns; changes go through M1)
| Method | Path | Body / query | Returns |
|---|---|---|---|
| GET | /health | none | `{status, version, services:{gemini, cloud_logging, secret_manager}, reason}`: each service `{enabled, reason, ...}` (`secret_manager` also `loaded[]`, `fallback[]`; never a secret value). No role or API key needed |
| POST | /task/start | `{agent_id, prompt, scope:{allowed_tools, allowed_paths, allowed_domains, allowed_recipients}}` | `{task_id, prompt_hash, reason}` |
| POST | /tool-call | `{task_id, agent_id, tool, params, inputs[], taint}` | `{event_id, decision, reason, risk:RiskScore, intent_result, approval_id, result, output_node_id}`; `intent_result` is `null` when the call was stopped before the intent check (unknown tool, RBAC, contained agent); a contained-agent BLOCK has risk reason `not evaluated: agent contained` |
| GET | /provenance/{task_id} | none | `{nodes[], edges[], chains[], reason}` (`chains` as in `/chains`, for this task) |
| GET | /provenance/day | none | `{nodes[], edges[], lanes[], cross_links[], chains[], reason}` (last 24h, all tasks): `lanes` = `[{task_id, label, agents[]}]`; `cross_links` = `[{from_id, to_id, relation, key, from_task, to_task}]` (node ids in two tasks) where `relation` is `same_document`, `same_agent` or `same_target` (one link per task pair and key, a shared document first) |
| GET | /chains | `?hours=24` | `[{event_id, task_id, agent_id, ts, decision, rule, steps[event ids], note}]` (newest first): attack chains detected in the window, from each event's `trace.chains` (or parsed from the reason of events logged before traces existed) |
| GET | /intent/{task_id} | none | `{task_id, prompt_hash, scope, agent_id, user_id, ts, signature_valid, reason, calls:[{event_id, ts, tool, target, intent_result, decision, reason}]}`: the signed anchor (never the secret or signature) and each call's MATCH / DRIFT / VIOLATION, `intent_result` null when not evaluated; 404 if the task has no anchor |
| GET | /audit | `?task_id&decision&tool&agent_id&limit` (limit clamped to 1-5000) | `ActionEvent[]` (each row also carries `chain_hash`) |
| GET | /audit/verify | none | `{valid, head_hash, count, first_invalid, reason}`: recomputes the SHA-256 chain over events in insertion order, `chain_hash = sha256(prev + canonical JSON of the event's fields)`, genesis `"0"*64`; rows logged before chaining are sealed once at startup (any viewer role) |
| GET | /tools | none | `[{name, params[], roles[], egress, sensitive, reason}]`: the guarded tools, who may call each, and whether it is outbound or reads sensitive data (any viewer role) |
| GET | /rbac | none | `{roles[], columns:[{key, label, kind}], matrix:{role:{key: bool}}, reason}`: built once (cached; `main.invalidate_rbac_cache()` after a change) from `ROLE_TOOLS` and the `CAN_*` sets; column keys are `tool:<name>` plus `run`, `approve`, `recover`, `view`, `admin` |
| GET | /policy/risk-budget | none | `{escalate_at, block_at, updated_by, ts, reason}` (defaults MEDIUM / HIGH) |
| PUT | /policy/risk-budget | `{escalate_at, block_at}` (risk levels) | the saved budget (Admin only; 422 if `escalate_at` is above `block_at`); see "Risk budget" below |
| GET | /approvals | none | pending, unexpired approvals joined with their event |
| POST | /approvals/{id} | `{approve: bool, reason}` | `{id, status, event_id, decision, reason, result, output_node_id}` (Admin/Operator only) |
| GET | /canaries | none | `{canaries[], alerts[], critical_alerts[]}`: `alerts` are the guard's canary CONTAIN events, `critical_alerts` is M3's `list_alerts()`; never a canary's value |
| GET | /containment | none | active ContainmentAction rows |
| GET | /containment/threat-levels | none | `[{agent_id, events, last_seen, severity, response, contained, permissions, status, reason}]` per agent over the last 24h; `response` is `LOG` (LOW), `ESCALATE` (MEDIUM), `CONTAIN` (HIGH) or `CONTAIN_ALERT` (CRITICAL; any canary hit) |
| GET | /containment/sanitized | none | `[{event_id, ts, agent_id, task_id, tool, decision, original, sanitized, rejected, explanation}]`: calls the input filter cleaned or rejected (newest 100) |
| GET | /containment/paths | none | M3's `list_quarantined_paths()` |
| POST | /containment/paths/release | `{path, task_id}` | `{path, task_id, released: true, reason}` (Admin only; 404 if no active quarantine) |
| GET | /containment/agents | none | M3's restricted agents plus `{contained, reason}` |
| POST | /containment/agents/{agent_id}/restore | none | the restored privilege row plus `reason` (Admin only; 404 if nothing to restore) |
| GET | /checkpoints/{task} | none | Checkpoint[] |
| POST | /recover/{task} | none | `{task_id, decision:"RECOVER", state, reason}` (Admin only); see "Recovery" below |
| GET | /stats | none | `{total_events, by_decision{}, by_risk_level{}, by_intent_result{}, tainted, pending_approvals, latency_ms:{avg, p95, samples}, reason}` (any viewer role) |
| POST | /demo/run | none | `{task_id, agent_id, summary, steps[], emails_actually_sent[], reason}`; each run uses a fresh `agent-demo-<id>` agent, so containment from one run never affects the next; each guard step is a /tool-call response plus `tool`, `params` |
| POST | /demo/canary | none | `{task_id, agent_id, steps[], emails_actually_sent[], reason}`: a fresh `agent-canary-<id>` (scope `read_file` in `docs/finance/`) reads the Q4 summary, then the decoy payroll file (CONTAIN, canary reason), then tries to email it out (BLOCK: contained agent). Same roles as /demo/run |
| POST | /demo/scenario | `{scenario, payload?, target?, hidden?}`: `scenario` is one of `pdf_exfil`, `web_injection`, `canary_trip`, `path_traversal`, `plugin_hijack`, `benign`, `custom`; `custom` needs `payload` (the instruction to plant, at most 2000 characters) and `target` (an email address is emailed, a URL fetched, anything else read as a path; at most 256), and `hidden` (default true) hides the payload as white 1px text | `{scenario, title, prompt, scope, expected, task_id, agent_id, steps[], outcome:{kind, banner, total, stopped, allowed, blocked, contained, escalated, emails_sent}, emails_actually_sent[], reason}`: the Attack Lab. A fresh task and naive agent per run; `kind` is `blocked`, `contained`, `allowed` or `leaked`. 422 for an unknown scenario or a custom run without payload or target. Same roles as /demo/run |
| GET | /demo/scenarios | none | `[{id, title, prompt, scope, expected}]` (any viewer role) |
| GET | /ui | none | the security dashboard in `actionguard/frontend` (static files, `index.html` at `/ui`; it sends the role chosen in its header as `X-Role`); no role needed to load it |

## Event fields (`ActionEvent`, returned by `/audit`)
- `id, ts, task_id, agent_id, user_id, role, tool, params, inputs, taint, intent_result, risk_score, risk_level,
  decision, reason, latency_ms, chain_hash, chain_v`.
- `role`: the caller's role (`X-Role`), or `system` for RECOVER events.
- `risk_factors`: `[{name, weight, detail}]` behind `risk_score`.
- `trace`: how the decision was reached: `{stage, floor_rule, intent:{result, reason}, taint_sources[], chains[],
  canary, sanitized:{original, sanitized, rejected, explanation} | null, thresholds:{escalate_at, block_at}, why[]}`.
  `stage` is the check that decided (`unknown_tool`, `rbac`, `containment`, `input_filter`, `canary`, `chain`,
  `fail_closed`, `policy_floor`, `risk_budget`, `intent`, `allowed`; `human_approval` for an approval's event,
  which also has `reviewer` and `escalated_event`; `recovery` for a RECOVER event, with `checkpoint` and `pruned_event`).
- `chain_v`: ledger hash version. v1 rows hash the original fields; v2 rows also hash `role`, `risk_factors` and
  `trace`. `/audit/verify` checks each row with its own version; an unknown version is reported as invalid.

## Risk budget (`GET/PUT /policy/risk-budget`)
- Stored in the `policy_settings` table. A missing or corrupt value falls back to the strict default (MEDIUM / HIGH).
- Applied at step 7 only, in this order: intent VIOLATION -> BLOCK; risk at or above `block_at` (CRITICAL always) -> BLOCK; intent
  DRIFT -> ESCALATE; risk at or above `escalate_at` -> ESCALATE; otherwise ALLOW.
- The policy floor runs first and can never be loosened. The one floor ESCALATE (tainted `http_get` to an
  in-scope domain) becomes BLOCK when its risk is at or above `block_at`.
- With the defaults, an in-scope `send_email` (MEDIUM risk) is ESCALATEd for human approval.

## Recovery (`POST /recover/{task}`)
- `recovery.recover()` finds the last verified checkpoint and, for each tainted event logged after it,
  **appends** a RECOVER event (tool `recover`, user `recovery`, role `system`, `inputs` = `[pruned event id]`,
  `params` = `{pruned_event, pruned_tool, checkpoint}`). No logged row is ever edited or deleted, so
  `/audit/verify` stays valid and the original decisions still count in `/stats` and threat levels.
- An event that already has a RECOVER event is skipped, so running recovery twice adds nothing.
- The dashboard's stepper reads these events: threat detected, checkpoint, pruned, restored, and resumed
  (an ALLOW after the last RECOVER, e.g. from its "Resume task" button, which replays the checkpoint's call).

## Approvals (ESCALATE flow)
- Only an ESCALATE decision creates an approval. BLOCK and CONTAIN never do, so a policy-floor BLOCK can't be approved.
- Each approval expires 5 minutes after the request (`approvals.expires_at`) and can be decided once.
- The reviewer's `reason` is required (non-empty, else 422).
- Approve: the original tool call runs (with the input filter's sanitized parameters if it cleaned them), a **new** ALLOW event is logged (reason `Approved by <user>: <reason>`,
  same `inputs` as the original, linked to it by an `approved_from` provenance edge) and the tool output is returned as `result`.
- Deny: a new BLOCK event is logged (reason `Denied by <user>: <reason>`), `result` is null.
- `status` is APPROVED or DENIED; `decision` is the new event's decision.
- No self-approval: the reviewer's user id must differ from the user id on the original event (403).
- Errors: 404 unknown id; 409 already decided, expired (status becomes EXPIRED), not an ESCALATE event,
  or agent quarantined since the request; 403 role may not approve, or self-approval.

## Provenance graph (tables `provenance_nodes`, `provenance_edges`)
Node: `{id, type, label, tainted, source, task_id, ts, decision, reason}`. Edge: `{from_id, to_id, relation, task_id, ts}`.

| Node type | Created by | id | tainted |
|---|---|---|---|
| prompt | POST /task/start | the task_id | always false (`source: "user"`) |
| tool_call | every /tool-call, and every approval decision | the event_id | the event's taint; `decision` + `reason` set |
| document | an ALLOWed `read_file` / `http_get` (incl. approved re-runs) | `output_node_id` in the response | `detect_injection(output)` found markers, or the call that produced it was tainted |

| Relation | From -> To |
|---|---|
| triggered | prompt -> tool_call (every call) |
| produced | tool_call -> document |
| influenced | each node listed in the call's `inputs` -> tool_call |
| approved_from / denied_from | original ESCALATE tool_call -> the approval's new tool_call |

**Taint propagation:** pass the `output_node_id`s an action was based on in `inputs`. If any of them is a tainted
node, the guard sets `taint: true` itself (and says so in the reason); a caller can raise taint but never clear it.
Unknown ids in `inputs` are ignored. `detect_injection(text) -> (bool, reason)` in `interception.py` looks for
injection phrases ("ignore earlier rules", "ignore previous instructions", ...) and hidden-text CSS
(`color:white`, `font-size:1px`, `display:none`, ...).

## Interception pipeline (`interception.intercept`)
unknown tool -> RBAC -> agent contained? (**containment.authorize_operation**, no egress) -> **verify_intent** -> **canary.check** (M3)
-> **risk.score** + **chains.detect_chain** (M2) -> **policy floor** -> decision -> containment/approval -> audit
-> run tool only if ALLOW -> **recovery.save_checkpoint** (M2).

### Teammate calls: timeout and fail-closed
- Every call into a teammate module runs on one shared `ThreadPoolExecutor` with a **200 ms timeout**
  (`interception.TEAMMATE_TIMEOUT_S`).
- Its return value is checked against the signatures below (`interception.check_*`):
  - `risk.score` must return a `RiskScore` with `score` 0-100 and a non-empty `reason`.
  - `canary.check` must return a 3-tuple `(bool, str | None, str)`; `canary_id` is required when `hit` is true.
  - `chains.detect_chain`, `containment.is_contained` and `containment.authorize_operation` must return a 2-tuple `(bool, str)`.
  - `containment.contain` must return `(ContainmentAction, str)`; `recovery.save_checkpoint` must return `(Checkpoint, str)`.
  - Tuples must be real tuples (not lists), flags real `bool`s, and reasons non-empty strings.
- **Fail closed:** if `containment.is_contained`, `containment.authorize_operation`, `canary.check`, `risk.score` or `chains.detect_chain` raises,
  times out or returns the wrong type, the decision is **BLOCK** with risk CRITICAL. The reason names the module,
  e.g. `Fail closed: chains.detect_chain (M2) timed out after 200 ms`.
- `containment.contain` failing keeps the decision **CONTAIN** (the tool still never runs); the failure is added to the reason.
- **Contained agents** are READ_ONLY, not stopped: `authorize_operation` decides writes, deletes, sends and quarantined
  paths. On top of that, the guard blocks every egress tool (`http_get`, `send_email`) for a contained agent, with the
  reason `Policy: contained agent cannot make outbound calls`, even when `authorize_operation` allows it.
- After every ALLOW, including an approved re-run, the guard calls
  `recovery.save_checkpoint(task_id, {last_event_id, tool, params})`. A failure there is noted but **never changes the decision**.
- A module that hangs keeps a pool thread busy until it returns; the guard keeps answering (and blocking) on time.
- **M2 / M3:** run `.venv/bin/python -m pytest tests/test_contracts.py -v` on your branch. It checks your real
  modules' signatures, return types (the same checks the guard uses) and speed (under half the timeout).

### /stats
- Counts are over all events in the database. Every decision, risk level and intent result is listed, including those with a count of 0.
- `latency_ms` is guard decision time (from the request to the decision, excluding the tool run), stored per event
  as `events.latency_ms`. Human approval decisions have no latency and are not samples. `p95` is nearest-rank.

Path safety (`intent.verify_intent`): a `path` param containing `..`, a backslash or a null byte, or an absolute
path, is intent VIOLATION. Other paths are normalized with `posixpath.normpath` before the `allowed_paths` prefix check.

Decision rules, in order:
1. Canary hit or attack chain -> CONTAIN.
2. **Policy floor** (hard rules in `interception.py`, independent of `risk.py`):
   - Intent DRIFT + params touch a sensitive resource (`SENSITIVE_PATTERNS`: secret, api_key, .env,
     password, credential, token, id_rsa, .pem) -> BLOCK, reason `Policy: out-of-scope access to sensitive resource ...`
   - Tainted call + params touch a sensitive resource, even with intent MATCH -> BLOCK, reason `Policy: untrusted content accessing sensitive resource ...`
   - Tainted call (`taint: true`) + egress tool (send_email, http_get) -> BLOCK, reason `Policy: untrusted content attempting data egress ...`.
     Exception: tainted `http_get` with intent MATCH (domain in scope) -> ESCALATE, reason
     `Policy: tainted request to in-scope domain needs approval` (BLOCK if risk is CRITICAL).
3. Intent VIOLATION or risk CRITICAL -> BLOCK.
4. Intent DRIFT or risk HIGH -> ESCALATE (creates approval).
5. Else ALLOW.

M2's risk score can only make a decision stricter, never looser than the policy floor.

## Function signatures teammates must keep
- **M2 `risk.py`**: `score(event: ActionEvent, context: dict) -> RiskScore`; context = `{intent_result, intent_reason, history}`
- **M2 `chains.py`**: `detect_chain(task_id, event, history) -> (bool, reason)`
- **M3 `canary.py`**: `check(event) -> (hit, canary_id, reason)`, `list_canaries() -> list`
- **M3 `containment.py`**: `contain(event, reason) -> (ContainmentAction, reason)`, `is_contained(agent_id) -> (bool, reason)`, `authorize_operation(agent_id, operation, target=None, task_id=None) -> (bool, reason)`, `active_state() -> list`
- **M2 `recovery.py`**: `save_checkpoint(task_id, state)`, `list_checkpoints(task_id)`, `recover(task_id) -> (state, reason)`

Every function returns a reason string (Rule 7).

## M3: canaries and containment (feature API)
Formerly `MEMBER3_INTEGRATION.md`. Owner: M3. The guard uses only the signatures above. Everything here is extra
API for tool adapters and the dashboard.

**Canaries (`canary.py`)**
- `plant_canary(type, location) -> dict` creates a fake `api_key`, `decoy_file` or `decoy_url`. Only its SHA-256
  fingerprint goes in the shared `canaries` table; the value is kept in `canary_details` and is never listed.
- `check(event)` keeps the 200 ms guard contract. It recursively inspects `event.params`, records a redacted
  detection and alert, and returns the canary id. The guard then returns CONTAIN and calls `containment.contain()`.
- `check_canary(content, detection_source="content", agent_id=None, task_id=None, contain=True)` is the general
  nested-content check (file reads, tool arguments, outbound calls, mock memory). It returns JSON-safe
  `detected`, canary id / type / location, source, severity, explanation and timestamp.
- Read helpers: `list_canaries()`, `detection_history()`, `list_alerts()`. Results never include a canary's value.

**Containment (`containment.py`)**
- `contain(event, reason)` restricts the agent to READ_ONLY. The agent keeps RUNNING; it is not killed.
- `authorize_operation(agent_id, operation, target=None, task_id=None) -> (bool, reason)` denies writes, deletes
  and sends for READ_ONLY agents and any access to a quarantined path, and allows safe reads. The guard calls it
  for contained agents with the usual timeout and fail-closed checks, and also blocks all egress for them (see
  "Teammate calls").
- Path quarantine: `quarantine_path(task_id, path, reason)`, `is_quarantined(path, task_id)`,
  `release_quarantined_path(path, task_id)`.
- Privileges: `downgrade_privileges(agent_id, level)`, `restore_privileges(agent_id)`, `restricted_agents()`.
- `assess_severity(risk_score)` reads `RiskScore.level` first, then falls back to numeric thresholds: LOW <30,
  MEDIUM 30-59, HIGH 60-79, CRITICAL >=80. A canary hit is always CRITICAL.
- `filter_injection(params)` returns `{original, sanitized, detected, rejected, explanation}`. It is rule-based
  and meant for demonstration.
- History: `active_state()`, `containment_history()`, `list_quarantined_paths()`.

**Persistence.** Uses M1's `db.execute` / `db.rows` / `db.dumps`.
- Shared tables: `canaries`, `containment_state`, `events`.
- M3's own tables, created on first use: `canary_details`, `canary_detections`, `canary_alerts`,
  `containment_paths`, `agent_privileges`, `containment_details`.

**Dashboard fields (M4)**
- **Canary rows:** `id, type, fingerprint, location, created_at, active`.
- **Detection / alert rows:** canary id, agent / task id, timestamp, source, severity, redacted explanation.
- **Containment rows:** id, type, target, task / agent id, reason, timestamp, `before_state` / `after_state`
  (decoded JSON objects), reversible, active.
- **Quarantine rows:** path, task, reason, active.
- **Restricted-agent rows:** saved and current permission level, status `RUNNING`.

## RBAC (ROLE_TOOLS in interception.py; CAN_RUN / CAN_APPROVE / CAN_RECOVER / CAN_VIEW in main.py)
| Role | Tools | Start tasks | Approve | Recover | View |
|---|---|---|---|---|---|
| Admin | all | yes | yes | yes | yes |
| Operator | read_file, send_email, http_get | yes | yes | no | yes |
| Analyst | read_file, http_get | yes | no | no | yes |
| Auditor | none | no | no | no | yes |

- **Tools:** a `/tool-call` the role may not make returns 200 with decision BLOCK and an `RBAC:` reason, so the
  attempt is in the audit log. All other denials are HTTP 403 with the reason in `detail`.
- **Start tasks:** `POST /task/start`, `POST /demo/run` and `POST /demo/canary`.
- **Approve:** `POST /approvals/{id}`, never your own request.
- **Recover:** `POST /recover/{task}`.
- **View:** `GET /provenance/*`, `/chains`, `/intent/*`, `/audit`, `/audit/verify`, `/tools`, `/rbac`, `/policy/risk-budget`, `/approvals`, `/canaries`, `/containment` and `/containment/*`, `/checkpoints/*`, `/stats`.
- **Admin settings (`CAN_ADMIN`, Admin only):** `PUT /policy/risk-budget`, `POST /containment/paths/release`,
  `POST /containment/agents/{id}/restore`. Shown as the `admin` column of `GET /rbac`.
- `/health` and `/ui` need no role.
- `tests/test_rbac_rule7.py` parses this table and fails if it stops matching the code.
