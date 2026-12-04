# ActionGuard: Runtime Security Firewall for Autonomous AI Agents

## Run
From the repo root:
```
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
cd actionguard/backend && ../../.venv/bin/uvicorn main:app --port 8002 --reload
```
- API docs: http://localhost:8002/docs. M4's frontend: http://localhost:8002/ui.
- Any free port works (the examples use 8002); pass the same base URL to the clients below.
- SQLite database: `actionguard/data/actionguard.db` (git-ignored). Set `ACTIONGUARD_DB` to use another file.
  New tables and columns are added on startup.

**Demo** (server must be running):
```
python3 tests/demo_cli.py                           # coloured table + /stats + provenance edges
python3 tests/demo_cli.py http://localhost:8000     # other base URL; --no-color for plain text
curl -X POST localhost:8002/demo/run                # raw JSON
```

**Tests:** `.venv/bin/python -m pytest tests` (no server needed; every test uses its own temp database).

**Frontend client:** M4, use `tests/m4_api_examples.js` (fetch-based, one function per endpoint, usage examples at
the top). Paste it into `app.js`; with the page served from `/ui`, call `ActionGuard.setBaseUrl(location.origin)`.

**Auth:** every request sends the headers `X-User-Id` and `X-Role` (Admin | Operator | Analyst | Auditor).
They are trusted as sent: this is demo RBAC, not authentication. Missing headers default to `demo-user` / `Operator`.
An unknown role gets 403.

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
| GET | /health | none | `{status, reason}` (no role needed) |
| POST | /task/start | `{agent_id, prompt, scope:{allowed_tools, allowed_paths, allowed_domains, allowed_recipients}}` | `{task_id, prompt_hash, reason}` |
| POST | /tool-call | `{task_id, agent_id, tool, params, inputs[], taint}` | `{event_id, decision, reason, risk:RiskScore, intent_result, approval_id, result, output_node_id}`; `intent_result` is `null` when the call was stopped before the intent check (unknown tool, RBAC, contained agent); a contained-agent BLOCK has risk reason `not evaluated: agent contained` |
| GET | /provenance/{task_id} | none | `{nodes[], edges[], reason}` |
| GET | /provenance/day | none | `{nodes[], edges[], reason}` (last 24h, all tasks) |
| GET | /audit | `?task_id&decision&tool&agent_id&limit` | `ActionEvent[]` |
| GET | /approvals | none | pending, unexpired approvals joined with their event |
| POST | /approvals/{id} | `{approve: bool, reason}` | `{id, status, event_id, decision, reason, result, output_node_id}` (Admin/Operator only) |
| GET | /canaries | none | `{canaries[], alerts[]}` |
| GET | /containment | none | active ContainmentAction rows |
| GET | /checkpoints/{task} | none | Checkpoint[] |
| POST | /recover/{task} | none | `{task_id, decision:"RECOVER", state, reason}` (Admin only) |
| GET | /stats | none | `{total_events, by_decision{}, by_risk_level{}, by_intent_result{}, tainted, pending_approvals, latency_ms:{avg, p95, samples}, reason}` (any viewer role) |
| POST | /demo/run | none | `{task_id, agent_id, summary, steps[], emails_actually_sent[], reason}`; each run uses a fresh `agent-demo-<id>` agent, so containment from one run never affects the next; each guard step is a /tool-call response plus `tool`, `params` |
| GET | /ui | none | M4's `actionguard/frontend` (static files, `index.html` at `/ui`); no role needed |

## Approvals (ESCALATE flow)
- Only an ESCALATE decision creates an approval. BLOCK and CONTAIN never do, so a policy-floor BLOCK can't be approved.
- Each approval expires 5 minutes after the request (`approvals.expires_at`) and can be decided once.
- The reviewer's `reason` is required (non-empty, else 422).
- Approve: the original tool call runs, a **new** ALLOW event is logged (reason `Approved by <user>: <reason>`,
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

## Function signatures teammates must keep (stubs already in place)
- **M2 `risk.py`**: `score(event: ActionEvent, context: dict) -> RiskScore`; context = `{intent_result, intent_reason, history}`
- **M2 `chains.py`**: `detect_chain(task_id, event, history) -> (bool, reason)`
- **M3 `canary.py`**: `check(event) -> (hit, canary_id, reason)`, `list_canaries() -> list`
- **M3 `containment.py`**: `contain(event, reason) -> (ContainmentAction, reason)`, `is_contained(agent_id) -> (bool, reason)`, `authorize_operation(agent_id, operation, target=None, task_id=None) -> (bool, reason)`, `active_state() -> list`
- **M2 `recovery.py`**: `save_checkpoint(task_id, state)`, `list_checkpoints(task_id)`, `recover(task_id) -> (state, reason)`

Every function returns a reason string (Rule 7).

## RBAC (ROLE_TOOLS in interception.py; CAN_RUN / CAN_APPROVE / CAN_RECOVER / CAN_VIEW in main.py)
| Role | Tools | Start tasks | Approve | Recover | View |
|---|---|---|---|---|---|
| Admin | all | yes | yes | yes | yes |
| Operator | read_file, send_email, http_get | yes | yes | no | yes |
| Analyst | read_file, http_get | yes | no | no | yes |
| Auditor | none | no | no | no | yes |

- **Tools:** a `/tool-call` the role may not make returns 200 with decision BLOCK and an `RBAC:` reason, so the
  attempt is in the audit log. All other denials are HTTP 403 with the reason in `detail`.
- **Start tasks:** `POST /task/start` and `POST /demo/run`.
- **Approve:** `POST /approvals/{id}`, never your own request.
- **Recover:** `POST /recover/{task}`.
- **View:** `GET /provenance/*`, `/audit`, `/approvals`, `/canaries`, `/containment`, `/checkpoints/*`, `/stats`.
- `/health` and `/ui` need no role.
- `tests/test_rbac_rule7.py` parses this table and fails if it stops matching the code.
