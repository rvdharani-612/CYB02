# ActionGuard: Runtime Security Firewall for Autonomous AI Agents

## Run
```
pip install -r requirements.txt               # from the repo root
cd actionguard/backend && uvicorn main:app --reload      # docs at http://localhost:8000/docs
curl -X POST localhost:8000/demo/run          # full hidden-text PDF attack demo
```
Any free port works: e.g. `uvicorn main:app --port 8002`, then use `localhost:8002` in the URLs above.
Every request sends headers `X-User-Id` and `X-Role` (Admin | Analyst | Operator | Auditor).

## API contract (M1 owns; changes go through M1)
| Method | Path | Body / query | Returns |
|---|---|---|---|
| POST | /task/start | `{agent_id, prompt, scope:{allowed_tools, allowed_paths, allowed_domains, allowed_recipients}}` | `{task_id, prompt_hash, reason}` |
| POST | /tool-call | `{task_id, agent_id, tool, params, inputs[], taint}` | `{event_id, decision, reason, risk:RiskScore, intent_result, approval_id, result, output_node_id}` |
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

## Approvals (ESCALATE flow)
- Only an ESCALATE decision creates an approval. BLOCK and CONTAIN never do, so a policy-floor BLOCK can't be approved.
- Each approval expires 5 minutes after the request (`approvals.expires_at`) and can be decided once.
- Approve: the original tool call runs, a **new** ALLOW event is logged (reason `Approved by <user>: <reason>`,
  `inputs` = [original event id]) and the tool output is returned as `result`.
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
unknown tool -> RBAC -> agent quarantined? -> **verify_intent** -> **canary.check** (M3)
-> **risk.score** + **chains.detect_chain** (M2) -> **policy floor** -> decision -> containment/approval -> audit
-> run tool only if ALLOW -> **recovery.save_checkpoint** (M2).

### Teammate calls: timeout and fail-closed
- Every call into a teammate module runs on one shared `ThreadPoolExecutor` with a **200 ms timeout**
  (`interception.TEAMMATE_TIMEOUT_S`).
- Its return value is checked against the signatures below (`interception.check_*`):
  - `risk.score` must return a `RiskScore` with `score` 0-100 and a non-empty `reason`.
  - `canary.check` must return a 3-tuple `(bool, str | None, str)`; `canary_id` is required when `hit` is true.
  - `chains.detect_chain` and `containment.is_contained` must return a 2-tuple `(bool, str)`.
  - `containment.contain` must return `(ContainmentAction, str)`; `recovery.save_checkpoint` must return `(Checkpoint, str)`.
  - Tuples must be real tuples (not lists), flags real `bool`s, and reasons non-empty strings.
- **Fail closed:** if `containment.is_contained`, `canary.check`, `risk.score` or `chains.detect_chain` raises,
  times out or returns the wrong type, the decision is **BLOCK** with risk CRITICAL. The reason names the module,
  e.g. `Fail closed: chains.detect_chain (M2) timed out after 200 ms`.
- `containment.contain` failing keeps the decision **CONTAIN** (the tool still never runs); the failure is added to the reason.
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
- **M3 `containment.py`**: `contain(event, reason) -> (ContainmentAction, reason)`, `is_contained(agent_id) -> (bool, reason)`, `active_state() -> list`
- **M2 `recovery.py`**: `save_checkpoint(task_id, state)`, `list_checkpoints(task_id)`, `recover(task_id) -> (state, reason)`

Every function returns a reason string (Rule 7).

## RBAC (ROLE_TOOLS in interception.py, role checks in main.py)
| Role | Tools | Approve | Recover |
|---|---|---|---|
| Admin | all | yes | yes |
| Operator | read_file, send_email, http_get | yes | no |
| Analyst | read_file, http_get | no | no |
| Auditor | none (read-only views) | no | no |
