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
| POST | /tool-call | `{task_id, agent_id, tool, params, inputs[], taint}` | `{event_id, decision, reason, risk:RiskScore, intent_result, approval_id, result}` |
| GET | /provenance/{task_id} | none | `{nodes[], edges[]}` |
| GET | /provenance/day | none | `{nodes[], edges[], reason}` (last 24h) |
| GET | /audit | `?task_id&decision&tool&agent_id&limit` | `ActionEvent[]` |
| GET | /approvals | none | pending, unexpired approvals joined with their event |
| POST | /approvals/{id} | `{approve: bool, reason}` | `{id, status, event_id, decision, reason, result}` (Admin/Operator only) |
| GET | /canaries | none | `{canaries[], alerts[]}` |
| GET | /containment | none | active ContainmentAction rows |
| GET | /checkpoints/{task} | none | Checkpoint[] |
| POST | /recover/{task} | none | `{task_id, decision:"RECOVER", state, reason}` (Admin only) |

## Approvals (ESCALATE flow)
- Only an ESCALATE decision creates an approval. BLOCK and CONTAIN never do, so a policy-floor BLOCK can't be approved.
- Each approval expires 5 minutes after the request (`approvals.expires_at`) and can be decided once.
- Approve: the original tool call runs, a **new** ALLOW event is logged (reason `Approved by <user>: <reason>`,
  `inputs` = [original event id]) and the tool output is returned as `result`.
- Deny: a new BLOCK event is logged (reason `Denied by <user>: <reason>`), `result` is null.
- `status` is APPROVED or DENIED; `decision` is the new event's decision.
- Errors: 404 unknown id; 409 already decided, expired (status becomes EXPIRED), not an ESCALATE event,
  or agent quarantined since the request; 403 role may not approve.

## Interception pipeline (`interception.intercept`)
unknown tool -> RBAC -> agent quarantined? -> **verify_intent** -> **canary.check** (M3)
-> **risk.score** + **chains.detect_chain** (M2) -> **policy floor** -> decision -> containment/approval -> audit -> run tool only if ALLOW.
If a teammate module raises an exception, the guard **fails closed** (risk=CRITICAL / BLOCK).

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
