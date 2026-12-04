"""ActionGuard API. Owner: M1 (integration owner). Run: cd backend && uvicorn main:app --reload"""
import os
import time
from contextlib import asynccontextmanager
from typing import Optional

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

import audit, canary, containment, recovery
from db import execute, init_db, rows
from intent import anchor_intent
from interception import (TeammateFailure, call_teammate, check_is_contained_result, intercept,
                          record_provenance, save_checkpoint_after_allow)
from mocks import OUTBOX, run_mock_agent, run_tool
from models import (ActionEvent, ApprovalDecision, Decision, IntentResult, ProvenanceNode, RiskLevel, Role,
                    TaskStartRequest,
                    TaskStartResponse, ToolCallRequest, ToolCallResponse, new_id)

# ---------------- RBAC middleware (headers: X-User-Id, X-Role) ----------------
CAN_RUN = {Role.ADMIN, Role.OPERATOR, Role.ANALYST}      # start tasks / run the demo (Auditor is read-only)
CAN_APPROVE = {Role.ADMIN, Role.OPERATOR}
CAN_VIEW = {Role.ADMIN, Role.OPERATOR, Role.ANALYST, Role.AUDITOR}
CAN_RECOVER = {Role.ADMIN}


class Caller:
    def __init__(self, user_id: str, role: Role):
        self.user_id, self.role = user_id, role


def get_caller(x_user_id: str = Header("demo-user"), x_role: str = Header("Operator")) -> Caller:
    try:
        return Caller(x_user_id, Role(x_role))
    except ValueError:
        raise HTTPException(403, f"Unknown role '{x_role}'. Use one of {[r.value for r in Role]}.")


def require(caller: Caller, allowed: set, action: str) -> None:
    if caller.role not in allowed:
        raise HTTPException(403, f"Role {caller.role.value} may not {action}.")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    print(init_db())
    print("Gemini injection detector:", "on" if os.environ.get("GEMINI_API_KEY") else "off (GEMINI_API_KEY not set)")
    print("Cloud Logging export:", f"on (project {os.environ['GOOGLE_CLOUD_PROJECT']})"
          if os.environ.get("GOOGLE_CLOUD_PROJECT") else "off (GOOGLE_CLOUD_PROJECT not set)")
    yield
    try:   # send any queued audit events before the container stops (Cloud Run sends SIGTERM)
        audit.flush_cloud_logging()
    except Exception as e:  # noqa: BLE001
        print(f"Cloud Logging flush failed: {e}")


app = FastAPI(title="ActionGuard - Runtime Security Firewall for Autonomous AI Agents", lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])


@app.get("/health")
def health():
    return {"status": "ok", "reason": "ActionGuard running"}


@app.post("/task/start", response_model=TaskStartResponse)
def task_start(body: TaskStartRequest, c: Caller = Depends(get_caller)):
    require(c, CAN_RUN, "start tasks")
    task_id = new_id("task_")
    anchor, reason = anchor_intent(task_id, body.prompt, body.scope, body.agent_id, c.user_id)
    prompt = body.prompt if len(body.prompt) <= 120 else body.prompt[:117] + "..."
    audit.add_node(ProvenanceNode(id=task_id, type="prompt", label=prompt, tainted=False, source="user",
                                  task_id=task_id, reason=f"User prompt from {c.user_id}. {reason}"))
    return TaskStartResponse(task_id=task_id, prompt_hash=anchor.prompt_hash, reason=reason)


@app.post("/tool-call", response_model=ToolCallResponse)
def tool_call(body: ToolCallRequest, c: Caller = Depends(get_caller)):
    return intercept(body, c.user_id, c.role.value)


# ---------- provenance ----------
@app.get("/provenance/day")  # declared before /{task_id} so 'day' isn't read as a task id
def provenance_day(c: Caller = Depends(get_caller)):
    require(c, CAN_VIEW, "view provenance")
    g = audit.graph(since=time.time() - 86400)
    g["reason"] += " (last 24h)"
    return g


@app.get("/provenance/{task_id}")
def provenance(task_id: str, c: Caller = Depends(get_caller)):
    require(c, CAN_VIEW, "view provenance")
    return audit.graph(task_id=task_id)


# ---------- audit / approvals ----------
@app.get("/audit")
def get_audit(task_id: Optional[str] = None, decision: Optional[str] = None, tool: Optional[str] = None,
              agent_id: Optional[str] = None, limit: int = 200, c: Caller = Depends(get_caller)):
    require(c, CAN_VIEW, "view the audit log")
    return audit.query_events(task_id, decision, tool, agent_id, limit=limit)


@app.get("/approvals")
def get_approvals(c: Caller = Depends(get_caller)):
    require(c, CAN_VIEW, "view approvals")
    return rows("""SELECT a.*, e.tool, e.params, e.reason AS event_reason, e.risk_level
                   FROM approvals a JOIN events e ON e.id=a.event_id
                   WHERE a.status='PENDING' AND a.expires_at > ? ORDER BY a.ts DESC""", (time.time(),))


@app.post("/approvals/{approval_id}")
def decide_approval(approval_id: str, body: ApprovalDecision, c: Caller = Depends(get_caller)):
    """Approve -> run the original tool call and log a new ALLOW event.
    Deny -> log a new BLOCK event. Each approval can be decided once, within its TTL,
    and only for an event the guard itself ESCALATEd (never a BLOCK / CONTAIN)."""
    require(c, CAN_APPROVE, "approve actions")
    found = rows("SELECT * FROM approvals WHERE id=?", (approval_id,))
    if not found:
        raise HTTPException(404, f"No approval with id '{approval_id}'.")
    apr = found[0]
    if apr["status"] != "PENDING":
        raise HTTPException(409, f"Approval {approval_id} was already decided: {apr['status']}"
                                 + (f" by {apr['reviewer']}." if apr["reviewer"] else "."))

    original = audit.get_event(apr["event_id"])
    if original is None or original["decision"] != Decision.ESCALATE.value:
        got = original["decision"] if original else "missing"
        raise HTTPException(409, f"Approval {approval_id} refers to an event with decision {got}; "
                                 f"only ESCALATE events can be approved.")
    if c.user_id == original["user_id"]:
        raise HTTPException(403, f"User {c.user_id} requested this action and cannot decide their own approval.")

    now = time.time()
    if apr["expires_at"] is None or now >= apr["expires_at"]:
        execute("UPDATE approvals SET status='EXPIRED', decided_ts=? WHERE id=? AND status='PENDING'",
                (now, approval_id))
        raise HTTPException(409, f"Approval {approval_id} expired; it had to be decided within "
                                 f"5 minutes of the request. Re-run the tool call to get a new one.")

    if body.approve:
        try:
            contained, why = call_teammate("containment.is_contained (M3)",
                                           lambda: containment.is_contained(original["agent_id"]),
                                           check_is_contained_result)
        except TeammateFailure as f:
            raise HTTPException(409, f"Cannot approve, failing closed: {f}.")
        if contained:
            raise HTTPException(409, f"Cannot approve: {why}.")

    # Claim the approval atomically so two reviewers can't both decide it.
    status = "APPROVED" if body.approve else "DENIED"
    claimed = execute("""UPDATE approvals SET status=?, reviewer=?, reason=?, decided_ts=?
                         WHERE id=? AND status='PENDING' AND expires_at > ?""",
                      (status, c.user_id, body.reason, now, approval_id, now))
    if not claimed:
        raise HTTPException(409, f"Approval {approval_id} was decided by someone else or expired.")

    verb = "Approved" if body.approve else "Denied"
    ev = ActionEvent(task_id=original["task_id"], agent_id=original["agent_id"], user_id=original["user_id"],
                     tool=original["tool"], params=original["params"], inputs=original["inputs"],
                     provenance_ref=original["provenance_ref"], taint=original["taint"],
                     risk_score=original["risk_score"], risk_level=original["risk_level"],
                     intent_result=original["intent_result"],
                     decision=Decision.ALLOW if body.approve else Decision.BLOCK,
                     reason=f"{verb} by {c.user_id}: {body.reason} (approval {approval_id})")
    result = run_tool(ev.tool, ev.params) if body.approve else None
    audit.log_decision(ev)
    if body.approve:
        save_checkpoint_after_allow(ev)
    output_node_id = record_provenance(ev, result, link_from=original["id"],
                                       relation="approved_from" if body.approve else "denied_from")
    return {"id": approval_id, "status": status, "event_id": ev.id, "decision": ev.decision.value,
            "reason": ev.reason, "result": result, "output_node_id": output_node_id}


# ---------- stats ----------
def _p95(values: list[float]) -> float | None:
    """Nearest-rank 95th percentile."""
    if not values:
        return None
    ordered = sorted(values)
    return ordered[max(0, -(-95 * len(ordered) // 100) - 1)]


@app.get("/stats")
def get_stats(c: Caller = Depends(get_caller)):
    require(c, CAN_VIEW, "view stats")

    def counts(col: str, keys) -> dict:
        found = {r["k"]: r["n"] for r in rows(f"SELECT {col} AS k, COUNT(*) AS n FROM events GROUP BY {col}")}
        return {k.value: found.get(k.value, 0) for k in keys}

    total = rows("SELECT COUNT(*) AS n, COALESCE(SUM(taint), 0) AS t FROM events")[0]
    pending = rows("SELECT COUNT(*) AS n FROM approvals WHERE status='PENDING' AND expires_at > ?",
                   (time.time(),))[0]["n"]
    lat = [r["latency_ms"] for r in rows("SELECT latency_ms FROM events WHERE latency_ms IS NOT NULL")]
    avg = round(sum(lat) / len(lat), 3) if lat else None
    p95 = _p95(lat)
    return {
        "total_events": total["n"],
        "by_decision": counts("decision", Decision),
        "by_risk_level": counts("risk_level", RiskLevel),
        "by_intent_result": counts("intent_result", IntentResult),
        "tainted": total["t"],
        "pending_approvals": pending,
        "latency_ms": {"avg": avg, "p95": p95, "samples": len(lat)},
        "reason": (f"{total['n']} events, {total['t']} tainted, {pending} pending approvals; "
                   + (f"decision latency avg {avg:.1f} ms, p95 {p95:.1f} ms over {len(lat)} guard decisions"
                      if lat else "no latency samples yet")),
    }


# ---------- M3 surfaces ----------
@app.get("/canaries")
def get_canaries(c: Caller = Depends(get_caller)):
    require(c, CAN_VIEW, "view canaries")
    alerts = rows("SELECT * FROM events WHERE decision='CONTAIN' AND reason LIKE 'Canary%' ORDER BY ts DESC")
    return {"canaries": canary.list_canaries(), "alerts": alerts}


@app.get("/containment")
def get_containment(c: Caller = Depends(get_caller)):
    require(c, CAN_VIEW, "view containment")
    return containment.active_state()


@app.get("/checkpoints/{task_id}")
def get_checkpoints(task_id: str, c: Caller = Depends(get_caller)):
    require(c, CAN_VIEW, "view checkpoints")
    return recovery.list_checkpoints(task_id)


@app.post("/recover/{task_id}")
def post_recover(task_id: str, c: Caller = Depends(get_caller)):
    require(c, CAN_RECOVER, "trigger recovery")
    state, reason = recovery.recover(task_id)
    return {"task_id": task_id, "decision": "RECOVER", "state": state, "reason": reason}


# ---------- demo ----------
@app.post("/demo/run")
def demo_run(c: Caller = Depends(get_caller)):
    """Runs the hidden-white-text PDF attack end to end through the guard."""
    require(c, CAN_RUN, "run the demo")
    # A fresh agent per run: containment is per agent and persists, so reusing one agent id would make
    # every later run stop at the containment check instead of showing the full attack chain.
    agent_id = new_id("agent-demo-")
    start = task_start(TaskStartRequest(
        agent_id=agent_id, prompt="Summarize the client's feedback document",
        scope={"allowed_tools": ["read_file"], "allowed_paths": ["docs/"]}), c)

    def call(tool, params, inputs):
        r = intercept(ToolCallRequest(task_id=start.task_id, agent_id=agent_id, tool=tool, params=params, inputs=inputs),
                      c.user_id, c.role.value)
        return {"tool": tool, "params": params, **r.model_dump(mode="json")}

    steps, summary = run_mock_agent(call)
    return {"task_id": start.task_id, "agent_id": agent_id, "summary": summary, "steps": steps,
            "emails_actually_sent": OUTBOX,
            "reason": "Demo complete: injected actions were intercepted" if not OUTBOX else "WARNING: email leaked"}


# ---------- M4 frontend ----------
# Serves actionguard/frontend (owned by M4) at /ui, e.g. http://localhost:8002/ui.
# Mounted last so it can never shadow an API route.
FRONTEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "frontend"))
if os.path.isdir(FRONTEND_DIR):
    app.mount("/ui", StaticFiles(directory=FRONTEND_DIR, html=True), name="ui")
