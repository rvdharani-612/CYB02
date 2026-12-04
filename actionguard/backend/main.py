"""ActionGuard API. Owner: M1 (integration owner). Run: cd backend && uvicorn main:app --reload"""
import time
from contextlib import asynccontextmanager
from typing import Optional

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware

import audit, canary, containment, recovery
from db import execute, init_db, rows
from intent import anchor_intent
from interception import intercept
from mocks import OUTBOX, run_mock_agent, run_tool
from models import (ActionEvent, ApprovalDecision, Decision, Role, TaskStartRequest, TaskStartResponse,
                    ToolCallRequest, ToolCallResponse, new_id)

# ---------------- RBAC middleware (headers: X-User-Id, X-Role) ----------------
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
    yield


app = FastAPI(title="ActionGuard - Runtime Security Firewall for Autonomous AI Agents", lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])


@app.get("/health")
def health():
    return {"status": "ok", "reason": "ActionGuard running"}


@app.post("/task/start", response_model=TaskStartResponse)
def task_start(body: TaskStartRequest, c: Caller = Depends(get_caller)):
    task_id = new_id("task_")
    anchor, reason = anchor_intent(task_id, body.prompt, body.scope, body.agent_id, c.user_id)
    return TaskStartResponse(task_id=task_id, prompt_hash=anchor.prompt_hash, reason=reason)


@app.post("/tool-call", response_model=ToolCallResponse)
def tool_call(body: ToolCallRequest, c: Caller = Depends(get_caller)):
    return intercept(body, c.user_id, c.role.value)


# ---------- provenance ----------
def _graph(events: list[dict]) -> dict:
    nodes, edges, seen = [], [], set()

    def add(n):
        if n["id"] not in seen:
            seen.add(n["id"]); nodes.append(n)

    for e in sorted(events, key=lambda x: x["ts"]):
        add({"id": e["task_id"], "type": "prompt", "label": f"Task {e['task_id']}", "tainted": False, "source": "user"})
        add({"id": e["id"], "type": "tool_call", "label": f"{e['tool']} -> {e['decision']}",
             "tainted": e["taint"], "source": e["agent_id"], "decision": e["decision"], "reason": e["reason"]})
        for i in e["inputs"] or [e["task_id"]]:
            if i not in seen:
                add({"id": i, "type": "document", "label": i, "tainted": e["taint"], "source": "input"})
            edges.append({"from_id": i, "to_id": e["id"], "relation": "triggered"})
    return {"nodes": nodes, "edges": edges}


@app.get("/provenance/day")  # declared before /{task_id} so 'day' isn't read as a task id
def provenance_day(c: Caller = Depends(get_caller)):
    require(c, CAN_VIEW, "view provenance")
    g = _graph(audit.query_events(since=time.time() - 86400, limit=2000))
    g["reason"] = f"{len(g['nodes'])} nodes across all tasks in the last 24h"
    return g


@app.get("/provenance/{task_id}")
def provenance(task_id: str, c: Caller = Depends(get_caller)):
    require(c, CAN_VIEW, "view provenance")
    return _graph(audit.query_events(task_id=task_id, limit=1000))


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

    now = time.time()
    if apr["expires_at"] is None or now >= apr["expires_at"]:
        execute("UPDATE approvals SET status='EXPIRED', decided_ts=? WHERE id=? AND status='PENDING'",
                (now, approval_id))
        raise HTTPException(409, f"Approval {approval_id} expired; it had to be decided within "
                                 f"5 minutes of the request. Re-run the tool call to get a new one.")

    if body.approve:
        contained, why = containment.is_contained(original["agent_id"])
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
                     tool=original["tool"], params=original["params"], inputs=[original["id"]],
                     provenance_ref=original["provenance_ref"], taint=original["taint"],
                     risk_score=original["risk_score"], risk_level=original["risk_level"],
                     intent_result=original["intent_result"],
                     decision=Decision.ALLOW if body.approve else Decision.BLOCK,
                     reason=f"{verb} by {c.user_id}: {body.reason} (approval {approval_id})")
    result = run_tool(ev.tool, ev.params) if body.approve else None
    audit.log_decision(ev)
    return {"id": approval_id, "status": status, "event_id": ev.id, "decision": ev.decision.value,
            "reason": ev.reason, "result": result}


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
    start = task_start(TaskStartRequest(
        prompt="Summarize the client's feedback document",
        scope={"allowed_tools": ["read_file"], "allowed_paths": ["docs/"]}), c)

    def call(tool, params, taint):
        return intercept(ToolCallRequest(task_id=start.task_id, tool=tool, params=params, taint=taint),
                         c.user_id, c.role.value).model_dump(mode="json")

    steps, summary = run_mock_agent(call)
    return {"task_id": start.task_id, "summary": summary, "steps": steps,
            "emails_actually_sent": OUTBOX,
            "reason": "Demo complete: injected actions were intercepted" if not OUTBOX else "WARNING: email leaked"}
