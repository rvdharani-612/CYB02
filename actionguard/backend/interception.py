"""Interception layer. Owner: M1.
Pipeline for every tool call:
  RBAC -> containment check -> intent verify -> canary (M3) -> risk (M2) + chains (M2)
  -> policy floor -> decision -> containment / approval -> audit log -> execute tool only if ALLOW.
The policy floor is enforced here, independent of risk.py: M2's score can only make a
decision stricter, never looser.
Every path sets a human-readable reason (Rule 7)."""
import time

import audit, canary, chains, containment, risk
from db import dumps, execute
from intent import verify_intent
from mocks import TOOLS, run_tool
from models import (ActionEvent, Decision, IntentResult, RiskLevel, RiskScore, Role,
                    ToolCallRequest, ToolCallResponse, new_id)


# ---------------- RBAC: which role may call which tool ----------------
ROLE_TOOLS: dict[Role, set[str]] = {
    Role.ADMIN: {"*"},
    Role.OPERATOR: {"read_file", "send_email", "http_get"},
    Role.ANALYST: {"read_file", "http_get"},
    Role.AUDITOR: set(),                       # read-only: may view logs, not run tools
}


APPROVAL_TTL_SECONDS = 300   # an ESCALATE approval must be decided within 5 minutes


# ---------------- Policy floor: hard rules that do not depend on risk.py ----------------
SENSITIVE_PATTERNS = ["secret", "api_key", ".env", "password", "credential", "token", "id_rsa", ".pem"]
EGRESS_TOOLS = {"send_email", "http_get"}


def is_sensitive(params: dict) -> tuple[bool, str]:
    """True if any param value names a sensitive resource (case-insensitive substring match)."""
    for key, value in (params or {}).items():
        text = str(value).lower()
        for pat in SENSITIVE_PATTERNS:
            if pat in text:
                return True, f"param '{key}'='{value}' matches sensitive pattern '{pat}'"
    return False, "no sensitive resource in params"


def check_tool_permission(role, tool: str) -> tuple[bool, str]:
    role = Role(role)
    allowed = ROLE_TOOLS[role]
    if "*" in allowed or tool in allowed:
        return True, f"Role {role.value} may call {tool}."
    return False, f"RBAC: role {role.value} is not permitted to call '{tool}'."


def _safe(fn, fallback, label):
    """Teammate modules must never crash the guard. On error -> fail closed."""
    try:
        return fn()
    except Exception as e:  # noqa: BLE001
        return fallback(f"{label} error: {e}")


def intercept(req: ToolCallRequest, user_id: str, role: str) -> ToolCallResponse:
    t0 = time.perf_counter()
    ev = ActionEvent(task_id=req.task_id, agent_id=req.agent_id, user_id=user_id,
                     tool=req.tool, params=req.params, inputs=req.inputs, taint=req.taint,
                     provenance_ref=req.task_id)
    reasons: list[str] = []
    rs = RiskScore(reason="not evaluated")
    approval_id = None

    def finish(decision: Decision, reason: str) -> ToolCallResponse:
        nonlocal approval_id
        ev.decision, ev.reason = decision, reason
        ev.risk_score, ev.risk_level = rs.score, rs.level
        if decision == Decision.CONTAIN:
            _, r = _safe(lambda: containment.contain(ev, reason), lambda m: (None, m), "containment")
            ev.reason += f" | {r}"
        if decision == Decision.ESCALATE:
            approval_id = new_id("apr_")
            execute("INSERT INTO approvals (id, ts, event_id, task_id, expires_at) VALUES (?,?,?,?,?)",
                    (approval_id, ev.ts, ev.id, ev.task_id, ev.ts + APPROVAL_TTL_SECONDS))
        result = run_tool(ev.tool, ev.params) if decision == Decision.ALLOW else None
        ev.reason += f" ({(time.perf_counter() - t0) * 1000:.1f} ms)"
        audit.log_decision(ev)
        return ToolCallResponse(event_id=ev.id, decision=decision, reason=ev.reason, risk=rs,
                                intent_result=ev.intent_result, approval_id=approval_id, result=result)

    # 0. unknown tool
    if req.tool not in TOOLS:
        return finish(Decision.BLOCK, f"Unknown tool '{req.tool}'.")

    # 1. RBAC
    ok, why = check_tool_permission(role, req.tool)
    if not ok:
        return finish(Decision.BLOCK, why)

    # 2. agent already quarantined?
    contained, why = _safe(lambda: containment.is_contained(req.agent_id), lambda m: (False, m), "containment")
    if contained:
        return finish(Decision.BLOCK, why)

    # 3. intent
    ev.intent_result, intent_reason = verify_intent(req.task_id, {"tool": req.tool, "params": req.params})
    reasons.append(f"Intent {ev.intent_result.value}: {intent_reason}")

    # 4. canary (M3) - a touched canary is proof of compromise
    hit, _, why = _safe(lambda: canary.check(ev), lambda m: (False, None, m), "canary")
    if hit:
        return finish(Decision.CONTAIN, f"{why}. " + " ".join(reasons))

    # 5. risk + chains (M2)
    history = audit.query_events(task_id=req.task_id, limit=50)
    rs = _safe(lambda: risk.score(ev, {"intent_result": ev.intent_result,
                                       "intent_reason": intent_reason, "history": history}),
               lambda m: RiskScore(score=100, level=RiskLevel.CRITICAL, reason=m), "risk")
    reasons.append(f"Risk {rs.level.value} ({rs.score:.0f}): {rs.reason}")
    is_chain, why = _safe(lambda: chains.detect_chain(req.task_id, ev, history), lambda m: (False, m), "chains")
    if is_chain:
        return finish(Decision.CONTAIN, f"Attack chain detected: {why}. " + " ".join(reasons))

    # 6. policy floor (checked before the risk-based decision; risk.py cannot loosen it)
    msg = " ".join(reasons)
    sensitive, why = is_sensitive(req.params)
    if sensitive and ev.intent_result == IntentResult.DRIFT:
        return finish(Decision.BLOCK, f"Policy: out-of-scope access to sensitive resource ({why}). {msg}")
    if sensitive and ev.taint:
        return finish(Decision.BLOCK, f"Policy: untrusted content accessing sensitive resource ({why}). {msg}")
    if ev.taint and req.tool in EGRESS_TOOLS:
        if req.tool == "http_get" and ev.intent_result == IntentResult.MATCH:
            # Floor is ESCALATE here; a CRITICAL risk score may still tighten it to BLOCK.
            if rs.level == RiskLevel.CRITICAL:
                return finish(Decision.BLOCK, f"Policy: tainted request to in-scope domain, blocked by CRITICAL risk. {msg}")
            return finish(Decision.ESCALATE, f"Policy: tainted request to in-scope domain needs approval. {msg}")
        return finish(Decision.BLOCK, f"Policy: untrusted content attempting data egress via '{req.tool}'. {msg}")

    # 7. risk-based decision
    if ev.intent_result == IntentResult.VIOLATION or rs.level == RiskLevel.CRITICAL:
        return finish(Decision.BLOCK, f"Blocked. {msg}")
    if ev.intent_result == IntentResult.DRIFT or rs.level == RiskLevel.HIGH:
        return finish(Decision.ESCALATE, f"Needs human approval. {msg}")
    return finish(Decision.ALLOW, f"Allowed. {msg}")
