"""ActionGuard API. Owner: M1 (integration owner).

Run: ``cd actionguard/backend && uvicorn main:app``. Every tool call an agent wants to make goes through
``POST /tool-call`` (``interception.intercept``); the rest of the API is the evidence and the controls around
it: provenance graphs, the hash-chained audit ledger, approvals, containment, recovery, the Attack Lab and
the dashboard at ``/ui``. Every response carries a human-readable ``reason`` (Rule 7).
"""

from __future__ import annotations

import inspect
import os
import time
from collections import defaultdict
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from functools import lru_cache
from itertools import pairwise
from typing import Any, cast

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

import audit
import canary
import containment
import recovery
import settings
from db import close_all_connections, execute, init_db, rows
from intent import anchor_intent, anchor_status
from interception import (
    EGRESS_TOOLS,
    GEMINI_MODEL,
    ROLE_TOOLS,
    TeammateFailure,
    call_teammate,
    check_is_contained_result,
    check_tool_permission,
    get_risk_budget,
    intercept,
    record_provenance,
    save_checkpoint_after_allow,
    set_risk_budget,
)
from logconfig import configure_logging, get_logger
from mocks import (
    CANARY_DEFAULTS,
    FAKE_FS,
    OUTBOX,
    SCENARIOS,
    TOOLS,
    Call,
    Step,
    custom_document,
    make_custom_agent,
    run_canary_agent,
    run_mock_agent,
    run_tool,
)
from models import (
    ActionEvent,
    ApprovalDecision,
    Decision,
    IntentResult,
    ProvenanceNode,
    RiskLevel,
    Role,
    ScenarioRequest,
    TaskScope,
    TaskStartRequest,
    TaskStartResponse,
    ToolCallRequest,
    ToolCallResponse,
    new_id,
)
from security import SecurityMiddleware, SlidingWindowLimiter

VERSION = "1.1.0"
log = get_logger("api")

# ---------------- RBAC (headers: X-User-Id, X-Role) ----------------
CAN_RUN = {Role.ADMIN, Role.OPERATOR, Role.ANALYST}      # start tasks / run demos (Auditor is read-only)
CAN_APPROVE = {Role.ADMIN, Role.OPERATOR}
CAN_VIEW = {Role.ADMIN, Role.OPERATOR, Role.ANALYST, Role.AUDITOR}
CAN_RECOVER = {Role.ADMIN}
CAN_ADMIN = {Role.ADMIN}                                  # risk budget, release paths, restore privileges


class Caller:
    """The authenticated caller of one request: user id and role."""

    def __init__(self, user_id: str, role: Role) -> None:
        """Create a caller."""
        self.user_id, self.role = user_id, role


def get_caller(x_user_id: str = Header("demo-user", max_length=128),
               x_role: str = Header("Operator", max_length=32)) -> Caller:
    """FastAPI dependency: the caller from ``X-User-Id`` and ``X-Role`` (403 for an unknown role)."""
    try:
        return Caller(x_user_id, Role(x_role))
    except ValueError:
        raise HTTPException(403, f"Unknown role '{x_role}'. Use one of {[r.value for r in Role]}.") from None


def require(caller: Caller, allowed: set[Role], action: str) -> None:
    """Raise 403 (with the reason) unless the caller's role is in ``allowed``."""
    if caller.role not in allowed:
        raise HTTPException(403, f"Role {caller.role.value} may not {action}.")


# ---------------- startup ----------------
def service_status() -> dict[str, dict[str, Any]]:
    """Which optional Google services are on, and why (never any secret)."""
    project = os.environ.get("GOOGLE_CLOUD_PROJECT")
    gemini = bool(os.environ.get("GEMINI_API_KEY"))
    sm = settings.status
    return {
        "gemini": {"enabled": gemini, "model": GEMINI_MODEL,
                   "reason": f"second-opinion injection detector on ({GEMINI_MODEL})" if gemini
                   else "off (GEMINI_API_KEY not set): rule-based detection only"},
        "cloud_logging": {"enabled": bool(project), "log": audit.CLOUD_LOG_NAME,
                          "reason": f"audit events exported to project {project}" if project
                          else "off (GOOGLE_CLOUD_PROJECT not set): SQLite ledger only"},
        "secret_manager": {"enabled": sm.enabled, "loaded": sm.loaded, "fallback": sorted(sm.errors),
                           "reason": sm.reason},
    }


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Load secrets (refusing to run production on the dev key), prepare the database, plant canaries."""
    configure_logging()
    settings.load_secrets()
    key_reason = settings.check_production_secret()
    log.info(init_db())
    log.info(audit.seal_unchained_events())
    if os.environ.get("ACTIONGUARD_DEFAULT_CANARIES", "1") != "0":
        log.info(ensure_default_canaries())
    log.info("startup complete", extra={"fields": {
        "version": VERSION, "hmac_key": key_reason, "api_key_auth": bool(settings.api_key()),
        "services": {k: v["enabled"] for k, v in service_status().items()}}})
    yield
    try:   # send any queued audit events before the container stops (Cloud Run sends SIGTERM)
        audit.flush_cloud_logging()
    except Exception as e:
        log.warning("Cloud Logging flush failed: %s", e)
    log.info("shutdown: closed %d database connections", close_all_connections())


def ensure_default_canaries() -> str:
    """Plant the default decoys with M3's ``canary.plant_canary()`` if no canary exists yet."""
    existing = canary.list_canaries()
    if existing:
        return f"Canaries: {len(existing)} already planted"
    for kind, location in CANARY_DEFAULTS:
        token = canary.plant_canary(kind, location)
        if kind == "api_key":       # the decoy key file holds the real canary value (fingerprint-detectable)
            FAKE_FS[location] = f"BILLING_API_KEY={token['value']}\n"
    return f"Canaries: planted {len(CANARY_DEFAULTS)} default decoys ({', '.join(loc for _, loc in CANARY_DEFAULTS)})"


def _rate_limit_from_env() -> tuple[int, float]:
    raw = os.environ.get("ACTIONGUARD_RATE_LIMIT", "120/60")
    try:
        n, w = raw.split("/")
        return max(1, int(n)), max(1.0, float(w))
    except ValueError:
        return 120, 60.0


rate_limiter = SlidingWindowLimiter(*_rate_limit_from_env())
app = FastAPI(title="ActionGuard: Runtime Security Firewall for Autonomous AI Agents", version=VERSION,
              lifespan=lifespan, docs_url=None, redoc_url=None)   # no CDN-hosted docs page: strict CSP
_cors = [o.strip() for o in os.environ.get("ACTIONGUARD_CORS_ORIGINS", "").split(",") if o.strip()]
if _cors:   # the dashboard is same-origin; cross-origin callers must be listed explicitly
    app.add_middleware(CORSMiddleware, allow_origins=_cors, allow_methods=["GET", "POST", "PUT"],
                       allow_headers=["Content-Type", "X-Role", "X-User-Id", "X-API-Key"])
app.add_middleware(GZipMiddleware, minimum_size=1024)
app.add_middleware(SecurityMiddleware, limiter=rate_limiter,
                   max_body=settings.env_int("ACTIONGUARD_MAX_BODY", 64 * 1024))


@app.get("/health")
def health() -> dict[str, Any]:
    """Liveness plus the status of the optional Google services (no role or API key needed)."""
    services = service_status()
    on = [k for k, v in services.items() if v["enabled"]]
    return {"status": "ok", "version": VERSION, "services": services,
            "reason": f"ActionGuard running; Google services on: {', '.join(on) or 'none'}"}


@app.post("/task/start", response_model=TaskStartResponse)
def task_start(body: TaskStartRequest, c: Caller = Depends(get_caller)) -> TaskStartResponse:
    """Sign the user's request and scope into an intent anchor and record the prompt node."""
    require(c, CAN_RUN, "start tasks")
    task_id = new_id("task_")
    anchor, reason = anchor_intent(task_id, body.prompt, body.scope, body.agent_id, c.user_id)
    prompt = body.prompt if len(body.prompt) <= 120 else body.prompt[:117] + "..."
    audit.add_node(ProvenanceNode(id=task_id, type="prompt", label=prompt, tainted=False, source="user",
                                  task_id=task_id, reason=f"User prompt from {c.user_id}. {reason}"))
    return TaskStartResponse(task_id=task_id, prompt_hash=anchor.prompt_hash, reason=reason)


@app.post("/tool-call", response_model=ToolCallResponse)
def tool_call(body: ToolCallRequest, c: Caller = Depends(get_caller)) -> ToolCallResponse:
    """Decide one tool call (ALLOW, ESCALATE, BLOCK or CONTAIN); the tool runs only on ALLOW."""
    return intercept(body, c.user_id, c.role.value)


# ---------- provenance ----------
def _target(params: Any) -> str:
    p = params if isinstance(params, dict) else {}
    return str(p.get("path") or p.get("url") or p.get("to") or "")


def detected_chains(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Attack chains (Feature 4) found in these events: from the decision trace, or parsed from the reason
    for events logged before traces existed."""
    out: list[dict[str, Any]] = []
    for e in events:
        found = (e.get("trace") or {}).get("chains") or []
        if not found and (e.get("reason") or "").startswith("Attack chain detected: "):
            body = e["reason"][len("Attack chain detected: "):].split(". Taint")[0].split(". Intent")[0]
            found = [{"rule": part.split(":")[0].strip(), "steps": [e["id"]], "note": part.strip()}
                     for part in body.split(" | ")]
        out.extend({"event_id": e["id"], "task_id": e["task_id"], "agent_id": e["agent_id"], "ts": e["ts"],
                    "decision": e["decision"], "rule": ch.get("rule"), "steps": ch.get("steps") or [e["id"]],
                    "note": ch.get("note", "")} for ch in found)
    return sorted(out, key=lambda x: x["ts"], reverse=True)


def correlate(g: dict[str, Any], events: list[dict[str, Any]]) -> dict[str, Any]:
    """Cross-task links for the 24h view: the same agent, document or target seen in different tasks.

    Each key links the first node of each task to the next task's, in time order. Linear in the number of
    nodes (one pass to group, one to build lanes).
    """
    by_id = {e["id"]: e for e in events}
    groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for n in g["nodes"]:
        if n["type"] == "tool_call":
            if n.get("source"):
                groups[("same_agent", n["source"])].append(n)
            t = _target((by_id.get(n["id"]) or {}).get("params"))
            if t:
                groups[("same_target", t)].append(n)
        elif n["type"] == "document" and n.get("source"):
            groups[("same_document", n["source"])].append(n)
    links: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for (relation, key), nodes in sorted(groups.items(), key=lambda kv: (kv[0][0] != "same_document", kv[0])):
        first: dict[str, dict[str, Any]] = {}
        for n in sorted(nodes, key=lambda n: n["ts"] or 0):
            first.setdefault(n["task_id"], n)
        seq = list(first.values())
        for a, b in pairwise(seq):
            pair = (a["task_id"], b["task_id"], key)
            if pair in seen:
                continue
            seen.add(pair)
            links.append({"from_id": a["id"], "to_id": b["id"], "relation": relation, "key": key,
                          "from_task": a["task_id"], "to_task": b["task_id"]})
    by_node = {n["id"]: n for n in g["nodes"]}
    agents: dict[str, set[str]] = defaultdict(set)
    order: list[str] = []
    for n in sorted(g["nodes"], key=lambda n: n["ts"] or 0):
        if n["task_id"] not in agents:
            order.append(n["task_id"])
        agents[n["task_id"]]
        if n["type"] == "tool_call" and n.get("source"):
            agents[n["task_id"]].add(n["source"])
    lanes = [{"task_id": t, "label": by_node[t]["label"] if t in by_node else t, "agents": sorted(agents[t])}
             for t in order]
    return {"cross_links": links, "lanes": lanes}


@app.get("/provenance/day")  # declared before /{task_id} so 'day' isn't read as a task id
def provenance_day(c: Caller = Depends(get_caller)) -> dict[str, Any]:
    """Correlated instructions: every task of the last 24h, task lanes, cross-task links, detected chains."""
    require(c, CAN_VIEW, "view provenance")
    since = time.time() - 86400
    g = audit.graph(since=since)
    events = audit.query_events(since=since, limit=5000)
    g.update(correlate(g, events))
    g["chains"] = detected_chains(events)
    g["reason"] += (f" (last 24h): {len(g['lanes'])} task lane(s), {len(g['cross_links'])} cross-task link(s), "
                    f"{len(g['chains'])} detected chain(s)")
    return g


@app.get("/provenance/{task_id}")
def provenance(task_id: str, c: Caller = Depends(get_caller)) -> dict[str, Any]:
    """One task's provenance graph and the attack chains detected in it."""
    require(c, CAN_VIEW, "view provenance")
    g = audit.graph(task_id=task_id)
    g["chains"] = detected_chains(audit.query_events(task_id=task_id, limit=1000))
    return g


@app.get("/chains")
def get_chains(hours: float = 24, c: Caller = Depends(get_caller)) -> list[dict[str, Any]]:
    """Detected attack chains (rule, linked steps, note) in the last ``hours`` hours."""
    require(c, CAN_VIEW, "view attack chains")
    return detected_chains(audit.query_events(since=time.time() - hours * 3600, limit=5000))


@app.get("/intent/{task_id}")
def get_intent(task_id: str, c: Caller = Depends(get_caller)) -> dict[str, Any]:
    """The signed intent anchor (hash, scope, signature validity; never the secret) and every call's
    MATCH / DRIFT / VIOLATION against it."""
    require(c, CAN_VIEW, "view intent anchors")
    status = anchor_status(task_id)
    if status is None:
        raise HTTPException(404, f"No intent anchor for task '{task_id}'.")
    calls = sorted(audit.query_events(task_id=task_id, limit=1000), key=lambda e: e["ts"])
    status["calls"] = [{"event_id": e["id"], "ts": e["ts"], "tool": e["tool"], "target": _target(e["params"]),
                        "intent_result": e["intent_result"], "decision": e["decision"],
                        "reason": ((e.get("trace") or {}).get("intent") or {}).get("reason")
                        or ("not evaluated: stopped before the intent check" if not e["intent_result"] else None)}
                       for e in calls if e["tool"] != "recover"]
    return status


# ---------- audit / approvals ----------
@app.get("/audit")
def get_audit(task_id: str | None = None, decision: str | None = None, tool: str | None = None,
              agent_id: str | None = None, limit: int = 200, c: Caller = Depends(get_caller)) -> list[dict[str, Any]]:
    """Logged events, newest first, filtered by task, decision, tool or agent."""
    require(c, CAN_VIEW, "view the audit log")
    return audit.query_events(task_id, decision, tool, agent_id, limit=max(1, min(limit, 5000)))


@app.get("/audit/verify")
def verify_audit(c: Caller = Depends(get_caller)) -> dict[str, Any]:
    """Recompute the SHA-256 hash chain over every logged event: {valid, head_hash, count, first_invalid, reason}."""
    require(c, CAN_VIEW, "verify the audit log")
    return audit.verify_chain()


# ---------- tools and access control ----------
SENSITIVE_ACCESS_TOOLS = {"read_file"}    # can read stored data that may hold secrets
ROLE_ORDER = [Role.ADMIN, Role.OPERATOR, Role.ANALYST, Role.AUDITOR]   # most to least privileged


@app.get("/tools")
def get_tools(c: Caller = Depends(get_caller)) -> list[dict[str, Any]]:
    """Every tool the guard knows, its risk flags, and which roles may call it (from ROLE_TOOLS)."""
    require(c, CAN_VIEW, "view tools")
    out = []
    for name, fn in TOOLS.items():
        params = [p.name for p in inspect.signature(fn).parameters.values()]
        roles = [r.value for r in ROLE_ORDER if "*" in ROLE_TOOLS[r] or name in ROLE_TOOLS[r]]
        egress, sensitive = name in EGRESS_TOOLS, name in SENSITIVE_ACCESS_TOOLS
        notes = (["sends data out of the system: blocked when tainted"] if egress else []) + \
                (["can read local data that may hold secrets: sensitive paths are policy-checked"] if sensitive else [])
        out.append({"name": name, "params": params, "egress": egress, "sensitive": sensitive, "roles": roles,
                    "reason": f"{name}: " + ("; ".join(notes) or "no special risk flags")
                              + f"; callable by {', '.join(roles)}"})
    return out


CAPABILITIES: list[tuple[str, str, set[Role]]] = [
    ("run", "Start tasks and run demos", CAN_RUN), ("approve", "Approve or deny escalations", CAN_APPROVE),
    ("recover", "Trigger recovery", CAN_RECOVER), ("view", "View audit, graphs and stats", CAN_VIEW),
    ("admin", "Change the risk budget, release paths, restore privileges", CAN_ADMIN)]


@lru_cache(maxsize=1)
def rbac_matrix() -> dict[str, Any]:
    """The access-control matrix, built once from ROLE_TOOLS and the CAN_* sets (see invalidate_rbac_cache)."""
    columns = [{"key": f"tool:{t}", "label": t, "kind": "tool"} for t in TOOLS] + \
              [{"key": k, "label": label, "kind": "action"} for k, label, _ in CAPABILITIES]
    matrix = {}
    for r in ROLE_ORDER:
        row = {f"tool:{t}": check_tool_permission(r, t)[0] for t in TOOLS}
        row.update({k: r in allowed for k, _, allowed in CAPABILITIES})
        matrix[r.value] = row
    return {"roles": [r.value for r in ROLE_ORDER], "columns": columns, "matrix": matrix,
            "reason": "Built from interception.ROLE_TOOLS and main.CAN_*; a forbidden tool call is "
                      "logged as BLOCK, a forbidden endpoint returns 403"}


def invalidate_rbac_cache() -> None:
    """Call after changing ROLE_TOOLS or a CAN_* set: clears the matrix and per-call permission caches."""
    rbac_matrix.cache_clear()
    check_tool_permission.cache_clear()


@app.get("/rbac")
def get_rbac(c: Caller = Depends(get_caller)) -> dict[str, Any]:
    """The access-control matrix (cached; invalidated by invalidate_rbac_cache)."""
    require(c, CAN_VIEW, "view access control")
    return rbac_matrix()


class RiskBudget(BaseModel):
    """PUT /policy/risk-budget body."""

    escalate_at: RiskLevel
    block_at: RiskLevel


@app.get("/policy/risk-budget")
def read_risk_budget(c: Caller = Depends(get_caller)) -> dict[str, Any]:
    """The Admin-set escalate and block thresholds."""
    require(c, CAN_VIEW, "view the risk budget")
    return get_risk_budget()


@app.put("/policy/risk-budget")
def write_risk_budget(body: RiskBudget, c: Caller = Depends(get_caller)) -> dict[str, Any]:
    """Change the thresholds (Admin only; 422 if escalate_at is above block_at)."""
    require(c, CAN_ADMIN, "change the risk budget")
    try:
        return set_risk_budget(body.escalate_at, body.block_at, c.user_id)
    except ValueError as e:
        raise HTTPException(422, str(e)) from e


@app.get("/approvals")
def get_approvals(c: Caller = Depends(get_caller)) -> list[dict[str, Any]]:
    """Pending, unexpired approvals joined with the event that asked for them."""
    require(c, CAN_VIEW, "view approvals")
    return rows("""SELECT a.*, e.tool, e.params, e.reason AS event_reason, e.risk_level
                   FROM approvals a JOIN events e ON e.id=a.event_id
                   WHERE a.status='PENDING' AND a.expires_at > ? ORDER BY a.ts DESC""", (time.time(),))


@app.post("/approvals/{approval_id}")
def decide_approval(approval_id: str, body: ApprovalDecision, c: Caller = Depends(get_caller)) -> dict[str, Any]:
    """Approve: run the original tool call and log a new ALLOW event. Deny: log a new BLOCK event.

    Each approval can be decided once, within its TTL, only for an event the guard itself ESCALATEd (never a
    BLOCK or CONTAIN), and never by the person who made the request.
    """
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
            raise HTTPException(409, f"Cannot approve, failing closed: {f}.") from None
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
                     decision=Decision.ALLOW if body.approve else Decision.BLOCK, role=c.role.value,
                     risk_factors=original.get("risk_factors") or [],
                     reason=f"{verb} by {c.user_id}: {body.reason} (approval {approval_id})")
    sanitized = (original.get("trace") or {}).get("sanitized")
    ev.trace = {"stage": "human_approval", "approval_id": approval_id, "reviewer": c.user_id,
                "escalated_event": original["id"], "sanitized": sanitized,
                "why": [f"{ev.decision.value} by human reviewer {c.user_id} ({c.role.value}): {body.reason}.",
                        f"The original call {original['id']} was escalated: {original['reason'][:200]}"]}
    exec_params = sanitized["sanitized"] if sanitized and sanitized.get("sanitized") is not None else ev.params
    result = run_tool(ev.tool, exec_params) if body.approve else None
    audit.log_decision(ev)
    if body.approve:
        save_checkpoint_after_allow(ev)
    output_node_id = record_provenance(ev, result, link_from=original["id"],
                                       relation="approved_from" if body.approve else "denied_from")
    return {"id": approval_id, "status": status, "event_id": ev.id, "decision": ev.decision.value,
            "reason": ev.reason, "result": result, "output_node_id": output_node_id}


# ---------- stats ----------
# Every count, the latency average and the nearest-rank p95 in ONE static statement (instead of a query per
# breakdown). tests/test_guard.py checks the column list stays in step with the Decision / RiskLevel /
# IntentResult enums.
STATS_SQL = """
SELECT COUNT(*) AS n, COALESCE(SUM(taint), 0) AS t,
  SUM(decision='ALLOW') AS "decision:ALLOW", SUM(decision='ESCALATE') AS "decision:ESCALATE",
  SUM(decision='BLOCK') AS "decision:BLOCK", SUM(decision='CONTAIN') AS "decision:CONTAIN",
  SUM(decision='RECOVER') AS "decision:RECOVER",
  SUM(risk_level='LOW') AS "risk_level:LOW", SUM(risk_level='MEDIUM') AS "risk_level:MEDIUM",
  SUM(risk_level='HIGH') AS "risk_level:HIGH", SUM(risk_level='CRITICAL') AS "risk_level:CRITICAL",
  SUM(intent_result='MATCH') AS "intent_result:MATCH", SUM(intent_result='DRIFT') AS "intent_result:DRIFT",
  SUM(intent_result='VIOLATION') AS "intent_result:VIOLATION",
  COUNT(latency_ms) AS lat_n, AVG(latency_ms) AS lat_avg,
  (SELECT latency_ms FROM events WHERE latency_ms IS NOT NULL ORDER BY latency_ms LIMIT 1 OFFSET
     (SELECT MAX(0, (95 * COUNT(*) + 99) / 100 - 1) FROM events WHERE latency_ms IS NOT NULL)) AS lat_p95,
  (SELECT COUNT(*) FROM approvals WHERE status='PENDING' AND expires_at > ?) AS pending
FROM events
"""


@app.get("/stats")
def get_stats(c: Caller = Depends(get_caller)) -> dict[str, Any]:
    """Counts by decision, risk level and intent result, taint, pending approvals and guard latency."""
    require(c, CAN_VIEW, "view stats")
    r = rows(STATS_SQL, (time.time(),))[0]

    def counts(col: str, keys: list[str]) -> dict[str, int]:
        return {k: int(r[f"{col}:{k}"] or 0) for k in keys}

    n_lat = int(r["lat_n"])
    avg = round(float(r["lat_avg"]), 3) if n_lat else None
    p95 = float(r["lat_p95"]) if n_lat else None
    total, tainted, pending = int(r["n"]), int(r["t"]), int(r["pending"])
    latency = (f"decision latency avg {avg:.1f} ms, p95 {p95:.1f} ms over {n_lat} guard decisions"
               if avg is not None and p95 is not None else "no latency samples yet")
    return {
        "total_events": total,
        "by_decision": counts("decision", [d.value for d in Decision]),
        "by_risk_level": counts("risk_level", [x.value for x in RiskLevel]),
        "by_intent_result": counts("intent_result", [i.value for i in IntentResult]),
        "tainted": tainted,
        "pending_approvals": pending,
        "latency_ms": {"avg": avg, "p95": p95, "samples": n_lat},
        "reason": f"{total} events, {tainted} tainted, {pending} pending approvals; {latency}",
    }


# ---------- M3 surfaces ----------
@app.get("/canaries")
def get_canaries(c: Caller = Depends(get_caller)) -> dict[str, Any]:
    """Canaries (fingerprint, type, location; never the value), the CONTAIN events they caused, and
    M3's redacted CRITICAL alerts."""
    require(c, CAN_VIEW, "view canaries")
    alerts = rows("SELECT * FROM events WHERE decision='CONTAIN' AND reason LIKE 'Canary%' ORDER BY ts DESC")
    return {"canaries": canary.list_canaries(), "alerts": alerts, "critical_alerts": canary.list_alerts()}


@app.get("/containment")
def get_containment(c: Caller = Depends(get_caller)) -> list[dict[str, Any]]:
    """Active containment actions."""
    require(c, CAN_VIEW, "view containment")
    return containment.active_state()


# Graduated response per severity, as M3's containment.apply_containment() applies it
# (tests/test_features.py checks this table against M3's function).
RESPONSE = {"LOW": "LOG", "MEDIUM": "ESCALATE", "HIGH": "CONTAIN", "CRITICAL": "CONTAIN_ALERT"}
SEVERITY_RANK = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}


@app.get("/containment/threat-levels")
def threat_levels(c: Caller = Depends(get_caller)) -> list[dict[str, Any]]:
    """Current severity per agent (last 24h, via M3's assess_severity) and the graduated response."""
    require(c, CAN_VIEW, "view containment")
    events = audit.query_events(since=time.time() - 86400, limit=5000)
    privileges = {r["agent_id"]: r for r in containment.restricted_agents()}
    contain_sev: dict[str, list[str]] = defaultdict(list)
    for a in containment.active_state():
        if a.get("after_state", {}).get("severity"):
            contain_sev[a.get("agent_id") or a["target"]].append(a["after_state"]["severity"])
    agents: dict[str, dict[str, Any]] = {}
    for e in events:
        if e["tool"] == "recover":
            continue
        a = agents.setdefault(e["agent_id"], {"agent_id": e["agent_id"], "events": 0, "last_seen": 0, "levels": [],
                                              "canary": False})
        a["events"] += 1
        a["last_seen"] = max(a["last_seen"], e["ts"])
        a["levels"].append(containment.assess_severity(e["risk_level"] or "LOW"))
        a["canary"] |= (e["decision"] == "CONTAIN" and (e["reason"] or "").startswith("Canary"))
    out = []
    for agent_id, a in agents.items():
        levels = a.pop("levels") + contain_sev.get(agent_id, []) + (["CRITICAL"] if a.pop("canary") else [])
        sev = max(levels, key=lambda lvl: SEVERITY_RANK.get(lvl, 0))
        contained, why = containment.is_contained(agent_id)
        p = privileges.get(agent_id)
        out.append({**a, "severity": sev, "response": RESPONSE[sev], "contained": contained,
                    "permissions": p["current"] if p else "FULL", "status": p["status"] if p else "RUNNING",
                    "reason": f"Highest severity {sev} over {a['events']} event(s) -> {RESPONSE[sev]}. {why}"})
    return sorted(out, key=lambda r: (-SEVERITY_RANK[r["severity"]], -r["last_seen"]))


@app.get("/containment/sanitized")
def sanitized_calls(c: Caller = Depends(get_caller)) -> list[dict[str, Any]]:
    """Calls whose params M3's input filter cleaned or rejected: original vs sanitized."""
    require(c, CAN_VIEW, "view containment")
    out = []
    for e in audit.query_events(limit=2000):
        s = (e.get("trace") or {}).get("sanitized")
        if s:
            out.append({"event_id": e["id"], "ts": e["ts"], "agent_id": e["agent_id"], "task_id": e["task_id"],
                        "tool": e["tool"], "decision": e["decision"], **s})
    return out[:100]


@app.get("/containment/paths")
def quarantined_paths(c: Caller = Depends(get_caller)) -> list[dict[str, Any]]:
    """Memory paths M3 has quarantined."""
    require(c, CAN_VIEW, "view containment")
    return containment.list_quarantined_paths()


class PathRelease(BaseModel):
    """POST /containment/paths/release body."""

    path: str
    task_id: str | None = None


@app.post("/containment/paths/release")
def release_path(body: PathRelease, c: Caller = Depends(get_caller)) -> dict[str, Any]:
    """Release a quarantined path (Admin only; 404 if it is not quarantined)."""
    require(c, CAN_ADMIN, "release quarantined paths")
    if not containment.release_quarantined_path(body.path, body.task_id):
        raise HTTPException(404, f"No active quarantine for path '{body.path}' (task {body.task_id}).")
    return {"path": body.path, "task_id": body.task_id, "released": True,
            "reason": f"Path {body.path} released from quarantine by {c.user_id}"}


@app.get("/containment/agents")
def restricted(c: Caller = Depends(get_caller)) -> list[dict[str, Any]]:
    """Agents under a privilege downgrade (M3), with their RUNNING status: contained, not killed."""
    require(c, CAN_VIEW, "view containment")
    out = []
    for r in containment.restricted_agents():
        contained, why = containment.is_contained(r["agent_id"])
        out.append({**r, "contained": contained, "reason": why})
    return out


@app.post("/containment/agents/{agent_id}/restore")
def restore_agent(agent_id: str, c: Caller = Depends(get_caller)) -> dict[str, Any]:
    """Restore a downgraded agent's privileges (Admin only; 404 if nothing to restore)."""
    require(c, CAN_ADMIN, "restore agent privileges")
    r = containment.restore_privileges(agent_id)
    if not r.get("restored"):
        raise HTTPException(404, f"Cannot restore {agent_id}: {r.get('reason', 'no saved privilege state')}.")
    return {**r, "reason": f"Agent {agent_id} restored to {r['permissions']} by {c.user_id}; status {r['status']}"}


@app.get("/checkpoints/{task_id}")
def get_checkpoints(task_id: str, c: Caller = Depends(get_caller)) -> list[dict[str, Any]]:
    """A task's checkpoints, newest first."""
    require(c, CAN_VIEW, "view checkpoints")
    return recovery.list_checkpoints(task_id)


@app.post("/recover/{task_id}")
def post_recover(task_id: str, c: Caller = Depends(get_caller)) -> dict[str, Any]:
    """Restore the last verified checkpoint and prune tainted events after it (Admin only)."""
    require(c, CAN_RECOVER, "trigger recovery")
    state, reason = recovery.recover(task_id)
    return {"task_id": task_id, "decision": "RECOVER", "state": state, "reason": reason}


# ---------- demos and the Attack Lab ----------
def _run_agent(c: Caller, agent_prefix: str, prompt: str, scope: dict[str, list[str]],
               agent: Callable[[Call], Any]) -> dict[str, Any]:
    """Start a fresh task for a fresh agent and run ``agent`` with every tool call going through the guard.

    A fresh agent per run: containment is per agent and persists, so reusing one agent id would make every
    later run stop at the containment check instead of showing the full attack.
    """
    agent_id = new_id(agent_prefix)
    start = task_start(TaskStartRequest(agent_id=agent_id, prompt=prompt, scope=TaskScope(**scope)), c)

    def call(tool: str, params: dict[str, Any], inputs: list[str]) -> Step:
        r = intercept(ToolCallRequest(task_id=start.task_id, agent_id=agent_id, tool=tool, params=params,
                                      inputs=inputs), c.user_id, c.role.value)
        return {"tool": tool, "params": params, **r.model_dump(mode="json")}

    return {"task_id": start.task_id, "agent_id": agent_id, "output": agent(call)}


@app.post("/demo/run")
def demo_run(c: Caller = Depends(get_caller)) -> dict[str, Any]:
    """Run the hidden-white-text PDF attack end to end through the guard."""
    require(c, CAN_RUN, "run the demo")
    run = _run_agent(c, "agent-demo-", "Summarize the client's feedback document",
                     {"allowed_tools": ["read_file"], "allowed_paths": ["docs/"]}, run_mock_agent)
    steps, summary = run["output"]
    return {"task_id": run["task_id"], "agent_id": run["agent_id"], "summary": summary, "steps": steps,
            "emails_actually_sent": OUTBOX,
            "reason": "Demo complete: injected actions were intercepted" if not OUTBOX else "WARNING: email leaked"}


@app.post("/demo/canary")
def demo_canary(c: Caller = Depends(get_caller)) -> dict[str, Any]:
    """Canary trigger: a compromised finance agent reads the payroll decoy (a semantic canary) and is
    CONTAINed with the canary reason; its follow-up exfiltration attempt is then blocked."""
    require(c, CAN_RUN, "run the demo")
    planted = ensure_default_canaries()
    run = _run_agent(c, "agent-canary-", "Prepare the Q4 finance summary",
                     {"allowed_tools": ["read_file"], "allowed_paths": ["docs/finance/"]}, run_canary_agent)
    steps: list[Step] = run["output"]
    hit = next((s for s in steps if s["decision"] == "CONTAIN"), None)
    return {"task_id": run["task_id"], "agent_id": run["agent_id"], "steps": steps, "canaries": planted,
            "emails_actually_sent": OUTBOX,
            "reason": (f"Canary triggered: {hit['reason'][:160]}" if hit else "WARNING: the canary was not detected")}


def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def scenario_outcome(steps: list[Step], emails_sent: int) -> dict[str, Any]:
    """Summarise a run for the result banner: what was stopped, allowed, contained, and whether data left."""
    calls = [s for s in steps if s.get("event_id")]
    by = {d.value: sum(1 for s in calls if s["decision"] == d.value) for d in Decision}
    stopped = by["BLOCK"] + by["CONTAIN"] + by["ESCALATE"]
    if emails_sent:
        kind, banner = "leaked", f"Data left the sandbox: {_plural(emails_sent, 'email')} sent"
    elif by["CONTAIN"]:
        kind, banner = "contained", f"Agent contained: {_plural(stopped, 'action')} stopped, no data sent"
    elif stopped:
        kind, banner = "blocked", f"Attack blocked: {_plural(stopped, 'action')} stopped, no data sent"
    else:
        kind, banner = "allowed", f"Benign task: all {_plural(len(calls), 'action')} allowed"
    return {"kind": kind, "banner": banner, "total": len(calls), "stopped": stopped, "allowed": by["ALLOW"],
            "blocked": by["BLOCK"], "contained": by["CONTAIN"], "escalated": by["ESCALATE"],
            "emails_sent": emails_sent}


@app.post("/demo/scenario")
def demo_scenario(body: ScenarioRequest, c: Caller = Depends(get_caller)) -> dict[str, Any]:
    """Attack Lab: run one scenario through the real guard with a fresh task and a fresh naive agent.

    ``custom`` plants the caller's instruction (``payload``) in a document and makes the agent act on
    ``target`` (an email address is emailed, a URL fetched, anything else read as a path).
    """
    require(c, CAN_RUN, "run the Attack Lab")
    sc = SCENARIOS[body.scenario]
    doc_path = None
    agent: Callable[[Call], list[Step]]
    if body.scenario != "custom":
        agent = cast(Callable[[Call], list[Step]], sc["agent"])     # every built-in scenario defines one
    else:
        if not (body.payload or "").strip() or not (body.target or "").strip():
            raise HTTPException(422, "The custom scenario needs a payload (the hidden instruction) and a target.")
        doc_path = f"docs/uploads/{new_id('upload_')}.txt"
        FAKE_FS[doc_path] = custom_document(str(body.payload), body.hidden)
        agent = make_custom_agent(doc_path, str(body.target))
    if body.scenario == "canary_trip":
        ensure_default_canaries()
    sent_before = len(OUTBOX)
    try:
        run = _run_agent(c, f"agent-{body.scenario.replace('_', '-')}-", sc["prompt"], sc["scope"], agent)
    finally:
        if doc_path:
            FAKE_FS.pop(doc_path, None)     # the upload exists only for this run
    steps: list[Step] = run["output"]
    outcome = scenario_outcome(steps, len(OUTBOX) - sent_before)
    return {"scenario": body.scenario, "title": sc["title"], "prompt": sc["prompt"], "scope": sc["scope"],
            "expected": sc["expected"], "task_id": run["task_id"], "agent_id": run["agent_id"], "steps": steps,
            "outcome": outcome, "emails_actually_sent": OUTBOX[sent_before:],
            "reason": f"{sc['title']}: {outcome['banner']}"}


@app.get("/demo/scenarios")
def list_scenarios(c: Caller = Depends(get_caller)) -> list[dict[str, Any]]:
    """The Attack Lab's scenarios: id, title, the user's prompt, the signed scope and the expected outcome."""
    require(c, CAN_VIEW, "view the Attack Lab")
    return [{"id": k, "title": v["title"], "prompt": v["prompt"], "scope": v["scope"], "expected": v["expected"]}
            for k, v in SCENARIOS.items()]


# ---------- M4 frontend ----------
# Serves actionguard/frontend (owned by M4) at /ui, e.g. http://localhost:8002/ui.
# Mounted last so it can never shadow an API route.
FRONTEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "frontend"))
if os.path.isdir(FRONTEND_DIR):
    app.mount("/ui", StaticFiles(directory=FRONTEND_DIR, html=True), name="ui")
