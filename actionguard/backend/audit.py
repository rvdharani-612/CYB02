"""Audit log. Owner: M1. Append-only record of every decision.
SQLite is the source of truth. If GOOGLE_CLOUD_PROJECT is set, each event is also sent to Google Cloud
Logging (log "actionguard-audit") in the background; a Cloud Logging failure never fails a request."""
import json
import logging
import os
from concurrent.futures import ThreadPoolExecutor
from typing import Optional

from db import dumps, execute, rows
from models import ActionEvent, ProvenanceEdge, ProvenanceNode


def log_decision(event: ActionEvent) -> str:
    execute(
        "INSERT INTO events (id, ts, task_id, agent_id, user_id, tool, params, inputs, provenance_ref, "
        "risk_score, risk_level, intent_result, decision, reason, taint, latency_ms) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (event.id, event.ts, event.task_id, event.agent_id, event.user_id, event.tool,
         dumps(event.params), dumps(event.inputs), event.provenance_ref,
         event.risk_score, event.risk_level.value, event.intent_result.value if event.intent_result else None,
         event.decision.value, event.reason, int(event.taint), event.latency_ms),
    )
    cloud = export_to_cloud_logging(event)
    return f"Logged {event.decision.value} for {event.tool} ({event.id}){cloud}"


# ---------------- Optional: Google Cloud Logging ----------------
CLOUD_LOG_NAME = "actionguard-audit"
SEVERITY = {"ALLOW": "INFO", "ESCALATE": "NOTICE", "RECOVER": "NOTICE", "BLOCK": "WARNING", "CONTAIN": "CRITICAL"}
_CLOUD_POOL = ThreadPoolExecutor(max_workers=1, thread_name_prefix="actionguard-cloud-logging")  # 1 worker keeps order
_cloud_logger = None
_log = logging.getLogger("actionguard.audit")


def _get_cloud_logger(project: str):
    global _cloud_logger
    if _cloud_logger is None:
        import google.cloud.logging   # imported lazily: SQLite-only installs don't need it
        _cloud_logger = google.cloud.logging.Client(project=project).logger(CLOUD_LOG_NAME)
    return _cloud_logger


def cloud_log_entry(event: ActionEvent) -> dict:
    """The structured payload sent to Cloud Logging. Param values are truncated to 200 characters."""
    return {
        "event_id": event.id, "ts": event.ts, "task_id": event.task_id, "agent_id": event.agent_id,
        "user_id": event.user_id, "tool": event.tool,
        "params": {k: str(v)[:200] for k, v in (event.params or {}).items()},
        "inputs": event.inputs, "decision": event.decision.value, "reason": event.reason,
        "risk_score": event.risk_score, "risk_level": event.risk_level.value,
        "intent_result": event.intent_result.value if event.intent_result else None,
        "taint": event.taint, "latency_ms": event.latency_ms,
    }


def _send_to_cloud(project: str, payload: dict, severity: str) -> None:
    try:
        _get_cloud_logger(project).log_struct(payload, severity=severity)
    except Exception as e:  # noqa: BLE001 - logging must never break the guard
        _log.warning("Cloud Logging export failed for %s: %s", payload.get("event_id"), e)


def export_to_cloud_logging(event: ActionEvent) -> str:
    """Queue the event for Cloud Logging if GOOGLE_CLOUD_PROJECT is set. Never raises, never blocks."""
    project = os.environ.get("GOOGLE_CLOUD_PROJECT")
    if not project:
        return ""
    try:
        _CLOUD_POOL.submit(_send_to_cloud, project, cloud_log_entry(event),
                           SEVERITY.get(event.decision.value, "DEFAULT"))
        return "; queued for Cloud Logging"
    except Exception as e:  # noqa: BLE001
        return f"; Cloud Logging skipped ({type(e).__name__})"


def flush_cloud_logging(timeout: float = 5.0) -> None:
    """Wait until every queued Cloud Logging export has run (used by tests and on shutdown)."""
    _CLOUD_POOL.submit(lambda: None).result(timeout=timeout)


def get_event(event_id: str) -> Optional[dict]:
    r = rows("SELECT * FROM events WHERE id=?", (event_id,))
    return _decode(r[0]) if r else None


def _decode(r: dict) -> dict:
    r["params"] = json.loads(r["params"] or "{}")
    r["inputs"] = json.loads(r["inputs"] or "[]")
    r["taint"] = bool(r["taint"])
    return r


def query_events(task_id: Optional[str] = None, decision: Optional[str] = None,
                 tool: Optional[str] = None, agent_id: Optional[str] = None,
                 since: Optional[float] = None, limit: int = 200) -> list[dict]:
    sql, args = "SELECT * FROM events WHERE 1=1", []
    for col, val in (("task_id", task_id), ("decision", decision), ("tool", tool), ("agent_id", agent_id)):
        if val:
            sql += f" AND {col}=?"
            args.append(val)
    if since:
        sql += " AND ts>=?"
        args.append(since)
    sql += " ORDER BY ts DESC LIMIT ?"
    args.append(limit)
    return [_decode(r) for r in rows(sql, tuple(args))]


# ---------------- provenance graph ----------------
def add_node(node: ProvenanceNode) -> str:
    execute("INSERT OR REPLACE INTO provenance_nodes VALUES (?,?,?,?,?,?,?,?,?)",
            (node.id, node.ts, node.task_id, node.type, node.label, int(node.tainted),
             node.source, node.decision, node.reason))
    return f"Provenance node {node.type} {node.id} recorded"


def add_edge(edge: ProvenanceEdge) -> str:
    execute("INSERT INTO provenance_edges (ts, task_id, from_id, to_id, relation) VALUES (?,?,?,?,?)",
            (edge.ts, edge.task_id, edge.from_id, edge.to_id, edge.relation))
    return f"Provenance edge {edge.from_id} -{edge.relation}-> {edge.to_id} recorded"


def _node(r: dict) -> dict:
    r["tainted"] = bool(r["tainted"])
    return r


def get_nodes(ids: list[str]) -> dict[str, dict]:
    if not ids:
        return {}
    marks = ",".join("?" * len(ids))
    return {r["id"]: _node(r) for r in rows(f"SELECT * FROM provenance_nodes WHERE id IN ({marks})", tuple(ids))}


def graph(task_id: Optional[str] = None, since: Optional[float] = None, limit: int = 5000) -> dict:
    """Nodes + edges for one task, or for every task since a timestamp.
    Edges are only returned when both ends are in the returned node set."""
    where, args = ("task_id=?", (task_id,)) if task_id else ("ts>=?", (since or 0,))
    nodes = [_node(r) for r in rows(f"SELECT * FROM provenance_nodes WHERE {where} ORDER BY ts LIMIT ?",
                                    args + (limit,))]
    ids = {n["id"] for n in nodes}
    edges = [e for e in rows(f"SELECT from_id, to_id, relation, task_id, ts FROM provenance_edges "
                             f"WHERE {where} ORDER BY id", args)
             if e["from_id"] in ids and e["to_id"] in ids]
    tainted = sum(n["tainted"] for n in nodes)
    scope = f"task {task_id}" if task_id else "all tasks in the window"
    return {"nodes": nodes, "edges": edges,
            "reason": f"{len(nodes)} nodes, {len(edges)} edges, {tainted} tainted, for {scope}"}
