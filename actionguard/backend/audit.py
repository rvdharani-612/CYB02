"""Audit log. Owner: M1. Append-only record of every decision.
SQLite is the source of truth. If GOOGLE_CLOUD_PROJECT is set, each event is also sent to Google Cloud
Logging (log "actionguard-audit") in the background; a Cloud Logging failure never fails a request."""
import hashlib
import json
import logging
import os
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Optional

from db import dumps, execute, get_conn, rows
from models import ActionEvent, ProvenanceEdge, ProvenanceNode

# ---------------- Tamper-evident ledger: SHA-256 hash chain over events ----------------
# Each event stores chain_hash = sha256(previous chain_hash + canonical JSON of its fields), in insertion
# order. verify_chain() recomputes the chain, so any later change to a logged event (or a deleted or
# reordered one) breaks it from that point on. Insertion order, not ts order: ts is taken when a decision
# starts, so two overlapping requests can be written out of ts order.
# Version 1 rows (logged before the role / explanation columns existed) hash the first 16 fields; version 2
# rows also hash role, risk_factors and trace, so the "why this decision" record is tamper-evident too.
LEDGER_FIELDS_V1 = ("id", "ts", "task_id", "agent_id", "user_id", "tool", "params", "inputs", "provenance_ref",
                    "risk_score", "risk_level", "intent_result", "decision", "reason", "taint", "latency_ms")
LEDGER_FIELDS = LEDGER_FIELDS_V1 + ("role", "risk_factors", "trace")
LEDGER_VERSION = 2
FIELDS_BY_VERSION = {1: LEDGER_FIELDS_V1, 2: LEDGER_FIELDS}
GENESIS_HASH = "0" * 64
_LEDGER_LOCK = threading.Lock()     # one writer at a time, so each event chains onto the true previous one


def chain_hash(prev_hash: str, row: dict, version: int = LEDGER_VERSION) -> str:
    canonical = json.dumps([row[f] for f in FIELDS_BY_VERSION[version]], separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256((prev_hash + canonical).encode()).hexdigest()


def _last_hash(conn) -> str:
    r = conn.execute("SELECT chain_hash FROM events WHERE chain_hash IS NOT NULL ORDER BY rowid DESC LIMIT 1").fetchone()
    return r["chain_hash"] if r else GENESIS_HASH


def log_decision(event: ActionEvent) -> str:
    row = dict(zip(LEDGER_FIELDS, (
        event.id, event.ts, event.task_id, event.agent_id, event.user_id, event.tool,
        dumps(event.params), dumps(event.inputs), event.provenance_ref,
        event.risk_score, event.risk_level.value, event.intent_result.value if event.intent_result else None,
        event.decision.value, event.reason, int(event.taint), event.latency_ms,
        event.role, dumps([f.model_dump() for f in event.risk_factors]), dumps(event.trace))))
    with _LEDGER_LOCK, get_conn() as conn:
        row_hash = chain_hash(_last_hash(conn), row)
        conn.execute(f"INSERT INTO events ({', '.join(LEDGER_FIELDS)}, chain_hash, chain_v) "
                     f"VALUES ({', '.join('?' * (len(LEDGER_FIELDS) + 2))})",
                     (*row.values(), row_hash, LEDGER_VERSION))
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
        "taint": event.taint, "latency_ms": event.latency_ms, "role": event.role,
        "stage": (event.trace or {}).get("stage"),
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


def seal_unchained_events() -> str:
    """Give a chain hash to events logged before the ledger existed (startup, after the migration).
    They are sealed as they are now; from then on any change to them is detected."""
    with _LEDGER_LOCK, get_conn() as conn:
        todo = conn.execute("SELECT rowid, * FROM events WHERE chain_hash IS NULL ORDER BY rowid").fetchall()
        if not todo:
            return "Ledger: every event already sealed"
        prev = GENESIS_HASH
        for r in conn.execute("SELECT rowid, * FROM events ORDER BY rowid").fetchall():
            version = r["chain_v"] or 1
            h = r["chain_hash"] or chain_hash(prev, dict(r), version)
            if r["chain_hash"] is None:
                conn.execute("UPDATE events SET chain_hash=?, chain_v=? WHERE rowid=?", (h, version, r["rowid"]))
            prev = h
    return f"Ledger: sealed {len(todo)} event(s) logged before hash chaining"


def verify_chain() -> dict:
    """Recompute the hash chain over all events and compare it with the stored hashes."""
    prev, count = GENESIS_HASH, 0
    for r in rows("SELECT * FROM events ORDER BY rowid"):
        count += 1
        if r["chain_hash"] is None:
            return {"valid": False, "head_hash": prev, "count": count, "first_invalid": r["id"],
                    "reason": f"Event {r['id']} has no chain hash (logged outside audit.log_decision)"}
        version = r["chain_v"] or 1
        if version not in FIELDS_BY_VERSION:
            return {"valid": False, "head_hash": prev, "count": count, "first_invalid": r["id"],
                    "reason": f"Event {r['id']} has an unknown ledger version {version!r}"}
        expected = chain_hash(prev, r, version)
        if expected != r["chain_hash"]:
            return {"valid": False, "head_hash": prev, "count": count, "first_invalid": r["id"],
                    "reason": f"Event {r['id']} (event {count} in the ledger) was changed, removed or reordered "
                              f"after it was logged; the chain breaks there"}
        prev = r["chain_hash"]
    return {"valid": True, "head_hash": prev, "count": count, "first_invalid": None,
            "reason": f"Ledger verified: {count} event(s), SHA-256 chain intact" if count
                      else "Ledger verified: no events yet"}


def get_event(event_id: str) -> Optional[dict]:
    r = rows("SELECT * FROM events WHERE id=?", (event_id,))
    return _decode(r[0]) if r else None


def _decode(r: dict) -> dict:
    r["params"] = json.loads(r["params"] or "{}")
    r["inputs"] = json.loads(r["inputs"] or "[]")
    r["taint"] = bool(r["taint"])
    r["risk_factors"] = json.loads(r.get("risk_factors") or "[]")
    r["trace"] = json.loads(r.get("trace") or "{}")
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
