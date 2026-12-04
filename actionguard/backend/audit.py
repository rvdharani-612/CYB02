"""Audit ledger and provenance graph. Owner: M1.

The ledger is append-only and tamper-evident: every event stores a SHA-256 chain hash. SQLite is the
source of truth; if ``GOOGLE_CLOUD_PROJECT`` is set, each event is also sent to Google Cloud Logging
(log "actionguard-audit") in the background, and a Cloud Logging failure never fails a request.
Every query here is a static string with ``?`` parameters.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from db import dumps, execute, get_conn, rows
from logconfig import get_logger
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
LEDGER_FIELDS = (*LEDGER_FIELDS_V1, "role", "risk_factors", "trace")
LEDGER_VERSION = 2
FIELDS_BY_VERSION = {1: LEDGER_FIELDS_V1, 2: LEDGER_FIELDS}
GENESIS_HASH = "0" * 64
INSERT_EVENT_SQL = (
    "INSERT INTO events (id, ts, task_id, agent_id, user_id, tool, params, inputs, provenance_ref, risk_score, "
    "risk_level, intent_result, decision, reason, taint, latency_ms, role, risk_factors, trace, chain_hash, "
    "chain_v) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
)
_LEDGER_LOCK = threading.Lock()     # one writer at a time, so each event chains onto the true previous one
_log = get_logger("audit")


def chain_hash(prev_hash: str, row: dict[str, Any] | sqlite3.Row, version: int = LEDGER_VERSION) -> str:
    """sha256(previous hash + canonical JSON of the row's ledger fields for this version)."""
    canonical = json.dumps([row[f] for f in FIELDS_BY_VERSION[version]], separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256((prev_hash + canonical).encode()).hexdigest()


def _last_hash(conn: sqlite3.Connection) -> str:
    r = conn.execute("SELECT chain_hash FROM events WHERE chain_hash IS NOT NULL "
                     "ORDER BY rowid DESC LIMIT 1").fetchone()
    return str(r["chain_hash"]) if r else GENESIS_HASH


def log_decision(event: ActionEvent) -> str:
    """Append one event to the ledger (chained onto the previous one) and queue it for Cloud Logging."""
    row = dict(zip(LEDGER_FIELDS, (
        event.id, event.ts, event.task_id, event.agent_id, event.user_id, event.tool,
        dumps(event.params), dumps(event.inputs), event.provenance_ref,
        event.risk_score, event.risk_level.value, event.intent_result.value if event.intent_result else None,
        event.decision.value, event.reason, int(event.taint), event.latency_ms,
        event.role, dumps([f.model_dump() for f in event.risk_factors]), dumps(event.trace)), strict=True))
    with _LEDGER_LOCK, get_conn() as conn:
        row_hash = chain_hash(_last_hash(conn), row)
        conn.execute(INSERT_EVENT_SQL, (*row.values(), row_hash, LEDGER_VERSION))
    cloud = export_to_cloud_logging(event)
    return f"Logged {event.decision.value} for {event.tool} ({event.id}){cloud}"


# ---------------- Optional: Google Cloud Logging ----------------
CLOUD_LOG_NAME = "actionguard-audit"
SEVERITY = {"ALLOW": "INFO", "ESCALATE": "NOTICE", "RECOVER": "NOTICE", "BLOCK": "WARNING", "CONTAIN": "CRITICAL"}
_CLOUD_POOL = ThreadPoolExecutor(max_workers=1, thread_name_prefix="actionguard-cloud-logging")  # 1 worker keeps order
_cloud_logger: Any = None


def _get_cloud_logger(project: str) -> Any:
    global _cloud_logger
    if _cloud_logger is None:
        import google.cloud.logging  # imported lazily: SQLite-only installs don't need it
        _cloud_logger = google.cloud.logging.Client(project=project).logger(CLOUD_LOG_NAME)
    return _cloud_logger


def cloud_log_entry(event: ActionEvent) -> dict[str, Any]:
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


def _send_to_cloud(project: str, payload: dict[str, Any], severity: str) -> None:
    try:
        _get_cloud_logger(project).log_struct(payload, severity=severity)
    except Exception as e:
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
    except Exception as e:
        return f"; Cloud Logging skipped ({type(e).__name__})"


def flush_cloud_logging(timeout: float = 5.0) -> None:
    """Wait until every queued Cloud Logging export has run (used by tests and on shutdown)."""
    _CLOUD_POOL.submit(lambda: None).result(timeout=timeout)


def seal_unchained_events() -> str:
    """Give a chain hash to events logged before the ledger existed (startup, after the migration).

    They are sealed as they are now; from then on any change to them is detected.
    """
    with _LEDGER_LOCK, get_conn() as conn:
        todo = conn.execute("SELECT rowid FROM events WHERE chain_hash IS NULL LIMIT 1").fetchone()
        if not todo:
            return "Ledger: every event already sealed"
        prev, sealed = GENESIS_HASH, 0
        for r in conn.execute("SELECT rowid, * FROM events ORDER BY rowid").fetchall():
            version = r["chain_v"] or 1
            h = r["chain_hash"] or chain_hash(prev, r, version)
            if r["chain_hash"] is None:
                conn.execute("UPDATE events SET chain_hash=?, chain_v=? WHERE rowid=?", (h, version, r["rowid"]))
                sealed += 1
            prev = h
    return f"Ledger: sealed {sealed} event(s) logged before hash chaining"


def verify_chain() -> dict[str, Any]:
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
        if chain_hash(prev, r, version) != r["chain_hash"]:
            return {"valid": False, "head_hash": prev, "count": count, "first_invalid": r["id"],
                    "reason": f"Event {r['id']} (event {count} in the ledger) was changed, removed or reordered "
                              f"after it was logged; the chain breaks there"}
        prev = r["chain_hash"]
    return {"valid": True, "head_hash": prev, "count": count, "first_invalid": None,
            "reason": f"Ledger verified: {count} event(s), SHA-256 chain intact" if count
                      else "Ledger verified: no events yet"}


def get_event(event_id: str) -> dict[str, Any] | None:
    """One decoded event, or None."""
    r = rows("SELECT * FROM events WHERE id=?", (event_id,))
    return _decode(r[0]) if r else None


def _decode(r: dict[str, Any]) -> dict[str, Any]:
    r["params"] = json.loads(r["params"] or "{}")
    r["inputs"] = json.loads(r["inputs"] or "[]")
    r["taint"] = bool(r["taint"])
    r["risk_factors"] = json.loads(r.get("risk_factors") or "[]")
    r["trace"] = json.loads(r.get("trace") or "{}")
    return r


# Two static queries: by task (uses idx_events_task) or by time (uses idx_events_ts). The optional
# filters are `? IS NULL OR col = ?` terms, so no SQL text is ever built from request values.
_EVENTS_BY_TASK_SQL = ("SELECT * FROM events WHERE task_id=? AND ts>=? "
                       "AND (? IS NULL OR decision=?) AND (? IS NULL OR tool=?) AND (? IS NULL OR agent_id=?) "
                       "ORDER BY ts DESC LIMIT ?")
_EVENTS_SQL = ("SELECT * FROM events WHERE ts>=? "
               "AND (? IS NULL OR decision=?) AND (? IS NULL OR tool=?) AND (? IS NULL OR agent_id=?) "
               "ORDER BY ts DESC LIMIT ?")


def query_events(task_id: str | None = None, decision: str | None = None,
                 tool: str | None = None, agent_id: str | None = None,
                 since: float | None = None, limit: int = 200) -> list[dict[str, Any]]:
    """Decoded events, newest first, optionally filtered by task, decision, tool, agent and time."""
    filters = (decision or None, decision, tool or None, tool, agent_id or None, agent_id)
    if task_id:
        found = rows(_EVENTS_BY_TASK_SQL, (task_id, since or 0, *filters, limit))
    else:
        found = rows(_EVENTS_SQL, (since or 0, *filters, limit))
    return [_decode(r) for r in found]


# ---------------- provenance graph ----------------
def add_node(node: ProvenanceNode) -> str:
    """Insert (or replace) one provenance node."""
    execute("INSERT OR REPLACE INTO provenance_nodes VALUES (?,?,?,?,?,?,?,?,?)",
            (node.id, node.ts, node.task_id, node.type, node.label, int(node.tainted),
             node.source, node.decision, node.reason))
    return f"Provenance node {node.type} {node.id} recorded"


def add_edge(edge: ProvenanceEdge) -> str:
    """Insert one provenance edge."""
    execute("INSERT INTO provenance_edges (ts, task_id, from_id, to_id, relation) VALUES (?,?,?,?,?)",
            (edge.ts, edge.task_id, edge.from_id, edge.to_id, edge.relation))
    return f"Provenance edge {edge.from_id} -{edge.relation}-> {edge.to_id} recorded"


def _node(r: dict[str, Any]) -> dict[str, Any]:
    r["tainted"] = bool(r["tainted"])
    return r


def get_nodes(ids: list[str]) -> dict[str, dict[str, Any]]:
    """The provenance nodes with these ids (one query; unknown ids are skipped)."""
    if not ids:
        return {}
    found = rows("SELECT * FROM provenance_nodes WHERE id IN (SELECT value FROM json_each(?))", (json.dumps(ids),))
    return {r["id"]: _node(r) for r in found}


def graph(task_id: str | None = None, since: float | None = None, limit: int = 5000) -> dict[str, Any]:
    """Nodes and edges for one task, or for every task since a timestamp (two queries either way).

    Edges are only returned when both ends are in the returned node set.
    """
    if task_id:
        nodes = rows("SELECT * FROM provenance_nodes WHERE task_id=? ORDER BY ts LIMIT ?", (task_id, limit))
        edges = rows("SELECT from_id, to_id, relation, task_id, ts FROM provenance_edges WHERE task_id=? "
                     "ORDER BY id", (task_id,))
    else:
        nodes = rows("SELECT * FROM provenance_nodes WHERE ts>=? ORDER BY ts LIMIT ?", (since or 0, limit))
        edges = rows("SELECT from_id, to_id, relation, task_id, ts FROM provenance_edges WHERE ts>=? "
                     "ORDER BY id", (since or 0,))
    nodes = [_node(n) for n in nodes]
    ids = {n["id"] for n in nodes}
    edges = [e for e in edges if e["from_id"] in ids and e["to_id"] in ids]
    tainted = sum(n["tainted"] for n in nodes)
    scope = f"task {task_id}" if task_id else "all tasks in the window"
    return {"nodes": nodes, "edges": edges,
            "reason": f"{len(nodes)} nodes, {len(edges)} edges, {tainted} tainted, for {scope}"}
