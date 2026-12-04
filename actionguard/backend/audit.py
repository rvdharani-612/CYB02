"""Audit log. Owner: M1. Append-only record of every decision."""
import json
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
    return f"Logged {event.decision.value} for {event.tool} ({event.id})"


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
