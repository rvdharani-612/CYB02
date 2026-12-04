"""Audit log. Owner: M1. Append-only record of every decision."""
import json
from typing import Optional

from db import dumps, execute, rows
from models import ActionEvent


def log_decision(event: ActionEvent) -> str:
    execute(
        "INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (event.id, event.ts, event.task_id, event.agent_id, event.user_id, event.tool,
         dumps(event.params), dumps(event.inputs), event.provenance_ref,
         event.risk_score, event.risk_level.value, event.intent_result.value,
         event.decision.value, event.reason, int(event.taint)),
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
