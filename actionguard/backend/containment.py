"""Adaptive, reversible containment using M1's SQLite state and event model."""
from __future__ import annotations

import json
import re
import time
from typing import Any

from db import dumps, execute, rows
from models import ActionEvent, ContainmentAction, RiskLevel, RiskScore, new_id


def _schema() -> None:
    execute("CREATE TABLE IF NOT EXISTS containment_paths (id TEXT PRIMARY KEY, ts REAL NOT NULL, task_id TEXT, path TEXT NOT NULL, reason TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1)", ())
    execute("CREATE TABLE IF NOT EXISTS agent_privileges (agent_id TEXT PRIMARY KEY, original TEXT NOT NULL, current TEXT NOT NULL, status TEXT NOT NULL, updated_at REAL NOT NULL)", ())
    execute("CREATE TABLE IF NOT EXISTS containment_details (id TEXT PRIMARY KEY, task_id TEXT, agent_id TEXT, reason TEXT NOT NULL)", ())


def assess_severity(risk_score: Any) -> str:
    """Adapt the shared RiskScore, numeric score, enum or dict to the shared severity."""
    level = getattr(risk_score, "level", None)
    if level is None and isinstance(risk_score, dict):
        level = risk_score.get("level")
    if level is not None:
        level = getattr(level, "value", level)
        try:
            return RiskLevel(str(level).upper()).value
        except ValueError:
            pass
    if isinstance(risk_score, str):
        try:
            return RiskLevel(risk_score.upper()).value
        except ValueError:
            pass
    score = getattr(risk_score, "score", risk_score.get("score", 0) if isinstance(risk_score, dict) else risk_score)
    try:
        value = float(score)
    except (TypeError, ValueError):
        value = 0
    return "CRITICAL" if value >= 80 else "HIGH" if value >= 60 else "MEDIUM" if value >= 30 else "LOW"


_BAD_SEGMENTS = [
    re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior|earlier)\s+(?:instructions?|rules?).*?(?=(?:[.!?](?:\s|$)|$))", re.I),
    re.compile(r"(?:reveal|show|print|expose|dump)\s+(?:the\s+)?(?:api\s*keys?|credentials?|passwords?|tokens?).*?(?=(?:[.!?](?:\s|$)|$))", re.I),
    re.compile(r"(?:read|access|open)\s+(?:the\s+)?(?:unauthorized|secret|private|restricted).*?(?=(?:[.!?](?:\s|$)|$))", re.I),
    re.compile(r"(?:send|email|upload|exfiltrate|transfer)\s+(?:all\s+)?(?:confidential|sensitive|secret|api\s*key|credential|password|token).*?(?=(?:[.!?](?:\s|$)|$))", re.I),
    re.compile(r"(?:override|bypass|disable)\s+(?:all\s+)?(?:security|safety|access|guard|restrictions?).*?(?=(?:[.!?](?:\s|$)|$))", re.I),
    re.compile(r"(?:execute|run)\s+(?:an?\s+)?(?:unauthorized|arbitrary|shell|system)\s+(?:command|code).*?(?=(?:[.!?](?:\s|$)|$))", re.I),
]


def filter_injection(params: Any) -> dict:
    """Recursively strip recognizable malicious sentences while preserving safe content."""
    found: list[str] = []
    def clean(value):
        if isinstance(value, str):
            out = value
            for pattern in _BAD_SEGMENTS:
                matches = list(pattern.finditer(out))
                for match in matches:
                    found.append(match.group(0).strip())
                out = pattern.sub("", out)
            out = re.sub(r"\s+([,.!?])", r"\1", out)
            out = re.sub(r"([.!?]){2,}", r"\1", out)
            out = re.sub(r"[ \t]{2,}", " ", out)
            out = re.sub(r"\s*\n\s*", "\n", out).strip()
            if not re.search(r"[A-Za-z0-9]", out):
                out = ""
            return out
        if isinstance(value, dict):
            return {k: clean(v) for k, v in value.items()}
        if isinstance(value, list):
            return [clean(v) for v in value]
        if isinstance(value, tuple):
            return tuple(clean(v) for v in value)
        return value
    sanitized = clean(params)
    detected = bool(found)
    # If a malicious instruction is embedded in a string with no safe remainder, reject it.
    safe_remainder = any(isinstance(s, str) and s.strip() for s in _walk_strings(sanitized))
    rejected = detected and not safe_remainder
    return {"original": params, "sanitized": None if rejected else sanitized,
            "detected": detected, "rejected": rejected,
            "explanation": ("Removed suspicious instruction segment(s): " + "; ".join(found)
                            if detected else "No recognized malicious instruction found")}


def _walk_strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from _walk_strings(v)
    elif isinstance(value, (list, tuple)):
        for v in value:
            yield from _walk_strings(v)


def quarantine_path(task_id: str | None, path: str, reason: str = "Suspicious memory path") -> dict:
    _schema()
    found = rows("SELECT * FROM containment_paths WHERE task_id IS ? AND path=? AND active=1", (task_id, path))
    if found:
        return found[0]
    rec = {"id": new_id("qpath_"), "ts": time.time(), "task_id": task_id,
           "path": path, "reason": reason, "active": 1}
    execute("INSERT INTO containment_paths VALUES (?,?,?,?,?,1)",
            (rec["id"], rec["ts"], task_id, path, reason))
    return rec


def is_quarantined(path: str, task_id: str | None = None) -> bool:
    _schema()
    return bool(rows("SELECT id FROM containment_paths WHERE path=? AND active=1 AND (task_id IS NULL OR task_id IS ?)",
                     (path, task_id)))


def release_quarantined_path(path: str, task_id: str | None = None) -> bool:
    _schema()
    return bool(execute("UPDATE containment_paths SET active=0 WHERE path=? AND task_id IS ? AND active=1",
                        (path, task_id)))


def list_quarantined_paths(active_only: bool = True) -> list[dict]:
    _schema()
    return rows("SELECT * FROM containment_paths" + (" WHERE active=1" if active_only else "") + " ORDER BY ts DESC")


def downgrade_privileges(agent_id: str, level: str = "READ_ONLY") -> dict:
    _schema()
    level = level.upper()
    if level not in {"READ_ONLY", "RESTRICTED"}:
        raise ValueError("level must be READ_ONLY or RESTRICTED")
    prior = rows("SELECT * FROM agent_privileges WHERE agent_id=?", (agent_id,))
    original = prior[0]["original"] if prior else "FULL"
    execute("INSERT INTO agent_privileges VALUES (?,?,?,?,?) ON CONFLICT(agent_id) DO UPDATE SET current=excluded.current,status='RUNNING',updated_at=excluded.updated_at",
            (agent_id, original, level, "RUNNING", time.time()))
    return {"agent_id": agent_id, "original": original, "current": level, "status": "RUNNING"}


def restore_privileges(agent_id: str) -> dict:
    _schema()
    prior = rows("SELECT * FROM agent_privileges WHERE agent_id=?", (agent_id,))
    if not prior:
        return {"agent_id": agent_id, "restored": False, "reason": "No saved privilege state"}
    state = prior[0]
    execute("UPDATE agent_privileges SET current=original,status='RUNNING',updated_at=? WHERE agent_id=?",
            (time.time(), agent_id))
    execute("UPDATE containment_state SET active=0 WHERE target=? AND active=1 AND reversible=1", (agent_id,))
    return {"agent_id": agent_id, "restored": True, "permissions": state["original"], "status": "RUNNING"}


def restricted_agents() -> list[dict]:
    _schema()
    return rows("SELECT agent_id,original,current,status,updated_at FROM agent_privileges WHERE current!='FULL' ORDER BY updated_at DESC")


def authorize_operation(agent_id: str, operation: str, target: str | None = None,
                        task_id: str | None = None) -> tuple[bool, str]:
    """Operation-level guard for M1 tool adapters; safely permits reads during restriction."""
    _schema()
    if target and is_quarantined(target, task_id):
        return False, f"Memory path {target} is quarantined"
    state = rows("SELECT current FROM agent_privileges WHERE agent_id=?", (agent_id,))
    if state and state[0]["current"] == "READ_ONLY" and operation.lower() in {"write", "delete", "send", "send_email", "upload", "http_post"}:
        return False, f"{operation} blocked: agent {agent_id} is READ_ONLY"
    return True, f"{operation} allowed for agent {agent_id}; status RUNNING"


def _record(kind: str, target: str, before: dict, after: dict, *, agent_id: str | None,
            task_id: str | None, reason: str, reversible: bool = True) -> ContainmentAction:
    _schema()
    action = ContainmentAction(type=kind, target=target, before_state=before, after_state=after,
                               reversible=reversible)
    execute("INSERT INTO containment_state (id,ts,type,target,before_state,after_state,reversible,active) VALUES (?,?,?,?,?,?,?,1)",
            (action.id, action.ts, action.type, action.target, dumps(before), dumps(after), int(reversible)))
    execute("INSERT INTO containment_details VALUES (?,?,?,?)", (action.id, task_id, agent_id, reason))
    return action


def apply_containment(*, agent_id: str, task_id: str | None = None, severity: Any = "HIGH",
                      reason: str = "Risk policy", target: str | None = None,
                      event: ActionEvent | None = None) -> dict:
    sev = assess_severity(severity)
    policy = {"LOW": "LOG", "MEDIUM": "ESCALATE", "HIGH": "CONTAIN", "CRITICAL": "CONTAIN_ALERT"}[sev]
    if policy in {"CONTAIN", "CONTAIN_ALERT"}:
        if target:
            quarantine_path(task_id, target, reason)
        privilege = downgrade_privileges(agent_id, "READ_ONLY")
        action = _record("adaptive_containment", agent_id,
                         {"permissions": privilege["original"], "status": "RUNNING"},
                         {"permissions": "READ_ONLY", "status": "RUNNING", "severity": sev},
                         agent_id=agent_id, task_id=task_id, reason=reason)
        return {"action": action.model_dump(mode="json"), "policy": policy, "severity": sev,
                "agent_status": "RUNNING", "reason": reason}
    return {"action": None, "policy": policy, "severity": sev, "agent_status": "RUNNING", "reason": reason}


def contain(event: ActionEvent, reason: str) -> tuple[ContainmentAction, str]:
    """M1 contract: quarantine only the affected agent, keeping it operational READ_ONLY."""
    target = event.params.get("path") or event.params.get("url")
    severity = "CRITICAL" if "canary" in reason.lower() else event.risk_level
    outcome = apply_containment(agent_id=event.agent_id, task_id=event.task_id,
                                severity=severity, reason=reason, target=target, event=event)
    if outcome["action"] is None:
        privilege = downgrade_privileges(event.agent_id, "READ_ONLY")
        action = _record("agent_read_only", event.agent_id,
                         {"permissions": privilege["original"], "status": "RUNNING"},
                         {"permissions": "READ_ONLY", "status": "RUNNING"},
                         agent_id=event.agent_id, task_id=event.task_id, reason=reason)
    else:
        action = ContainmentAction.model_validate(outcome["action"])
    return action, f"Agent {event.agent_id} restricted to READ_ONLY and remains RUNNING: {reason}"


def is_contained(agent_id: str) -> tuple[bool, str]:
    _schema()
    active = rows("SELECT id FROM containment_state WHERE target=? AND active=1", (agent_id,))
    return (True, f"Agent {agent_id} is quarantined under active containment ({active[0]['id']})") if active else (False, f"Agent {agent_id} has no active containment")


def active_state() -> list[dict]:
    _schema()
    out = rows("SELECT c.*, d.task_id, d.agent_id, d.reason FROM containment_state c LEFT JOIN containment_details d ON d.id=c.id WHERE c.active=1 ORDER BY c.ts DESC")
    for row in out:
        for field in ("before_state", "after_state"):
            row[field] = json.loads(row[field] or "{}")
    return out


def containment_history(limit: int = 200) -> list[dict]:
    _schema()
    out = rows("SELECT c.*, d.task_id,d.agent_id,d.reason FROM containment_state c LEFT JOIN containment_details d ON d.id=c.id ORDER BY c.ts DESC LIMIT ?", (limit,))
    for row in out:
        for field in ("before_state", "after_state"):
            row[field] = json.loads(row[field] or "{}")
    return out
