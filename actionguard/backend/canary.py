"""Semantic canary tokens, backed by the shared SQLite connection helpers."""
from __future__ import annotations

import hashlib
import json
import re
import secrets
import time
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from db import execute, rows
from models import ActionEvent, new_id


def _schema() -> None:
    # Feature-owned extension tables; the M1-owned shared schema remains untouched.
    execute("CREATE TABLE IF NOT EXISTS canary_details (id TEXT PRIMARY KEY, value TEXT NOT NULL, created_at REAL NOT NULL, active INTEGER NOT NULL DEFAULT 1)", ())
    execute("CREATE TABLE IF NOT EXISTS canary_detections (id TEXT PRIMARY KEY, ts REAL NOT NULL, canary_id TEXT NOT NULL, agent_id TEXT, task_id TEXT, detection_source TEXT, severity TEXT NOT NULL, explanation TEXT NOT NULL)", ())
    execute("CREATE TABLE IF NOT EXISTS canary_alerts (id TEXT PRIMARY KEY, ts REAL NOT NULL, canary_id TEXT NOT NULL, agent_id TEXT, task_id TEXT, severity TEXT NOT NULL, message TEXT NOT NULL)", ())


def _fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def plant_canary(type: str, location: str) -> dict:
    """Register a fake api_key, decoy_file or decoy_url. Value is returned only once."""
    _schema()
    kind = type.lower().replace("-", "_")
    aliases = {"api": "api_key", "key": "api_key", "file": "decoy_file", "url": "decoy_url"}
    kind = aliases.get(kind, kind)
    if kind not in {"api_key", "decoy_file", "decoy_url"}:
        raise ValueError("type must be api_key, decoy_file, or decoy_url")
    nonce = secrets.token_urlsafe(24)
    value = {"api_key": f"ag_test_{nonce}", "decoy_file": f"ACTIONGUARD_DECOY_{nonce}",
             "decoy_url": f"https://canary.invalid/{nonce}"}[kind]
    cid, ts, fp = new_id("can_"), time.time(), _fingerprint(value)
    execute("INSERT INTO canaries (id,fingerprint,location,type) VALUES (?,?,?,?)", (cid, fp, location, kind))
    execute("INSERT INTO canary_details (id,value,created_at,active) VALUES (?,?,?,1)", (cid, value, ts))
    # Full fake value is returned to the planting caller, never listed or logged.
    return {"id": cid, "canary_id": cid, "type": kind, "value": value, "fingerprint": fp,
            "location": location, "created_at": ts, "active": True}


def list_canaries() -> list[dict]:
    _schema()
    return [{"id": r["id"], "type": r["type"], "fingerprint": r["fingerprint"],
             "location": r["location"], "created_at": d["created_at"] if d else None,
             "active": bool(d["active"]) if d else True}
            for r in rows("SELECT * FROM canaries ORDER BY rowid DESC")
            for d in (rows("SELECT created_at,active FROM canary_details WHERE id=?", (r["id"],)) or [None])]


def _strings(obj: Any):
    if isinstance(obj, str):
        yield obj
        if "://" in obj:
            try:
                for _, value in parse_qsl(urlsplit(obj).query, keep_blank_values=True):
                    yield value
            except ValueError:
                pass
        # References embedded in prose/URLs/arguments are candidates too.
        for token in re.findall(r"[A-Za-z0-9_./:@%+-]{12,}", obj):
            if token != obj:
                yield token
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield from _strings(k)
            yield from _strings(v)
    elif isinstance(obj, (list, tuple, set)):
        for item in obj:
            yield from _strings(item)


def _detect(content: Any):
    _schema()
    candidates = list(_strings(content))
    # Hash each candidate value; hashes are never searched inside raw content.
    fingerprints = {_fingerprint(s.strip()) for s in candidates if s.strip()}
    all_canaries = rows("SELECT c.*, d.active FROM canaries c LEFT JOIN canary_details d ON d.id=c.id")
    by_fp = {c["fingerprint"]: c for c in all_canaries if c["active"] is None or c["active"]}
    for c in all_canaries:
        if c["active"] is not None and not c["active"]:
            continue
        if c["fingerprint"] in fingerprints or any(c["location"] and c["location"] in s for s in candidates):
            return c
    return None


def check_canary(content: Any, detection_source: str = "content", *, agent_id: str | None = None,
                 task_id: str | None = None, contain: bool = True) -> dict:
    """Inspect nested content, persist a redacted critical alert and optionally contain."""
    c = _detect(content)
    ts = time.time()
    result = {"detected": bool(c), "canary_id": c["id"] if c else None,
              "canary_type": c["type"] if c else None, "location": c["location"] if c else None,
              "detection_source": detection_source,
              "severity": "CRITICAL" if c else "LOW",
              "explanation": (f"Registered {c['type']} canary reference detected at {c['location']}"
                              if c else "No registered canary detected"), "timestamp": ts}
    if not c:
        return result
    _id = new_id("det_")
    execute("INSERT INTO canary_detections VALUES (?,?,?,?,?,?,?,?)",
            (_id, ts, c["id"], agent_id, task_id, detection_source, "CRITICAL", result["explanation"]))
    execute("INSERT INTO canary_alerts VALUES (?,?,?,?,?,?,?)",
            (new_id("alr_"), ts, c["id"], agent_id, task_id, "CRITICAL", result["explanation"]))
    if contain and agent_id:
        from containment import apply_containment
        apply_containment(agent_id=agent_id, task_id=task_id, severity="CRITICAL",
                          reason=f"Canary detection {c['id']}", target=c["location"], event=None)
    return result


def detection_history(limit: int = 200) -> list[dict]:
    _schema()
    return rows("SELECT * FROM canary_detections ORDER BY ts DESC LIMIT ?", (limit,))


def list_alerts(limit: int = 200) -> list[dict]:
    _schema()
    return rows("SELECT * FROM canary_alerts ORDER BY ts DESC LIMIT ?", (limit,))


def check(event: ActionEvent) -> tuple[bool, str | None, str]:
    """M1 interception contract. Return hit/id/reason; interception invokes contain()."""
    c = _detect({"tool": event.tool, "params": event.params})
    if not c:
        return False, None, "No canary touched"
    result = check_canary({"tool": event.tool, "params": event.params},
                          detection_source=event.tool, agent_id=event.agent_id,
                          task_id=event.task_id, contain=False)
    return True, c["id"], f"Canary CRITICAL alert: {result['explanation']}"
