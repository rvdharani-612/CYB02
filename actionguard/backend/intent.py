"""Feature 0: intent anchoring. Owner: M1.

The user's original request and its allowed scope are hashed and HMAC-signed when a task starts. Every later
tool call is checked against that signed anchor, so text injected from a PDF or web page cannot widen what the
agent is allowed to do.

Verified anchors are cached (``_verified_scope``, an LRU keyed by the stored row's *content*), so the HMAC
check and JSON parsing run once per anchor while any change to the stored row (tampering) is still a cache
miss and is detected.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import posixpath
from fnmatch import fnmatch
from functools import lru_cache
from typing import Any
from urllib.parse import urlparse

import settings
from db import execute, rows
from models import IntentAnchor, IntentResult, TaskScope, now


def _sign(task_id: str, prompt_hash: str, scope_json: str) -> str:
    msg = f"{task_id}|{prompt_hash}|{scope_json}".encode()
    return hmac.new(settings.hmac_key(), msg, hashlib.sha256).hexdigest()


def anchor_intent(task_id: str, prompt: str, scope: TaskScope,
                  agent_id: str = "", user_id: str = "") -> tuple[IntentAnchor, str]:
    """Hash the prompt, sign (task, prompt hash, scope) and store the anchor.

    Returns:
        The anchor and a reason listing the signed scope.
    """
    prompt_hash = hashlib.sha256(prompt.encode()).hexdigest()
    scope_json = json.dumps(scope.model_dump(), sort_keys=True)
    anchor = IntentAnchor(task_id=task_id, prompt_hash=prompt_hash, scope_json=scope_json,
                          signature=_sign(task_id, prompt_hash, scope_json))
    execute("INSERT OR REPLACE INTO intent_anchors VALUES (?,?,?,?,?,?,?)",
            (task_id, now(), agent_id, user_id, prompt_hash, scope_json, anchor.signature))
    return anchor, (f"Intent anchored for task {task_id}: tools={scope.allowed_tools}, "
                    f"paths={scope.allowed_paths}, domains={scope.allowed_domains}, "
                    f"recipients={scope.allowed_recipients}")


def get_anchor(task_id: str) -> IntentAnchor | None:
    """The stored anchor for a task, or None."""
    r = rows("SELECT task_id, prompt_hash, scope_json, signature FROM intent_anchors WHERE task_id=?", (task_id,))
    if not r:
        return None
    return IntentAnchor(task_id=r[0]["task_id"], prompt_hash=r[0]["prompt_hash"],
                        scope_json=r[0]["scope_json"], signature=r[0]["signature"] or "")


@lru_cache(maxsize=4096)
def _verified_scope(task_id: str, prompt_hash: str, scope_json: str, signature: str,
                    key_digest: str) -> TaskScope | None:
    """The parsed scope if the signature is valid for exactly these stored values, else None.

    ``key_digest`` (a hash of the HMAC key) is part of the cache key, so rotating the key invalidates it.
    """
    del key_digest
    if not hmac.compare_digest(signature, _sign(task_id, prompt_hash, scope_json)):
        return None
    return TaskScope(**json.loads(scope_json))


def _key_digest() -> str:
    return hashlib.sha256(settings.hmac_key()).hexdigest()[:16]


def _match_any(value: str, patterns: list[str]) -> bool:
    return any(value.startswith(p) or fnmatch(value, p) for p in patterns)


def _unsafe_path_reason(path: str) -> str | None:
    """Reason the raw path is rejected outright, or None if it is safe to normalise."""
    if "\x00" in path:
        return f"Path {path!r} contains a null byte."
    if "\\" in path:
        return f"Path {path!r} contains a backslash."
    if posixpath.isabs(path):
        return f"Path {path!r} is absolute; only relative paths are allowed."
    if ".." in path:
        return f"Path {path!r} contains '..' (path traversal)."
    return None


def verify_intent(task_id: str, current_plan: dict[str, Any]) -> tuple[IntentResult, str]:
    """Check one planned tool call against the task's signed anchor.

    Args:
        task_id: The task the call belongs to.
        current_plan: ``{"tool": str, "params": dict}``.

    Returns:
        VIOLATION (no or tampered anchor, a tool the user never authorised, or an unsafe path: traversal,
        absolute, null byte, backslash), DRIFT (authorised tool pointed outside the scope) or MATCH, with
        a reason.
    """
    anchor = get_anchor(task_id)
    if anchor is None:
        return IntentResult.VIOLATION, f"No intent anchor exists for task '{task_id}'; call POST /task/start first."
    scope = _verified_scope(anchor.task_id, anchor.prompt_hash, anchor.scope_json, anchor.signature, _key_digest())
    if scope is None:
        return IntentResult.VIOLATION, "Intent anchor signature is invalid; the task scope was tampered with."

    tool = str(current_plan.get("tool", ""))
    p: dict[str, Any] = current_plan.get("params") or {}

    if tool not in scope.allowed_tools:
        return IntentResult.VIOLATION, (f"Tool '{tool}' is outside the user's original request "
                                        f"(allowed: {scope.allowed_tools}).")

    if "path" in p:
        raw = str(p["path"])
        unsafe = _unsafe_path_reason(raw)
        if unsafe:
            return IntentResult.VIOLATION, unsafe
        path = posixpath.normpath(raw)
        if scope.allowed_paths and not _match_any(path, scope.allowed_paths):
            return IntentResult.DRIFT, f"Path '{path}' is outside allowed paths {scope.allowed_paths}."
    if "url" in p and scope.allowed_domains:
        host = urlparse(str(p["url"])).hostname or ""
        if not any(host == d or host.endswith("." + d) for d in scope.allowed_domains):
            return IntentResult.DRIFT, f"Domain '{host}' is outside allowed domains {scope.allowed_domains}."
    if "to" in p and scope.allowed_recipients:
        to = str(p["to"]).lower()
        if not any(to == r.lower() or to.endswith("@" + r.lower().lstrip("@")) for r in scope.allowed_recipients):
            return IntentResult.DRIFT, f"Recipient '{to}' is outside allowed recipients {scope.allowed_recipients}."

    return IntentResult.MATCH, f"'{tool}' matches the anchored intent."


def anchor_status(task_id: str) -> dict[str, Any] | None:
    """The anchor as the UI may see it: prompt hash, scope, who and when, and whether the HMAC signature is
    valid. Never the secret, and not the signature itself."""
    r = rows("SELECT * FROM intent_anchors WHERE task_id=?", (task_id,))
    if not r:
        return None
    a = r[0]
    valid = _verified_scope(a["task_id"], a["prompt_hash"], a["scope_json"], a["signature"] or "",
                            _key_digest()) is not None
    return {"task_id": task_id, "prompt_hash": a["prompt_hash"], "scope": json.loads(a["scope_json"]),
            "agent_id": a["agent_id"], "user_id": a["user_id"], "ts": a["ts"], "signature_valid": valid,
            "reason": ("Signed intent anchor is valid (HMAC-SHA256)" if valid
                       else "Signature check FAILED: the anchored scope was changed after the task started")}
