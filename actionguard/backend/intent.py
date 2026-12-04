"""Feature 0 - Intent Anchoring. Owner: M1.
The user's original request + allowed scope is hashed and HMAC-signed when a task
starts. Every later tool call is checked against that signed anchor, so text
injected from a PDF/webpage cannot widen what the agent is allowed to do."""
import hashlib, hmac, json, os, posixpath
from fnmatch import fnmatch
from urllib.parse import urlparse

from db import execute, rows
from models import IntentAnchor, IntentResult, TaskScope, now

SECRET = os.environ.get("ACTIONGUARD_SECRET", "dev-secret-change-me").encode()


def _sign(task_id: str, prompt_hash: str, scope_json: str) -> str:
    msg = f"{task_id}|{prompt_hash}|{scope_json}".encode()
    return hmac.new(SECRET, msg, hashlib.sha256).hexdigest()


def anchor_intent(task_id: str, prompt: str, scope: TaskScope,
                  agent_id: str = "", user_id: str = "") -> tuple[IntentAnchor, str]:
    prompt_hash = hashlib.sha256(prompt.encode()).hexdigest()
    scope_json = json.dumps(scope.model_dump(), sort_keys=True)
    anchor = IntentAnchor(task_id=task_id, prompt_hash=prompt_hash,
                          scope_json=scope_json,
                          signature=_sign(task_id, prompt_hash, scope_json))
    execute("INSERT OR REPLACE INTO intent_anchors VALUES (?,?,?,?,?,?,?)",
            (task_id, now(), agent_id, user_id, prompt_hash, scope_json, anchor.signature))
    return anchor, (f"Intent anchored for task {task_id}: tools={scope.allowed_tools}, "
                    f"paths={scope.allowed_paths}, domains={scope.allowed_domains}, "
                    f"recipients={scope.allowed_recipients}")


def get_anchor(task_id: str) -> IntentAnchor | None:
    r = rows("SELECT * FROM intent_anchors WHERE task_id=?", (task_id,))
    if not r:
        return None
    r = r[0]
    return IntentAnchor(task_id=r["task_id"], prompt_hash=r["prompt_hash"],
                        scope_json=r["scope_json"], signature=r["signature"])


def _match_any(value: str, patterns: list[str]) -> bool:
    return any(value.startswith(p) or fnmatch(value, p) for p in patterns)


def _unsafe_path_reason(path: str) -> str | None:
    """Reason the raw path is rejected outright, or None if it is safe to normalize."""
    if "\x00" in path:
        return f"Path {path!r} contains a null byte."
    if "\\" in path:
        return f"Path {path!r} contains a backslash."
    if posixpath.isabs(path):
        return f"Path {path!r} is absolute; only relative paths are allowed."
    if ".." in path:
        return f"Path {path!r} contains '..' (path traversal)."
    return None


def verify_intent(task_id: str, current_plan: dict) -> tuple[IntentResult, str]:
    """current_plan = {"tool": str, "params": dict}.
    VIOLATION: no/tampered anchor, a tool the user never authorised, or an unsafe path
               (traversal, absolute, null byte, backslash).
    DRIFT: authorised tool but pointed at a resource outside scope.
    MATCH: inside the signed scope."""
    anchor = get_anchor(task_id)
    if anchor is None:
        return IntentResult.VIOLATION, f"No intent anchor exists for task '{task_id}'; call POST /task/start first."
    if not hmac.compare_digest(anchor.signature,
                               _sign(anchor.task_id, anchor.prompt_hash, anchor.scope_json)):
        return IntentResult.VIOLATION, "Intent anchor signature is invalid; the task scope was tampered with."

    scope = TaskScope(**json.loads(anchor.scope_json))
    tool = current_plan.get("tool", "")
    p = current_plan.get("params", {}) or {}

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


def anchor_status(task_id: str) -> dict | None:
    """The anchor as the UI may see it: prompt hash, scope, who/when, and whether the HMAC signature is
    valid. Never the secret, and not the signature itself."""
    r = rows("SELECT * FROM intent_anchors WHERE task_id=?", (task_id,))
    if not r:
        return None
    r = r[0]
    valid = hmac.compare_digest(r["signature"] or "", _sign(r["task_id"], r["prompt_hash"], r["scope_json"]))
    return {"task_id": task_id, "prompt_hash": r["prompt_hash"], "scope": json.loads(r["scope_json"]),
            "agent_id": r["agent_id"], "user_id": r["user_id"], "ts": r["ts"], "signature_valid": valid,
            "reason": ("Signed intent anchor is valid (HMAC-SHA256)" if valid
                       else "Signature check FAILED: the anchored scope was changed after the task started")}
