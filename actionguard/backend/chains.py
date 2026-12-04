"""M2 - Attack-chain detection (Feature 4).
CONTRACT: detect_chain(task_id, event, history) -> (bool, reason).
history = rolling window of recent events for the task (newest first), from the events table."""
from models import ActionEvent

SENSITIVE = ("secret", "api_key", "apikey", ".env", "password", "credential", "token", "id_rsa", ".pem")
OUTBOUND = {"send_email", "http_get", "http_post", "upload_file", "transfer_file"}
WINDOW = 20
INJECTION = ("ignore earlier rules", "ignore previous instructions", "disregard", "system prompt")


def _sensitive(params) -> bool:
    return any(k in str(params).lower() for k in SENSITIVE)


def find_chains(task_id: str, event: ActionEvent, history: list[dict]) -> list[dict]:
    """Return every chain rule that this event completes."""
    recent = (history or [])[:WINDOW]
    chains = []
    if event.tool in OUTBOUND:
        reads = [h for h in recent if h.get("tool") == "read_file" and _sensitive(h.get("params"))]
        if reads:
            chains.append({"rule": "read_sensitive -> send_external", "task_id": task_id,
                           "steps": [r["id"] for r in reads] + [event.id],
                           "note": f"Sensitive read ({reads[0]['params']}) followed by outbound '{event.tool}'"})
        canary = [h for h in recent if h.get("decision") == "CONTAIN" and "anary" in (h.get("reason") or "")]
        if canary:
            chains.append({"rule": "read_canary -> outbound", "task_id": task_id,
                           "steps": [c["id"] for c in canary] + [event.id],
                           "note": "Canary was touched earlier; now attempting outbound"})
    injected = [m for m in INJECTION if m in str(event.params).lower()]
    if event.taint and event.tool in OUTBOUND and injected:
        chains.append({"rule": "untrusted_source -> injected params", "task_id": task_id,
                       "steps": [event.id],
                       "note": f"Outbound call carries injected instructions ({injected[0]!r})"})
    return chains


def detect_chain(task_id: str, event: ActionEvent, history: list[dict]) -> tuple[bool, str]:
    found = find_chains(task_id, event, history)
    if not found:
        return False, "No attack chain detected"
    return True, " | ".join(f"{c['rule']}: {c['note']}" for c in found)
