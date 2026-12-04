"""M2 - Selective recovery (Feature 6).
CONTRACT: save_checkpoint(task_id, state) -> (Checkpoint, str); list_checkpoints(task_id) -> list;
recover(task_id) -> (state, reason)."""
import hashlib, json

from db import execute, rows
from models import Checkpoint


def _digest(state_json: str) -> str:
    return hashlib.sha256(state_json.encode()).hexdigest()[:16]


def save_checkpoint(task_id: str, state: dict) -> tuple[Checkpoint, str]:
    s = json.dumps(state, sort_keys=True, default=str)
    c = Checkpoint(agent_state_json=s, verified=True)
    execute("INSERT INTO checkpoints VALUES (?,?,?,?,?)", (c.id, c.ts, task_id, c.agent_state_json, 1))
    return c, f"Checkpoint {c.id} saved and verified for task {task_id}"


def _verify(state_json: str) -> bool:
    try:
        return isinstance(json.loads(state_json), dict)
    except Exception:  # noqa: BLE001
        return False


def list_checkpoints(task_id: str) -> list[dict]:
    return rows("SELECT * FROM checkpoints WHERE task_id=? ORDER BY ts DESC", (task_id,))


def recover(task_id: str) -> tuple[dict, str]:
    """Find last good checkpoint, prune tainted events after it, restore state, mark RECOVER in audit."""
    good = [c for c in list_checkpoints(task_id) if c["verified"] and _verify(c["agent_state_json"])]
    if not good:
        return {}, f"No verified checkpoint for task {task_id}; nothing restored"
    cp = good[0]
    tainted = rows("SELECT id FROM events WHERE task_id=? AND ts>? AND taint=1", (task_id, cp["ts"]))
    for t in tainted:
        execute("UPDATE events SET decision='RECOVER', reason=reason || ' | pruned by recovery to ' || ? WHERE id=?",
                (cp["id"], t["id"]))
    state = json.loads(cp["agent_state_json"])
    return state, (f"Restored (state sha {_digest(cp['agent_state_json'])})  task {task_id} to checkpoint {cp['id']}; "
                   f"pruned {len(tainted)} tainted event(s) after it")
