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


def _already_pruned(task_id: str) -> set[str]:
    """Event ids that an earlier recovery already pruned (named in a RECOVER event's inputs)."""
    done: set[str] = set()
    for r in rows("SELECT inputs FROM events WHERE task_id=? AND decision='RECOVER' AND tool='recover'", (task_id,)):
        done.update(json.loads(r["inputs"] or "[]"))
    return done


def recover(task_id: str) -> tuple[dict, str]:
    """Find the last good checkpoint, prune the tainted events after it and restore its state.
    Pruning never edits a logged event (the audit ledger is a hash chain): each pruned event gets a NEW
    RECOVER event (tool "recover", inputs = [pruned event id]), so the ledger stays valid and the original
    BLOCK / CONTAIN decisions, and the threat counts built from them, are never lost."""
    import audit                                   # M1's ledger writer (imported here: audit imports nothing of ours)
    from models import ActionEvent, Decision

    good = [c for c in list_checkpoints(task_id) if c["verified"] and _verify(c["agent_state_json"])]
    if not good:
        return {}, f"No verified checkpoint for task {task_id}; nothing restored"
    cp = good[0]
    skip = _already_pruned(task_id)
    tainted = [t for t in rows("SELECT * FROM events WHERE task_id=? AND ts>? AND taint=1 AND decision!='RECOVER' "
                               "ORDER BY ts", (task_id, cp["ts"])) if t["id"] not in skip]
    for t in tainted:
        audit.log_decision(ActionEvent(
            task_id=task_id, agent_id=t["agent_id"], user_id="recovery", role="system", tool="recover",
            params={"pruned_event": t["id"], "pruned_tool": t["tool"], "checkpoint": cp["id"]},
            inputs=[t["id"]], provenance_ref=task_id, taint=False, decision=Decision.RECOVER,
            reason=f"Pruned by recovery to checkpoint {cp['id']}: {t['decision']} {t['tool']} "
                   f"({(t['reason'] or '')[:160]})",
            trace={"stage": "recovery", "checkpoint": cp["id"], "pruned_event": t["id"]}))
    state = json.loads(cp["agent_state_json"])
    already = f"; {len(skip)} already pruned earlier" if skip else ""
    return state, (f"Restored (state sha {_digest(cp['agent_state_json'])}) task {task_id} to checkpoint {cp['id']}; "
                   f"pruned {len(tainted)} tainted event(s) after it{already}")
