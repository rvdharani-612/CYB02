"""M2 - Checkpoints & recovery. STUB by M1.
CONTRACT: save_checkpoint(task_id, state: dict) -> tuple[Checkpoint, str]
          list_checkpoints(task_id) -> list[dict]
          recover(task_id) -> tuple[dict, str]"""
import json
from db import execute, rows
from models import Checkpoint


def save_checkpoint(task_id: str, state: dict) -> tuple[Checkpoint, str]:
    c = Checkpoint(agent_state_json=json.dumps(state), verified=True)
    execute("INSERT INTO checkpoints VALUES (?,?,?,?,?)", (c.id, c.ts, task_id, c.agent_state_json, 1))
    return c, f"Checkpoint {c.id} saved"


def list_checkpoints(task_id: str) -> list[dict]:
    return rows("SELECT * FROM checkpoints WHERE task_id=? ORDER BY ts DESC", (task_id,))


def recover(task_id: str) -> tuple[dict, str]:
    cps = [c for c in list_checkpoints(task_id) if c["verified"]]
    if not cps:
        return {}, f"No verified checkpoint for task {task_id}"
    return json.loads(cps[0]["agent_state_json"]), f"[stub] Restored task {task_id} to checkpoint {cps[0]['id']}"
