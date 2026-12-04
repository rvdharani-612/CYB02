"""M3 - Containment. STUB by M1.
CONTRACT: contain(event: ActionEvent, reason: str) -> tuple[ContainmentAction, str]
          active_state() -> list[dict]"""
from db import dumps, execute, rows
from models import ActionEvent, ContainmentAction


def contain(event: ActionEvent, reason: str) -> tuple[ContainmentAction, str]:
    a = ContainmentAction(type="quarantine_agent", target=event.agent_id,
                          before_state={"status": "running"}, after_state={"status": "quarantined"})
    execute("INSERT INTO containment_state VALUES (?,?,?,?,?,?,?,1)",
            (a.id, a.ts, a.type, a.target, dumps(a.before_state), dumps(a.after_state), int(a.reversible)))
    return a, f"Agent {event.agent_id} quarantined: {reason}"


def is_contained(agent_id: str) -> tuple[bool, str]:
    r = rows("SELECT id FROM containment_state WHERE target=? AND active=1", (agent_id,))
    return (True, f"Agent {agent_id} is quarantined ({r[0]['id']})") if r else (False, "not contained")


def active_state() -> list[dict]:
    return rows("SELECT * FROM containment_state WHERE active=1 ORDER BY ts DESC")
