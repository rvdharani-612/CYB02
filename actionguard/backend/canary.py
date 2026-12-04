"""M3 - Canary tokens. STUB by M1.
CONTRACT: check(event: ActionEvent) -> tuple[bool, str | None, str]   (hit, canary_id, reason)"""
from db import rows
from models import ActionEvent


def check(event: ActionEvent) -> tuple[bool, str | None, str]:
    blob = str(event.params)
    for c in rows("SELECT * FROM canaries"):
        if c["fingerprint"] in blob or c["location"] in blob:
            return True, c["id"], f"Canary '{c['id']}' ({c['type']}) touched at {c['location']}"
    return False, None, "No canary touched"


def list_canaries() -> list[dict]:
    return rows("SELECT * FROM canaries")
