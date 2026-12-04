"""M2 - Multi-step attack chain detection. STUB by M1.
CONTRACT: detect_chain(task_id: str, event: ActionEvent, history: list[dict]) -> tuple[bool, str]
Example: read of a secret followed by egress in the same task = exfiltration chain."""
from models import ActionEvent


def detect_chain(task_id: str, event: ActionEvent, history: list[dict]) -> tuple[bool, str]:
    return False, "[stub] chain detection not implemented yet"
