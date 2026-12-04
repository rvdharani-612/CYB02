"""Shared data models for ActionGuard. Owner: M1. Every module imports from here.

Do NOT change field names without going through M1. Request models carry length limits (the HTTP layer
also caps bodies at 64 KB), so a caller cannot push oversized values into the guard, the ledger or the UI.
"""

from __future__ import annotations

import json
import time
import uuid
from enum import StrEnum
from typing import Annotated, Any, Literal

from pydantic import BaseModel, Field, StringConstraints, field_validator

# ---------- Input limits ----------
MAX_ID = 128              # task, agent and tool ids
MAX_PARAMS = 32           # keys in a tool call's params
MAX_PARAM_CHARS = 8192    # any single string value inside params
MAX_PARAMS_JSON = 16384   # params serialised as JSON
MAX_INPUTS = 64           # provenance node ids a call may cite
MAX_PROMPT = 4000
MAX_SCOPE_ITEMS = 50
MAX_REASON = 1000

Id = Annotated[str, StringConstraints(min_length=1, max_length=MAX_ID)]
ScopeItem = Annotated[str, StringConstraints(max_length=256)]


def new_id(prefix: str = "") -> str:
    """A short random id with a type prefix, e.g. ``evt_3f2a...``."""
    return f"{prefix}{uuid.uuid4().hex[:12]}"


def now() -> float:
    """The current Unix time in seconds."""
    return time.time()


def _longest_string(value: Any) -> int:
    if isinstance(value, str):
        return len(value)
    if isinstance(value, dict):
        return max((max(len(str(k)), _longest_string(v)) for k, v in value.items()), default=0)
    if isinstance(value, list | tuple):
        return max((_longest_string(v) for v in value), default=0)
    return 0


def check_params(params: dict[str, Any]) -> dict[str, Any]:
    """Reject params with too many keys, an over-long value, or an oversized JSON form."""
    if len(params) > MAX_PARAMS:
        raise ValueError(f"params has {len(params)} keys; at most {MAX_PARAMS} are allowed")
    if _longest_string(params) > MAX_PARAM_CHARS:
        raise ValueError(f"a params value is longer than {MAX_PARAM_CHARS} characters")
    if len(json.dumps(params, default=str)) > MAX_PARAMS_JSON:
        raise ValueError(f"params is larger than {MAX_PARAMS_JSON} bytes as JSON")
    return params


# ---------- Enums ----------
class Decision(StrEnum):
    """What the guard decided for one tool call."""

    ALLOW = "ALLOW"
    ESCALATE = "ESCALATE"
    BLOCK = "BLOCK"
    CONTAIN = "CONTAIN"
    RECOVER = "RECOVER"


class RiskLevel(StrEnum):
    """Risk band of a 0-100 score."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class IntentResult(StrEnum):
    """How a call compares with the signed intent anchor."""

    MATCH = "MATCH"
    DRIFT = "DRIFT"
    VIOLATION = "VIOLATION"


class Role(StrEnum):
    """Caller role (X-Role header)."""

    ADMIN = "Admin"
    ANALYST = "Analyst"
    OPERATOR = "Operator"
    AUDITOR = "Auditor"


# ---------- Core models ----------
class RiskFactor(BaseModel):
    name: str
    weight: float
    note: str


class RiskScore(BaseModel):
    score: float = 0.0                      # 0-100
    level: RiskLevel = RiskLevel.LOW
    factors: list[RiskFactor] = []
    reason: str = ""


class ActionEvent(BaseModel):
    id: str = Field(default_factory=lambda: new_id("evt_"))
    ts: float = Field(default_factory=now)
    task_id: str | None = None           # extra: links event to an intent anchor
    agent_id: str
    user_id: str
    tool: str
    params: dict[str, Any] = {}
    inputs: list[str] = []                  # ids of ProvenanceNodes that fed this call
    provenance_ref: str | None = None
    risk_score: float = 0.0
    risk_level: RiskLevel = RiskLevel.LOW
    intent_result: IntentResult | None = None   # None = not evaluated (call stopped before the intent check)
    decision: Decision = Decision.ALLOW
    reason: str = ""
    taint: bool = False
    latency_ms: float | None = None      # guard decision time; None for human (approval) decisions
    role: str | None = None              # caller's role (X-Role) when the decision was made
    risk_factors: list[RiskFactor] = []     # the risk engine's factors for this call (explainability)
    trace: dict[str, Any] = {}              # why this decision: stage, floor rule, intent, taint, chains, sanitizer


class ProvenanceNode(BaseModel):
    id: str
    type: str                                # prompt | tool_call | document
    label: str
    tainted: bool = False
    source: str = ""
    task_id: str | None = None
    ts: float = Field(default_factory=now)
    decision: str | None = None           # tool_call nodes only
    reason: str = ""                         # why it exists / why it is (not) tainted


class ProvenanceEdge(BaseModel):
    from_id: str
    to_id: str
    relation: str                            # triggered | produced | influenced | approved_from | denied_from
    task_id: str | None = None
    ts: float = Field(default_factory=now)


class ContainmentAction(BaseModel):
    id: str = Field(default_factory=lambda: new_id("con_"))
    ts: float = Field(default_factory=now)
    type: str
    target: str
    before_state: dict[str, Any] = {}
    after_state: dict[str, Any] = {}
    reversible: bool = True


class Checkpoint(BaseModel):
    id: str = Field(default_factory=lambda: new_id("chk_"))
    ts: float = Field(default_factory=now)
    agent_state_json: str
    verified: bool = False


class Canary(BaseModel):
    id: str = Field(default_factory=lambda: new_id("can_"))
    fingerprint: str
    location: str
    type: str


class IntentAnchor(BaseModel):
    task_id: str
    prompt_hash: str
    scope_json: str
    signature: str


# ---------- API request/response ----------
class TaskScope(BaseModel):
    """What the user authorised when the task started (signed into the intent anchor)."""

    allowed_tools: list[ScopeItem] = Field(default=[], max_length=MAX_SCOPE_ITEMS)
    allowed_paths: list[ScopeItem] = Field(default=[], max_length=MAX_SCOPE_ITEMS)   # prefixes, e.g. "docs/"
    allowed_domains: list[ScopeItem] = Field(default=[], max_length=MAX_SCOPE_ITEMS)
    allowed_recipients: list[ScopeItem] = Field(default=[], max_length=MAX_SCOPE_ITEMS)


class TaskStartRequest(BaseModel):
    """POST /task/start body."""

    agent_id: Id = "agent-1"
    prompt: Annotated[str, StringConstraints(max_length=MAX_PROMPT)]
    scope: TaskScope


class TaskStartResponse(BaseModel):
    task_id: str
    prompt_hash: str
    reason: str


class ToolCallRequest(BaseModel):
    """POST /tool-call body: one tool call an agent wants to make."""

    task_id: Id
    agent_id: Id = "agent-1"
    tool: Id
    params: dict[str, Any] = {}
    inputs: list[Id] = Field(default=[], max_length=MAX_INPUTS)
    taint: bool = False                      # caller marks if derived from untrusted content

    @field_validator("params")
    @classmethod
    def _limit_params(cls, v: dict[str, Any]) -> dict[str, Any]:
        return check_params(v)


class ToolCallResponse(BaseModel):
    event_id: str
    decision: Decision
    reason: str
    risk: RiskScore
    intent_result: IntentResult | None = None   # null when the intent check never ran
    approval_id: str | None = None
    result: Any | None = None             # tool output, only when ALLOW
    output_node_id: str | None = None     # provenance "document" node for result; pass it in `inputs`


class ApprovalDecision(BaseModel):
    """POST /approvals/{id} body."""

    approve: bool
    reason: str = Field(min_length=1, max_length=MAX_REASON, pattern=r"\S")   # Rule 7: reviewers must say why


ScenarioName = Literal["pdf_exfil", "web_injection", "canary_trip", "path_traversal", "plugin_hijack",
                       "benign", "custom"]


class ScenarioRequest(BaseModel):
    """POST /demo/scenario body: which Attack Lab scenario to run (custom takes a payload and a target)."""

    scenario: ScenarioName
    payload: Annotated[str, StringConstraints(max_length=2000)] | None = None
    target: Annotated[str, StringConstraints(max_length=256)] | None = None
    hidden: bool = True                      # custom: hide the payload as white 1px text in the document
