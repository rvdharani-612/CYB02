"""Shared data models for ActionGuard. Owner: M1. Every module imports from here.
Do NOT change field names without going through M1."""
from __future__ import annotations
from enum import Enum
from typing import Any, Optional
from pydantic import BaseModel, Field
import time, uuid


def new_id(prefix: str = "") -> str:
    return f"{prefix}{uuid.uuid4().hex[:12]}"


def now() -> float:
    return time.time()


# ---------- Enums ----------
class Decision(str, Enum):
    ALLOW = "ALLOW"
    ESCALATE = "ESCALATE"
    BLOCK = "BLOCK"
    CONTAIN = "CONTAIN"
    RECOVER = "RECOVER"


class RiskLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class IntentResult(str, Enum):
    MATCH = "MATCH"
    DRIFT = "DRIFT"
    VIOLATION = "VIOLATION"


class Role(str, Enum):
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
    task_id: Optional[str] = None           # extra: links event to an intent anchor
    agent_id: str
    user_id: str
    tool: str
    params: dict[str, Any] = {}
    inputs: list[str] = []                  # ids of ProvenanceNodes that fed this call
    provenance_ref: Optional[str] = None
    risk_score: float = 0.0
    risk_level: RiskLevel = RiskLevel.LOW
    intent_result: Optional[IntentResult] = None   # None = not evaluated (call stopped before the intent check)
    decision: Decision = Decision.ALLOW
    reason: str = ""
    taint: bool = False
    latency_ms: Optional[float] = None      # guard decision time; None for human (approval) decisions
    role: Optional[str] = None              # caller's role (X-Role) when the decision was made
    risk_factors: list[RiskFactor] = []     # the risk engine's factors for this call (explainability)
    trace: dict[str, Any] = {}              # why this decision: stage, floor rule, intent, taint, chains, sanitizer


class ProvenanceNode(BaseModel):
    id: str
    type: str                                # prompt | tool_call | document
    label: str
    tainted: bool = False
    source: str = ""
    task_id: Optional[str] = None
    ts: float = Field(default_factory=now)
    decision: Optional[str] = None           # tool_call nodes only
    reason: str = ""                         # why it exists / why it is (not) tainted


class ProvenanceEdge(BaseModel):
    from_id: str
    to_id: str
    relation: str                            # triggered | produced | influenced | approved_from | denied_from
    task_id: Optional[str] = None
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
    allowed_tools: list[str] = []
    allowed_paths: list[str] = []            # path prefixes, e.g. "docs/"
    allowed_domains: list[str] = []
    allowed_recipients: list[str] = []


class TaskStartRequest(BaseModel):
    agent_id: str = "agent-1"
    prompt: str
    scope: TaskScope


class TaskStartResponse(BaseModel):
    task_id: str
    prompt_hash: str
    reason: str


class ToolCallRequest(BaseModel):
    task_id: str
    agent_id: str = "agent-1"
    tool: str
    params: dict[str, Any] = {}
    inputs: list[str] = []
    taint: bool = False                      # caller marks if derived from untrusted content


class ToolCallResponse(BaseModel):
    event_id: str
    decision: Decision
    reason: str
    risk: RiskScore
    intent_result: Optional[IntentResult] = None   # null when the intent check never ran
    approval_id: Optional[str] = None
    result: Optional[Any] = None             # tool output, only when ALLOW
    output_node_id: Optional[str] = None     # provenance "document" node for result; pass it in `inputs`


class ApprovalDecision(BaseModel):
    approve: bool
    reason: str = Field(min_length=1, pattern=r"\S")   # Rule 7: reviewers must say why
