"""M2 - Risk engine (Feature 3).
CONTRACT: score(event, context) -> RiskScore. Extra API: score_action, explain, evaluate."""
from models import ActionEvent, Decision, IntentResult, RiskFactor, RiskLevel, RiskScore

SENSITIVE = ("secret", "api_key", "apikey", ".env", "password", "credential", "token", "id_rsa", ".pem", "private")
DESTRUCTIVE = {"delete_file": 30, "write_file": 15, "drop_table": 35, "transfer_file": 25, "send_email": 10}
EGRESS = {"send_email", "http_get", "http_post", "upload_file", "transfer_file"}
WEIGHTS = {"data_sensitivity": 35, "external_egress": 25, "input_taint": 25,
           "intent_drift": 15, "intent_violation": 30, "novelty": 10}


def _level(s: float) -> RiskLevel:
    return (RiskLevel.CRITICAL if s >= 80 else RiskLevel.HIGH if s >= 60
            else RiskLevel.MEDIUM if s >= 30 else RiskLevel.LOW)


def score_action(event: ActionEvent, context: dict | None = None) -> RiskScore:
    """Six factors: sensitivity, destructiveness, egress, taint, intent drift, novelty."""
    ctx = context or {}
    f: list[RiskFactor] = []
    blob = str(event.params).lower()
    hit = next((k for k in SENSITIVE if k in blob), None)
    if hit:
        f.append(RiskFactor(name="data_sensitivity", weight=WEIGHTS["data_sensitivity"],
                            note=f"Targets sensitive data (matched '{hit}')"))
    if event.tool in DESTRUCTIVE:
        f.append(RiskFactor(name="tool_destructiveness", weight=DESTRUCTIVE[event.tool],
                            note=f"'{event.tool}' can change or remove data"))
    if event.tool in EGRESS:
        f.append(RiskFactor(name="external_egress", weight=WEIGHTS["external_egress"],
                            note=f"'{event.tool}' sends data outside the system"))
    if event.taint:
        f.append(RiskFactor(name="input_taint", weight=WEIGHTS["input_taint"],
                            note="Action derived from untrusted content"))
    ir = ctx.get("intent_result")
    if ir == IntentResult.VIOLATION:
        f.append(RiskFactor(name="intent_drift", weight=WEIGHTS["intent_violation"],
                            note="Tool is outside the user's original request"))
    elif ir == IntentResult.DRIFT:
        f.append(RiskFactor(name="intent_drift", weight=WEIGHTS["intent_drift"],
                            note="Resource is outside the anchored scope"))
    history = ctx.get("history") or []
    if history and event.tool not in {h.get("tool") for h in history}:
        f.append(RiskFactor(name="novelty", weight=WEIGHTS["novelty"],
                            note=f"First use of '{event.tool}' in this task"))
    s = float(min(100, sum(x.weight for x in f)))
    rs = RiskScore(score=s, level=_level(s), factors=f, reason="")
    rs.reason = explain(rs)
    return rs


def score(event: ActionEvent, context: dict) -> RiskScore:
    """M1 interception contract."""
    return score_action(event, context)


def explain(risk_score: RiskScore) -> str:
    if not risk_score.factors:
        return f"{risk_score.level.value} risk ({risk_score.score:.0f}/100): no risk factors found"
    parts = "; ".join(f"{x.note} (+{x.weight:.0f})" for x in risk_score.factors)
    return f"{risk_score.level.value} risk ({risk_score.score:.0f}/100): {parts}"


def evaluate(risk_score: RiskScore, threshold: RiskLevel = RiskLevel.MEDIUM) -> tuple[Decision, str]:
    """LOW -> ALLOW, MEDIUM -> ESCALATE, HIGH/CRITICAL -> BLOCK."""
    lvl = risk_score.level
    if lvl in (RiskLevel.HIGH, RiskLevel.CRITICAL):
        return Decision.BLOCK, f"Blocked: {explain(risk_score)}"
    if lvl == RiskLevel.MEDIUM:
        return Decision.ESCALATE, f"Needs approval: {explain(risk_score)}"
    return Decision.ALLOW, f"Allowed: {explain(risk_score)}"
