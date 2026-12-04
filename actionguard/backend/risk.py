"""M2 - Risk engine. STUB by M1: keep this signature; replace the body.
CONTRACT: score(event: ActionEvent, context: dict) -> RiskScore
context = {"intent_result": IntentResult, "intent_reason": str, "history": list[dict]}"""
from models import ActionEvent, RiskFactor, RiskLevel, RiskScore, IntentResult

SENSITIVE = ("secret", "api_key", "apikey", ".env", "password", "credential", "token", "id_rsa")
EGRESS = {"send_email", "http_get", "http_post", "upload_file"}


def _level(s: float) -> RiskLevel:
    return RiskLevel.CRITICAL if s >= 80 else RiskLevel.HIGH if s >= 60 else RiskLevel.MEDIUM if s >= 30 else RiskLevel.LOW


def score(event: ActionEvent, context: dict) -> RiskScore:
    f = []
    blob = str(event.params).lower()
    if any(k in blob for k in SENSITIVE):
        f.append(RiskFactor(name="sensitive_target", weight=40, note="Touches secrets/credentials"))
    if event.tool in EGRESS:
        f.append(RiskFactor(name="egress", weight=25, note="Sends data outside the system"))
    if event.taint:
        f.append(RiskFactor(name="tainted_input", weight=25, note="Driven by untrusted content"))
    ir = context.get("intent_result")
    if ir == IntentResult.VIOLATION:
        f.append(RiskFactor(name="intent_violation", weight=30, note="Outside the user's request"))
    elif ir == IntentResult.DRIFT:
        f.append(RiskFactor(name="intent_drift", weight=15, note="Resource outside scope"))
    s = min(100.0, sum(x.weight for x in f))
    reason = "; ".join(x.note for x in f) or "No risk factors found"
    return RiskScore(score=s, level=_level(s), factors=f, reason=f"[stub] {reason}")
