"""Integration guard: teammate timeouts, return-type checks, fail-closed, checkpoints, /stats."""
import time

import pytest

from conftest import headers

SLOW = 0.5   # seconds; well past the 200 ms teammate timeout


def _sleep_then(value):
    def fn(*_args, **_kwargs):
        time.sleep(SLOW)
        return value
    return fn


def _raise(*_args, **_kwargs):
    raise RuntimeError("teammate bug")


def _post(client, task_id, tool="read_file", params=None, role="Operator"):
    t = time.perf_counter()
    r = client.post("/tool-call", headers=headers(role),
                    json={"task_id": task_id, "tool": tool, "params": params or {"path": "docs/a.txt"}})
    assert r.status_code == 200, r.text
    return r.json(), time.perf_counter() - t


def _assert_fail_closed(body, label):
    assert body["decision"] == "BLOCK"
    assert body["reason"].startswith(f"Fail closed: {label}"), body["reason"]
    assert body["risk"]["level"] == "CRITICAL"
    assert body["result"] is None


# ---------- wrong return types ----------
@pytest.mark.parametrize("module,attr,bad,label", [
    ("risk", "score", lambda e, c: {"score": 0, "level": "LOW"}, "risk.score (M2)"),
    ("risk", "score", lambda e, c: None, "risk.score (M2)"),
    ("canary", "check", lambda e: (False, None), "canary.check (M3)"),
    ("canary", "check", lambda e: [False, None, "ok"], "canary.check (M3)"),
    ("canary", "check", lambda e: (0, None, "ok"), "canary.check (M3)"),
    ("canary", "check", lambda e: (True, None, "hit"), "canary.check (M3)"),
    ("canary", "check", lambda e: (False, None, ""), "canary.check (M3)"),
    ("chains", "detect_chain", lambda t, e, h: False, "chains.detect_chain (M2)"),
    ("chains", "detect_chain", lambda t, e, h: ("no", "reason"), "chains.detect_chain (M2)"),
    ("containment", "is_contained", lambda a: None, "containment.is_contained (M3)"),
])
def test_wrong_return_type_fails_closed(monkeypatch, client, start_task, module, attr, bad, label):
    monkeypatch.setattr(__import__(module), attr, bad)
    body, _ = _post(client, start_task())
    _assert_fail_closed(body, label)
    assert "returned" in body["reason"]


def test_risk_score_out_of_range_fails_closed(monkeypatch, client, start_task):
    import risk
    from models import RiskScore
    monkeypatch.setattr(risk, "score", lambda e, c: RiskScore(score=-5, reason="negative"))
    body, _ = _post(client, start_task())
    _assert_fail_closed(body, "risk.score (M2)")


# ---------- exceptions (canary / chains / containment used to fail open) ----------
@pytest.mark.parametrize("module,attr,label", [
    ("risk", "score", "risk.score (M2)"),
    ("canary", "check", "canary.check (M3)"),
    ("chains", "detect_chain", "chains.detect_chain (M2)"),
    ("containment", "is_contained", "containment.is_contained (M3)"),
])
def test_exception_fails_closed(monkeypatch, client, start_task, module, attr, label):
    monkeypatch.setattr(__import__(module), attr, _raise)
    body, _ = _post(client, start_task())
    _assert_fail_closed(body, label)
    assert "RuntimeError: teammate bug" in body["reason"]


# ---------- timeouts ----------
@pytest.mark.parametrize("module,attr,value,label", [
    ("risk", "score", None, "risk.score (M2)"),
    ("canary", "check", (False, None, "ok"), "canary.check (M3)"),
    ("chains", "detect_chain", (False, "ok"), "chains.detect_chain (M2)"),
    ("containment", "is_contained", (False, "ok"), "containment.is_contained (M3)"),
])
def test_timeout_fails_closed(monkeypatch, client, start_task, module, attr, value, label):
    if value is None:
        from models import RiskScore
        value = RiskScore(reason="slow but fine")
    monkeypatch.setattr(__import__(module), attr, _sleep_then(value))
    body, elapsed = _post(client, start_task())
    _assert_fail_closed(body, label)
    assert "timed out after 200 ms" in body["reason"]
    assert elapsed < SLOW, f"guard waited {elapsed:.2f}s for a hung module"


def test_fast_enough_module_is_not_timed_out(monkeypatch, client, start_task):
    import risk
    from models import RiskScore
    def slightly_slow(e, c):
        time.sleep(0.05)
        return RiskScore(reason="took 50 ms")
    monkeypatch.setattr(risk, "score", slightly_slow)
    body, _ = _post(client, start_task())
    assert body["decision"] == "ALLOW"


def test_containment_failure_keeps_contain_decision(monkeypatch, client, start_task):
    import canary
    import containment
    monkeypatch.setattr(canary, "check", lambda e: (True, "can_test", "Canary 'can_test' touched"))
    monkeypatch.setattr(containment, "contain", _raise)
    body, _ = _post(client, start_task())
    assert body["decision"] == "CONTAIN" and body["result"] is None
    assert "containment failed: containment.contain (M3) raised" in body["reason"]


# ---------- contained agents: authorize_operation is guarded, and no egress ----------
def _contain_agent_1():
    import containment
    from models import ActionEvent
    containment.contain(ActionEvent(agent_id="agent-1", user_id="u", tool="read_file"), "test containment")


@pytest.mark.parametrize("broken", [_raise, _sleep_then((True, "ok")), lambda *a, **k: (True,),
                                    lambda *a, **k: ("yes", "ok"), lambda *a, **k: (True, "")])
def test_authorize_operation_fails_closed(monkeypatch, client, start_task, broken):
    import containment
    _contain_agent_1()
    monkeypatch.setattr(containment, "authorize_operation", broken)
    body, elapsed = _post(client, start_task())
    _assert_fail_closed(body, "containment.authorize_operation (M3)")
    assert elapsed < SLOW


@pytest.mark.parametrize("tool,params", [("http_get", {"url": "https://example.com"}),
                                         ("send_email", {"to": "team@company.com"})])
def test_contained_agent_cannot_make_outbound_calls(monkeypatch, client, start_task, tool, params):
    import containment
    import mocks
    _contain_agent_1()
    # Even if M3's READ_ONLY rules allowed the call, the guard still blocks egress.
    monkeypatch.setattr(containment, "authorize_operation", lambda *a, **k: (True, "allowed by M3"))
    body, _ = _post(client, start_task(), tool=tool, params=params)
    assert body["decision"] == "BLOCK" and body["result"] is None
    assert body["reason"].startswith("Policy: contained agent cannot make outbound calls"), body["reason"]
    assert mocks.OUTBOX == []


def test_contained_agent_send_email_blocked_by_read_only(client, start_task):
    _contain_agent_1()
    body, _ = _post(client, start_task(), tool="send_email", params={"to": "team@company.com"})
    assert body["decision"] == "BLOCK" and "READ_ONLY" in body["reason"]


def test_contained_agent_can_still_read(client, start_task):
    _contain_agent_1()
    body, _ = _post(client, start_task())
    assert body["decision"] == "ALLOW", body["reason"]
    assert "Contained agent safe operation" in body["reason"]


# ---------- checkpoints ----------
def _checkpoints(client, task_id):
    return client.get(f"/checkpoints/{task_id}", headers=headers("Auditor")).json()


def test_allow_saves_checkpoint(client, start_task):
    import json
    tid = start_task()
    body, _ = _post(client, tid)
    assert body["decision"] == "ALLOW"
    cps = _checkpoints(client, tid)
    assert len(cps) == 1
    assert json.loads(cps[0]["agent_state_json"]) == {
        "last_event_id": body["event_id"], "tool": "read_file", "params": {"path": "docs/a.txt"}}


def test_non_allow_saves_no_checkpoint(client, start_task):
    tid = start_task()
    assert _post(client, tid, params={"path": "notes/a.txt"})[0]["decision"] == "ESCALATE"
    assert _post(client, tid, params={"path": "/etc/passwd"})[0]["decision"] == "BLOCK"
    assert _checkpoints(client, tid) == []


@pytest.mark.parametrize("broken", [_raise, _sleep_then(None), lambda t, s: "not a tuple"])
def test_checkpoint_failure_never_changes_decision(monkeypatch, client, start_task, broken):
    import recovery
    monkeypatch.setattr(recovery, "save_checkpoint", broken)
    body, _ = _post(client, start_task())
    assert body["decision"] == "ALLOW"
    assert "[mock] file not found" in body["result"]


def test_approved_rerun_saves_checkpoint(client, start_task):
    tid = start_task()
    esc, _ = _post(client, tid, params={"path": "notes/a.txt"})
    r = client.post(f"/approvals/{esc['approval_id']}", headers=headers("Admin", "boss"),
                    json={"approve": True, "reason": "ok"}).json()
    assert [c for c in _checkpoints(client, tid) if r["event_id"] in c["agent_state_json"]]


# ---------- /stats ----------
def test_stats(client, start_task):
    tid = start_task()
    _post(client, tid)                                              # ALLOW, MATCH
    esc, _ = _post(client, tid, params={"path": "notes/a.txt"})     # ESCALATE, DRIFT
    _post(client, tid, params={"path": "/etc/passwd"})              # BLOCK, VIOLATION
    client.post("/tool-call", headers=headers(), json={             # BLOCK, tainted egress
        "task_id": tid, "tool": "send_email", "params": {"to": "x@evil.net"}, "taint": True})

    s = client.get("/stats", headers=headers("Auditor")).json()
    assert s["total_events"] == 4
    assert s["by_decision"] == {"ALLOW": 1, "ESCALATE": 1, "BLOCK": 2, "CONTAIN": 0, "RECOVER": 0}
    assert s["by_intent_result"] == {"MATCH": 1, "DRIFT": 2, "VIOLATION": 1}
    assert sum(s["by_risk_level"].values()) == 4 and set(s["by_risk_level"]) == {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
    assert s["tainted"] == 1
    assert s["pending_approvals"] == 1
    lat = s["latency_ms"]
    assert lat["samples"] == 4 and 0 < lat["avg"] <= lat["p95"]
    assert s["reason"]

    # a human approval decision is logged as an event but is not a guard latency sample
    client.post(f"/approvals/{esc['approval_id']}", headers=headers("Admin", "boss"),
                json={"approve": False, "reason": "no"})
    s = client.get("/stats", headers=headers("Analyst")).json()
    assert s["total_events"] == 5 and s["pending_approvals"] == 0 and s["latency_ms"]["samples"] == 4


def test_stats_empty(client):
    s = client.get("/stats", headers=headers("Auditor")).json()
    assert s["total_events"] == 0 and s["latency_ms"] == {"avg": None, "p95": None, "samples": 0}
    assert s["reason"]


def test_stats_requires_known_role(client):
    assert client.get("/stats", headers=headers("Intern")).status_code == 403


@pytest.mark.parametrize("values,expected", [([5.0], 5.0), ([1.0, 2.0], 2.0),
                                             ([float(i) for i in range(1, 101)], 95.0),
                                             ([float(i) for i in range(1, 21)], 19.0)])
def test_p95_nearest_rank(client, values, expected):
    """/stats computes the nearest-rank p95 in SQL (one aggregate query); same cases as before."""
    import random

    import db
    shuffled = values[:]
    random.shuffle(shuffled)            # insertion order must not matter
    for i, v in enumerate(shuffled):
        db.execute("INSERT INTO events (id, ts, decision, latency_ms, taint) VALUES (?,?,?,?,0)",
                   (f"evt_p95_{i}", float(i), "ALLOW", v))
    lat = client.get("/stats", headers={"X-Role": "Auditor"}).json()["latency_ms"]
    assert lat["p95"] == expected and lat["samples"] == len(values)


def test_events_latency_column_migrated(tmp_path, monkeypatch):
    import sqlite3

    import audit
    import db
    from models import ActionEvent
    path = tmp_path / "old.db"
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE events (id TEXT PRIMARY KEY, ts REAL, task_id TEXT, agent_id TEXT, "
                "user_id TEXT, tool TEXT, params TEXT, inputs TEXT, provenance_ref TEXT, risk_score REAL, "
                "risk_level TEXT, intent_result TEXT, decision TEXT, reason TEXT, taint INTEGER)")
    con.commit()
    con.close()
    monkeypatch.setattr(db, "DB_PATH", str(path))
    db.init_db()
    audit.log_decision(ActionEvent(agent_id="a", user_id="u", tool="read_file", reason="x", latency_ms=1.5))
    assert db.rows("SELECT latency_ms FROM events")[0]["latency_ms"] == 1.5


# ---------- early exits report intent/risk as not evaluated ----------
@pytest.mark.parametrize("tool,params,prefix", [
    ("http_get", {"url": "https://example.com"}, "Policy: contained agent cannot make outbound calls"),
    ("send_email", {"to": "team@company.com"}, ""),     # M3's wording; only its meaning is checked
])
def test_contained_block_marks_intent_and_risk_not_evaluated(client, start_task, tool, params, prefix):
    _contain_agent_1()
    body, _ = _post(client, start_task(), tool=tool, params=params)
    reason = body["reason"]
    assert body["decision"] == "BLOCK" and reason.startswith(prefix), reason
    assert "containment" in reason.lower() or "quarantine" in reason.lower(), reason
    assert body["intent_result"] is None
    assert body["risk"]["reason"] == "not evaluated: agent contained"
    row = client.get("/audit", headers=headers(), params={"limit": 1}).json()[0]
    assert row["intent_result"] is None and row["decision"] == "BLOCK"


def test_contained_safe_read_is_still_evaluated(client, start_task):
    _contain_agent_1()
    body, _ = _post(client, start_task())
    assert body["intent_result"] == "MATCH" and body["risk"]["reason"] != "not evaluated: agent contained"


@pytest.mark.parametrize("tool,role", [("no_such_tool", "Operator"), ("send_email", "Analyst")])
def test_unknown_tool_and_rbac_blocks_have_no_intent_result(client, start_task, tool, role):
    body, _ = _post(client, start_task(), tool=tool, params={"to": "a@b.c"}, role=role)
    assert body["decision"] == "BLOCK" and body["intent_result"] is None


def test_stats_ignore_unevaluated_intent(client, start_task):
    _contain_agent_1()
    _post(client, start_task(), tool="http_get", params={"url": "https://example.com"})
    s = client.get("/stats", headers=headers()).json()
    assert s["by_decision"]["BLOCK"] == 1 and sum(s["by_intent_result"].values()) == 0


def test_stats_sql_covers_every_enum_value(main):
    """STATS_SQL is a literal (no SQL built at runtime); it must list every enum value."""
    from models import Decision, IntentResult, RiskLevel
    for col, enum in (("decision", Decision), ("risk_level", RiskLevel), ("intent_result", IntentResult)):
        for v in enum:
            assert f'"{col}:{v.value}"' in main.STATS_SQL
