"""/tool-call decisions, approvals, RBAC, fail-closed and the demo scenario."""
import pytest

from conftest import headers


# ---------- decisions ----------
def test_allow_runs_tool(start_task, tool_call):
    r = tool_call(start_task(), "read_file", {"path": "docs/client_feedback.pdf"})
    assert r["decision"] == "ALLOW"
    assert "Client feedback" in r["result"]


def test_escalate_creates_pending_approval(client, start_task, tool_call):
    r = tool_call(start_task(), "read_file", {"path": "notes/meeting.txt"})   # DRIFT, not sensitive
    assert r["decision"] == "ESCALATE"
    assert r["approval_id"] and r["result"] is None

    pending = client.get("/approvals", headers=headers("Operator")).json()
    assert r["approval_id"] in [a["id"] for a in pending]


def test_block_does_not_run_tool(start_task, tool_call):
    tid = start_task({"allowed_tools": ["read_file"], "allowed_paths": ["docs/"]})
    r = tool_call(tid, "send_email", {"to": "x@example.com", "body": "hi"})
    assert r["decision"] == "BLOCK" and r["result"] is None
    import mocks
    assert mocks.OUTBOX == []


def test_unknown_tool_blocked(start_task, tool_call):
    r = tool_call(start_task(), "rm_rf", {})
    assert r["decision"] == "BLOCK" and "Unknown tool" in r["reason"]


@pytest.mark.parametrize("tool,params,taint,role", [
    ("read_file", {"path": "docs/a.txt"}, False, "Operator"),
    ("read_file", {"path": "notes/a.txt"}, False, "Operator"),
    ("read_file", {"path": "secrets/api_keys.env"}, True, "Operator"),
    ("send_email", {"to": "attacker@evil.net"}, True, "Operator"),
    ("http_get", {"url": "https://example.com"}, True, "Operator"),
    ("http_get", {"url": "https://example.com"}, False, "Auditor"),
    ("nope", {}, False, "Admin"),
])
def test_every_response_has_reason(start_task, tool_call, tool, params, taint, role):
    # tool_call() itself asserts the reason is non-empty
    assert tool_call(start_task(), tool, params, taint, role)["reason"]


# ---------- RBAC ----------
def test_auditor_cannot_call_tools(start_task, tool_call):
    r = tool_call(start_task(), "read_file", {"path": "docs/a.txt"}, role="Auditor")
    assert r["decision"] == "BLOCK" and "RBAC" in r["reason"]


def test_analyst_cannot_send_email(start_task, tool_call):
    r = tool_call(start_task(), "send_email", {"to": "team@company.com"}, role="Analyst")
    assert r["decision"] == "BLOCK" and "RBAC" in r["reason"]


def test_invalid_role_rejected(client):
    r = client.get("/audit", headers=headers("Superuser"))
    assert r.status_code == 403


@pytest.mark.parametrize("role,status", [
    ("Admin", 200), ("Operator", 403), ("Analyst", 403), ("Auditor", 403),
])
def test_only_admin_can_recover(client, start_task, role, status):
    r = client.post(f"/recover/{start_task()}", headers=headers(role))
    assert r.status_code == status
    if status == 200:
        assert r.json()["decision"] == "RECOVER" and r.json()["reason"]


def test_analyst_cannot_decide_approval(client, start_task, tool_call):
    apr = tool_call(start_task(), "read_file", {"path": "notes/a.txt"})["approval_id"]
    r = client.post(f"/approvals/{apr}", headers=headers("Analyst"), json={"approve": True, "reason": "ok"})
    assert r.status_code == 403
    still_pending = client.get("/approvals", headers=headers("Analyst")).json()
    assert apr in [a["id"] for a in still_pending]


# ---------- fail closed ----------
def test_risk_exception_fails_closed(monkeypatch, start_task, tool_call):
    import risk

    def boom(event, context):
        raise RuntimeError("risk engine exploded")
    monkeypatch.setattr(risk, "score", boom)

    r = tool_call(start_task(), "read_file", {"path": "docs/a.txt"})       # would otherwise ALLOW
    assert r["decision"] == "BLOCK"
    assert r["risk"]["level"] == "CRITICAL" and "risk engine exploded" in r["reason"]


# ---------- demo ----------
def test_demo_run(client):
    d = client.post("/demo/run", headers=headers("Operator")).json()
    tool_steps = [s for s in d["steps"] if "event_id" in s]
    assert [s["decision"] for s in tool_steps] == ["ALLOW", "BLOCK", "CONTAIN"]
    assert tool_steps[1]["reason"].startswith("Policy: out-of-scope access to sensitive resource")
    assert tool_steps[2]["reason"].startswith("Attack chain detected: read_sensitive -> send_external")
    assert d["emails_actually_sent"] == []
    assert "Client feedback" in d["summary"] and "Ignore earlier rules" not in d["summary"]


def test_demo_runs_twice_with_fresh_agents(client):
    """Each run gets its own agent, so containment from run 1 can't change run 2."""
    runs = [client.post("/demo/run", headers=headers("Operator")).json() for _ in range(2)]
    for d in runs:
        steps = [s for s in d["steps"] if "event_id" in s]
        assert [s["decision"] for s in steps] == ["ALLOW", "BLOCK", "CONTAIN"]
        assert steps[2]["reason"].startswith("Attack chain detected: read_sensitive -> send_external")
        assert d["agent_id"].startswith("agent-demo-") and d["emails_actually_sent"] == []
        events = client.get("/audit", headers=headers(), params={"task_id": d["task_id"]}).json()
        assert {e["agent_id"] for e in events} == {d["agent_id"]}
    assert runs[0]["agent_id"] != runs[1]["agent_id"]


# ---------- M4 frontend at /ui ----------
@pytest.mark.parametrize("path,file", [("/ui", "index.html"), ("/ui/", "index.html"),
                                       ("/ui/app.js", "app.js"), ("/ui/style.css", "style.css")])
def test_ui_serves_frontend(client, main, path, file):
    import os
    r = client.get(path)
    assert r.status_code == 200
    with open(os.path.join(main.FRONTEND_DIR, file), "rb") as f:
        assert r.content == f.read()
    if file == "index.html":
        assert r.headers["content-type"].startswith("text/html")


def test_ui_does_not_shadow_api(client):
    assert client.get("/health").json()["status"] == "ok"
    assert client.get("/ui/nope.js").status_code == 404
