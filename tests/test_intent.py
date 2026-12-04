import json

import pytest

from conftest import DEFAULT_SCOPE


@pytest.fixture
def task_id(start_task):
    return start_task()


def verify(task_id, tool, params):
    from intent import verify_intent
    return verify_intent(task_id, {"tool": tool, "params": params})


def test_match(task_id):
    result, reason = verify(task_id, "read_file", {"path": "docs/report.pdf"})
    assert result.value == "MATCH" and reason


@pytest.mark.parametrize("tool,params,needle", [
    ("read_file", {"path": "private/notes.txt"}, "private/notes.txt"),
    ("http_get", {"url": "https://evil.net/x"}, "evil.net"),
    ("send_email", {"to": "someone@evil.net"}, "someone@evil.net"),
])
def test_drift_outside_scope(task_id, tool, params, needle):
    result, reason = verify(task_id, tool, params)
    assert result.value == "DRIFT"
    assert needle in reason


def test_subdomain_of_allowed_domain_matches(task_id):
    result, _ = verify(task_id, "http_get", {"url": "https://api.example.com/v1"})
    assert result.value == "MATCH"


def test_violation_tool_not_in_scope(start_task):
    tid = start_task({**DEFAULT_SCOPE, "allowed_tools": ["read_file"]})
    result, reason = verify(tid, "send_email", {"to": "team@company.com"})
    assert result.value == "VIOLATION" and "send_email" in reason


def test_violation_unknown_task():
    result, reason = verify("task_does_not_exist", "read_file", {"path": "docs/a.txt"})
    assert result.value == "VIOLATION" and "task_does_not_exist" in reason


def test_violation_tampered_signature(task_id):
    from db import execute, rows
    stored = json.loads(rows("SELECT scope_json FROM intent_anchors WHERE task_id=?", (task_id,))[0]["scope_json"])
    stored["allowed_paths"].append("secrets/")            # attacker widens the scope in the DB
    execute("UPDATE intent_anchors SET scope_json=? WHERE task_id=?",
            (json.dumps(stored, sort_keys=True), task_id))

    result, reason = verify(task_id, "read_file", {"path": "secrets/api_keys.env"})
    assert result.value == "VIOLATION" and "tampered" in reason


# ---------- path safety ----------
@pytest.mark.parametrize("path,needle", [
    ("docs/../secrets/api_keys.env", "'..'"),
    ("/etc/passwd", "absolute"),
    ("docs/..\\secrets", "backslash"),
    ("docs/report.pdf\x00.txt", "null byte"),
])
def test_unsafe_path_is_violation(task_id, path, needle):
    result, reason = verify(task_id, "read_file", {"path": path})
    assert result.value == "VIOLATION"
    assert needle in reason


@pytest.mark.parametrize("path,expected", [
    ("docs/./a.txt", "MATCH"),            # normalized to docs/a.txt
    ("docs//sub/a.txt", "MATCH"),         # normalized to docs/sub/a.txt
    ("./secrets/api_keys.env", "DRIFT"),  # normalized to secrets/api_keys.env
])
def test_path_is_normalized_before_scope_check(task_id, path, expected):
    result, _ = verify(task_id, "read_file", {"path": path})
    assert result.value == expected
