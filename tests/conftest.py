"""Shared fixtures. The backend uses flat imports (`import audit`, `from db import ...`),
so actionguard/backend goes on sys.path, and ACTIONGUARD_DB points at a temp file
before `main` (and therefore `db`) is imported."""
import importlib
import os
import sys

import pytest

BACKEND = os.path.join(os.path.dirname(__file__), "..", "actionguard", "backend")
sys.path.insert(0, os.path.abspath(BACKEND))
# scripts/demo_cli.py is tested too (its rendering of real API responses).
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "scripts")))


@pytest.fixture(scope="session")
def main(tmp_path_factory):
    assert "db" not in sys.modules, "db was imported before ACTIONGUARD_DB was set"
    os.environ["ACTIONGUARD_DB"] = str(tmp_path_factory.mktemp("db") / "session.db")
    return importlib.import_module("main")


@pytest.fixture(autouse=True)
def fresh_state(main, tmp_path, monkeypatch):
    """Each test gets its own empty database and an empty mock outbox."""
    import db
    import mocks
    # Never reach real Google services from tests, whatever the developer's shell has set.
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GOOGLE_CLOUD_PROJECT", raising=False)
    monkeypatch.setattr(db, "DB_PATH", str(tmp_path / "test.db"))
    db.init_db()
    mocks.OUTBOX.clear()
    main.rate_limiter.reset()       # the per-IP limiter is process-wide; each test starts with a clean window
    yield
    mocks.OUTBOX.clear()
    db.close_all_connections()      # worker threads' connections too: no ResourceWarnings, no leaked handles


@pytest.fixture
def client(main):
    from fastapi.testclient import TestClient
    with TestClient(main.app) as c:
        yield c


def headers(role: str = "Operator", user: str = "test-user") -> dict:
    return {"X-User-Id": user, "X-Role": role}


DEFAULT_SCOPE = {
    "allowed_tools": ["read_file", "http_get", "send_email"],
    "allowed_paths": ["docs/"],
    "allowed_domains": ["example.com"],
    "allowed_recipients": ["team@company.com"],
}


@pytest.fixture
def start_task(client):
    def _start(scope: dict | None = None, role: str = "Operator") -> str:
        r = client.post("/task/start", headers=headers(role),
                        json={"prompt": "test task", "scope": scope or DEFAULT_SCOPE})
        assert r.status_code == 200, r.text
        return r.json()["task_id"]
    return _start


@pytest.fixture
def tool_call(client):
    def _call(task_id: str, tool: str, params: dict, taint: bool = False, role: str = "Operator") -> dict:
        r = client.post("/tool-call", headers=headers(role),
                        json={"task_id": task_id, "tool": tool, "params": params, "taint": taint})
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["reason"].strip(), f"empty reason for {tool} {params}"
        return body
    return _call


TIER_MARKERS = ("unit", "api", "e2e")


def pytest_collection_modifyitems(items):
    """Every test gets a tier marker: explicit ones win; otherwise tests that use the HTTP client are `api`."""
    for item in items:
        if not any(item.get_closest_marker(m) for m in TIER_MARKERS):
            item.add_marker(pytest.mark.api if "client" in getattr(item, "fixturenames", ()) else pytest.mark.unit)
