"""Settings and Secret Manager (mocked), production guard, /health services, logging, SQLite tuning, caches."""
import json
import logging
import os
import sqlite3
import sys
import threading
import types

import pytest

from conftest import headers

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def restore_secrets():
    """Tests here load fake secrets; put the environment-only state back afterwards."""
    yield
    import settings
    with settings._lock:
        settings._values.clear()
        settings.status = settings.SecretStatus()


# ---------- Secret Manager ----------
def test_secrets_from_env_without_project(monkeypatch):
    import settings
    monkeypatch.setenv("ACTIONGUARD_SECRET", "env-key")
    monkeypatch.delenv("ACTIONGUARD_API_KEY", raising=False)
    st = settings.load_secrets()
    assert not st.enabled and st.reason.startswith("secret manager disabled")
    assert settings.hmac_key() == b"env-key" and settings.api_key() is None


def test_secrets_from_secret_manager(monkeypatch):
    import settings
    calls = []

    def fake(project, secret_id):
        calls.append((project, secret_id))
        return {"actionguard-secret": "sm-key", "custom-api-key": "sm-api"}[secret_id]

    monkeypatch.setenv("GOOGLE_CLOUD_PROJECT", "demo-proj")
    monkeypatch.setenv("ACTIONGUARD_API_KEY_SECRET_ID", "custom-api-key")
    monkeypatch.setattr(settings, "_secret_manager_access", fake)
    st = settings.load_secrets()
    assert calls == [("demo-proj", "actionguard-secret"), ("demo-proj", "custom-api-key")]
    assert st.enabled and st.loaded == ["ACTIONGUARD_SECRET", "ACTIONGUARD_API_KEY"] and not st.errors
    assert settings.hmac_key() == b"sm-key" and settings.api_key() == "sm-api"
    assert "project demo-proj" in st.reason


def test_secret_manager_failure_falls_back_to_env(monkeypatch):
    import settings

    def broken(project, secret_id):
        raise PermissionError("403 caller lacks secretmanager.versions.access")

    monkeypatch.setenv("GOOGLE_CLOUD_PROJECT", "demo-proj")
    monkeypatch.setenv("ACTIONGUARD_SECRET", "env-fallback")
    monkeypatch.setattr(settings, "_secret_manager_access", broken)
    st = settings.load_secrets()
    assert st.loaded == [] and set(st.errors) == {"ACTIONGUARD_SECRET", "ACTIONGUARD_API_KEY"}
    assert st.errors["ACTIONGUARD_SECRET"].startswith("PermissionError: 403")
    assert "env fallback" in st.reason and settings.hmac_key() == b"env-fallback"


def test_secret_manager_client_call(monkeypatch):
    """The real accessor builds the right resource name (google.cloud.secretmanager is faked)."""
    import settings
    seen = {}

    class Client:
        def access_secret_version(self, request, timeout):
            seen.update(request=request, timeout=timeout)
            return types.SimpleNamespace(payload=types.SimpleNamespace(data=b"  value\n"))

    fake = types.ModuleType("google.cloud.secretmanager")
    fake.SecretManagerServiceClient = Client
    monkeypatch.setitem(sys.modules, "google.cloud.secretmanager", fake)
    import google.cloud
    monkeypatch.setattr(google.cloud, "secretmanager", fake, raising=False)
    assert settings._secret_manager_access("p1", "s1") == "value"
    assert seen == {"request": {"name": "projects/p1/secrets/s1/versions/latest"}, "timeout": 5.0}


# ---------- production guard ----------
def test_production_refuses_default_secret(monkeypatch):
    import settings
    monkeypatch.setenv("ENV", "production")
    monkeypatch.delenv("ACTIONGUARD_SECRET", raising=False)
    settings.load_secrets()
    assert settings.is_production()
    with pytest.raises(RuntimeError, match="Refusing to start"):
        settings.check_production_secret()


def test_production_server_will_not_start_on_default_secret(main, monkeypatch):
    from fastapi.testclient import TestClient
    monkeypatch.setenv("ACTIONGUARD_ENV", "production")
    monkeypatch.delenv("ENV", raising=False)
    monkeypatch.delenv("ACTIONGUARD_SECRET", raising=False)
    with pytest.raises(RuntimeError, match="Refusing to start"), TestClient(main.app):
        pass


def test_production_with_real_secret_and_dev_warning(monkeypatch, caplog):
    import settings
    monkeypatch.setenv("ENV", "production")
    monkeypatch.setenv("ACTIONGUARD_SECRET", "a-real-key")
    settings.load_secrets()
    assert settings.check_production_secret() == "HMAC key: configured"
    monkeypatch.setenv("ENV", "development")
    monkeypatch.delenv("ACTIONGUARD_SECRET")
    settings.load_secrets()
    assert settings.check_production_secret() == "HMAC key: development default (set ACTIONGUARD_SECRET)"


def test_env_int(monkeypatch):
    import settings
    monkeypatch.setenv("X_INT", "7")
    assert settings.env_int("X_INT", 1) == 7
    monkeypatch.setenv("X_INT", "seven")
    assert settings.env_int("X_INT", 1) == 1
    assert settings.env_int("X_UNSET_INT", 3) == 3


# ---------- /health ----------
@pytest.mark.api
def test_health_reports_google_services_off(client):
    body = client.get("/health").json()
    assert body["status"] == "ok" and body["version"]
    assert set(body["services"]) == {"gemini", "cloud_logging", "secret_manager"}
    assert all(s["enabled"] is False and s["reason"] for s in body["services"].values())
    assert body["reason"].endswith("Google services on: none")


def test_service_status_when_configured(main, monkeypatch):
    import settings
    monkeypatch.setenv("GEMINI_API_KEY", "g")
    monkeypatch.setenv("GOOGLE_CLOUD_PROJECT", "demo-proj")
    monkeypatch.setattr(settings, "_secret_manager_access", lambda p, s: "v")
    settings.load_secrets()
    s = main.service_status()
    assert s["gemini"]["enabled"] and main.GEMINI_MODEL in s["gemini"]["reason"]
    assert s["cloud_logging"]["enabled"] and "demo-proj" in s["cloud_logging"]["reason"]
    assert s["secret_manager"]["enabled"] and s["secret_manager"]["loaded"] == ["ACTIONGUARD_SECRET",
                                                                                  "ACTIONGUARD_API_KEY"]
    assert "v" not in json.dumps(s["secret_manager"]["loaded"]), "never the secret values"


# ---------- logging ----------
def test_json_log_format():
    from logconfig import JsonFormatter
    rec = logging.LogRecord("actionguard.x", logging.WARNING, __file__, 1, "hello %s", ("there",), None)
    rec.fields = {"task_id": "t1", "n": 2}
    out = json.loads(JsonFormatter().format(rec))
    assert out["severity"] == "WARNING" and out["message"] == "hello there" and out["logger"] == "actionguard.x"
    assert out["task_id"] == "t1" and out["n"] == 2 and out["time"].endswith("Z")
    try:
        raise ValueError("boom")
    except ValueError:
        rec2 = logging.LogRecord("a", logging.ERROR, __file__, 1, "failed", (), sys.exc_info())
    assert "ValueError: boom" in json.loads(JsonFormatter().format(rec2))["exception"]


def test_configure_logging_is_idempotent(monkeypatch):
    from logconfig import configure_logging, get_logger
    monkeypatch.setenv("ACTIONGUARD_LOG_LEVEL", "debug")
    logger = configure_logging()
    configure_logging("warning")
    assert sum(getattr(h, "_actionguard", False) for h in logger.handlers) == 1
    assert logger.level == logging.WARNING and not logger.propagate
    assert get_logger("audit").name == "actionguard.audit"
    configure_logging("INFO")


def test_backend_never_prints():
    import pathlib
    import re
    backend = pathlib.Path(__file__).parent.parent / "actionguard" / "backend"
    owned = ["main.py", "audit.py", "db.py", "intent.py", "interception.py", "models.py", "mocks.py",
             "security.py", "settings.py", "logconfig.py"]
    for name in owned:
        assert not re.search(r"^\s*print\(", (backend / name).read_text(), flags=re.M), name


# ---------- SQLite tuning ----------
def test_sqlite_pragmas_and_indexes():
    import db
    assert db.rows("PRAGMA journal_mode")[0]["journal_mode"] == "wal"
    assert db.rows("PRAGMA synchronous")[0]["synchronous"] == 1          # NORMAL
    names = {r["name"] for r in db.rows("SELECT name FROM sqlite_master WHERE type='index'")}
    assert {"idx_events_ts", "idx_events_decision", "idx_events_agent", "idx_checkpoints_task",
            "idx_approvals_status", "idx_pedges_ts"} <= names
    plan = " ".join(str(r) for r in db.rows("EXPLAIN QUERY PLAN SELECT * FROM events WHERE task_id=?", ("t",)))
    assert "USING INDEX" in plan


def test_thread_local_connections(tmp_path, monkeypatch):
    import db
    first = db._thread_conn()
    assert db._thread_conn() is first, "one connection per thread, reused"
    other = []
    t = threading.Thread(target=lambda: (other.append(db._thread_conn()), db.close_thread_connection()))
    t.start()
    t.join()
    assert other[0] is not first, "each thread gets its own connection"
    monkeypatch.setattr(db, "DB_PATH", str(tmp_path / "second.db"))
    assert db._thread_conn() is not first, "a new DB_PATH reopens"
    db.close_thread_connection()
    db.close_thread_connection()   # idempotent


def test_get_conn_rolls_back_on_error():
    import db
    with pytest.raises(ZeroDivisionError), db.get_conn() as c:
        c.execute("INSERT INTO approvals (id, event_id, status) VALUES ('apr_x', 'e', 'PENDING')")
        _ = 1 / 0
    assert db.rows("SELECT id FROM approvals WHERE id='apr_x'") == []


# ---------- caches ----------
def test_rbac_cache_and_invalidation(main, monkeypatch, client):
    import interception
    from models import Role
    first = main.rbac_matrix()
    assert main.rbac_matrix() is first, "built once"
    monkeypatch.setitem(interception.ROLE_TOOLS, Role.AUDITOR, {"read_file"})
    main.invalidate_rbac_cache()
    assert main.rbac_matrix()["matrix"]["Auditor"]["tool:read_file"] is True
    assert client.get("/rbac", headers=headers()).json()["matrix"]["Auditor"]["tool:read_file"] is True
    monkeypatch.undo()
    main.invalidate_rbac_cache()
    assert main.rbac_matrix()["matrix"]["Auditor"]["tool:read_file"] is False


def test_intent_cache_still_detects_tampering(client, start_task):
    import intent
    from db import execute
    tid = start_task()
    assert intent.verify_intent(tid, {"tool": "read_file", "params": {"path": "docs/a"}})[0].value == "MATCH"
    hits = intent._verified_scope.cache_info().hits
    intent.verify_intent(tid, {"tool": "read_file", "params": {"path": "docs/b"}})
    assert intent._verified_scope.cache_info().hits == hits + 1, "the verified anchor is cached"
    execute("UPDATE intent_anchors SET scope_json=? WHERE task_id=?",
            (json.dumps({"allowed_tools": ["send_email"]}), tid))
    result, reason = intent.verify_intent(tid, {"tool": "read_file", "params": {"path": "docs/a"}})
    assert result.value == "VIOLATION" and "signature" in reason.lower()


# ---------- benchmark script ----------
@pytest.mark.api
def test_bench_script_reports_percentiles(main, monkeypatch, capsys):
    import bench
    for var in ("ACTIONGUARD_DB", "ACTIONGUARD_RATE_LIMIT", "ACTIONGUARD_LOG_LEVEL"):
        monkeypatch.setenv(var, os.environ.get(var, ""))
    assert bench.percentile([5.0, 1.0, 3.0, 2.0, 4.0], 50) == 3.0
    assert bench.percentile([float(i) for i in range(1, 101)], 95) == 95.0
    assert bench.main(["--calls", "40", "--json"]) == 0
    out = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert out["calls"] == 40 and 0 < out["p50_ms"] <= out["p95_ms"] <= out["max_ms"]
    assert sum(out["decisions"].values()) == 40 and out["decisions"]["ALLOW"] == 28


def test_close_all_connections_reaches_every_thread():
    import db
    mine = db._thread_conn()
    ready, done = threading.Event(), threading.Event()
    theirs = []

    def worker():
        theirs.append(db._thread_conn())
        ready.set()
        done.wait(5)
        theirs.append(db._thread_conn())        # after close_all: a fresh, working connection

    t = threading.Thread(target=worker)
    t.start()
    ready.wait(5)
    assert db.close_all_connections() >= 2
    with pytest.raises(sqlite3.ProgrammingError):
        theirs[0].execute("SELECT 1")
    done.set()
    t.join()
    assert theirs[1] is not theirs[0] and theirs[1].execute("SELECT 1").fetchone()[0] == 1
    assert db._thread_conn() is not mine and db.rows("SELECT 1 AS one") == [{"one": 1}]
    db.close_all_connections()
