"""SQLite storage for ActionGuard. Owner: M1.

One connection per thread (thread-local, reopened if ``DB_PATH`` changes), WAL journal mode and
``synchronous=NORMAL`` so readers never block the single ledger writer. Every statement is a static
string with ``?`` parameters: no SQL is assembled from runtime values.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

DB_PATH = os.environ.get(
    "ACTIONGUARD_DB",
    os.path.join(os.path.dirname(__file__), "..", "data", "actionguard.db"),
)
BUSY_TIMEOUT_S = 10.0

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id TEXT PRIMARY KEY, ts REAL, task_id TEXT, agent_id TEXT, user_id TEXT,
    tool TEXT, params TEXT, inputs TEXT, provenance_ref TEXT,
    risk_score REAL, risk_level TEXT, intent_result TEXT,
    decision TEXT, reason TEXT, taint INTEGER, latency_ms REAL
);
CREATE INDEX IF NOT EXISTS idx_events_task ON events(task_id);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_decision ON events(decision);
CREATE INDEX IF NOT EXISTS idx_events_agent ON events(agent_id);
CREATE TABLE IF NOT EXISTS checkpoints (
    id TEXT PRIMARY KEY, ts REAL, task_id TEXT, agent_state_json TEXT, verified INTEGER
);
CREATE INDEX IF NOT EXISTS idx_checkpoints_task ON checkpoints(task_id);
CREATE TABLE IF NOT EXISTS containment_state (
    id TEXT PRIMARY KEY, ts REAL, type TEXT, target TEXT,
    before_state TEXT, after_state TEXT, reversible INTEGER, active INTEGER DEFAULT 1
);
CREATE TABLE IF NOT EXISTS canaries (
    id TEXT PRIMARY KEY, fingerprint TEXT UNIQUE, location TEXT, type TEXT
);
CREATE TABLE IF NOT EXISTS approvals (
    id TEXT PRIMARY KEY, ts REAL, event_id TEXT, task_id TEXT,
    status TEXT DEFAULT 'PENDING', reviewer TEXT, reason TEXT, decided_ts REAL,
    expires_at REAL
);
CREATE INDEX IF NOT EXISTS idx_approvals_status ON approvals(status);
CREATE TABLE IF NOT EXISTS provenance_nodes (
    id TEXT PRIMARY KEY, ts REAL, task_id TEXT, type TEXT, label TEXT,
    tainted INTEGER, source TEXT, decision TEXT, reason TEXT
);
CREATE INDEX IF NOT EXISTS idx_pnodes_task ON provenance_nodes(task_id);
CREATE INDEX IF NOT EXISTS idx_pnodes_ts ON provenance_nodes(ts);
CREATE TABLE IF NOT EXISTS provenance_edges (
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, task_id TEXT,
    from_id TEXT, to_id TEXT, relation TEXT
);
CREATE INDEX IF NOT EXISTS idx_pedges_task ON provenance_edges(task_id);
CREATE INDEX IF NOT EXISTS idx_pedges_ts ON provenance_edges(ts);
CREATE TABLE IF NOT EXISTS policy_settings (
    key TEXT PRIMARY KEY, value TEXT, updated_by TEXT, ts REAL
);
CREATE TABLE IF NOT EXISTS intent_anchors (
    task_id TEXT PRIMARY KEY, ts REAL, agent_id TEXT, user_id TEXT,
    prompt_hash TEXT, scope_json TEXT, signature TEXT
);
"""

# Columns added after a table was first created: (table, column, the literal ALTER statement).
# CREATE TABLE IF NOT EXISTS adds whole new tables to an existing database file, but not new columns.
MIGRATIONS: list[tuple[str, str, str]] = [
    ("approvals", "expires_at", "ALTER TABLE approvals ADD COLUMN expires_at REAL"),
    ("events", "latency_ms", "ALTER TABLE events ADD COLUMN latency_ms REAL"),
    ("events", "chain_hash", "ALTER TABLE events ADD COLUMN chain_hash TEXT"),
    ("events", "role", "ALTER TABLE events ADD COLUMN role TEXT"),
    ("events", "risk_factors", "ALTER TABLE events ADD COLUMN risk_factors TEXT"),
    ("events", "trace", "ALTER TABLE events ADD COLUMN trace TEXT"),
    ("events", "chain_v", "ALTER TABLE events ADD COLUMN chain_v INTEGER"),
]

_local = threading.local()
# Every open connection, so shutdown (and tests) can close those of finished worker threads too. Each one is
# still used only by the thread that opened it; check_same_thread=False only allows that final close().
_registry: set[sqlite3.Connection] = set()
_registry_lock = threading.Lock()
_generation = 0     # bumped by close_all_connections(): threads then reopen instead of using a closed handle


def _open(path: str) -> sqlite3.Connection:
    """Open a connection with the pragmas every ActionGuard connection uses."""
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    conn = sqlite3.connect(path, timeout=BUSY_TIMEOUT_S, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def _thread_conn() -> sqlite3.Connection:
    """This thread's connection to the current ``DB_PATH`` (reopened when the path changes)."""
    path = os.path.abspath(DB_PATH)
    cached: tuple[str, int, sqlite3.Connection] | None = getattr(_local, "conn", None)
    if cached is not None and cached[0] == path and cached[1] == _generation:
        return cached[2]
    if cached is not None:
        _close(cached[2])
    conn = _open(path)
    with _registry_lock:
        _registry.add(conn)
    _local.conn = (path, _generation, conn)
    return conn


def _close(conn: sqlite3.Connection) -> None:
    with _registry_lock:
        _registry.discard(conn)
    conn.close()


@contextmanager
def get_conn() -> Iterator[sqlite3.Connection]:
    """Yield this thread's connection; commit on success, roll back on error."""
    conn = _thread_conn()
    try:
        yield conn
        conn.commit()
    except BaseException:
        conn.rollback()
        raise


def close_thread_connection() -> None:
    """Close this thread's connection, if any (used on shutdown and by tests)."""
    cached: tuple[str, int, sqlite3.Connection] | None = getattr(_local, "conn", None)
    if cached is not None:
        _close(cached[2])
        _local.conn = None


def close_all_connections() -> int:
    """Close every connection of every thread (server shutdown, test teardown); returns how many."""
    global _generation
    with _registry_lock:
        conns = list(_registry)
        _registry.clear()
        _generation += 1
    for conn in conns:
        conn.close()
    _local.conn = None
    return len(conns)


def init_db() -> str:
    """Create tables and indexes and apply column migrations.

    Returns:
        A human-readable reason naming the database file.
    """
    with get_conn() as c:
        c.executescript(SCHEMA)
        for table, col, statement in MIGRATIONS:
            existing = {r["name"] for r in c.execute("SELECT name FROM pragma_table_info(?)", (table,))}
            if col not in existing:
                c.execute(statement)
    return f"Database ready at {os.path.abspath(DB_PATH)}"


def rows(sql: str, args: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
    """Run one read statement and return every row as a dict."""
    with get_conn() as c:
        return [dict(r) for r in c.execute(sql, args).fetchall()]


def execute(sql: str, args: tuple[Any, ...] = ()) -> int:
    """Run one write statement; returns the number of rows changed."""
    with get_conn() as c:
        return c.execute(sql, args).rowcount


def dumps(v: Any) -> str:
    """JSON-encode a value for a TEXT column (non-JSON types become strings)."""
    return json.dumps(v, default=str)
