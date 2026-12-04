"""SQLite storage. Owner: M1."""
import json, os, sqlite3
from contextlib import contextmanager

DB_PATH = os.environ.get(
    "ACTIONGUARD_DB",
    os.path.join(os.path.dirname(__file__), "..", "data", "actionguard.db"),
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id TEXT PRIMARY KEY, ts REAL, task_id TEXT, agent_id TEXT, user_id TEXT,
    tool TEXT, params TEXT, inputs TEXT, provenance_ref TEXT,
    risk_score REAL, risk_level TEXT, intent_result TEXT,
    decision TEXT, reason TEXT, taint INTEGER, latency_ms REAL
);
CREATE INDEX IF NOT EXISTS idx_events_task ON events(task_id);
CREATE TABLE IF NOT EXISTS checkpoints (
    id TEXT PRIMARY KEY, ts REAL, task_id TEXT, agent_state_json TEXT, verified INTEGER
);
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
CREATE TABLE IF NOT EXISTS policy_settings (
    key TEXT PRIMARY KEY, value TEXT, updated_by TEXT, ts REAL
);
CREATE TABLE IF NOT EXISTS intent_anchors (
    task_id TEXT PRIMARY KEY, ts REAL, agent_id TEXT, user_id TEXT,
    prompt_hash TEXT, scope_json TEXT, signature TEXT
);
"""


@contextmanager
def get_conn():
    os.makedirs(os.path.dirname(os.path.abspath(DB_PATH)), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


# Columns added after a table was first created: (table, column, type).
# CREATE TABLE IF NOT EXISTS adds whole new tables (e.g. provenance_*) to an existing
# database file, but won't add new columns to an existing table: list those here.
MIGRATIONS = [("approvals", "expires_at", "REAL"), ("events", "latency_ms", "REAL"),
              ("events", "chain_hash", "TEXT"), ("events", "role", "TEXT"), ("events", "risk_factors", "TEXT"),
              ("events", "trace", "TEXT"), ("events", "chain_v", "INTEGER")]


def init_db() -> str:
    with get_conn() as c:
        c.executescript(SCHEMA)
        for table, col, typ in MIGRATIONS:
            if col not in {r["name"] for r in c.execute(f"PRAGMA table_info({table})")}:
                c.execute(f"ALTER TABLE {table} ADD COLUMN {col} {typ}")
    return f"Database ready at {os.path.abspath(DB_PATH)}"


def rows(sql: str, args: tuple = ()) -> list[dict]:
    with get_conn() as c:
        return [dict(r) for r in c.execute(sql, args).fetchall()]


def execute(sql: str, args: tuple = ()) -> int:
    """Run one write statement; returns the number of rows changed."""
    with get_conn() as c:
        return c.execute(sql, args).rowcount


def dumps(v) -> str:
    return json.dumps(v, default=str)
