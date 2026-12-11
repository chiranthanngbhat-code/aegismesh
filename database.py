"""SQLite connection manager and relational schema initialization."""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


def open_connection(db_path: Path) -> sqlite3.Connection:
    """Open a SQLite connection configured with WAL mode and foreign keys."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), check_same_thread=False, timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA synchronous = NORMAL;")
    return conn


@contextmanager
def db_session(db_path: Path) -> Iterator[sqlite3.Connection]:
    """Context manager yielding a committed or rolled-back SQLite connection."""
    conn = open_connection(db_path)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS agents (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    role TEXT NOT NULL,
    allowed_tools TEXT NOT NULL,
    risk_budget INTEGER NOT NULL DEFAULT 140,
    status TEXT NOT NULL DEFAULT 'active',
    description TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS policies (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    agent_role TEXT NOT NULL,
    tool_pattern TEXT NOT NULL,
    condition_type TEXT NOT NULL,
    threshold INTEGER NOT NULL DEFAULT 0,
    action TEXT NOT NULL CHECK(action IN ('ALLOW', 'REDACT_AND_ALLOW', 'REQUIRE_HITL', 'BLOCK')),
    priority INTEGER NOT NULL DEFAULT 100,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS attack_signatures (
    id TEXT PRIMARY KEY,
    category TEXT NOT NULL,
    label TEXT NOT NULL,
    pattern_text TEXT NOT NULL,
    severity INTEGER NOT NULL CHECK(severity BETWEEN 1 AND 100),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS telemetry_events (
    id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL REFERENCES agents(id),
    session_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    raw_prompt TEXT NOT NULL,
    raw_args TEXT NOT NULL,
    sanitized_prompt TEXT NOT NULL,
    sanitized_args TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    decision TEXT NOT NULL CHECK(decision IN ('ALLOW', 'REDACT_AND_ALLOW', 'REQUIRE_HITL', 'BLOCK')),
    matched_policy_id TEXT,
    findings_json TEXT NOT NULL,
    latency_ms REAL NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hitl_queue (
    id TEXT PRIMARY KEY,
    event_id TEXT NOT NULL REFERENCES telemetry_events(id),
    agent_id TEXT NOT NULL REFERENCES agents(id),
    tool_name TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    reason TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'PENDING' CHECK(status IN ('PENDING', 'APPROVED', 'REJECTED')),
    reviewer_note TEXT,
    created_at TEXT NOT NULL,
    resolved_at TEXT
);

CREATE TABLE IF NOT EXISTS audit_ledger (
    seq_no INTEGER PRIMARY KEY AUTOINCREMENT,
    block_id TEXT NOT NULL UNIQUE,
    event_type TEXT NOT NULL,
    ref_id TEXT NOT NULL,
    actor TEXT NOT NULL,
    summary TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    block_hash TEXT NOT NULL,
    merkle_root TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_created ON telemetry_events(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_events_session ON telemetry_events(session_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_hitl_status ON hitl_queue(status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_policies_priority ON policies(enabled, priority ASC);
"""


def init_schema(conn: sqlite3.Connection) -> None:
    """Create database tables and indexes if they do not exist."""
    conn.executescript(SCHEMA_SQL)
    conn.commit()
