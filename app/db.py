"""Local transactions. Every write obtains the SQLite writer lock before reading state."""
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS logins(token TEXT PRIMARY KEY, actor TEXT, key_id TEXT, expires REAL);
CREATE TABLE IF NOT EXISTS cursors(
    path TEXT PRIMARY KEY, identity TEXT, position INTEGER, anchor TEXT);
CREATE TABLE IF NOT EXISTS sources(
    name TEXT PRIMARY KEY, state TEXT, checked_at TEXT, added INTEGER);
CREATE TABLE IF NOT EXISTS events(
    id INTEGER PRIMARY KEY, fingerprint TEXT UNIQUE, timestamp TEXT, host TEXT,
    source_ip TEXT, username TEXT, event_type TEXT, severity TEXT, detail TEXT, source TEXT);
CREATE INDEX IF NOT EXISTS by_target ON events(source_ip, timestamp);
CREATE INDEX IF NOT EXISTS by_host ON events(host, timestamp);
CREATE TABLE IF NOT EXISTS incidents(
    id TEXT PRIMARY KEY, incident_id TEXT UNIQUE, target_ip TEXT, host TEXT,
    status TEXT, created_at TEXT, updated_at TEXT, revision INTEGER, report TEXT);
CREATE TABLE IF NOT EXISTS history(
    id INTEGER PRIMARY KEY, session_id TEXT REFERENCES incidents(id), at TEXT,
    stage TEXT, actor TEXT, message TEXT, action_id TEXT, snapshot TEXT);
CREATE INDEX IF NOT EXISTS by_session ON history(session_id,id);
CREATE TABLE IF NOT EXISTS actions(
    action_id TEXT PRIMARY KEY, session_id TEXT REFERENCES incidents(id),
    action TEXT, target_ip TEXT, mode TEXT, rule_id TEXT, revision INTEGER,
    status TEXT, requested_by TEXT, requested_at TEXT, analyst TEXT, decided_at TEXT,
    finished_at TEXT, result TEXT);
CREATE UNIQUE INDEX IF NOT EXISTS one_outstanding ON actions(mode,target_ip)
    WHERE status IN ('pending','approved','uncertain');
CREATE TABLE IF NOT EXISTS rules(
    mode TEXT, target_ip TEXT, rule_id TEXT, session_id TEXT, PRIMARY KEY(mode,target_ip));
CREATE TABLE IF NOT EXISTS simulation(target_ip TEXT PRIMARY KEY, rule_id TEXT);
"""


def now():
    return datetime.now(timezone.utc).isoformat()


@contextmanager
def transaction(write=False):
    path = Path(os.getenv("CYBERFORGE_DB", "runtime/cyberforge.sqlite3"))
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    db = sqlite3.connect(path, timeout=10)
    db.row_factory = sqlite3.Row
    try:
        db.execute("PRAGMA foreign_keys=ON")
        with db:
            db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield db
    finally:
        db.close()


def initialize():
    with transaction() as db:
        db.executescript(SCHEMA)


def record(db, sid, stage, actor, message, action_id=None, snapshot=None):
    db.execute("""INSERT INTO history(session_id,at,stage,actor,message,action_id,snapshot)
                  VALUES(?,?,?,?,?,?,?)""", (sid, now(), stage, actor, message, action_id, snapshot))
