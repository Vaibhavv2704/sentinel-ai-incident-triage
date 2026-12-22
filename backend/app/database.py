import json
import sqlite3
from contextlib import contextmanager
from datetime import UTC, datetime
from uuid import uuid4

from fastapi import HTTPException


def now():
    return datetime.now(UTC).isoformat()


@contextmanager
def connection(path, write=False):
    db = sqlite3.connect(path, timeout=5)
    db.row_factory = sqlite3.Row
    try:
        with db:
            if write:
                db.execute("BEGIN IMMEDIATE")
            yield db
    finally:
        db.close()


def init(path):
    with connection(path) as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS incidents(id TEXT PRIMARY KEY, body TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS submissions(
            request_id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, incident TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS events(id TEXT PRIMARY KEY, incident TEXT NOT NULL, body TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS timeline ON events(incident);
        CREATE TABLE IF NOT EXISTS approvals(binding TEXT PRIMARY KEY, incident TEXT, action TEXT, decision TEXT);
        CREATE TABLE IF NOT EXISTS executions(idempotency_key TEXT PRIMARY KEY, result TEXT NOT NULL);
        """)


def get(db, incident):
    row = db.execute("SELECT body FROM incidents WHERE id=?", (incident,)).fetchone()
    if not row:
        raise HTTPException(404, "Incident not found")
    return json.loads(row["body"])


def history(db):
    return [
        json.loads(r["body"]) for r in db.execute("SELECT body FROM incidents ORDER BY rowid DESC")
    ]


def log(db, item, stage, details, stamp=None):
    event = dict(
        id=uuid4().hex,
        incident=item["id"],
        timestamp=stamp or now(),
        stage=stage,
        details=details,
        provider=item["provider"],
        model=item["model"],
    )
    db.execute("INSERT INTO events VALUES(?,?,?)", (event["id"], item["id"], json.dumps(event)))


def timeline(db, incident=None):
    return [
        json.loads(row["body"])
        for row in db.execute(
            "SELECT body FROM events WHERE ? IS NULL OR incident=? ORDER BY rowid",
            (incident, incident),
        )
    ]
