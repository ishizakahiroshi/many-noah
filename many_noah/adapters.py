"""Offline adapter contracts. This module opens no network connections."""

import hashlib
import re
import secrets
import sqlite3
import time
from contextlib import closing, contextmanager
from pathlib import Path


class Refused(ValueError):
    """A request could not be authorized."""


ISSUE_READ = "github.issue.read"
_ISSUE_STATE = {("example/project", 7): "open", ("example/project", 8): "closed"}
_STATUS = {"working": "状態：作業中", "attention": "状態：要確認"}
_WORKER = re.compile(r"[a-z0-9][a-z0-9-]{0,47}")  # as long as a checkpoint worker name


def _worker_ok(value):
    return isinstance(value, str) and _WORKER.fullmatch(value) is not None


def _digest(ticket):
    return hashlib.sha256(ticket.encode("ascii")).hexdigest()


def iris_progress(item_id, request_id, generation, status):
    """Encode a status-only progress note for an *already accepted* picker run."""
    if (not isinstance(item_id, str) or not re.fullmatch(r"[A-Za-z0-9._:/-]{1,128}", item_id)
            or not isinstance(request_id, str) or not 1 <= len(request_id) <= 128
            or not request_id.isprintable()):
        raise Refused("invalid board identity")
    if type(generation) is not int or not 1 <= generation <= 2**53 - 1:
        raise Refused("invalid board generation")
    if not isinstance(status, str) or status not in _STATUS:
        raise Refused("invalid board status")
    return {"name": "board_progress_handoff", "arguments": {
        "item_id": item_id, "request_id": request_id, "generation": generation,
        "kind": "note", "text": _STATUS[status],
    }}


class FixtureGateway:
    """Controller-side simulated gateway. Keep its database outside worker storage.

    Only read() represents the worker-facing operation. Its worker parameter is
    supplied by a trusted transport, not taken from the request. There is no
    transport, GitHub client, upstream credential, or live backend in this demo.
    """

    def __init__(self, database, clock=time.time, *, create=True):
        self.database = Path(database).resolve().as_uri()
        self.clock = clock
        with self._transaction(create=create) as db:
            tables = {name for (name,) in db.execute("SELECT name FROM sqlite_master WHERE type IN ('view','table')")
                      if not name.startswith("sqlite_")}
            original = {"grants", "audit", "usage"}
            current = original | {"retired", "clock_state"}
            if tables != original and tables != current and not (create and not tables):
                raise Refused("incorrect gateway store")
            columns = {
                "grants": ("digest", "worker", "issue", "issued", "expires"),
                "audit": ("id", "at", "decision", "worker", "issue"),
                "usage": ("worker", "minute", "reads"),
                "retired": ("worker",), "clock_state": ("id", "last_seen"),
            }
            for name in tables:
                if tuple(row[1] for row in db.execute(f"PRAGMA table_info({name})")) != columns[name]:
                    raise Refused("incorrect gateway schema")
            db.execute("""CREATE TABLE IF NOT EXISTS grants (
                digest TEXT PRIMARY KEY, worker TEXT NOT NULL, issue INTEGER NOT NULL,
                issued INTEGER NOT NULL, expires INTEGER NOT NULL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS audit (
                id INTEGER PRIMARY KEY, at INTEGER NOT NULL, decision TEXT NOT NULL,
                worker TEXT, issue INTEGER)""")
            db.execute("""CREATE TABLE IF NOT EXISTS usage (
                worker TEXT PRIMARY KEY, minute INTEGER NOT NULL, reads INTEGER NOT NULL)""")
            db.execute("CREATE TABLE IF NOT EXISTS retired (worker TEXT PRIMARY KEY)")
            db.execute("CREATE TABLE IF NOT EXISTS clock_state (id INTEGER PRIMARY KEY, last_seen INTEGER NOT NULL)")
            db.execute("INSERT OR IGNORE INTO clock_state SELECT 1, COALESCE(MAX(at), 0) FROM audit")

    @contextmanager
    def _transaction(self, *, create=False):
        mode = "rwc" if create else "rw"
        with closing(sqlite3.connect(self.database + "?mode=" + mode, uri=True, timeout=5)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            yield db

    @staticmethod
    def _record(db, now, decision, worker=None, issue=None):
        db.execute("INSERT INTO audit (at, decision, worker, issue) VALUES (?, ?, ?, ?)",
                   (now, decision, worker, issue))
        db.execute("DELETE FROM audit WHERE id <= (SELECT MAX(id) - 1024 FROM audit)")

    def _observe_time(self, db):
        wall = int(self.clock())
        last = db.execute("SELECT last_seen FROM clock_state WHERE id=1").fetchone()[0]
        effective = max(wall, last)
        db.execute("UPDATE clock_state SET last_seen=? WHERE id=1", (effective,))
        db.execute("DELETE FROM grants WHERE expires <= ?", (effective,))
        return effective, wall >= last

    def issue(self, worker, issue, ttl=60):
        """Controller: mint a single-use ticket for one synthetic issue, up to 5 min."""
        with self._transaction() as db:
            now, current = self._observe_time(db)
            valid = (current and _worker_ok(worker) and type(issue) is int
                     and ("example/project", issue) in _ISSUE_STATE and type(ttl) is int and 1 <= ttl <= 300
                     and not db.execute("SELECT 1 FROM retired WHERE worker=?", (worker,)).fetchone()
                     and db.execute("SELECT count(*) FROM grants").fetchone()[0] < 1024)
            if valid:
                ticket = secrets.token_hex(32)
                db.execute("INSERT INTO grants VALUES (?, ?, ?, ?, ?)",
                           (_digest(ticket), worker, issue, now, now + ttl))
                self._record(db, now, "issued", worker, issue)
            else:
                self._record(db, now, "denied")
        if not valid:
            raise Refused("invalid grant")
        return ticket

    def revoke_worker(self, worker):
        """Controller: revoke every outstanding ticket for this worker."""
        if not _worker_ok(worker):
            raise Refused("invalid worker")
        with self._transaction() as db:
            now, _ = self._observe_time(db)
            db.execute("INSERT OR IGNORE INTO retired VALUES (?)", (worker,))
            removed = db.execute("DELETE FROM grants WHERE worker = ?", (worker,)).rowcount
            self._record(db, now, "revoked", worker)
        return removed

    def read(self, worker, ticket, request):
        """Consume a ticket for a read. Every error carries only a fixed reason."""
        with self._transaction() as db:
            now, current = self._observe_time(db)
            valid = (current and type(request) is dict and request.keys() == {"operation", "repo", "issue"}
                     and request["operation"] == ISSUE_READ and request["repo"] == "example/project"
                     and type(request["issue"]) is int and 0 < request["issue"] < 2**31
                     and _worker_ok(worker) and isinstance(ticket, str)
                     and re.fullmatch("[0-9a-f]{64}", ticket))
            issue = request["issue"] if valid else None
            if valid:
                grant = db.execute("""SELECT 1 FROM grants WHERE digest = ? AND worker = ?
                    AND issue = ? AND issued <= ? AND expires > ?""",
                    (_digest(ticket), worker, issue, now, now)).fetchone()
                valid = grant is not None
            if valid:
                minute = now // 60
                db.execute("DELETE FROM usage WHERE minute < ?", (minute,))
                budget = db.execute("SELECT reads, minute FROM usage WHERE worker = ?",
                                    (worker,)).fetchone()
                valid = budget is None or (budget[1] == minute and budget[0] < 5)
            if valid:
                db.execute("DELETE FROM grants WHERE digest = ?", (_digest(ticket),))
                db.execute("""INSERT INTO usage VALUES (?, ?, 1)
                    ON CONFLICT(worker) DO UPDATE SET reads = reads + 1""", (worker, minute))
            self._record(db, now, "allowed" if valid else "denied",
                         worker if _worker_ok(worker) else None, issue)
        if not valid:
            raise Refused("request refused")
        return {"number": issue, "state": _ISSUE_STATE[("example/project", issue)]}

    def audit_counts(self):
        """Controller: read decision counts in the latest 1024 events."""
        with self._transaction() as db:
            return dict(db.execute("SELECT decision, count(*) FROM audit GROUP BY decision"))
