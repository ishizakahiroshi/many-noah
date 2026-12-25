from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
import sqlite3
import json
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from many_noah.adapters import FixtureGateway, ISSUE_READ, Refused, iris_progress
from many_noah.recovery import identifier


class AdapterTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.database = Path(directory.name) / "controller.db"
        self.now = 120
        self.gateway = self.reopen()
        self.worker = "worker-a"
        self.request = {"operation": ISSUE_READ, "repo": "example/project", "issue": 7}

    def reopen(self):
        return FixtureGateway(self.database, lambda: self.now)

    def test_result_and_replay_after_controller_restart(self):
        ticket = self.gateway.issue(self.worker, 7)
        self.assertEqual(self.gateway.read(self.worker, ticket, self.request),
                         {"number": 7, "state": "open"})
        with self.assertRaises(Refused):
            self.reopen().read(self.worker, ticket, self.request)
        self.assertEqual(self.gateway.audit_counts(), {"issued": 1, "allowed": 1, "denied": 1})
        self.assertNotIn(ticket.encode(), self.database.read_bytes())

    def test_fixed_arguments_and_target(self):
        ticket = self.gateway.issue(self.worker, 7)
        invalid = [{"operation": "issue.comment"}, {"url": "example.invalid"}, {"issue": True},
                   {"issue": -1}, {"issue": 8}, {"issue": 2**65}, {"repo": "example/elsewhere"},
                   {"operation": ["read"]}, {"ref": "another-branch"}]
        for change in invalid:
            with self.subTest(change=change), self.assertRaises(Refused):
                self.gateway.read(self.worker, ticket, self.request | change)
        with self.assertRaises(Refused):
            self.gateway.read("worker-b", ticket, self.request)
        self.assertEqual(self.gateway.read(self.worker, ticket, self.request)["number"], 7)

    def test_gateway_requires_its_own_store_and_worker_read_never_creates_one(self):
        other = self.database.with_name("other.db")
        with self.assertRaises(sqlite3.OperationalError):
            FixtureGateway(other, create=False)
        self.assertFalse(other.exists())
        with closing(sqlite3.connect(other)) as db, db:
            db.execute("CREATE TABLE generations (id INTEGER)")
        original = other.read_bytes()
        with self.assertRaises(Refused):
            FixtureGateway(other)
        self.assertEqual(other.read_bytes(), original)

    def test_upgrades_the_original_three_table_gateway(self):
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute("DROP TABLE retired")
            db.execute("DROP TABLE clock_state")
        self.assertTrue(FixtureGateway(self.database, create=False).issue(self.worker, 7))

    def test_accepts_every_worker_name_length_that_a_checkpoint_accepts(self):
        longest = "w" * 48
        self.assertEqual(identifier(longest), longest)
        ticket = self.gateway.issue(longest, 7)
        self.assertEqual(self.reopen().read(longest, ticket, self.request)["number"], 7)
        self.gateway.issue(longest, 7)
        self.assertEqual(self.gateway.revoke_worker(longest), 1)
        for refuse in (identifier, lambda name: self.gateway.issue(name, 7), self.gateway.revoke_worker):
            with self.assertRaises(ValueError):
                refuse(longest + "w")

    def test_expiry_and_invalid_grants(self):
        ticket = self.gateway.issue(self.worker, 8, ttl=2)
        request = self.request | {"issue": 8}
        self.now -= 1
        with self.assertRaises(Refused):
            self.gateway.read(self.worker, ticket, request)
        self.now += 3
        with self.assertRaises(Refused):
            self.gateway.read(self.worker, ticket, request)
        self.now -= 1
        with self.assertRaises(Refused):
            self.gateway.read(self.worker, ticket, request)
        for issue, ttl in [(True, 2), (7, 0), (7, 301), (88, 300)]:
            with self.subTest(issue=issue, ttl=ttl), self.assertRaises(Refused):
                self.gateway.issue(self.worker, issue, ttl)

    def test_cut_off_and_replace_worker(self):
        before = [self.gateway.issue(self.worker, 7) for _ in range(2)]
        after = self.gateway.issue("worker-b", 7)
        self.assertEqual(self.gateway.revoke_worker(self.worker), 2)
        with self.assertRaises(Refused):
            self.reopen().issue(self.worker, 7)
        for ticket in before:
            with self.assertRaises(Refused):
                self.reopen().read(self.worker, ticket, self.request)
        self.assertEqual(self.gateway.read("worker-b", after, self.request)["state"], "open")

    def test_denied_request_advances_clock_across_restart(self):
        ticket = self.gateway.issue(self.worker, 7, ttl=10)
        self.now += 12
        with self.assertRaises(Refused):
            self.gateway.read(self.worker, ticket, {})
        self.now -= 8
        with self.assertRaises(Refused):
            self.reopen().issue(self.worker, 7)
        with self.assertRaises(Refused):
            self.reopen().read(self.worker, ticket, self.request)
        self.now += 9
        self.assertTrue(self.reopen().issue(self.worker, 7))

    def test_stdio_read_returns_only_authorized_fields(self):
        gateway = FixtureGateway(self.database)
        ticket = gateway.issue(self.worker, 7)
        command = [sys.executable, "-m", "many_noah", "gateway-read", str(self.database), self.worker]
        payload = json.dumps({"ticket": ticket, "request": self.request})
        first = subprocess.run(command, input=payload, text=True, capture_output=True, timeout=10, check=True)
        self.assertEqual(json.loads(first.stdout), {"number": 7, "state": "open"})
        for invalid in [payload, " " * 4097]:
            denied = subprocess.run(command, input=invalid, text=True, capture_output=True, timeout=10)
            self.assertEqual(denied.returncode, 1)
            self.assertEqual(denied.stdout, "")
            self.assertNotIn(ticket, denied.stderr)

    def test_spend_once_across_connections(self):
        ticket = self.gateway.issue(self.worker, 7)

        def run(_):
            try:
                self.reopen().read(self.worker, ticket, self.request)
                return True
            except Refused:
                return False

        with ThreadPoolExecutor(max_workers=8) as pool:
            self.assertEqual(sum(pool.map(run, range(16))), 1)
        self.assertEqual(self.gateway.audit_counts()["denied"], 15)

    def test_rate_limit_persists_and_resets(self):
        tickets = [self.gateway.issue(self.worker, 7, ttl=180) for _ in range(6)]
        for ticket in tickets[:5]:
            self.gateway.read(self.worker, ticket, self.request)
        with self.assertRaises(Refused):
            self.reopen().read(self.worker, tickets[-1], self.request)
        self.now += 60
        self.reopen().read(self.worker, tickets[-1], self.request)
        self.assertEqual(self.gateway.audit_counts()["allowed"], 6)

    def test_audit_only_records_fixed_fields(self):
        sentinel = "fixture arbitrary payload"
        for ticket, request in [(sentinel, self.request), ("0"*64, self.request | {"body": sentinel})]:
            with self.assertRaises(Refused):
                self.gateway.read(self.worker, ticket, request)
        self.assertNotIn(sentinel.encode(), self.database.read_bytes())

    def test_audit_failure_aborts_consumption(self):
        ticket = self.gateway.issue(self.worker, 7)
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute("""CREATE TRIGGER reject_log BEFORE INSERT ON audit BEGIN
                          SELECT RAISE(ABORT, 'fixture audit unavailable'); END""")
        with self.assertRaises(sqlite3.IntegrityError):
            self.gateway.read(self.worker, ticket, self.request)
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute("DROP TRIGGER reject_log")
        self.assertEqual(self.gateway.read(self.worker, ticket, self.request)["number"], 7)

    def test_iris_status_only_shape(self):
        self.assertEqual(iris_progress("item:7", "r1", 3, "working"),
                         {"name": "board_progress_handoff", "arguments": {
                             "item_id": "item:7", "request_id": "r1", "generation": 3,
                             "kind": "note", "text": "状態：作業中"}})
        self.assertEqual(iris_progress("item:7", "r1", 4, "attention")["arguments"]["text"],
                         "状態：要確認")
        for change in [("", "r1", 1, "working"), ("bad id", "r1", 1, "working"),
                       ("x", "", 1, "working"), ("x", "r1", True, "working"),
                       ("x", "r1", 2**53, "working"), ("x", "r1", 1, "private details")]:
            with self.subTest(change=change), self.assertRaises(Refused):
                iris_progress(*change)
