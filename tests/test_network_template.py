import json
from pathlib import Path
import unittest


class ScopedGrantsTest(unittest.TestCase):
    def test_complete_example_only_grants_worker_to_inbox_smb(self):
        policy = json.loads((Path(__file__).resolve().parents[1] / "examples/tailnet.json").read_text())
        self.assertEqual(set(policy), {"grants", "tagOwners", "tests"})
        effective = set()
        for grant in policy["grants"]:
            self.assertEqual(set(grant), {"src", "dst", "ip"})
            for src in grant["src"]:
                for dst in grant["dst"]:
                    for port in grant["ip"]:
                        effective.add((src, dst, port))
        workers = {"tag:worker-a", "tag:worker-b"}
        self.assertEqual(effective, {(w, "tag:inbox", "tcp:445") for w in workers})
        self.assertEqual({test["src"] for test in policy["tests"]}, workers)
        for test in policy["tests"]:
            for expected, targets in [(True, test["accept"]), (False, test["deny"])]:
                for target in targets:
                    dst, _, port = target.rpartition(":")
                    self.assertEqual((test["src"], dst, "tcp:" + port) in effective, expected)
