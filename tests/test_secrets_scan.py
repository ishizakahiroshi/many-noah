"""The commit hook has to scan what the commit records: the staged blobs."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "secrets-scan.mjs"
# Assembled at run time so this file holds no literal private address.
PRIVATE = ".".join(["192", "168", "0", "7"])


@unittest.skipUnless(shutil.which("node") and shutil.which("git"), "requires node and git")
class StagedScanTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.repo = Path(tmp.name)
        # A disposable repository isolated from the caller's Git configuration and hook environment.
        self.env = {k: v for k, v in os.environ.items()
                    if not k.startswith("GIT_") and k not in {"KB_ROOT", "FAMILY_ROOT"}}
        self.env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
        self.git("init", "-q")
        self.git("config", "user.name", "Fixture")
        self.git("config", "user.email", "fixture@example.com")
        (self.repo / "scripts").mkdir()
        shutil.copy2(SCRIPT, self.repo / "scripts" / "secrets-scan.mjs")
        self.notes = self.repo / "notes.txt"
        self.notes.write_text("".join(f"line {n}\n" for n in range(40)))
        self.git("add", ".")
        self.git("commit", "-q", "-m", "fixture")

    def git(self, *args):
        subprocess.run(["git", *args], cwd=self.repo, env=self.env, check=True, capture_output=True, timeout=30)

    def scan(self):
        return subprocess.run(["node", "scripts/secrets-scan.mjs", "--staged", "--block"], cwd=self.repo,
                              env=self.env, capture_output=True, timeout=60).returncode

    def test_staged_content_is_scanned_even_when_the_working_copy_differs(self):
        self.notes.write_text(f"host {PRIVATE}\n")
        self.git("add", "notes.txt")
        self.notes.write_text("cleaned only in the working copy\n")
        self.assertEqual(self.scan(), 1)
        self.notes.unlink()
        self.assertEqual(self.scan(), 1)

    def test_unstaged_text_does_not_block_a_clean_commit(self):
        self.notes.write_text("still clean\n")
        self.git("add", "notes.txt")
        self.notes.write_text(f"not staged {PRIVATE}\n")
        self.assertEqual(self.scan(), 0)

    def test_renamed_paths_are_scanned(self):
        self.git("mv", "notes.txt", "moved.txt")
        moved = self.repo / "moved.txt"
        moved.write_text(moved.read_text() + f"host {PRIVATE}\n")
        self.git("add", "moved.txt")
        self.assertEqual(self.scan(), 1)


if __name__ == "__main__":
    unittest.main()
