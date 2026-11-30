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

    def git(self, *args, stdin=None):
        return subprocess.run(["git", *args], cwd=self.repo, env=self.env, input=stdin, check=True,
                              capture_output=True, timeout=30).stdout

    def scan(self):
        result = subprocess.run(["node", "scripts/secrets-scan.mjs", "--staged", "--block"], cwd=self.repo,
                                env=self.env, capture_output=True, timeout=60)
        self.stderr = result.stderr.decode("utf-8", "replace")
        return result.returncode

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

    def test_replace_refs_do_not_hide_staged_content(self):
        self.notes.write_text(f"host {PRIVATE}\n")
        self.git("add", "notes.txt")
        leaked = self.git("rev-parse", ":notes.txt").decode().strip()
        clean = self.git("rev-parse", "HEAD:notes.txt").decode().strip()
        self.git("replace", leaked, clean)
        self.assertEqual(self.scan(), 1)

    def test_names_that_are_not_utf8_are_each_scanned(self):
        leaked = self.git("hash-object", "-w", "--stdin", stdin=f"host {PRIVATE}\n".encode()).decode().strip()
        clean = self.git("hash-object", "-w", "--stdin", stdin=b"clean\n").decode().strip()
        entries = b"".join(b"100644 " + oid.encode() + b"\t" + name + b"\0"
                           for oid, name in ((leaked, b"x\xfe.txt"), (clean, b"x\xff.txt")))
        self.git("update-index", "-z", "--index-info", stdin=entries)
        self.assertEqual(self.scan(), 1)

    def test_many_staged_files_keep_their_own_content(self):
        for n in range(150):
            (self.repo / f"many-{n:03}.txt").write_text(f"file {n}\n" * (n + 1))
        self.git("add", ".")
        self.assertEqual(self.scan(), 0)
        (self.repo / "many-077.txt").write_text(f"file 77\nhost {PRIVATE}\n")
        self.git("add", ".")
        self.assertEqual(self.scan(), 1)
        self.assertIn("many-077.txt", self.stderr)
        self.assertNotIn("many-076.txt", self.stderr)
        self.assertNotIn("many-078.txt", self.stderr)


if __name__ == "__main__":
    unittest.main()
