import concurrent.futures
import contextlib
from contextlib import closing
import io
import json
import os
from pathlib import Path
import re
import runpy
import shlex
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from many_noah import recovery as r
from many_noah import worker as w
from many_noah.__main__ import main


UNTYPED = "diff --git a/readme b/readme\n--- a/readme\n+++ b/readme\n@@ -1 +1 @@\n-hello\n+restored\n"
PATCH = UNTYPED.replace("--- a/readme", "index 1234567..abcdef1 100644\n--- a/readme")
BASE = "1" * 40
FAILED = "operation failed; verify inputs, capacity, key and trusted scanner\n"
GIT_ENV = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")} | {
    "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}
# Assembled at run time so the source holds no token-shaped literal.
SYNTHETIC_TOKEN = "gh" + "p_" + r.hash_bytes(b"synthetic scanner regression")[:36]


def without_gitleaks():
    """A machine that has Git and no scanner."""
    find = r.shutil.which
    return mock.patch.object(r.shutil, "which", lambda name: None if name == "gitleaks" else find(name))


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.spool = self.root / "spool"
        self.vault = self.root / "vault"
        self.key = os.urandom(32)
        self.raw = r.packet("worker-a", "build", BASE, PATCH)
        self.item = r.hash_bytes(self.raw)

    def test_resend_restart_ack_and_cross_worker_rejection(self):
        item = r.queue(self.spool, "worker-a", "build", BASE, PATCH)
        self.assertEqual(item, self.item)
        inbox = self.root / "staged"
        # PC offline: sender can restart with the same bounded queue.
        with self.assertRaises(FileNotFoundError):
            r.publish_file(self.root / "offline" / "packet", r.pending(self.spool, "worker-a", item))
        self.assertEqual(r.list_ids(self.spool, "worker-a", protected=False), [item])
        for _ in range(2):
            r.publish_file(inbox, r.pending(self.spool, "worker-a", item))
        with self.assertRaises(ValueError):
            r.receive(self.vault, self.key, "worker-b", inbox.read_bytes())
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
            ids = list(pool.map(lambda _: r.receive(self.vault, self.key, "worker-a", inbox.read_bytes()), range(3)))
        self.assertEqual(ids, [item] * 3)
        self.assertEqual(r.list_ids(self.spool, "worker-a", protected=False), [item])
        self.assertEqual(r.list_ids(self.vault, "worker-a", protected=True), [item])
        self.assertEqual(r.list_ids(self.vault, "worker-b", protected=True), [])
        for _ in range(2):
            r.acknowledge(self.spool, self.vault, self.key, "worker-a", item)
        with self.assertRaises(ValueError):
            r.pending(self.spool, "worker-a", item)
        sealed = r.generation(self.vault, "worker-a", item)
        for worker, key, data in [("worker-b", self.key, sealed), ("worker-a", os.urandom(32), sealed),
                                  ("worker-a", self.key, sealed[:-1] + bytes([sealed[-1] ^ 1]))]:
            with self.assertRaises(InvalidTag):
                r.decrypt(key, worker, item, data)
        self.assertEqual(r.decrypt(self.key, "worker-a", item, sealed), self.raw)
        self.assertNotIn(b"+restored", self.vault.read_bytes())

    def test_key_mismatch_leaves_queue_and_old_generation_intact(self):
        r.receive(self.vault, self.key, "worker-a", self.raw)
        second = r.packet("worker-a", "second", BASE, PATCH)
        with self.assertRaises(InvalidTag):
            r.receive(self.vault, os.urandom(32), "worker-a", second)
        with self.assertRaises(ValueError):
            r.generation(self.vault, "worker-a", r.hash_bytes(second))

    def test_verification_summary_is_optional_and_bounded(self):
        checks = {"unit": {"passed": 8, "failed": 0, "skipped": 1}}
        raw = r.packet("worker-a", "build", BASE, PATCH, checks)
        self.assertEqual(r.unpack(raw, "worker-a")["checks"], checks)
        self.assertNotIn("checks", r.unpack(self.raw, "worker-a"))
        for bad in [{"unit": {"log": "output"}}, {"unit": checks["unit"] | {"passed": True}}]:
            with self.assertRaises(ValueError):
                r.packet("worker-a", "build", BASE, PATCH, bad)

    def test_bounded_bad_or_secret_input_stays_in_staging(self):
        with self.assertRaises(ValueError):
            r.receive(self.vault, self.key, "worker-a", b"x" * (r.MAX_PACKET + 1))
        bad = r.packet("worker-a", "build", BASE, "diff --git a/a b/b\n")
        with self.assertRaises(ValueError):
            r.receive(self.vault, self.key, "worker-a", bad)
        with without_gitleaks(), self.assertRaises(ValueError):
            r.receive(self.vault, self.key, "worker-a", self.raw)
        private = "gh" + "p_" + r.hash_bytes(b"synthetic scanner regression")[:36]
        with self.assertRaisesRegex(ValueError, "scanner"):
            r.scan(PATCH.replace("+restored", "+" + private))
        self.assertFalse(self.vault.exists())

    def test_accepts_portable_text_names_and_refuses_nonregular_file_modes(self):
        with tempfile.TemporaryDirectory() as directory:
            for name in ("notes/report.txt", "notes/作業.txt"):
                r.check_patch_paths(PATCH.replace("readme", name), directory)
            link_change = PATCH.replace("--- a/readme", "index 1234567..abcdef1 120000\n--- a/readme")
            with self.assertRaisesRegex(ValueError, "regular file"):
                r.check_patch_paths(link_change, directory)

    def test_refuses_every_mode_spelling_that_git_reads_as_a_link(self):
        template = ("diff --git a/link b/link\nnew file mode {}\nindex 0000000..1234567\n--- /dev/null\n+++ b/link\n"
                    "@@ -0,0 +1 @@\n+../outside\n\\ No newline at end of file\n")
        header = "new file mode 100644\nindex 0000000..1234567"
        with tempfile.TemporaryDirectory() as directory:
            r.check_patch_paths(template.format("100644"), directory)
            r.check_patch_paths(template.replace("\n", "\r\n").format("100644"), directory)
            for spelling in ("120000", "120000 ", "120000\t", "120000\r", " 120000", "0120000", "+120000", "120000 100644"):
                for change in (template.format(spelling),
                               template.format("100644").replace(header, "index 0000000..1234567 " + spelling)):
                    with self.subTest(change=change), self.assertRaisesRegex(ValueError, "regular file"):
                        r.check_patch_paths(change, directory)

    def test_refuses_a_content_change_that_does_not_state_its_file_type(self):
        def git(*args, text=None):
            return subprocess.run(["git", *args], cwd=self.root, env=GIT_ENV, input=text and text.encode(),
                                  capture_output=True)

        git("init", "-q")
        blob = git("hash-object", "-w", "--stdin", text="../inside").stdout.decode().strip()
        entry = f"120000,{blob},link"

        def git_redirects_link(patch):
            git("read-tree", "--empty")
            git("update-index", "--add", "--cacheinfo", entry)
            done = git("apply", "--cached", "-", text=patch).returncode == 0
            return done and git("cat-file", "blob", ":link").stdout == b"../../outside"

        header = "diff --git a/link b/link\n"
        hunk = ("--- a/link\n+++ b/link\n@@ -1 +1 @@\n-../inside\n\\ No newline at end of file\n"
                "+../../outside\n\\ No newline at end of file\n")
        index = "index 1234567..abcdef1"
        typed = header + index + " 100644\n" + hunk
        other = typed.replace("link", "other")
        added = "diff --git a/new b/new\nnew file mode 100644\n" + index + "\n--- /dev/null\n+++ b/new\n@@ -0,0 +1 @@\n+x\n"
        redirects = {
            "no index line": header + hunk,
            "no mode": header + index + "\n" + hunk,
            "no mode, CRLF header": header + index + "\r\n" + hunk,
            # Git ignores the whole index line when a hash is longer than the repository's.
            "long old hash": header + "index " + "a" * 41 + "..abcdef1 100644\n" + hunk,
            "long new hash": header + "index abcdef1.." + "a" * 41 + " 100644\n" + hunk,
            "SHA-256 hashes": header + "index " + "a" * 64 + ".." + "b" * 64 + " 100644\n" + hunk,
            "after a typed file": added + header + hunk,
            "without a Git header": added + hunk,
            "a type outside the header": added + index + " 100644\n" + hunk,
            "a type before a separator": "diff --git a/x b/x\nnew file mode 100644\nseparator\n" + hunk,
            "a type after a backslash": "diff --git a/x b/x\n\\ x\nold mode 100644\n" + hunk,
            "a type inside the text": (added + header + hunk).replace(
                "@@ -0,0 +1 @@\n+x\n", "@@ -0,0 +1,2 @@\n+x\n+" + index + " 100644\n"),
        }
        for name, patch in redirects.items():
            with self.subTest(name):
                self.assertTrue(git_redirects_link(patch))
                r.check_patch_paths(patch, self.root)
                # A worker can extend a SHA-1 base to 64 digits, and Git still resolves it.
                for base in (BASE, BASE + "0" * 24):
                    with mock.patch.object(r, "scan"):  # the scanner has nothing to add for each spelling
                        with self.assertRaisesRegex(ValueError, "file type"):
                            r.queue(self.spool, "worker-a", "build", base, patch)
                        with self.assertRaisesRegex(ValueError, "file type"):
                            r.receive(self.vault, self.key, "worker-a", r.packet("worker-a", "build", base, patch))
        self.assertFalse(self.spool.exists() or self.vault.exists())
        # A stated regular file type makes Git refuse to touch the link.
        for patch in (typed, typed.replace(index + " 100644", "old mode 100644\nnew mode 100755\n" + index)):
            r.require_file_types(patch)
            self.assertFalse(git_redirects_link(patch))
        r.require_file_types(added + other + typed)

    def test_accepts_the_types_that_git_diff_writes(self):
        def git(*args):
            return subprocess.run(["git", "-c", "user.name=test", "-c", "user.email=test@example.com", *args],
                                  cwd=source, env=GIT_ENV, check=True, capture_output=True).stdout.decode()

        for algorithm, length in (("sha1", 40), ("sha256", 64)):
            source = self.root / algorithm
            source.mkdir()
            git("init", "-q", "--object-format=" + algorithm)
            text = [f"line {n}\n" for n in range(40)]
            for name in ("changed", "removed", "renamed", "script"):
                (source / name).write_bytes("".join([name + "\n", *text]).encode())
            (source / "emptied").write_bytes(b"")
            git("add", ".")
            git("commit", "-qm", "base")
            text[2], text[30] = "-- a/link\n", "@@ -1 +1 @@\n"
            (source / "changed").write_bytes("".join(["changed\n", *text]).rstrip().encode())
            (source / "renamed").rename(source / "moved")
            (source / "moved").write_bytes("".join(["moved\n", *text]).encode())
            (source / "removed").unlink()
            (source / "emptied").unlink()
            (source / "script").write_bytes("".join(["script\n", *text]).encode())
            (source / "added").write_bytes(b"new\n")
            git("add", "-A")
            git("update-index", "--chmod=+x", "script")
            base = git("rev-parse", "HEAD").strip()
            self.assertEqual(len(base), length)
            for options in ([], ["--abbrev=40"], ["--full-index"], ["-U0"], ["--no-renames"]):
                with self.subTest(algorithm=algorithm, options=options):
                    patch = git("diff", "--cached", *options, base)
                    self.assertIn("old mode 100644", patch)
                    if algorithm == "sha256" and options == ["--full-index"]:
                        # Git ignores these types in a SHA-1 repository, and the receiver cannot tell.
                        with self.assertRaises(r.MissingFileType):
                            r.require_file_types(patch)
                    else:
                        r.require_file_types(patch)

    def test_text_that_mentions_a_binary_patch_is_still_text(self):
        mention = PATCH.replace("+restored", "+GIT binary patch")
        r.unpack(r.packet("worker-a", "build", BASE, mention), "worker-a")
        with self.assertRaisesRegex(ValueError, "text Git diff"):
            r.packet("worker-a", "build", BASE, "diff --git a/x b/x\nindex 1234567..abcdef1 100644\nGIT binary patch\n")

    def test_path_check_ignores_the_operators_git_settings_and_surroundings(self):
        settings = self.root / "gitconfig"
        settings.write_text("[apply]\n\twhitespace = error\n")
        surrounding = self.root / "surrounding"  # a home directory kept in Git also holds the temporary folder
        subprocess.run(["git", "init", "-q", str(surrounding)], check=True)
        trailing_space = PATCH.replace("+restored", "+restored  ")
        with tempfile.TemporaryDirectory(dir=surrounding) as inside, tempfile.TemporaryDirectory() as outside:
            r.check_patch_paths(trailing_space, inside)
            for extra in ({"GIT_CONFIG_GLOBAL": str(settings)},
                          {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "apply.whitespace", "GIT_CONFIG_VALUE_0": "error"}):
                with self.subTest(extra=extra), mock.patch.dict(os.environ, extra):
                    r.check_patch_paths(trailing_space, outside)

    @unittest.skipUnless(os.name == "nt", "Windows searches the current directory before PATH")
    def test_tools_planted_in_the_current_directory_are_not_started(self):
        inbox = self.root / "inbox"
        inbox.mkdir()
        program = (Path(os.environ["SystemRoot"]) / "System32/whoami.exe").read_bytes()
        with contextlib.chdir(inbox), mock.patch.dict(os.environ):
            os.environ.pop("NoDefaultCurrentDirectoryInExePath", None)
            for name in ("git", "gitleaks"):
                planted = inbox / (name + ".exe")
                planted.write_bytes(program)
                with self.subTest(name=name), self.assertRaisesRegex(ValueError, name + " on its trusted PATH"):
                    r.receive(self.vault, self.key, "worker-a", self.raw)
                planted.unlink()
            self.assertFalse(self.vault.exists())
            self.assertEqual(r.receive(self.vault, self.key, "worker-a", self.raw), self.item)

    def test_reads_recover_a_store_left_by_a_crash_during_a_write(self):
        r.receive(self.vault, self.key, "worker-a", self.raw)
        crashed = self.root / "crashed"
        crashed.mkdir()
        with closing(sqlite3.connect(self.vault, isolation_level=None)) as db:
            db.execute("PRAGMA cache_size=1")  # spill changed pages into the file before the commit
            db.execute("BEGIN IMMEDIATE")
            for n in range(40):
                db.execute("INSERT INTO generations VALUES ('worker-a',?,?)", (str(n), os.urandom(9000)))
            for name in ("vault", "vault-journal"):
                (crashed / name).write_bytes((self.root / name).read_bytes())
            db.rollback()
        self.assertEqual(r.list_ids(crashed / "vault", "worker-a", protected=True), [self.item])
        self.assertEqual(r.decrypt(self.key, "worker-a", self.item,
                                   r.generation(crashed / "vault", "worker-a", self.item)), self.raw)

    def test_spool_and_vault_capacity_preserve_prior_items(self):
        with mock.patch.object(r, "MAX_SPOOL", 1), mock.patch.object(r, "MAX_GENERATIONS", 1):
            r.queue(self.spool, "worker-a", "build", BASE, PATCH)
            r.receive(self.vault, self.key, "worker-a", self.raw)
            with self.assertRaises(ValueError):
                r.queue(self.spool, "worker-a", "second", BASE, PATCH)
            with self.assertRaises(ValueError):
                r.receive(self.vault, self.key, "worker-a", r.packet("worker-a", "second", BASE, PATCH))
            self.assertEqual(r.pending(self.spool, "worker-a", self.item), self.raw)
            self.assertEqual(r.decrypt(self.key, "worker-a", self.item,
                                      r.generation(self.vault, "worker-a", self.item)), self.raw)

    def test_sized_regular_files_and_atomic_output(self):
        dest = self.root / "export"
        r.publish_file(dest, b"first")
        with self.assertRaises(ValueError):
            r.publish_file(dest, b"later")
        with self.assertRaises(ValueError):
            r.bounded_read(dest, 4)
        self.assertEqual(r.bounded_read(dest, 5), b"first")
        alias = self.root / "linked-input"
        os.link(dest, alias)
        with self.assertRaises(ValueError):
            r.bounded_read(alias, 5, incoming=True)

    def test_damage_is_detected_before_ack(self):
        r.queue(self.spool, "worker-a", "build", BASE, PATCH)
        r.receive(self.vault, self.key, "worker-a", self.raw)
        with closing(sqlite3.connect(self.vault)) as db, db:
            db.execute("UPDATE generations SET data=zeroblob(length(data))")
        with self.assertRaises(InvalidTag):
            r.acknowledge(self.spool, self.vault, self.key, "worker-a", self.item)
        self.assertEqual(r.pending(self.spool, "worker-a", self.item), self.raw)

    def test_ingest_keeps_a_bounded_snapshot_and_retries_after_receiver_returns(self):
        staging = self.root / "incoming"
        quarantine = self.root / "quarantine"
        staging.write_bytes(self.raw)
        with without_gitleaks(), self.assertRaises(ValueError):
            r.ingest(self.vault, self.key, quarantine, "worker-a", self.item, staging)
        self.assertEqual(r.quarantined_ids(quarantine, "worker-a"), [self.item])
        staging.write_bytes(b"changed at source")
        with mock.patch.object(r, "MAX_QUARANTINE", 1), self.assertRaisesRegex(ValueError, "capacity"):
            r.ingest(self.vault, self.key, quarantine, "worker-a", self.item, staging)
        self.assertFalse(self.vault.exists())
        for _ in range(2):
            self.assertEqual(r.ingest(self.vault, self.key, quarantine, "worker-a", self.item), self.item)
        self.assertEqual(r.quarantined_ids(quarantine, "worker-a"), [])
        self.assertEqual(r.decrypt(self.key, "worker-a", self.item,
                                   r.generation(self.vault, "worker-a", self.item)), self.raw)

    def test_quarantine_rejects_mismatch_and_never_mixes_with_vault(self):
        source = self.root / "in"
        source.write_bytes(self.raw)
        with self.assertRaisesRegex(ValueError, "separate"):
            r.ingest(self.vault, self.key, self.vault, "worker-a", self.item, source)
        self.assertFalse(self.vault.exists())
        quarantine = self.root / "quarantine"
        with self.assertRaisesRegex(ValueError, "unexpected checkpoint"):
            r.ingest(self.vault, self.key, quarantine, "worker-a", "f" * 64, source)
        self.assertFalse(self.vault.exists())
        self.assertEqual(r.quarantined_ids(quarantine, "worker-a"), [self.item])
        self.assertEqual(r.quarantined_ids(quarantine, "worker-b"), [])

    def test_full_quarantine_still_accepts_redelivery_of_verified_generation(self):
        quarantine = self.root / "quarantine"
        stage = self.root / "stage"
        stage.write_bytes(self.raw)
        r.ingest(self.vault, self.key, quarantine, "worker-a", self.item, stage)
        with mock.patch.object(r, "MAX_QUARANTINE", 1):
            stage.write_bytes(b"incomplete transfer")
            with self.assertRaises(ValueError):
                r.ingest(self.vault, self.key, quarantine, "worker-a", self.item, stage)
            stage.write_bytes(self.raw)
            self.assertEqual(r.ingest(self.vault, self.key, quarantine, "worker-a", self.item, stage), self.item)
            self.assertEqual(len(r.quarantined_ids(quarantine, "worker-a")), 1)

    def test_removed_plaintext_does_not_stay_in_the_store_files(self):
        quarantine = self.root / "quarantine"
        source = self.root / "in"
        # A small packet shares a page with others and a large one spreads over many.
        for size in (1, 5000):
            for task in ("received", "discarded"):
                marker = f"synthetic {task} {size}"
                patch = PATCH.replace("+restored", "+" + marker * size)
                item = r.queue(self.spool, "worker-a", task, BASE, patch)
                source.write_bytes(r.pending(self.spool, "worker-a", item))
                with without_gitleaks(), self.assertRaises(ValueError):
                    r.ingest(self.vault, self.key, quarantine, "worker-a", item, source)
                for store in (self.spool, quarantine):
                    self.assertIn(marker.encode(), store.read_bytes())
                r.ingest(self.vault, self.key, quarantine, "worker-a", item, source)
                r.acknowledge(self.spool, self.vault, self.key, "worker-a", item)
                if task == "discarded":
                    with without_gitleaks(), self.assertRaises(ValueError):
                        r.ingest(self.vault, self.key, quarantine, "worker-a", item, source)
                    r.discard_quarantined(quarantine, "worker-a", item)
                for store in (self.spool, quarantine):
                    with self.subTest(store=store.name, task=task, size=size):
                        self.assertNotIn(marker.encode(), store.read_bytes())

    def test_reads_do_not_create_missing_stores_and_roles_do_not_mix(self):
        with self.assertRaises(sqlite3.OperationalError):
            r.generation(self.vault, "worker-a", self.item)
        self.assertFalse(self.vault.exists())
        r.queue(self.spool, "worker-a", "build", BASE, PATCH)
        with self.assertRaisesRegex(ValueError, "incorrect local store"):
            r.receive(self.spool, self.key, "worker-a", self.raw)
        self.assertEqual(r.pending(self.spool, "worker-a", self.item), self.raw)

    def test_worker_ack_needs_only_pinned_public_key(self):
        signer = Ed25519PrivateKey.generate()
        verifier = signer.public_key().public_bytes_raw()
        r.queue(self.spool, "worker-a", "build", BASE, PATCH)
        r.receive(self.vault, self.key, "worker-a", self.raw)
        sig = r.receipt(self.vault, self.key, signer.private_bytes_raw(), "worker-a", self.item)
        for worker, item in [("worker-b", self.item), ("worker-a", "0" * 64)]:
            with self.assertRaises(InvalidSignature):
                r.accept_receipt(self.spool, verifier, worker, item, sig)
        with self.assertRaises(InvalidSignature):
            r.accept_receipt(self.spool, Ed25519PrivateKey.generate().public_key().public_bytes_raw(),
                             "worker-a", self.item, sig)
        self.assertEqual(r.pending(self.spool, "worker-a", self.item), self.raw)
        for _ in range(2):
            r.accept_receipt(self.spool, verifier, "worker-a", self.item, sig)
        with self.assertRaises(ValueError):
            r.pending(self.spool, "worker-a", self.item)


class CommandTests(unittest.TestCase):
    """The receiver CLI as an operator or adapter runs it."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.vault = self.root / "vault"
        self.key = self.root / "key"
        self.key.write_bytes(os.urandom(32))

    def cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main([str(arg) for arg in args])
        return code, out.getvalue(), err.getvalue()

    def staged(self, raw):
        item = r.hash_bytes(raw)
        path = self.root / ("in-" + item[:12])
        path.write_bytes(raw)
        return item, path

    def receive(self, raw, key=None):
        item, path = self.staged(raw)
        return self.cli("receive", self.vault, key or self.key, "worker-a", item, path)

    def test_worker_reads_the_same_definition_as_doctor(self):
        def run_worker(root):
            out = io.StringIO()
            with (mock.patch("pathlib.Path", return_value=root),
                  mock.patch("platform.freedesktop_os_release", return_value={"ID": "ubuntu", "VERSION_ID": "24.04"}),
                  mock.patch("platform.machine", return_value="x86_64"), contextlib.redirect_stdout(out)):
                runpy.run_path(w.__file__, run_name="__main__")
            return out.getvalue()

        valid = b'{"version":1,"arch":"amd64","modules":{}}'
        for case, raw, accepted in (
            ("duplicate", valid[:-1] + b',"modules":{}}', False),
            ("oversize", valid.ljust(16385), False),
            ("bom", (b"\xef\xbb\xbf" + valid).ljust(16384), True),
        ):
            with self.subTest(case=case):
                root = self.root / case
                root.mkdir(mode=0o755)
                config = root / "worker.json"
                config.write_bytes(raw)
                preview = self.cli("doctor", config, root / "cache", root / "bin")
                self.assertFalse((root / "bin").exists())
                if accepted:
                    self.assertEqual(preview, (0, run_worker(root), ""))
                else:
                    self.assertEqual(preview, (1, "", FAILED))
                    with self.assertRaises(ValueError):
                        run_worker(root)
                    self.assertFalse((root / "bin").exists())

    def test_help_explains_the_commands_and_exit_statuses(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as stop:
            main(["--help"])
        self.assertEqual(stop.exception.code, 0)
        text = " ".join(out.getvalue().split())
        self.assertIn("restore open a generation and write its JSON envelope to a new file", text)
        self.assertIn("3 the scanner matched the text", text)

    def test_import_restores_a_sealed_generation_without_rescanning(self):
        raw = r.packet("worker-a", "build", BASE, PATCH)
        item = r.hash_bytes(raw)
        self.assertEqual(self.receive(raw), (0, item + "\n", ""))
        sealed = self.root / "offline.sealed"
        self.assertEqual(self.cli("export", self.vault, "worker-a", item, sealed)[0], 0)
        fresh = self.root / "replacement-vault"
        # The recovery machine's scanner has newer rules that match, or is unavailable.
        for scanner in (mock.patch.object(r, "scan", side_effect=ValueError("checkpoint rejected by scanner")),
                        without_gitleaks()):
            with scanner:
                self.assertEqual(self.cli("import", fresh, self.key, "worker-a", item, sealed), (0, item + "\n", ""))
        restored = self.root / "restored"
        self.assertEqual(self.cli("restore", fresh, self.key, "worker-a", item, restored)[0], 0)
        self.assertEqual(restored.read_bytes(), raw)
        # Authentication still gates the import.
        damaged = self.root / "damaged.sealed"
        data = sealed.read_bytes()
        damaged.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
        other = self.root / "other-vault"
        self.assertEqual(self.cli("import", other, self.key, "worker-a", item, damaged), (5, "", FAILED))
        self.assertEqual(self.cli("import", other, self.key, "worker-b", item, sealed), (5, "", FAILED))
        for length in (0, 10, 27):
            damaged.unlink()
            damaged.write_bytes(data[:length])
            self.assertEqual(self.cli("import", other, self.key, "worker-a", item, damaged), (5, "", FAILED))
        self.assertFalse(other.exists())

    def test_import_still_checks_paths_of_generations_sealed_before_that_check(self):
        old = r.packet("worker-a", "old", BASE, PATCH.replace("readme", "git~1/config"))
        item = r.hash_bytes(old)
        key = self.key.read_bytes()
        r._seal(self.vault, key, "worker-a", old)  # as an earlier receiver without the path check stored it
        sealed = self.root / "old.sealed"
        self.assertEqual(self.cli("export", self.vault, "worker-a", item, sealed)[0], 0)
        fresh = self.root / "replacement-vault"
        with without_gitleaks():
            self.assertEqual(self.cli("import", fresh, self.key, "worker-a", item, sealed), (1, "", FAILED))
        self.assertFalse(fresh.exists())

    def test_discard_makes_room_by_removing_one_named_packet(self):
        quarantine = self.root / "quarantine"

        def ingest(raw):
            item, path = self.staged(raw)
            return self.cli("ingest", self.vault, self.key, quarantine, "worker-a", item, path)

        def leaked(task):
            return r.packet("worker-a", task, BASE, PATCH.replace("+restored", "+" + SYNTHETIC_TOKEN))

        def retained():
            return json.loads(self.cli("list-quarantine", quarantine, "worker-a")[1])

        refused = [leaked("first"), leaked("second")]
        first, second = map(r.hash_bytes, refused)
        good = r.packet("worker-a", "build", BASE, PATCH)
        with mock.patch.object(r, "MAX_QUARANTINE", 2):
            for raw in refused:
                self.assertEqual(ingest(raw)[0], 3)
            self.assertEqual(ingest(good), (4, "", FAILED))
            # Another worker, an unknown, shortened or pattern ID removes nothing.
            for worker, item in (("worker-b", first), ("worker-a", "0" * 64), ("worker-a", first[:12]), ("worker-a", "%")):
                self.assertEqual(self.cli("discard-quarantined", quarantine, worker, item), (1, "", FAILED))
            self.assertEqual(retained(), [first, second])
            self.assertEqual(self.cli("discard-quarantined", quarantine, "worker-a", first), (0, "", ""))
            self.assertEqual(retained(), [second])
            self.assertEqual(ingest(good), (0, r.hash_bytes(good) + "\n", ""))
        self.assertEqual(self.cli("discard-quarantined", quarantine, "worker-a", first), (1, "", FAILED))

    def test_discard_touches_no_other_store_and_creates_none(self):
        raw = r.packet("worker-a", "build", BASE, PATCH)
        item = r.hash_bytes(raw)
        self.assertEqual(self.receive(raw)[0], 0)
        spool = self.root / "spool"
        r.queue(spool, "worker-a", "build", BASE, PATCH)
        missing = self.root / "missing"
        for store in (self.vault, spool, missing):
            self.assertEqual(self.cli("discard-quarantined", store, "worker-a", item), (1, "", FAILED))
        self.assertEqual(r.list_ids(self.vault, "worker-a", protected=True), [item])
        self.assertEqual(r.list_ids(spool, "worker-a", protected=False), [item])
        self.assertFalse(missing.exists())

    def test_import_warns_about_an_old_generation_without_file_types(self):
        old = r.packet("worker-a", "old", BASE, UNTYPED)
        item = r.hash_bytes(old)
        self.assertEqual(self.receive(old), (1, "", FAILED))
        r._seal(self.vault, self.key.read_bytes(), "worker-a", old)  # as an earlier receiver stored it
        sealed = self.root / "old.sealed"
        self.assertEqual(self.cli("export", self.vault, "worker-a", item, sealed)[0], 0)
        fresh = self.root / "replacement-vault"
        for _ in range(2):
            code, out, err = self.cli("import", fresh, self.key, "worker-a", item, sealed)
            self.assertEqual((code, out), (0, item + "\n"))
            self.assertRegex(err, r"\Awarning: [^\n]*symbolic link[^\n]*\n\Z")
        restored = self.root / "restored"
        self.assertEqual(self.cli("restore", fresh, self.key, "worker-a", item, restored), (0, "", ""))
        self.assertEqual(restored.read_bytes(), old)

    def test_failure_reasons_have_distinct_exit_statuses(self):
        leaked = r.packet("worker-a", "leak", BASE, PATCH.replace("+restored", "+" + SYNTHETIC_TOKEN))
        self.assertEqual(self.receive(leaked), (3, "", FAILED))
        item, path = self.staged(leaked)
        quarantine = self.root / "quarantine"
        self.assertEqual(self.cli("ingest", self.vault, self.key, quarantine, "worker-a", item, path), (3, "", FAILED))
        self.assertFalse(self.vault.exists())
        first = r.packet("worker-a", "build", BASE, PATCH)
        self.assertEqual(self.receive(first)[0], 0)
        with mock.patch.object(r, "MAX_GENERATIONS", 1):
            self.assertEqual(self.receive(r.packet("worker-a", "second", BASE, PATCH)), (4, "", FAILED))
        other_key = self.root / "other-key"
        other_key.write_bytes(os.urandom(32))
        self.assertEqual(self.receive(r.packet("worker-a", "third", BASE, PATCH), other_key), (5, "", FAILED))

        holder = sqlite3.connect(self.vault, isolation_level=None)
        self.addCleanup(holder.close)
        holder.execute("BEGIN IMMEDIATE")
        opened = r.open_store

        def impatient(path, mode):
            db = opened(path, mode)
            db.execute("PRAGMA busy_timeout=50")
            return db

        with mock.patch.object(r, "open_store", impatient):
            self.assertEqual(self.receive(r.packet("worker-a", "fourth", BASE, PATCH)), (6, "", FAILED))
        holder.rollback()

        # Other store errors and unknown inputs keep the generic status.
        first_item = r.hash_bytes(first)
        self.assertEqual(self.cli("restore", self.root / "missing", self.key, "worker-a", first_item,
                                  self.root / "out")[:2], (1, ""))
        self.assertEqual(self.cli("export", self.vault, "worker-a", "0" * 64, self.root / "none")[:2], (1, ""))


class RunbookTests(unittest.TestCase):
    """The commands that the documents tell an operator to type."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def documented(self, name, pattern):
        text = (Path(__file__).parent.parent / "docs" / name).read_text(encoding="utf-8")
        return [shlex.split(command) for command in re.findall(pattern, text, re.MULTILINE)]

    def test_diff_commands_ignore_personal_git_settings(self):
        settings = self.root / "gitconfig"
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
        env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=str(settings))

        def git(*args, cwd):
            return subprocess.run(["git", *args], cwd=cwd, env=env, check=True, capture_output=True, text=True).stdout

        for algorithm in ("sha1", "sha256"):
            patch = self.root / "patch"
            source, clean = self.root / algorithm, self.root / (algorithm + "-clean")
            folder = source / "folder"
            folder.mkdir(parents=True)
            lines = [f"line {n}\n" for n in range(8)]
            (folder / "tracked").write_bytes("".join(lines).encode())
            git("init", "-q", "--object-format=" + algorithm, cwd=source)
            git("add", ".", cwd=source)
            git("-c", "user.name=test", "-c", "user.email=test@example.com", "commit", "-qm", "base", cwd=source)
            git("clone", "-q", str(source), str(clean), cwd=self.root)
            base = git("rev-parse", "HEAD", cwd=source).strip()
            lines[3] = "edited\n"
            (folder / "tracked").write_bytes("".join(lines).encode())
            (folder / "added").write_bytes(b"new\n")
            git("add", "--intent-to-add", "folder/added", cwd=source)

            values = {"BASE": [base], "<base>": [base], "FILES": ["tracked", "added"],
                      "<chosen-tracked-file>": ["tracked"], "<chosen-new-file>": ["added"]}
            pattern = r"`git ((?:--literal-pathspecs )?diff [^`]*--output=[^`]*)`"
            for name in ("operations.md", "first-deployment.md"):
                [command] = self.documented(name, pattern)
                args = [arg for word in command for arg in
                        ([f"--output={patch}"] if word.startswith("--output=") else values.get(word, [word]))]
                for setting in ("diff.context = 0", "diff.relative = true", "diff.noprefix = true",
                                "diff.mnemonicPrefix = true", "color.diff = always", "core.abbrev = no"):
                    section, value = setting.split(".")
                    settings.write_text(f"[{section}]\n\t{value}\n")
                    with self.subTest(algorithm=algorithm, document=name, setting=setting):
                        git(*args, cwd=folder)
                        text = patch.read_bytes().decode()
                        r.check_patch_paths(text, self.root)
                        r.require_file_types(text)
                        subprocess.run(["git", "apply", "--check", str(patch)], cwd=clean, env=env, check=True)

    def test_python_commands_do_not_load_modules_from_the_current_directory(self):
        commands = self.documented("operations.md", r"python ((?:-I )?-c \"[^\"]*\"[A-Z_ ]*)")
        self.assertEqual(len(commands), 3)
        for name in ("json", "cryptography"):
            (self.root / (name + ".py")).write_text("raise SystemExit('planted module loaded')\n")
        (self.root / "NEW_FILE").write_bytes(r.packet("worker-a", "build", BASE, PATCH))
        for command in commands:
            with self.subTest(command=command):
                done = subprocess.run([sys.executable, *command], cwd=self.root, capture_output=True, text=True)
                self.assertEqual((done.returncode, done.stderr), (0, ""))
        self.assertEqual((self.root / "PATCH").read_bytes(), PATCH.encode())
        for name in ("KEY", "SIGNER", "VERIFIER"):
            self.assertEqual((self.root / name).stat().st_size, 32)


class WorkerTests(unittest.TestCase):
    def test_selected_install_repeat_update_remove_and_bad_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dest = root / "managed"
            content = b"inert test artifact"
            wanted = r.hash_bytes(content)
            config = {"version": 1, "arch": "amd64", "modules": {"codex": {"version": "1.0", "sha256": wanted}}}
            cache = root / wanted
            cache.write_bytes(content)
            self.assertEqual(w.reconcile(config, root, dest, apply=True)["codex"], "install")
            self.assertEqual(w.reconcile(config, root, dest, apply=True)["codex"], "ready")
            self.assertEqual([p.name for p in dest.iterdir()], ["codex"])
            new = r.hash_bytes(b"replacement")
            config["modules"]["codex"] = {"version": "2.0", "sha256": new}
            (root / new).write_bytes(b"wrong")
            with self.assertRaises(ValueError):
                w.reconcile(config, root, dest, apply=True)
            self.assertEqual((dest / "codex").read_bytes(), content)
            (root / new).write_bytes(b"replacement")
            w.reconcile(config, root, dest, apply=True)
            self.assertEqual((dest / "codex").read_bytes(), b"replacement")
            config["modules"].clear()
            self.assertEqual(w.reconcile(config, root, dest, apply=True)["codex"], "remove")
            self.assertEqual(list(dest.iterdir()), [])
            rendered = json.loads(w.cloud_init(config).split("\n", 1)[1])
            self.assertEqual(rendered["runcmd"], [["/usr/bin/python3", "/opt/many-noah/worker.py"]])

    def test_unknown_modules_or_versions_refused(self):
        for cfg in [{"version": True, "arch": "amd64", "modules": {}},
                    {"version": 1, "arch": "amd64", "modules": {"other": {}}},
                    {"version": 1, "arch": "amd64", "modules": {"codex": {"version": "latest", "sha256": "0"*64}}}]:
            with self.assertRaises(ValueError):
                w.parse_config(cfg)
