import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from many_noah import agefmt
from many_noah import host as h
from many_noah import offsite
from many_noah import recovery as r
from many_noah import system as s
from many_noah.__main__ import main

GIT_ENV = {**{k: v for k, v in os.environ.items() if not k.startswith("GIT_")},
           "GIT_AUTHOR_NAME": "Synthetic", "GIT_AUTHOR_EMAIL": "synthetic@example.invalid",
           "GIT_COMMITTER_NAME": "Synthetic", "GIT_COMMITTER_EMAIL": "synthetic@example.invalid",
           "GIT_CONFIG_NOSYSTEM": "1"}
# Assembled at run time so the source holds no secret-shaped literal.
SYNTHETIC_TOKEN = "gh" + "p_" + r.hash_bytes(b"synthetic host scanner regression")[:36]
PRIVATE_MARKER = "-----BEGIN " + "OPENSSH PRIVATE KEY-----"


def git(cwd, *args):
    return subprocess.run(["git", "-c", "init.defaultBranch=main", "-c", "core.autocrlf=false", *args], cwd=cwd,
                          env=GIT_ENV, check=True, capture_output=True).stdout.decode().strip()


def remove_tree(path):
    def writable(function, name, _):
        os.chmod(name, 0o700)
        function(name)
    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=writable)
    else:
        shutil.rmtree(path, onerror=writable)


def can_symlink(directory):
    try:
        (directory / "probe-link").symlink_to(directory)
        (directory / "probe-link").unlink()
        return True
    except OSError:
        return False


class HostFixture(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.home = self.tmp / "old-host" / "acct"
        self.etc = self.tmp / "old-host" / "etc"
        for path in (self.home / ".config" / "tool", self.home / "notes" / "cache", self.etc):
            path.mkdir(parents=True)
        (self.home / ".config" / "tool" / "config.toml").write_text("theme = 'dark'\n")
        (self.home / "notes" / "plan.md").write_text("# plan\n")
        (self.home / "notes" / "cache" / "big.bin").write_bytes(b"\0" * 100)
        (self.etc / "service.conf").write_text("[unit]\nlimit=1\n")
        self.remote = self.tmp / "remote.git"
        git(self.tmp, "init", "--bare", str(self.remote))
        self.repo = self.home / "work" / "demo"
        self.repo.parent.mkdir()
        git(self.tmp, "clone", "-q", str(self.remote), str(self.repo))
        (self.repo / "app.txt").write_text("v1\n")
        (self.repo / "gone.txt").write_text("remove me\n")
        (self.repo / ".gitignore").write_text("*.log\n")
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-qm", "base")
        git(self.repo, "push", "-q", "origin", "main")
        (self.repo / "app.txt").write_text("v2 local commit\n")
        git(self.repo, "commit", "-qam", "unpushed")
        (self.repo / "app.txt").write_text("v3 uncommitted\n")
        (self.repo / "gone.txt").unlink()
        (self.repo / "draft.md").write_text("new untracked draft\n")
        (self.repo / "debug.log").write_text("ignored\n")
        self.identity, self.recipient = agefmt.generate_identity()
        self.signer = Ed25519PrivateKey.generate()
        self.trust = {"dev-a": self.signer.public_key()}
        self.store = self.tmp / "store"
        self.doc = {"format": h.HOST_FORMAT, "host": "dev-a", "profile": "1g", "recipients": [self.recipient],
                    "roots": {"acct": str(self.home), "etc": str(self.etc)},
                    "files": [{"root": "acct", "path": ".config/tool/config.toml"},
                              {"root": "acct", "path": "notes", "tree": True},
                              {"root": "etc", "path": "service.conf"}],
                    "repos": [{"root": "acct", "path": "work/demo"}],
                    "exclude": ["cache"], "deny": ["private-company"]}

    def definition(self, **changes):
        return h.parse_hostdef({**self.doc, **changes})

    def snap(self, **changes):
        return h.snapshot(self.definition(**changes), self.store, self.signer, allow_unscanned=True)

    def identities(self):
        return agefmt.parse_identities(self.identity)


class SnapshotRestoreTests(HostFixture):
    def test_lost_host_is_rebuilt_from_the_store_alone(self):
        first = self.snap()
        self.assertEqual((first["seq"], first["files"]), (1, 3))
        self.assertEqual(first["skipped"]["excluded"], 1)
        self.assertEqual(first["repos"][0]["unpushed_commits"], 1)
        self.assertEqual((first["repos"][0]["changed"], first["repos"][0]["untracked"]), (2, 1))
        (self.home / "notes" / "plan.md").write_text("# plan v2\n")
        second = self.snap()
        self.assertEqual(second["seq"], 2)
        report = h.verify_store(self.store, "dev-a", self.trust)
        self.assertEqual(report["latest_restorable"], 2)
        self.assertTrue(all(g["chain"] and g["object"] and g["status"] == "signed" for g in report["generations"]))
        # Simulate total loss of the old machine: only the store survives.
        mirror = self.tmp / "mirror"
        shutil.copytree(self.store / "objects", mirror / "objects")
        shutil.copytree(self.store / "index", mirror / "index")
        remove_tree(self.tmp / "old-host")
        staging = self.tmp / "staging"
        restored = h.restore(mirror, "dev-a", self.identities(), self.trust, staging)
        self.assertEqual((restored["seq"], restored["fell_back_from"]), (2, None))
        new_home, new_etc = self.tmp / "new" / "acct", self.tmp / "new" / "etc"
        new_home.mkdir(parents=True)
        new_etc.mkdir()
        placed = h.place(staging, {"acct": new_home, "etc": new_etc})
        self.assertEqual((placed["written"], placed["conflict"]), (3, 0))
        self.assertEqual((new_home / "notes" / "plan.md").read_text(), "# plan v2\n")
        self.assertFalse((new_home / "notes" / "cache").exists())
        self.assertEqual(h.place(staging, {"acct": new_home, "etc": new_etc})["same"], 3)
        clone = self.tmp / "new" / "clone"
        git(self.tmp, "clone", "-q", str(self.remote), str(clone))
        result = h.apply_repo(staging, "acct", "work/demo", clone)
        self.assertTrue(result["verified"])
        self.assertEqual((clone / "app.txt").read_text(), "v3 uncommitted\n")
        self.assertFalse((clone / "gone.txt").exists())
        self.assertEqual((clone / "draft.md").read_text(), "new untracked draft\n")
        self.assertFalse((clone / "debug.log").exists())
        self.assertEqual(git(clone, "log", "-1", "--format=%s"), "unpushed")
        self.assertEqual(git(clone, "rev-parse", "--abbrev-ref", "@{upstream}"), "origin/main")

    def test_snapshot_needs_only_public_keys_and_restore_needs_the_identity(self):
        self.snap()
        sealed = next((self.store / "objects" / "dev-a").iterdir()).read_bytes()
        self.assertNotIn(b"theme", sealed)
        self.assertNotIn(b"plan.md", (self.store / "index" / "dev-a" / "00000001.json").read_bytes())
        other, _ = agefmt.generate_identity()
        with self.assertRaises(h.Unverified):
            h.restore(self.store, "dev-a", agefmt.parse_identities(other), self.trust, self.tmp / "out1")
        with self.assertRaises(h.Unverified):
            h.restore(self.store, "dev-a", self.identities(), {}, self.tmp / "out2")
        with self.assertRaises(h.Unverified):
            h.restore(self.store, "dev-a", self.identities(), {"dev-a": Ed25519PrivateKey.generate().public_key()},
                      self.tmp / "out3")

    def test_damaged_or_missing_newest_generation_falls_back(self):
        self.snap()
        (self.home / "notes" / "plan.md").write_text("# newer\n")
        self.snap()
        newest = sorted((self.store / "objects" / "dev-a").iterdir())[-1]
        data = bytearray(newest.read_bytes())
        data[-1] ^= 1
        newest.write_bytes(bytes(data))
        with self.assertRaisesRegex(h.Unverified, "newest generation 2 is not restorable"):
            h.restore(self.store, "dev-a", self.identities(), self.trust, self.tmp / "out0")
        self.assertFalse((self.tmp / "out0").exists())
        result = h.restore(self.store, "dev-a", self.identities(), self.trust, self.tmp / "out", allow_older=True)
        self.assertEqual((result["seq"], result["fell_back_from"], result["skipped_generations"]), (1, 2, [2]))
        self.assertFalse(h.verify_store(self.store, "dev-a", self.trust)["ok"])
        newest.unlink()
        self.assertEqual(h.verify_store(self.store, "dev-a", self.trust)["generations"][1]["object"], False)
        with self.assertRaises(h.Unverified):
            h.restore(self.store, "dev-a", self.identities(), self.trust, self.tmp / "out-b", seq=3)

    def test_forged_and_reordered_index_entries_are_not_restorable(self):
        self.snap()
        index = self.store / "index" / "dev-a" / "00000001.json"
        doc = json.loads(index.read_text())
        intruder = Ed25519PrivateKey.generate()
        import base64
        forged = dict(doc["entry"], seq=2, prev=h.entry_hash(doc["entry"]))
        signature = base64.b64encode(intruder.sign(b"noah-index/v1\n" + h._canonical(forged))).decode()
        (index.parent / "00000002.json").write_text(json.dumps({"entry": forged, "sig": signature}))
        report = h.verify_store(self.store, "dev-a", self.trust)
        self.assertEqual(report["latest_restorable"], 1)
        self.assertEqual(report["problems"][0]["problem"], "signature")
        (index.parent / "00000003.json").write_text(index.read_text())  # an old entry copied to a new name
        report = h.verify_store(self.store, "dev-a", self.trust)
        self.assertTrue(any(p.get("seq") == 3 for p in report["problems"]))
        self.assertEqual(h.restore(self.store, "dev-a", self.identities(), self.trust, self.tmp / "o",
                                   allow_older=True)["seq"], 1)
        self.assertFalse(report["ok"])

    def test_deleted_or_malformed_newest_generation_is_reported(self):
        for text in ("# one\n", "# two\n", "# three\n"):
            (self.home / "notes" / "plan.md").write_text(text)
            self.snap()
        healthy = h.verify_store(self.store, "dev-a", self.trust)
        self.assertTrue(healthy["ok"])
        self.assertEqual((healthy["highest_present"], healthy["latest_restorable"]), (3, 3))
        self.assertLess(healthy["age_seconds"], 600)
        # Someone with write access removes the newest generation completely.
        newest = self.store / "index" / "dev-a" / "00000003.json"
        obj = self.store / json.loads(newest.read_text())["entry"]["object"]
        newest.unlink()
        obj.unlink()
        with self.assertRaisesRegex(h.Unverified, "required sequence"):
            h.restore(self.store, "dev-a", self.identities(), self.trust, self.tmp / "o1", min_seq=3)
        # A malformed newer index file is a problem, not a crash, and blocks a silent fallback.
        newest.write_text(json.dumps({"entry": {"seq": 3}, "sig": 1}))
        report = h.verify_store(self.store, "dev-a", self.trust)
        self.assertEqual((report["ok"], report["highest_present"], report["latest_restorable"]), (False, 3, 2))
        self.assertEqual(report["problems"][0]["seq"], 3)
        with self.assertRaises(h.Unverified):
            h.restore(self.store, "dev-a", self.identities(), self.trust, self.tmp / "o2")
        self.assertEqual(h.restore(self.store, "dev-a", self.identities(), self.trust, self.tmp / "o3",
                                   allow_older=True)["seq"], 2)
        # Gaps are reported as ranges, whatever the numbers are.
        (self.store / "index" / "dev-a" / "99999999.json").write_text(
            (self.store / "index" / "dev-a" / "00000001.json").read_text())
        self.assertEqual(h._gaps([1, 2, 99999999]), [[3, 99999998]])

    def test_restore_output_must_be_new_or_private(self):
        self.snap()
        busy = self.tmp / "busy"
        busy.mkdir()
        (busy / "x").write_text("x")
        with self.assertRaises(ValueError):
            h.restore(self.store, "dev-a", self.identities(), self.trust, busy)
        if os.name != "nt":
            shared = self.tmp / "shared"
            shared.mkdir(mode=0o777)
            shared.chmod(0o777)
            with self.assertRaises(h.BoundaryRefused):
                h.restore(self.store, "dev-a", self.identities(), self.trust, shared)

    def test_identical_content_does_not_add_a_generation(self):
        first = self.snap()
        second = self.snap()
        self.assertEqual((second["unchanged"], second["seq"]), (True, first["seq"]))
        self.assertEqual(len(list((self.store / "objects" / "dev-a").iterdir())), 1)
        (self.home / "notes" / "plan.md").write_text("# changed\n")
        self.assertEqual(self.snap()["seq"], 2)

    def test_entries_after_retirement_are_not_accepted(self):
        for text in ("# one\n", "# two\n", "# three after the host was declared lost\n"):
            (self.home / "notes" / "plan.md").write_text(text)
            self.snap()
        healthy = h.verify_store(self.store, "dev-a", self.trust)
        anchor = healthy["generations"][1]["hash"]
        retired = {"dev-a": {"key": self.signer.public_key(), "until_seq": 2, "until_hash": anchor}}
        report = h.verify_store(self.store, "dev-a", retired)
        self.assertEqual([g["status"] for g in report["generations"]], ["signed", "signed", "after-retirement"])
        self.assertEqual(report["latest_restorable"], 2)
        staging = self.tmp / "staging"
        self.assertEqual(h.restore(self.store, "dev-a", self.identities(), retired, staging)["seq"], 2)
        with self.assertRaises(h.Unverified):
            h.restore(self.store, "dev-a", self.identities(), retired, self.tmp / "s3", seq=3)
        # With the stolen key, a replaced earlier entry is still refused because the chain from the anchor misses it.
        import base64
        index = self.store / "index" / "dev-a" / "00000001.json"
        forged = dict(json.loads(index.read_text())["entry"], created="2000-01-01T00:00:00Z")
        signature = base64.b64encode(self.signer.sign(b"noah-index/v1\n" + h._canonical(forged))).decode()
        index.write_text(json.dumps({"entry": forged, "sig": signature}))
        statuses = [g["status"] for g in h.verify_store(self.store, "dev-a", retired)["generations"]]
        self.assertEqual(statuses, ["unanchored", "signed", "after-retirement"])
        wrong = dict(retired["dev-a"], until_hash="0" * 64)
        self.assertIsNone(h.verify_store(self.store, "dev-a", {"dev-a": wrong})["latest_restorable"])
        for bad in ({"until_seq": 2}, {"until_seq": 0, "until_hash": anchor}, {"until_seq": 2, "until_hash": "x"}):
            with self.assertRaises(ValueError, msg=bad):
                h.verify_store(self.store, "dev-a", {"dev-a": {"key": self.signer.public_key(), **bad}})
    def test_unsafe_archive_members_are_refused(self):
        manifest = {"format": h.SNAPSHOT_FORMAT, "host": "dev-a", "seq": 1, "created": "x", "roots": ["acct"],
                    "files": [{"root": "acct", "path": "a.txt", "sha256": r.hash_bytes(b"a"), "size": 1, "mode": 0o600}],
                    "repos": []}
        cases = {"traversal": ("files/acct/../a.txt", tarfile.REGTYPE), "link": ("files/acct/a.txt", tarfile.SYMTYPE),
                 "extra": ("files/acct/b.txt", tarfile.REGTYPE)}
        for label, (name, kind) in cases.items():
            archive = self.tmp / f"{label}.tar.gz"
            with tarfile.open(archive, "w:gz", format=tarfile.PAX_FORMAT) as tar:
                h._add_bytes(tar, "noah/snapshot.json", h._canonical(manifest), 0o600)
                info = tarfile.TarInfo(name)
                info.type = kind
                info.size = 1 if kind == tarfile.REGTYPE else 0
                if kind == tarfile.SYMTYPE:
                    info.linkname = "/etc/passwd"
                tar.addfile(info, io.BytesIO(b"a") if kind == tarfile.REGTYPE else None)
            out = self.tmp / f"x-{label}"
            out.mkdir()
            with self.assertRaises((h.Unverified, h.BoundaryRefused), msg=label):
                h._extract(archive, out, 1 << 20)


class BoundaryTests(HostFixture):
    def test_credential_stores_require_an_explicit_exclusion(self):
        ssh = self.home / "notes" / ".ssh"
        ssh.mkdir()
        (ssh / "config").write_text("Host example\n")
        with self.assertRaisesRegex(h.BoundaryRefused, "credential directory"):
            self.snap()
        self.assertEqual(self.snap(exclude=["cache", ".ssh"])["files"], 3)
        for path in (".ssh/config", ".config/gh/hosts.yml", "notes/.env", "notes/deploy.pem", "notes/id_ed25519",
                     ".aws/credentials", "notes/host.sign"):
            with self.assertRaises(h.BoundaryRefused, msg=path):
                h.snapshot(self.definition(files=[{"root": "acct", "path": path}]), self.tmp / "s2", self.signer,
                           allow_unscanned=True)

    def test_operator_denied_paths_and_unportable_names(self):
        company = self.home / "notes" / "private-company"
        company.mkdir()
        (company / "a.txt").write_text("not for this host\n")
        with self.assertRaisesRegex(h.BoundaryRefused, "denied by the host definition"):
            self.snap()
        for bad in ("../etc/passwd", "/abs", "a/./b", "a\\b", "x/.git/config"):
            with self.assertRaises(h.BoundaryRefused, msg=bad):
                h.relpath(bad)

    def test_links_are_never_followed(self):
        if not can_symlink(self.tmp):
            self.skipTest("symbolic links need extra privileges on this system")
        secret = self.tmp / "outside.txt"
        secret.write_text("outside the root\n")
        (self.home / "notes" / "link.txt").symlink_to(secret)
        result = self.snap()
        self.assertEqual(result["skipped"]["links"], 1)
        (self.home / "linkdir").symlink_to(self.tmp, target_is_directory=True)
        with self.assertRaises(h.BoundaryRefused):
            self.snap(files=[{"root": "acct", "path": "linkdir/outside.txt"}])

    def test_odd_entries_in_trees_are_skipped(self):
        (self.home / "notes" / ".git").write_text("gitdir: elsewhere\n")
        result = self.snap()
        self.assertEqual((result["files"], result["skipped"]["unportable"]), (3, 1))

    def test_links_in_the_path_to_a_root_are_refused(self):
        if not can_symlink(self.tmp):
            self.skipTest("symbolic links need extra privileges on this system")
        outside = self.tmp / "outside"
        (outside / "inner").mkdir(parents=True)
        (outside / "inner" / "a.txt").write_text("outside\n")
        (self.tmp / "via").symlink_to(outside, target_is_directory=True)
        with self.assertRaises(h.BoundaryRefused):
            self.snap(roots={"acct": str(self.tmp / "via" / "inner")}, files=[{"root": "acct", "path": "a.txt"}],
                      repos=[])

    def test_secrets_hidden_in_binary_changes_and_merges_are_found(self):
        # A tracked file that git treats as binary.
        (self.repo / "blob.bin").write_bytes(b"\0header\n")
        git(self.repo, "add", "blob.bin")
        git(self.repo, "commit", "-qm", "binary")
        git(self.repo, "push", "-q", "origin", "main")
        (self.repo / "blob.bin").write_bytes(b"\0header\n" + PRIVATE_MARKER.encode() + b"\nAAAA\n")
        with self.assertRaisesRegex(r.ScannerRejected, "worktree"):
            self.snap()
        git(self.repo, "checkout", "--", "blob.bin")
        # A key that arrives only through an unpushed merge commit.
        git(self.repo, "checkout", "-qb", "side")
        (self.repo / "side.txt").write_text("side\n")
        git(self.repo, "add", "side.txt")
        git(self.repo, "commit", "-qm", "side")
        git(self.repo, "checkout", "-q", "main")
        git(self.repo, "merge", "--no-commit", "--no-ff", "-q", "side")
        (self.repo / "merged.txt").write_text(PRIVATE_MARKER + "\nBBBB\n")
        git(self.repo, "add", "merged.txt")
        git(self.repo, "commit", "-qm", "merge")
        (self.repo / "merged.txt").unlink()
        git(self.repo, "commit", "-qam", "drop")
        with self.assertRaisesRegex(r.ScannerRejected, "history"):
            self.snap()

    @unittest.skipIf(os.name == "nt", "POSIX permissions and links")
    def test_link_changes_and_shared_directories_on_restore(self):
        # A tracked file replaced by a link is restored as a link and verified as one.
        (self.repo / "app.txt").unlink()
        (self.repo / "app.txt").symlink_to("draft.md")
        self.snap()
        staging = self.tmp / "staging"
        h.restore(self.store, "dev-a", self.identities(), self.trust, staging)
        clone = self.tmp / "clone"
        git(self.tmp, "clone", "-q", str(self.remote), str(clone))
        self.assertTrue(h.apply_repo(staging, "acct", "work/demo", clone)["verified"])
        self.assertEqual(os.readlink(clone / "app.txt"), "draft.md")
        # A directory that other accounts can change is never written into.
        target = self.tmp / "target"
        (target / ".config").mkdir(parents=True)
        (target / ".config").chmod(0o777)
        self.assertEqual(h.place(staging, {"acct": target})["conflicts"], ["acct/.config/tool/config.toml"])
        self.assertFalse((target / ".config" / "tool").exists())
        (target / ".config").chmod(0o700)
        self.assertEqual(h.place(staging, {"acct": target})["conflicts"], [])

    @unittest.skipIf(os.name == "nt", "POSIX file names and permissions")
    def test_git_configuration_and_names_others_control_are_refused(self):
        # A changed file whose name is not UTF-8 would travel in the patch unchecked.
        odd = self.repo / os.fsdecode(b"caf\xe9.bin")
        odd.write_bytes(b"\0v1\n")
        git(self.repo, "add", "-A", ".")
        git(self.repo, "commit", "-qm", "odd name")
        odd.write_bytes(b"\0v2\n")
        with self.assertRaisesRegex(h.BoundaryRefused, "UTF-8"):
            self.snap()
        odd.unlink()
        git(self.repo, "commit", "-qam", "drop odd name")
        # A repository configuration that another account can change is never used.
        config = self.repo / ".git" / "config"
        config.chmod(0o666)
        with self.assertRaisesRegex(h.BoundaryRefused, "owner of the working copy"):
            self.snap()
        config.chmod(0o644)
        self.assertEqual(self.snap()["seq"], 1)
        # A group-writable configuration is accepted only for a group no other account uses.
        config.chmod(0o664)
        info = config.stat()
        if h._group_private(info.st_gid, info.st_uid):
            self.assertEqual(self.snap()["seq"], 1)
        else:
            with self.assertRaises(h.BoundaryRefused):
                self.snap()
        config.chmod(0o644)
        # A sticky bit does not make a shared .git safe: others could add a configuration file.
        (self.repo / ".git").chmod(0o1777)
        with self.assertRaisesRegex(h.BoundaryRefused, "owner of the working copy"):
            self.snap()
        (self.repo / ".git").chmod(0o755)
        # Nobody else may rearrange the path to the working copy.
        self.repo.chmod(0o777)
        with self.assertRaisesRegex(h.BoundaryRefused, "path to this working copy"):
            self.snap()
        self.repo.chmod(0o755)
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            import pwd
            os.chown(self.repo / ".git", pwd.getpwnam("nobody").pw_uid, -1)
            with self.assertRaisesRegex(h.BoundaryRefused, "owner of the working copy"):
                self.snap()

    def test_secret_content_is_refused(self):
        (self.home / "notes" / "key.txt").write_text(PRIVATE_MARKER + "\nAAAA\n")
        with self.assertRaisesRegex(r.ScannerRejected, "files/acct/notes/key.txt"):
            self.snap()

    @unittest.skipUnless(shutil.which("gitleaks"), "gitleaks not installed")
    def test_gitleaks_scans_files_and_unpushed_history(self):
        self.assertEqual(h.snapshot(self.definition(), self.store, self.signer)["scanned"], "gitleaks")
        (self.repo / "settings.py").write_text(f'TOKEN = "{SYNTHETIC_TOKEN}"\n')
        git(self.repo, "add", "settings.py")
        git(self.repo, "commit", "-qm", "token")
        (self.repo / "settings.py").unlink()
        git(self.repo, "commit", "-qam", "remove token")
        with self.assertRaisesRegex(r.ScannerRejected, "scan-extra/repo-0-history.txt"):
            h.snapshot(self.definition(), self.store, self.signer)

    def test_limits_and_remote_credentials(self):
        with self.assertRaises(r.CapacityReached):
            self.snap(limits={"max_files": 2})
        self.assertEqual(h.sanitize_remote("https://user:tok@example.invalid/a.git"), ("https://example.invalid/a.git", True))
        self.assertEqual(h.sanitize_remote("https://tok@example.invalid/a.git"), ("https://example.invalid/a.git", True))
        self.assertEqual(h.sanitize_remote("ssh://git@example.invalid/a.git"), ("ssh://git@example.invalid/a.git", False))
        self.assertEqual(h.sanitize_remote("git@example.invalid:o/a.git"), ("git@example.invalid:o/a.git", False))

    def test_place_and_apply_refuse_to_overwrite(self):
        self.snap()
        staging = self.tmp / "staging"
        h.restore(self.store, "dev-a", self.identities(), self.trust, staging)
        target = self.tmp / "target"
        (target / ".config" / "tool").mkdir(parents=True)
        (target / ".config" / "tool" / "config.toml").write_text("theme = 'light'\n")
        (self.tmp / "target-etc").mkdir()
        mapping = {"acct": target, "etc": self.tmp / "target-etc"}
        dry = h.place(staging, mapping, dry_run=True)
        self.assertEqual((dry["conflict"], dry["written"]), (1, 2))
        self.assertEqual(list((self.tmp / "target-etc").iterdir()), [])
        self.assertEqual(h.place(staging, mapping)["conflicts"], ["acct/.config/tool/config.toml"])
        self.assertEqual((target / ".config" / "tool" / "config.toml").read_text(), "theme = 'light'\n")
        self.assertEqual(h.place(staging, mapping, replace=True)["written"], 1)
        self.assertEqual((target / ".config" / "tool" / "config.toml.noah-prev").read_text(), "theme = 'light'\n")
        clone = self.tmp / "clone"
        git(self.tmp, "clone", "-q", str(self.remote), str(clone))
        (clone / "scratch.txt").write_text("dirty\n")
        with self.assertRaisesRegex(ValueError, "clean"):
            h.apply_repo(staging, "acct", "work/demo", clone)
        (clone / "scratch.txt").unlink()
        git(clone, "remote", "set-url", "origin", "https://example.invalid/other.git")
        with self.assertRaises(h.BoundaryRefused):
            h.apply_repo(staging, "acct", "work/demo", clone)
        self.assertEqual(h.place(staging, {"acct": target})["unmapped_roots"], ["etc"])
        with self.assertRaises(ValueError):
            h.place(staging, {"nope": target})
        with self.assertRaisesRegex(ValueError, "does not exist"):
            h.place(staging, {"acct": self.tmp / "missing-root"})

    @unittest.skipUnless(os.name != "nt" and hasattr(os, "geteuid") and os.geteuid() == 0, "needs root on POSIX")
    def test_grant_hands_one_root_to_its_owner(self):
        import pwd
        nobody = pwd.getpwnam("nobody")
        self.snap()
        staging = self.tmp / "staging"
        result = h.restore(self.store, "dev-a", self.identities(), self.trust, staging, grant={"acct": "nobody"})
        granted = Path(result["granted"]["acct"]["staging"])
        self.assertEqual(granted, staging / "grant-acct")
        for path in [granted, *granted.rglob("*")]:
            self.assertEqual(path.lstat().st_uid, nobody.pw_uid, path)
        part = json.loads((granted / "noah" / "snapshot.json").read_text())
        self.assertEqual({f["root"] for f in part["files"]}, {"acct"})
        self.assertEqual(len(part["repos"]), 1)
        self.assertEqual((staging / "noah" / "snapshot.json").stat().st_mode & 0o777, 0o600)
        self.assertEqual((staging / "files").stat().st_uid, 0)
        self.assertEqual((staging / "files").stat().st_mode & 0o777, 0o700)
        self.assertTrue((staging / "files" / "etc" / "service.conf").is_file())
        self.assertFalse((staging / "files" / "acct").exists())
        self.assertEqual(h.place(staging, {}, dry_run=True)["unmapped_roots"], ["acct", "etc"])

    def test_place_never_writes_through_links(self):
        if not can_symlink(self.tmp):
            self.skipTest("symbolic links need extra privileges on this system")
        self.snap()
        staging = self.tmp / "staging"
        h.restore(self.store, "dev-a", self.identities(), self.trust, staging)
        target, elsewhere = self.tmp / "target", self.tmp / "elsewhere"
        target.mkdir()
        elsewhere.mkdir()
        (target / ".config").symlink_to(elsewhere, target_is_directory=True)
        result = h.place(staging, {"acct": target})
        self.assertEqual(result["conflicts"], ["acct/.config/tool/config.toml"])
        self.assertEqual(list(elsewhere.iterdir()), [])
        with self.assertRaises(h.BoundaryRefused):
            h.place(staging, {"acct": target / ".config"})


class StoreTests(HostFixture):
    @unittest.skipUnless(shutil.which("rclone"), "rclone not installed")
    def test_copy_only_mirrors_verify_and_fall_back(self):
        primary, secondary = self.tmp / "r2-sim", self.tmp / "drive-sim"
        self.snap()
        for mirror in (primary, secondary):
            self.assertEqual(offsite.push(self.store, str(mirror), "dev-a")["pushed"], [1])
        self.assertEqual(offsite.push(self.store, str(primary), "dev-a")["pushed"], [])
        (self.home / "notes" / "plan.md").write_text("# second\n")
        self.snap()
        self.assertEqual(offsite.push(self.store, str(primary), "dev-a")["pushed"], [2])
        (self.home / "notes" / "plan.md").write_text("# third\n")
        self.snap()
        # Only generations verified on every mirror leave the host's local disk.
        remotes = [str(primary), str(secondary)]
        self.assertEqual(h.prune_local(self.store, "dev-a", 1, remotes)["removable"], [1])
        self.assertEqual(h.prune_local(self.store, "dev-a", 1, remotes, apply=True)["removed"], [1])
        # A changed object on a mirror is never overwritten.
        remote_object = next((primary / "objects" / "dev-a").glob("00000002-*"))
        remote_object.write_bytes(b"tampered")
        marker = h._offsite_marker(self.store, h.remote_id(str(primary)), "dev-a", 2)
        marker.unlink()
        with self.assertRaises(offsite.TransferFailed):
            offsite.push(self.store, str(primary), "dev-a")
        self.assertEqual(remote_object.read_bytes(), b"tampered")
        self.assertFalse(marker.exists())
        self.assertEqual(offsite.push(self.store, str(secondary), "dev-a")["pushed"], [2, 3])
        fetched = self.tmp / "fetched"
        self.assertEqual(offsite.fetch(str(primary), fetched, "dev-a", self.trust)["seq"], 3)
        with self.assertRaises(h.Unverified):
            offsite.fetch(str(primary), self.tmp / "fetched-2", "dev-a", self.trust, seq=2)
        self.assertEqual(offsite.fetch(str(secondary), self.tmp / "fetched-3", "dev-a", self.trust, seq=2)["seq"], 2)
        self.assertEqual(h.restore(fetched, "dev-a", self.identities(), self.trust, self.tmp / "staging")["seq"], 3)
        # A verified copy that later disappears from a mirror is copied again while it is still local...
        (secondary / "index" / "dev-a" / "00000003.json").unlink()
        self.assertEqual(offsite.push(self.store, str(secondary), "dev-a")["pushed"], [3])
        # ...and reported when the local copy is already gone.
        (secondary / "index" / "dev-a" / "00000002.json").unlink()
        h.prune_local(self.store, "dev-a", 1, [str(secondary)], apply=True)
        self.assertFalse(any((self.store / "objects" / "dev-a").glob("00000002-*")))
        with self.assertRaisesRegex(offsite.TransferFailed, r"\[2\]"):
            offsite.push(self.store, str(secondary), "dev-a")

    def test_requests_during_a_run_are_not_lost(self):
        trigger, status = self.tmp / "trigger", self.tmp / "status.json"
        trigger.mkdir()
        request = trigger / "request"
        request.write_text("")
        definition = self.definition(system={"user": "dev", "trigger_dir": str(trigger), "status_path": str(status)})
        calls = []

        def fake_cycle(_definition, allow_unscanned=False):
            calls.append(1)
            if len(calls) == 1:  # a request arrives while the first run is active
                with open(request, "ab") as stream:
                    stream.write(b"1\n")
            return {"ok": True, "snapshot": {"seq": len(calls)}, "remotes": {"abc": {"verified": True}}}

        original = offsite.cycle
        offsite.cycle = fake_cycle
        try:
            offsite.serve(definition, min_gap=0)
        finally:
            offsite.cycle = original
        self.assertEqual(len(calls), 2)
        published = json.loads(status.read_text())
        self.assertEqual((published["seq"], published["ok"], published["remotes"]), (2, True, {"abc": "verified"}))
        self.assertEqual((published["run"], published["epoch"], published["covers_size"]), (2, 0, 2))
        # The service never writes to the request file below the reset size, so it cannot wake itself.
        self.assertEqual(request.read_bytes(), b"1\n")
        request.write_bytes(b"1\n" * (offsite.REQUEST_RESET // 2))
        offsite.cycle = fake_cycle
        try:
            offsite.serve(definition, min_gap=0)
        finally:
            offsite.cycle = original
        published = json.loads(status.read_text())
        self.assertEqual((published["run"], published["epoch"], published["covers_size"]), (3, 1, 0))
        self.assertEqual(request.stat().st_size, 0)

        def failing_cycle(_definition, allow_unscanned=False):
            raise h.BoundaryRefused("x")

        offsite.cycle = failing_cycle
        try:
            with self.assertRaises(h.BoundaryRefused):
                offsite.serve(definition, min_gap=0)
        finally:
            offsite.cycle = original
        self.assertEqual((json.loads(status.read_text())["ok"], json.loads(status.read_text())["error"]),
                         (False, "BoundaryRefused"))

    def test_request_confirmation_uses_counters_not_clocks(self):
        before = {"run": 5, "epoch": 2}
        # The status that existed before the request never confirms it, whatever its numbers.
        self.assertEqual(s.request_outcome({"run": 5, "epoch": 2, "covers_size": 10**6}, before, 2), "wait")
        # A later run that read the file before the request was appended.
        self.assertEqual(s.request_outcome({"run": 6, "epoch": 2, "covers_size": 0}, before, 2), "wait")
        self.assertEqual(s.request_outcome({"run": 6, "epoch": 2, "covers_size": 2}, before, 2), "done")
        # The file was emptied meanwhile (a run in progress reset it): ask again.
        self.assertEqual(s.request_outcome({"run": 6, "epoch": 3, "covers_size": 4096}, before, 2), "again")
        # Missing or damaged status never confirms.
        for broken in ({}, {"run": "7"}, {"run": 7, "epoch": 2}, {"run": 7, "epoch": 2, "covers_size": "9"}):
            self.assertEqual(s.request_outcome(broken, before, 2), "wait", broken)
    def test_remote_names_cannot_carry_credentials(self):
        for bad in (":s3,access_key_id=x:bucket", "r2,secret=x:bucket", "r2:bucket?x=1"):
            with self.assertRaises(ValueError, msg=bad):
                offsite.remote(bad)
        self.assertEqual(offsite.remote("r2:noah-store/hosts"), "r2:noah-store/hosts")


class ProfileAndSystemTests(HostFixture):
    def test_profiles_match_small_vps_classes(self):
        oracle = {"memory_mib": 952, "swap_mib": 0, "disk_free_mib": {"/": 41000}, "arch": "x86_64"}
        self.assertTrue(h.check_profile("1g", oracle)["fits"])
        self.assertIn("no-swap", [f["code"] for f in h.check_profile("1g", oracle)["findings"]])
        self.assertFalse(h.check_profile("2g", oracle)["fits"])
        four = {"memory_mib": 3800, "swap_mib": 512, "disk_free_mib": {"/": 35000}, "arch": "x86_64"}
        self.assertEqual([f["code"] for f in h.check_profile("2g", four)["findings"]], ["larger-profile-fits"])
        self.assertFalse(h.check_profile("4g", dict(four, disk_free_mib={"/": 1000}))["fits"])
        for name, profile in h.PROFILES.items():
            self.assertLess(profile["work_memory_max_mib"], profile["min_memory_mib"], name)
            self.assertLessEqual(profile["work_memory_high_mib"], profile["work_memory_max_mib"], name)

    def test_system_section_renders_limits_and_units(self):
        doc = dict(self.doc, system={"user": "dev", "remotes": ["r2:noah", "gdrive:noah"]})
        definition = h.parse_hostdef(doc)
        system = s.parse_system(definition)
        unit_files = s.units(definition, system)
        service = unit_files["/etc/systemd/system/many-noah-snapshot.service"]
        self.assertIn("ExecStart=/usr/local/bin/many-noah host-cycle /etc/many-noah/host.json", service)
        self.assertIn("NoNewPrivileges=yes", service)
        self.assertIn("OnUnitInactiveSec=30min", unit_files["/etc/systemd/system/many-noah-snapshot.timer"])
        self.assertIn("PathModified=/var/lib/many-noah/trigger/request", unit_files["/etc/systemd/system/many-noah-snapshot.path"])
        limits = s.limits(definition, 1001)
        self.assertIn("MemoryMax=640M", limits["/etc/systemd/system/user-1001.slice.d/50-many-noah.conf"])
        for bad in ({"user": "root"}, {"user": "dev", "packages": ["git; rm"]}, {"user": "dev", "remotes": [":s3,k=v:"]},
                    {"user": "dev", "store": "relative"}, {"user": "dev", "unknown": 1}):
            with self.assertRaises(ValueError, msg=bad):
                s.parse_system(h.parse_hostdef(dict(self.doc, system=bad)))

    def test_host_definition_validation(self):
        for change in ({"format": "x"}, {"profile": "8g"}, {"recipients": []}, {"recipients": ["age1bad"]},
                       {"roots": {"Home": "/x"}}, {"roots": {"acct": "relative"}}, {"files": [{"root": "nope", "path": "a"}]},
                       {"files": [], "repos": []}, {"limits": {"max_files": 10 ** 9}}, {"extra": 1}):
            with self.assertRaises((ValueError, agefmt.AgeError), msg=change):
                h.parse_hostdef({**self.doc, **change})


class CommandLineTests(HostFixture):
    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = main([str(a) for a in args])
        return status, out.getvalue(), err.getvalue()

    def test_keys_snapshot_restore_and_reason_codes(self):
        identity_file, sign_file = self.tmp / "owner.agekey", self.tmp / "host.sign"
        status, out, _ = self.run_cli("keygen-identity", identity_file)
        recipient = json.loads(out)["recipient"]
        self.assertEqual(self.run_cli("keygen-identity", identity_file)[0], 1)  # never overwrite a key
        status, out, _ = self.run_cli("keygen-host", sign_file)
        public = json.loads(out)["public"]
        self.assertEqual(json.loads(self.run_cli("host-key-public", sign_file)[1])["public"], public)
        definition = self.tmp / "host.json"
        definition.write_text(json.dumps(dict(self.doc, recipients=[recipient])))
        status, out, err = self.run_cli("snapshot", definition, "--store", self.store, "--signing-key", sign_file,
                                        "--allow-unscanned")
        self.assertEqual(status, 0, err)
        self.assertEqual(json.loads(out)["seq"], 1)
        status, out, _ = self.run_cli("store-verify", self.store, "dev-a", "--trust", f"dev-a={public}")
        self.assertEqual(json.loads(out)["latest_restorable"], 1)
        status, out, err = self.run_cli("restore-host", self.store, "dev-a", self.tmp / "staging", "--identity",
                                        identity_file, "--trust", f"dev-a={public}")
        self.assertEqual((status, json.loads(out)["seq"]), (0, 1), err)
        status, _, err = self.run_cli("restore-host", self.store, "dev-a", self.tmp / "staging2", "--identity",
                                      identity_file, "--trust", f"dev-a={h.public_text(Ed25519PrivateKey.generate())}")
        self.assertEqual((status, json.loads(err)["error"]), (5, "unverified"))
        (self.home / "notes" / ".env").write_text("A=1\n")
        status, _, err = self.run_cli("snapshot", definition, "--store", self.store, "--signing-key", sign_file,
                                      "--allow-unscanned")
        self.assertEqual((status, json.loads(err)["error"]), (7, "denied"))
        self.assertNotIn("A=1", err)


if __name__ == "__main__":
    unittest.main()
