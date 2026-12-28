"""Offline provisioning with inert fixture bytes and administrator-owned paths."""
import concurrent.futures
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

from many_noah import worker as w


class WorkerBundleTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.cache = self.root / "cache"
        # Explicit mode: Ubuntu gives ordinary users umask 002, and the worker rejects
        # group-writable directories.
        self.cache.mkdir(mode=0o755)
        self.dest = self.root / "bin"

    def apply(self, modules, apply=True):
        config = {"version": 1, "arch": "amd64", "modules": modules}
        return w.reconcile(config, self.cache, self.dest, apply=apply)

    def binary(self, data):
        sha = hashlib.sha256(data).hexdigest()
        (self.cache / sha).write_bytes(data)
        return {"version": "1", "sha256": sha}

    def bundle(self, data=b"fixture", more=()):
        archive = io.BytesIO()
        with tarfile.open(fileobj=archive, mode="w:gz", format=tarfile.USTAR_FORMAT) as out:
            for name, body, kind, mode in [
                ("bin/devin", data, tarfile.REGTYPE, 0o755),
                ("share/devin/manual.md", b"manual", tarfile.REGTYPE, 0o644),
                *more,
            ]:
                item = tarfile.TarInfo(name)
                item.type, item.mode, item.size = kind, mode, len(body)
                out.addfile(item, io.BytesIO(body))
        return {"devin": {**self.binary(archive.getvalue()), "format": "tar.gz"}}

    @unittest.skipIf(os.name == "nt", "POSIX mode bits")
    def test_preview_after_creating_a_new_parent(self):
        self.dest = self.root / "replacement" / "bin"
        preview = self.apply({}, False)
        self.assertFalse(self.dest.parent.exists())
        previous = os.umask(0o002)
        try:
            self.assertEqual(self.apply({}), preview)
        finally:
            os.umask(previous)
        self.assertEqual(self.apply({}, False), preview)

    def test_preview_apply_assets_rollback_and_remove(self):
        initial, update = self.bundle(), self.bundle(b"updated")
        self.assertEqual(self.apply(initial, False)["devin"], "install")
        self.assertFalse(self.dest.exists())
        self.assertEqual(self.apply(initial)["devin"], "install")
        self.assertEqual(self.apply(initial)["devin"], "ready")
        cli = self.dest / "devin"
        path = cli.resolve().parents[1] / "share/devin/manual.md"
        self.assertEqual(path.read_bytes(), b"manual")
        self.apply(update)
        self.assertEqual(cli.read_bytes(), b"updated")
        self.apply(initial)
        self.assertEqual(cli.read_bytes(), b"fixture")
        self.assertEqual(self.apply({})["devin"], "remove")
        self.assertFalse(cli.is_symlink())
        self.assertEqual(self.apply({})["devin"], "absent")
        self.assertEqual(path.read_bytes(), b"manual")

    def test_unknown_or_changed_generation_is_preserved(self):
        config = self.bundle()
        self.apply(config)
        active = (self.dest / "devin").resolve().parents[1]
        extra = active / "operator"
        extra.write_bytes(b"keep")
        with self.assertRaisesRegex(ValueError, "unknown entries"):
            self.apply({})
        self.assertEqual(extra.read_bytes(), b"keep")
        extra.unlink()
        manual = active / "share/devin/manual.md"
        manual.write_bytes(b"drift!")
        with self.assertRaisesRegex(ValueError, "differs"):
            self.apply(config)
        self.assertEqual(manual.read_bytes(), b"drift!")

    @unittest.skipIf(os.name == "nt", "POSIX mode bits")
    def test_strict_umask_and_existing_private_command_directory(self):
        modules = self.bundle()
        previous = os.umask(0o077)
        try:
            self.assertEqual(self.apply(modules)["devin"], "install")
        finally:
            os.umask(previous)
        store = self.dest / w._BUNDLES
        for directory in (self.dest, store):
            self.assertEqual(directory.stat().st_mode & 0o777, 0o755)
            directory.chmod(0o700)
            with self.assertRaises(ValueError):
                self.apply(modules)
            self.assertEqual(directory.stat().st_mode & 0o777, 0o700)
            directory.chmod(0o755)

    @unittest.skipIf(os.name == "nt", "POSIX mode bits")
    def test_rejects_writable_generation_and_ancestor_directories(self):
        config = self.bundle()
        self.apply(config)
        active = (self.dest / "devin").resolve().parents[1]
        for path in (active, active / "share", active / "share/devin", self.dest, self.dest / w._BUNDLES):
            with self.subTest(path=path):
                old = path.stat().st_mode & 0o777
                path.chmod(0o777)
                try:
                    with self.assertRaises(ValueError):
                        self.apply(config)
                finally:
                    path.chmod(old)

    def test_bundle_files_reach_the_disk_before_the_generation_is_named(self):
        synced, published = {}, []
        fsync, rename = os.fsync, Path.rename

        def record_fsync(fd):
            fsync(fd)
            info = os.fstat(fd)
            synced[info.st_dev, info.st_ino] = info.st_size

        def record_rename(path, target):
            # A power loss after this rename may keep the name without unsynced content.
            for file in path.rglob("*"):
                if file.is_file():
                    info = file.stat()
                    published.append((file.name, info.st_size, synced.get((info.st_dev, info.st_ino))))
            return rename(path, target)

        with mock.patch.object(w.os, "fsync", record_fsync), mock.patch.object(Path, "rename", record_rename):
            self.assertEqual(self.apply(self.bundle())["devin"], "install")
        self.assertEqual(sorted(published), [("devin", 7, 7), ("manual.md", 6, 6)])

    def test_removing_an_emptied_generation_repairs_the_install(self):
        # The operations guide gives these steps for files that a power loss left empty.
        old, new = self.bundle(), self.bundle(b"updated")
        link = self.dest / "devin"
        for linked in (True, False):  # the loss can come before the link moves to the new generation
            with self.subTest(linked=linked):
                self.apply(old)
                self.apply(new)
                emptied = link.resolve().parents[1]
                if not linked:
                    self.apply(old)
                for file in emptied.rglob("*"):
                    if file.is_file():
                        file.write_bytes(b"")
                with self.assertRaisesRegex(ValueError, "bundle generation differs from pinned artifact"):
                    self.apply(new)
                shutil.rmtree(emptied)
                if linked:
                    link.unlink()
                self.assertEqual(self.apply(new)["devin"], "install")
                self.assertEqual(link.read_bytes(), b"updated")

    def test_corrupt_new_archive_keeps_old_release(self):
        self.apply(self.bundle())
        update = self.bundle(b"update")
        (self.cache / update["devin"]["sha256"]).write_bytes(b"truncated")
        with self.assertRaisesRegex(ValueError, "checksum"):
            self.apply(update)
        self.assertEqual((self.dest / "devin").read_bytes(), b"fixture")

    def test_rejects_unsafe_or_conflicting_tar_members(self):
        for path, kind in [
            ("../outside", tarfile.REGTYPE), ("/absolute", tarfile.REGTYPE),
            ("bin/devin", tarfile.REGTYPE), ("BIN/other", tarfile.REGTYPE),
            ("bin/devin/child", tarfile.REGTYPE), ("extra", tarfile.SYMTYPE),
            ("extra", tarfile.LNKTYPE), ("extra", tarfile.FIFOTYPE),
            ("extra", tarfile.XHDTYPE), ("extra", tarfile.CHRTYPE),
            ("C:/bad", tarfile.REGTYPE), ("a\\b", tarfile.REGTYPE),
        ]:
            with self.subTest(path=path, kind=kind):
                config = self.bundle(more=[(path, b"", kind, 0o644)])
                with self.assertRaises(ValueError):
                    self.apply(config)
                self.assertFalse((self.dest / "devin").is_symlink())
        self.assertFalse((self.root / "outside").exists())

    def test_capacity_limits_keep_old_release(self):
        current = self.bundle()
        self.apply(current)
        update = self.bundle(b"another")
        for field in ("_MAX_ARCHIVE", "_MAX_CONTENT", "_MAX_MEMBERS", "_MAX_RELEASES"):
            with self.subTest(field=field), mock.patch.object(w, field, 1):
                with self.assertRaises(ValueError):
                    self.apply(update)
                self.assertEqual((self.dest / "devin").read_bytes(), b"fixture")

    def test_unknown_links_files_and_reserved_paths_survive(self):
        config = self.bundle()
        self.dest.mkdir(mode=0o755)
        cli, outside = self.dest / "devin", self.root / "other"
        outside.write_bytes(b"other")
        cli.symlink_to(outside)
        for modules in (config, {}):
            with self.assertRaises(ValueError):
                self.apply(modules)
            self.assertTrue(cli.is_symlink())
            self.assertEqual(outside.read_bytes(), b"other")
        cli.unlink()
        cli.write_bytes(b"keep")
        for modules in (config, {}):
            with self.assertRaises(ValueError):
                self.apply(modules)
            self.assertEqual(cli.read_bytes(), b"keep")

    def test_single_binary_failed_publish_recovers_with_previous_cache_retired(self):
        initial = self.binary(b"old")
        self.apply({"codex": initial})
        (self.cache / initial["sha256"]).unlink()
        config = {"codex": self.binary(b"next")}
        with mock.patch.object(w.shutil, "copyfile", side_effect=OSError("interrupted")):
            with self.assertRaisesRegex(OSError, "interrupted"):
                self.apply(config)
        self.assertEqual((self.dest / "codex").read_bytes(), b"old")
        self.apply(config)
        self.assertEqual((self.dest / "codex").read_bytes(), b"next")
        (self.dest / "codex").write_bytes(b"operator")
        for modules in (config, {}):
            with self.assertRaisesRegex(ValueError, "unrecognized"):
                self.apply(modules)
            self.assertEqual((self.dest / "codex").read_bytes(), b"operator")

    def test_parallel_processes_leave_one_whole_configuration(self):
        command = (
            "import json,sys; from pathlib import Path; from many_noah import worker as w; "
            "w.reconcile(json.loads(sys.argv[1]),Path(sys.argv[2]),Path(sys.argv[3]),apply=True)"
        )
        configs = []
        for label in (b"a", b"b"):
            modules = {name: self.binary(label + name.encode()) for name in ("claude", "codex")}
            modules.update(self.bundle(label))
            configs.append(json.dumps({"version": 1, "arch": "amd64", "modules": modules}))

        def apply(config):
            subprocess.run([sys.executable, "-B", "-c", command, config, str(self.cache), str(self.dest)],
                           check=True, cwd=Path(w.__file__).resolve().parents[1])

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(apply, configs * 2))
        label = (self.dest / "devin").read_bytes()
        self.assertIn(label, (b"a", b"b"))
        for name in ("claude", "codex"):
            self.assertEqual((self.dest / name).read_bytes(), label + name.encode())
