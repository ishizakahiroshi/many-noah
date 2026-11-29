"""Bounded text checkpoints. Operators own the paths, worker identity and vault keys."""
import hashlib
import json
import os
import re
import shutil
import sqlite3
import stat
import subprocess
import tempfile
from contextlib import closing, contextmanager
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

MAX_PATCH = 1024 * 1024
MAX_PACKET = 7 * MAX_PATCH
MAX_SPOOL = 8
MAX_GENERATIONS = 64


def identifier(value):
    if not isinstance(value, str) or not re.fullmatch("[a-z][a-z0-9-]{0,47}", value):
        raise ValueError("invalid identifier")
    return value


def hash_bytes(data):
    return hashlib.sha256(data).hexdigest()


def bounded_read(path, limit, *, incoming=False):
    before = path.lstat()
    if (not stat.S_ISREG(before.st_mode) or before.st_size > limit
            or getattr(before, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise ValueError("expected a bounded regular file")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        opened = os.fstat(stream.fileno())
        if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(before, opened):
            raise ValueError("input changed during open")
        if incoming and opened.st_nlink != 1:
            raise ValueError("incoming files must have a single link")
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("input exceeds limit")
    return data


def packet(worker, task, base, patch, checks=None):
    identifier(worker)
    identifier(task)
    if not isinstance(base, str) or not re.fullmatch(r"(?:[a-f0-9]{40}|[a-f0-9]{64})", base):
        raise ValueError("invalid Git base")
    if not isinstance(patch, str) or len(patch.encode("utf-8")) > MAX_PATCH:
        raise ValueError("invalid patch size")
    if not patch.startswith("diff --git ") or "\0" in patch or "GIT binary patch" in patch:
        raise ValueError("a text Git diff is required")
    body = {"v": 1, "worker": worker, "task": task, "base": base, "patch": patch}
    if checks is not None:
        if not isinstance(checks, dict) or not set(checks).issubset({"unit", "integration", "lint", "type", "build"}):
            raise ValueError("invalid verification summary")
        for counts in checks.values():
            if not isinstance(counts, dict) or set(counts) != {"passed", "failed", "skipped"}:
                raise ValueError("invalid verification counters")
            if any(type(n) is not int or not 0 <= n <= 1_000_000 for n in counts.values()):
                raise ValueError("invalid verification count")
        body["checks"] = checks
    return json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def unpack(raw, worker):
    if len(raw) > MAX_PACKET:
        raise ValueError("packet exceeds limit")
    doc = json.loads(raw)
    fields = {"v", "worker", "task", "base", "patch"}
    if not isinstance(doc, dict) or set(doc) not in (fields, fields | {"checks"}):
        raise ValueError("invalid packet")
    if doc["worker"] != worker or packet(worker, doc["task"], doc["base"], doc["patch"], doc.get("checks")) != raw:
        raise ValueError("worker mismatch or noncanonical packet")
    return doc


def scan(text):
    executable = shutil.which("gitleaks")
    if not executable:
        raise ValueError("receiver requires gitleaks on its trusted PATH")
    # No repo-local scan configuration or allow annotations from the worker.
    with tempfile.TemporaryDirectory() as isolated:
        checked = subprocess.run(["git", "apply", "--numstat", "-z", "-"], input=text.encode(),
                                 cwd=isolated, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=15)
        if checked.returncode or not checked.stdout:
            raise ValueError("malformed or empty Git diff")
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GITLEAKS_")}
        result = subprocess.run([executable, "stdin", "--redact", "--ignore-gitleaks-allow",
                                 "--no-banner", "--exit-code", "7"], input=text.encode(),
                                cwd=isolated, env=env, timeout=30, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, check=False)
    if result.returncode:
        raise ValueError("checkpoint rejected by scanner" if result.returncode == 7 else "scanner failed")


def open_store(path, mode):
    return sqlite3.connect(path.resolve().as_uri() + "?mode=" + mode, uri=True, timeout=15)


@contextmanager
def database(path, table, *, create=True):
    # These are trusted local files. Never open SQLite on an inbound network share.
    with closing(open_store(path, "rwc" if create else "rw")) as db:
        db.execute("BEGIN IMMEDIATE")
        tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if tables and table not in tables:
            raise ValueError("incorrect local store")
        db.execute(f"CREATE TABLE IF NOT EXISTS {table} (worker TEXT, id TEXT, data BLOB NOT NULL, PRIMARY KEY(worker,id))")
        try:
            yield db
        except BaseException:
            db.rollback()
            raise
        else:
            db.commit()


def lookup(db, table, worker, item):
    row = db.execute(f"SELECT data FROM {table} WHERE worker=? AND id=?", (identifier(worker), item)).fetchone()
    if row is None:
        raise ValueError("unknown checkpoint")
    return row[0]


def insert(db, table, worker, item, data, capacity):
    if db.execute(f"SELECT 1 FROM {table} WHERE worker=? AND id=?", (worker, item)).fetchone():
        return
    if db.execute(f"SELECT COUNT(*) FROM {table} WHERE worker=?", (worker,)).fetchone()[0] >= capacity:
        raise ValueError("capacity reached; retain pending data and alert operator")
    db.execute(f"INSERT INTO {table} VALUES (?,?,?)", (worker, item, data))


def queue(path, worker, task, base, patch, checks=None):
    raw = packet(worker, task, base, patch, checks)
    scan(patch)
    item = hash_bytes(raw)
    with database(path, "pending") as db:
        if db.execute("SELECT 1 FROM pending WHERE worker<>?", (worker,)).fetchone():
            raise ValueError("use a separate spool for each worker")
        insert(db, "pending", worker, item, raw, MAX_SPOOL)
    return item


def pending(path, worker, item):
    with closing(open_store(path, "ro")) as db:
        return lookup(db, "pending", worker, item)


def list_ids(path, worker, *, protected):
    table = "generations" if protected else "pending"
    if not path.is_file():
        raise ValueError("unknown local store")
    with closing(open_store(path, "ro")) as db:
        return [row[0] for row in db.execute(
            f"SELECT id FROM {table} WHERE worker=? ORDER BY rowid", (identifier(worker),))]


def publish_file(target, payload):
    # Link a fully written inode to a fresh name. Existing generations stay intact.
    with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as out:
        tmp = Path(out.name)
        try:
            out.write(payload)
            out.flush()
            os.fsync(out.fileno())
        except BaseException:
            out.close()
            tmp.unlink(missing_ok=True)
            raise
    try:
        try:
            os.link(tmp, target)
        except FileExistsError:
            if bounded_read(target, len(payload)) != payload:
                raise ValueError("destination already contains different data")
    finally:
        tmp.unlink(missing_ok=True)


def key_cipher(key):
    if len(key) != 32:
        raise ValueError("receiver key must be exactly 32 bytes")
    return AESGCM(key)


def associated_data(worker, item):
    if not re.fullmatch("[0-9a-f]{64}", item):
        raise ValueError("invalid generation identifier")
    return f"noah-v1/{identifier(worker)}/{item}".encode("ascii")


def decrypt(key, worker, item, sealed):
    data = key_cipher(key).decrypt(sealed[:12], sealed[12:], associated_data(worker, item))
    if hash_bytes(data) != item:
        raise ValueError("digest mismatch")
    unpack(data, worker)
    return data


def receive(vault, key, worker, raw):
    doc = unpack(raw, worker)
    scan(doc["patch"])
    item = hash_bytes(raw)
    with database(vault, "generations") as db:
        db.execute("CREATE TABLE IF NOT EXISTS vault_identity (id INTEGER PRIMARY KEY CHECK(id=1), proof BLOB NOT NULL)")
        proof = db.execute("SELECT proof FROM vault_identity WHERE id=1").fetchone()
        cipher = key_cipher(key)
        binding = b"many-noah/vault-key/v1"
        if proof:
            cipher.decrypt(proof[0][:12], proof[0][12:], binding)
        else:
            previous = db.execute("SELECT worker,id,data FROM generations LIMIT 1").fetchone()
            if previous:
                decrypt(key, *previous)
            nonce = os.urandom(12)
            db.execute("INSERT INTO vault_identity VALUES(1, ?)", (nonce + cipher.encrypt(nonce, b"", binding),))
        if db.execute("SELECT 1 FROM generations WHERE worker=? AND id=?", (worker, item)).fetchone():
            decrypt(key, worker, item, lookup(db, "generations", worker, item))
        else:
            nonce = os.urandom(12)
            sealed = nonce + key_cipher(key).encrypt(nonce, raw, associated_data(worker, item))
            insert(db, "generations", worker, item, sealed, MAX_GENERATIONS)
    return item


def generation(vault, worker, item):
    with closing(open_store(vault, "ro")) as db:
        return lookup(db, "generations", worker, item)


def acknowledge(spool, vault, key, worker, item):
    # Trusted local demonstration. An untrusted worker gets no vault mount or key.
    confirmed = decrypt(key, worker, item, generation(vault, worker, item))
    remove_confirmed(spool, worker, hash_bytes(confirmed))


def remove_confirmed(spool, worker, item):
    with database(spool, "pending", create=False) as db:
        row = db.execute("SELECT data FROM pending WHERE worker=? AND id=?", (worker, item)).fetchone()
        if row is not None and hash_bytes(row[0]) != item:
            raise ValueError("receipt mismatch")
        db.execute("DELETE FROM pending WHERE worker=? AND id=?", (worker, item))


def receipt(vault, key, signing_key, worker, item):
    decrypt(key, worker, item, generation(vault, worker, item))
    message = b"noah/received/v1:" + associated_data(worker, item)
    return Ed25519PrivateKey.from_private_bytes(signing_key).sign(message)


def accept_receipt(spool, public_key, worker, item, signature):
    message = b"noah/received/v1:" + associated_data(worker, item)
    Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
    remove_confirmed(spool, worker, item)
