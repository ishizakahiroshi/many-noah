"""Bounded text checkpoints. Operators own the paths, worker identity and vault keys."""
import hashlib
import json
import logging
import os
import re
import shutil
import sqlite3
import stat
import subprocess
import tempfile
from contextlib import closing, contextmanager
from pathlib import Path

try:
    from ntpath import isreserved as windows_reserved
except ImportError:  # Python 3.11 and 3.12
    from pathlib import PureWindowsPath

    def windows_reserved(name):
        return PureWindowsPath(name).is_reserved()

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

MAX_PATCH = 1024 * 1024
MAX_PACKET = 7 * MAX_PATCH
MAX_SPOOL = 8
MAX_GENERATIONS = 64
MAX_QUARANTINE = 8
PLAIN_FILE_HEADER = re.compile(r"(?:(?:old|new|new file|deleted file) mode 100(?:644|755)"
                               r"|index [0-9a-f]+\.\.[0-9a-f]+(?: 100(?:644|755))?)\r?")
# The lines that "git apply" reads as part of a header after "diff --git".
GIT_HEADER = ("old mode ", "new mode ", "deleted file mode ", "new file mode ", "copy from ", "copy to ",
              "rename old ", "rename new ", "rename from ", "rename to ", "similarity index ",
              "dissimilarity index ", "index ", "--- ", "+++ ")
HUNK = re.compile(r"@@ -[0-9]+(?:,([0-9]+))? \+[0-9]+(?:,([0-9]+))? @@")


class CapacityReached(ValueError):
    """Existing entries have to be retained until the operator can make room."""


class ScannerRejected(ValueError):
    """The trusted scanner matched the text. Keep the input for operator review."""


class MissingFileType(ValueError):
    """Git would apply a content change to a symbolic link as readily as to a file."""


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
    if not patch.startswith("diff --git ") or "\0" in patch or "\nGIT binary patch" in patch:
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


def trusted_tool(name):
    # Windows looks in the current directory before PATH, and an operator may stand
    # in a folder that a worker can write to. Only an absolute PATH entry counts.
    found = shutil.which(name)
    if not found or not os.path.isabs(found):
        raise ValueError(f"receiver requires {name} on its trusted PATH")
    return found


def check_patch_paths(text, directory):
    git = trusted_tool("git")
    # The operator's Git settings and a repository around the temporary folder
    # must not change the result (apply.whitespace=error refuses trailing spaces).
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               GIT_CEILING_DIRECTORIES=os.path.dirname(os.path.realpath(directory)))
    # numstat reports the destination. Reverse the patch to inspect the source
    # too (including renames). The receiver never applies these bytes.
    for reverse in ([], ["--reverse"]):
        checked = subprocess.run([git, "apply", *reverse, "--numstat", "-z", "-"], input=text.encode(), env=env,
                                 cwd=directory, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=15)
        if checked.returncode or not checked.stdout.endswith(b"\0"):
            raise ValueError("malformed or empty Git diff")
        for record in checked.stdout[:-1].split(b"\0"):
            added, removed, name = record.decode("utf-8").split("\t", 2)
            if not added.isdecimal() or not removed.isdecimal():
                raise ValueError("expected a text change")
            for part in name.split("/"):
                if (not part or part.endswith((".", " ")) or part.casefold() == ".git"
                        or re.fullmatch(r"git~[0-9]+", part, re.IGNORECASE)
                        or re.search(r'[\\:<>"|?*\x00-\x1f\x7f]', part)
                        or windows_reserved(part)):
                    raise ValueError("expected a portable repository-relative file path")
    for line in text.split("\n"):
        # Git reads other spellings of a mode too, such as a leading zero or text
        # after a space. Accept only what Git writes.
        if (line.startswith(("old mode ", "new mode ", "new file mode ", "deleted file mode ", "index "))
                and not PLAIN_FILE_HEADER.fullmatch(line)):
            raise ValueError("expected a regular file change")


def require_file_types(text):
    """Refuse a content change whose header does not say that it edits a regular file.

    Git then takes the type from the checkout, so the change could redirect a link
    without a sign in the patch. Call this on text that check_patch_paths accepted:
    Git has verified the hunk lengths, and every stated type is a regular file.
    """
    # Git ignores an index line, and its mode, when a hash is longer than the repository's.
    # The base does not tell which repository that is: the sender writes it, and Git
    # resolves a SHA-1 name with 24 more digits. Accept only what SHA-1 Git reads too.
    states_type = re.compile(r"(?:(?:old|new file|deleted file) mode|index [0-9a-f]{1,40}\.\.[0-9a-f]{1,40})"
                             r" 100(?:644|755)\r?")
    in_header = typed = False
    old = new = 0  # lines left in the current hunk
    for line in text.split("\n"):
        if old > 0 or new > 0:
            old -= line[:1] not in ("+", "\\")
            new -= line[:1] not in ("-", "\\")
        elif line.startswith("diff --git "):
            in_header, typed = True, False
        elif line.startswith("@@ -"):
            counts = HUNK.match(line)
            if not typed or not counts:
                raise MissingFileType("a content change must state its file type")
            in_header = False
            old, new = (1 if n is None else int(n) for n in counts.groups())
        elif in_header and line.startswith(GIT_HEADER):
            typed = typed or states_type.fullmatch(line) is not None
        elif in_header or not line.startswith("\\"):  # "\ No newline" may follow a hunk
            in_header = typed = False


def scan(text):
    executable = trusted_tool("gitleaks")
    # No repo-local scan configuration or allow annotations from the worker.
    with tempfile.TemporaryDirectory() as isolated:
        check_patch_paths(text, isolated)
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GITLEAKS_")}
        result = subprocess.run([executable, "stdin", "--redact", "--ignore-gitleaks-allow",
                                 "--no-banner", "--exit-code", "7"], input=text.encode(),
                                cwd=isolated, env=env, timeout=30, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, check=False)
    if result.returncode == 7:
        raise ScannerRejected("checkpoint rejected by scanner")
    if result.returncode:
        raise ValueError("scanner failed")


def open_store(path, mode):
    # Readers use "rw" as well: SQLite has to roll back the journal of a writer that
    # crashed before anyone can read, and "ro" forbids that. "rw" creates no file.
    return sqlite3.connect(path.resolve().as_uri() + "?mode=" + mode, uri=True, timeout=15)


@contextmanager
def database(path, table, *, create=True):
    # These are trusted local files. Never open SQLite on an inbound network share.
    with closing(open_store(path, "rwc" if create else "rw")) as db:
        # Overwrite deleted rows, or the plaintext of finished packets stays in the file.
        db.execute("PRAGMA secure_delete=ON")
        db.execute("BEGIN IMMEDIATE")
        tables = {name for (name,) in db.execute("SELECT name FROM sqlite_master WHERE type IN ('view','table')")
                  if not name.startswith("sqlite_")}
        allowed = [{table}]
        if table == "generations":
            allowed.append({table, "vault_identity"})
        if (tables or not create) and tables not in allowed:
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
        raise CapacityReached("capacity reached; retain pending data and alert operator")
    db.execute(f"INSERT INTO {table} VALUES (?,?,?)", (worker, item, data))


def queue(path, worker, task, base, patch, checks=None):
    raw = packet(worker, task, base, patch, checks)
    scan(patch)
    require_file_types(patch)
    item = hash_bytes(raw)
    with database(path, "pending") as db:
        if db.execute("SELECT 1 FROM pending WHERE worker<>?", (worker,)).fetchone():
            raise ValueError("use a separate spool for each worker")
        insert(db, "pending", worker, item, raw, MAX_SPOOL)
    return item


def pending(path, worker, item):
    with closing(open_store(path, "rw")) as db:
        return lookup(db, "pending", worker, item)


def list_ids(path, worker, *, protected):
    table = "generations" if protected else "pending"
    return _list_ids(path, worker, table)


def quarantined_ids(path, worker):
    return _list_ids(path, worker, "quarantine")


def _list_ids(path, worker, table):
    if not path.is_file():
        raise ValueError("unknown local store")
    with closing(open_store(path, "rw")) as db:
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
    cipher = key_cipher(key)
    if len(sealed) < 12 + 16:  # shorter than nonce and tag: truncated data fails authentication
        raise InvalidTag
    data = cipher.decrypt(sealed[:12], sealed[12:], associated_data(worker, item))
    if hash_bytes(data) != item:
        raise ValueError("digest mismatch")
    unpack(data, worker)
    return data


def receive(vault, key, worker, raw):
    doc = unpack(raw, worker)
    scan(doc["patch"])
    require_file_types(doc["patch"])
    return _seal(vault, key, worker, raw)


def import_generation(vault, key, worker, item, sealed):
    """Admit a generation that a receiver sealed under this key.

    Only scanned checkpoints are ever sealed, and AES-GCM authenticates this one
    as such, so it is not scanned for secrets again: newer scanner rules or an
    unavailable scanner on the recovery machine must not block recovery. The Git
    path and mode check still runs; it needs only Git. A patch without file types
    was accepted by earlier receivers, so it gets a warning. Review the restored
    patch before applying it.
    """
    raw = decrypt(key, worker, item, sealed)
    doc = unpack(raw, worker)
    with tempfile.TemporaryDirectory() as isolated:
        check_patch_paths(doc["patch"], isolated)
    _seal(vault, key, worker, raw)
    try:
        require_file_types(doc["patch"])
    except MissingFileType:
        # Without a logging setup this fixed sentence goes to standard error.
        logging.getLogger(__name__).warning(
            "warning: the patch changes a file without stating its type; "
            "check that it does not redirect a symbolic link of the base before applying it")
    return item


def _seal(vault, key, worker, raw):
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
    with closing(open_store(vault, "rw")) as db:
        return lookup(db, "generations", worker, item)


def ingest(vault, key, quarantine, worker, expected, source=None):
    """Promote a private snapshot. Keep rejected inputs for bounded local review."""
    associated_data(worker, expected)
    if (vault.resolve() == quarantine.resolve() or
            (vault.exists() and quarantine.exists() and vault.samefile(quarantine))):
        raise ValueError("use separate quarantine and vault stores")
    if source is not None:
        raw = bounded_read(source, MAX_PACKET, incoming=True)
        observed = hash_bytes(raw)
        try:
            with database(quarantine, "quarantine") as db:
                insert(db, "quarantine", worker, observed, raw, MAX_QUARANTINE)
        except CapacityReached:
            if observed == expected and vault.is_file():
                with closing(open_store(vault, "rw")) as db:
                    stored = db.execute("SELECT data FROM generations WHERE worker=? AND id=?",
                                        (worker, expected)).fetchone()
                if stored is not None:
                    decrypt(key, worker, expected, stored[0])
                    return expected
            raise
        if observed != expected:
            raise ValueError("unexpected checkpoint digest; snapshot retained")
    row = None
    if quarantine.exists():
        with closing(open_store(quarantine, "rw")) as db:
            row = db.execute("SELECT data FROM quarantine WHERE worker=? AND id=?", (worker, expected)).fetchone()
    if row is None:
        # Another successful receiver may have promoted and removed this row.
        decrypt(key, worker, expected, generation(vault, worker, expected))
        return expected
    raw = row[0]
    if hash_bytes(raw) != expected:
        raise ValueError("damaged quarantine snapshot")
    item = receive(vault, key, worker, raw)
    decrypt(key, worker, item, generation(vault, worker, item))
    with database(quarantine, "quarantine", create=False) as db:
        db.execute("DELETE FROM quarantine WHERE worker=? AND id=?", (worker, item))
    return item


def discard_quarantined(path, worker, item):
    """Remove one refused snapshot that the operator has reviewed."""
    associated_data(worker, item)
    with database(path, "quarantine", create=False) as db:
        if not db.execute("DELETE FROM quarantine WHERE worker=? AND id=?", (worker, item)).rowcount:
            raise ValueError("unknown checkpoint")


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
