"""Exercise the public CLI with two disposable Git working directories."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

PROJECT = Path(__file__).resolve().parents[1]


# The drill compares file bytes, so the machine's Git settings must not rewrite them
# (Git for Windows turns on core.autocrlf in its system config, which writes CRLF on checkout).
GIT_ENV = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}


def run(argv, cwd, **kw):
    return subprocess.run(argv, cwd=cwd, env=GIT_ENV, capture_output=True, check=True, timeout=60, **kw).stdout


def cli(*args):
    return run([sys.executable, "-m", "many_noah", *map(str, args)], PROJECT).decode().strip()


def drill(root):
    first, upstream, second = (root / name for name in ("first", "source", "second"))
    upstream.mkdir()
    run(["git", "init", "-q"], upstream)
    filename = "work.txt"
    (upstream / filename).write_bytes(b"base\n")
    run(["git", "add", filename], upstream)
    run(["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@localhost", "commit", "-qm", "base"], upstream)
    run(["git", "clone", "-q", str(upstream), str(first)], root)
    base = run(["git", "rev-parse", "HEAD"], first).decode().strip()
    (first / filename).write_bytes(b"checkpointed work\n")
    expected = hashlib.sha256((first / filename).read_bytes()).digest()
    patch = root / "work.patch"
    patch.write_bytes(run(["git", "diff", "--no-ext-diff", "--no-textconv", "HEAD"], first))
    key = root / "fixture-key"
    key.write_bytes(os.urandom(32))
    spool, vault, offline = (root / name for name in ("sender.db", "receiver.db", "offline.sealed"))
    checkpoint_at = time.monotonic()
    worker = "worker-a"
    item = cli("queue", spool, worker, "task-test", base, patch)
    inbox = root / "packet"
    cli("send", spool, worker, item, inbox)
    cli("send", spool, worker, item, inbox)
    if cli("receive", vault, key, worker, item, inbox) != item:
        raise RuntimeError("receiver digest mismatch")
    cli("export", vault, worker, item, offline)
    signer = Ed25519PrivateKey.generate()
    signer_path, verifier_path, receipt_path = (root / n for n in ("sign-key", "verify-key", "receipt"))
    signer_path.write_bytes(signer.private_bytes_raw())
    verifier_path.write_bytes(signer.public_key().public_bytes_raw())
    cli("receipt", vault, key, signer_path, worker, item, receipt_path)
    cli("ack", spool, verifier_path, worker, item, receipt_path)
    (first / "uncheckpointed.txt").write_bytes(b"later work\n")
    lost_at = time.monotonic()
    first.rename(root / "unavailable-first")
    vault.rename(root / "unavailable-vault")
    restored = root / "replacement.db"
    cli("import", restored, key, worker, item, offline)
    run(["git", "clone", "-q", str(upstream), str(second)], root)
    packet_path = root / "restored.json"
    cli("restore", restored, key, worker, item, packet_path)
    recovered = json.loads(packet_path.read_bytes())
    if run(["git", "rev-parse", "HEAD"], second).decode().strip() != recovered["base"]:
        raise RuntimeError("unexpected base")
    for args in (["--check"], []):
        run(["git", "apply", *args, "-"], second, input=recovered["patch"].encode())
    if hashlib.sha256((second / filename).read_bytes()).digest() != expected or (second / "uncheckpointed.txt").exists():
        raise RuntimeError("replacement mismatch")
    return {"checkpoint_age_at_loss_seconds": round(lost_at-checkpoint_at, 3),
            "rto_seconds": round(time.monotonic()-lost_at, 3),
            "restored_files": 1, "uncheckpointed_files_lost": 1, "patch_bytes": patch.stat().st_size}


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(drill(Path(tmp))))
