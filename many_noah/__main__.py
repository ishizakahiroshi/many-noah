"""Command line entry point for the worker image and trusted local receiver."""
import argparse
import json
import sys
from pathlib import Path

from cryptography.exceptions import InvalidSignature, InvalidTag
from . import recovery as r
from . import worker as w
from .adapters import FixtureGateway

# The failure message stays one fixed sentence so that no worker-supplied value
# reaches logs. The exit status carries the reason. argparse uses 2.
FAILED, SCANNER_REJECTED, CAPACITY_REACHED, KEY_OR_DATA_MISMATCH, STORE_BUSY = 1, 3, 4, 5, 6
SQLITE_BUSY, SQLITE_LOCKED = 5, 6  # SQLite primary result codes
HELP = {
    "render": "print cloud-init user-data for a worker definition",
    "doctor": "compare a managed command directory with a worker definition",
    "queue": "scan a text Git diff and keep it in the sender's spool; prints the generation ID",
    "send": "write a queued packet to a new file",
    "list-pending": "list the IDs that wait in a spool",
    "list-generations": "list the IDs that a vault holds",
    "list-quarantine": "list the IDs that a quarantine holds",
    "discard-quarantined": "permanently remove one refused packet from a quarantine",
    "receive": "check a packet and seal it into the vault",
    "ingest": "receive through a quarantine that keeps a refused packet",
    "export": "write a sealed generation to a new file",
    "import": "add an exported generation to another vault",
    "restore": "open a generation and write its JSON envelope to a new file",
    "ack-local": "remove a pending packet after checking the vault on this machine",
    "receipt": "sign that the vault holds a generation",
    "ack": "remove a pending packet after checking a signed receipt",
    "gateway-read": "answer one fixture request from standard input",
}


def failure_status(command, error):
    if command == "gateway-read":
        return FAILED
    if isinstance(error, r.ScannerRejected):
        return SCANNER_REJECTED
    if isinstance(error, r.CapacityReached):
        return CAPACITY_REACHED
    if isinstance(error, InvalidTag):
        return KEY_OR_DATA_MISMATCH
    code = getattr(error, "sqlite_errorcode", None)  # extended result code, Python 3.11+
    if isinstance(error, r.sqlite3.OperationalError) and code is not None and (code & 0xFF) in (SQLITE_BUSY, SQLITE_LOCKED):
        return STORE_BUSY
    return FAILED


def unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate JSON field")
    return fields


def main(argv=None):
    parser = argparse.ArgumentParser(prog="many-noah")
    commands = parser.add_subparsers(dest="cmd", required=True)
    definitions = {
        "render": ("config",),
        "doctor": ("config", "cache", "dest"),
        "queue": ("spool", "worker", "task", "base", "patch"),
        "send": ("spool", "worker", "item", "out"),
        "list-pending": ("spool", "worker"),
        "list-generations": ("vault", "worker"),
        "list-quarantine": ("quarantine", "worker"),
        "discard-quarantined": ("quarantine", "worker", "item"),
        "receive": ("vault", "key", "worker", "item", "input"),
        "ingest": ("vault", "key", "quarantine", "worker", "item"),
        "export": ("vault", "worker", "item", "out"),
        "import": ("vault", "key", "worker", "item", "input"),
        "restore": ("vault", "key", "worker", "item", "out"),
        "ack-local": ("spool", "vault", "key", "worker", "item"),
        "receipt": ("vault", "key", "signer", "worker", "item", "out"),
        "ack": ("spool", "verifier", "worker", "item", "input"),
        "gateway-read": ("database", "worker"),
    }
    for command, fields in definitions.items():
        sub = commands.add_parser(command, help=HELP[command], description=HELP[command])
        for field in fields:
            sub.add_argument(field, type=str if field in {"worker", "task", "base", "item"} else Path)
        if command == "queue":
            sub.add_argument("--checks", type=Path, help="JSON file with bounded verification counters")
        if command == "ingest":
            sub.add_argument("input", type=Path, nargs="?", help="staging file, or omit to retry a retained snapshot")
    parser.epilog = ("Exit status: 0 done, 2 command-line error, 3 the scanner matched the text, 4 at capacity, "
                     "5 wrong key or altered data, 6 store in use, 1 any other failure. See docs/operations.md.")
    a = parser.parse_args(argv)
    try:
        if a.cmd in {"render", "doctor"}:
            config = json.loads(r.bounded_read(a.config, 16384), object_pairs_hook=unique_fields)
            if a.cmd == "render":
                print(w.cloud_init(config), end="")
            else:
                print(json.dumps(w.reconcile(config, a.cache, a.dest)))
        elif a.cmd == "queue":
            counts = json.loads(r.bounded_read(a.checks, 4096), object_pairs_hook=unique_fields) if a.checks else None
            print(r.queue(a.spool, a.worker, a.task, a.base, r.bounded_read(a.patch, r.MAX_PATCH).decode(), counts))
        elif a.cmd == "send":
            r.publish_file(a.out, r.pending(a.spool, a.worker, a.item))
        elif a.cmd == "list-pending":
            print(json.dumps(r.list_ids(a.spool, a.worker, protected=False)))
        elif a.cmd == "list-generations":
            print(json.dumps(r.list_ids(a.vault, a.worker, protected=True)))
        elif a.cmd == "list-quarantine":
            print(json.dumps(r.quarantined_ids(a.quarantine, a.worker)))
        elif a.cmd == "discard-quarantined":
            r.discard_quarantined(a.quarantine, a.worker, a.item)
        elif a.cmd == "receive":
            raw = r.bounded_read(a.input, r.MAX_PACKET, incoming=True)
            if r.hash_bytes(raw) != a.item:
                raise ValueError("unexpected checkpoint digest")
            print(r.receive(a.vault, r.bounded_read(a.key, 32), a.worker, raw))
        elif a.cmd == "ingest":
            print(r.ingest(a.vault, r.bounded_read(a.key, 32), a.quarantine, a.worker, a.item, a.input))
        elif a.cmd == "export":
            r.publish_file(a.out, r.generation(a.vault, a.worker, a.item))
        elif a.cmd == "import":
            sealed = r.bounded_read(a.input, r.MAX_PACKET + 28)
            print(r.import_generation(a.vault, r.bounded_read(a.key, 32), a.worker, a.item, sealed))
        elif a.cmd == "restore":
            raw = r.decrypt(r.bounded_read(a.key, 32), a.worker, a.item, r.generation(a.vault, a.worker, a.item))
            r.publish_file(a.out, raw)
        elif a.cmd == "ack-local":
            r.acknowledge(a.spool, a.vault, r.bounded_read(a.key, 32), a.worker, a.item)
        elif a.cmd == "receipt":
            signature = r.receipt(a.vault, r.bounded_read(a.key, 32), r.bounded_read(a.signer, 32), a.worker, a.item)
            r.publish_file(a.out, signature)
        elif a.cmd == "ack":
            r.accept_receipt(a.spool, r.bounded_read(a.verifier, 32), a.worker, a.item, r.bounded_read(a.input, 64))
        elif a.cmd == "gateway-read":
            raw = sys.stdin.buffer.read(4097)
            if len(raw) > 4096:
                raise ValueError("gateway request exceeds limit")
            envelope = json.loads(raw, object_pairs_hook=unique_fields)
            if not isinstance(envelope, dict) or set(envelope) != {"ticket", "request"}:
                raise ValueError("invalid gateway envelope")
            reply = FixtureGateway(a.database, create=False).read(a.worker, envelope["ticket"], envelope["request"])
            print(json.dumps(reply))
    except (OSError, ValueError, TypeError, KeyError, RecursionError, r.sqlite3.Error,
            r.subprocess.TimeoutExpired, InvalidSignature, InvalidTag) as error:
        print("operation failed; verify inputs, capacity, key and trusted scanner", file=sys.stderr)
        return failure_status(a.cmd, error)
    return 0


if __name__ == "__main__":
    sys.exit(main())
