"""Command line entry point for the worker image and trusted local receiver."""
import argparse
import json
import sys
from pathlib import Path

from cryptography.exceptions import InvalidSignature, InvalidTag
from . import recovery as r
from . import worker as w
from .adapters import FixtureGateway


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
        sub = commands.add_parser(command)
        for field in fields:
            sub.add_argument(field, type=str if field in {"worker", "task", "base", "item"} else Path)
        if command == "queue":
            sub.add_argument("--checks", type=Path, help="JSON file with bounded verification counters")
        if command == "ingest":
            sub.add_argument("input", type=Path, nargs="?", help="staging file, or omit to retry a retained snapshot")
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
            key = r.bounded_read(a.key, 32)
            raw = r.decrypt(key, a.worker, a.item, r.bounded_read(a.input, r.MAX_PACKET + 28))
            print(r.receive(a.vault, key, a.worker, raw))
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
            r.subprocess.TimeoutExpired, InvalidSignature, InvalidTag):
        print("operation failed; verify inputs, capacity, key and trusted scanner", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
