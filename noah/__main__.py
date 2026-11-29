"""Command line entry point for the worker image and trusted local receiver."""
import argparse
import json
import sys
from pathlib import Path

from cryptography.exceptions import InvalidTag
from . import recovery as r
from . import worker as w


def main(argv=None):
    parser = argparse.ArgumentParser(prog="many-noah")
    commands = parser.add_subparsers(dest="cmd", required=True)
    definitions = {
        "render": ("config",),
        "doctor": ("config", "cache", "dest"),
        "queue": ("spool", "worker", "task", "base", "patch"),
        "send": ("spool", "worker", "item", "out"),
        "receive": ("vault", "key", "worker", "item", "input"),
        "export": ("vault", "worker", "item", "out"),
        "import": ("vault", "key", "worker", "item", "input"),
        "restore": ("vault", "key", "worker", "item", "out"),
        "ack-local": ("spool", "vault", "key", "worker", "item"),
    }
    for command, fields in definitions.items():
        sub = commands.add_parser(command)
        for field in fields:
            sub.add_argument(field, type=str if field in {"worker", "task", "base", "item"} else Path)
    a = parser.parse_args(argv)
    try:
        if a.cmd in {"render", "doctor"}:
            config = json.loads(r.bounded_read(a.config, 16384))
            if a.cmd == "render":
                print(w.cloud_init(config), end="")
            else:
                print(json.dumps(w.reconcile(config, a.cache, a.dest)))
        elif a.cmd == "queue":
            print(r.queue(a.spool, a.worker, a.task, a.base, r.bounded_read(a.patch, r.MAX_PATCH).decode()))
        elif a.cmd == "send":
            r.publish_file(a.out, r.pending(a.spool, a.worker, a.item))
        elif a.cmd == "receive":
            raw = r.bounded_read(a.input, r.MAX_PACKET)
            if r.hash_bytes(raw) != a.item:
                raise ValueError("unexpected checkpoint digest")
            print(r.receive(a.vault, r.bounded_read(a.key, 32), a.worker, raw))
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
    except (OSError, ValueError, TypeError, KeyError, RecursionError, r.sqlite3.Error,
            r.subprocess.TimeoutExpired, InvalidTag):
        print("operation failed; verify inputs, capacity, key and trusted scanner", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
