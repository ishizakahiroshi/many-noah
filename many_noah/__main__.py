"""Command line entry point for the worker image and trusted local receiver."""
import argparse
import json
import os
import sys
from pathlib import Path

from cryptography.exceptions import InvalidSignature, InvalidTag
from . import host as h
from . import recovery as r
from . import worker as w
from .adapters import FixtureGateway

# The failure message stays one fixed sentence so that no worker-supplied value
# reaches logs. The exit status carries the reason. argparse uses 2.
FAILED, SCANNER_REJECTED, CAPACITY_REACHED, KEY_OR_DATA_MISMATCH, STORE_BUSY = 1, 3, 4, 5, 6
SQLITE_BUSY, SQLITE_LOCKED = 5, 6  # SQLite primary result codes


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


HOST_COMMANDS = {"keygen-identity", "keygen-host", "host-key-public", "host-check", "host-plan", "host-apply",
                 "snapshot", "host-cycle", "request-snapshot", "store-verify", "offsite-push", "offsite-fetch",
                 "restore-host", "place", "apply-repo", "store-prune"}
# Host commands report a reason code on standard error as one JSON object.
DENIED, TRANSFER_FAILED = 7, 8


def _trust(args):
    trust = {}
    if args.trust_file:
        doc = json.loads(r.bounded_read(args.trust_file, 65536), object_pairs_hook=unique_fields)
        if not isinstance(doc, dict) or set(doc) != {"hosts"} or not isinstance(doc["hosts"], dict):
            raise ValueError("trust file must be {\"hosts\": {name: \"ed25519:...\" or {\"key\", \"until_seq\", \"until_hash\"}}}")
        trust.update(doc["hosts"])
    for item in args.trust or []:
        name, _, key = item.partition("=")
        trust[name] = key
    for item in getattr(args, "retired", None) or []:
        name, _, rest = item.partition("=")
        seq, _, digest = rest.partition(":")
        if name not in trust or not seq.isdecimal() or not digest:
            raise ValueError("--retired HOST=SEQ:HASH needs a trusted HOST and the entry hash from store-verify")
        key = trust[name]["key"] if isinstance(trust[name], dict) else trust[name]
        trust[name] = {"key": key, "until_seq": int(seq), "until_hash": digest}
    for name, value in trust.items():
        h._trusted(trust, name)  # validate every entry up front
    return trust


def _write_secret(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)


def _host_definition(path):
    return h.parse_hostdef(h.load_json(path))


def host_main(argv):
    parser = argparse.ArgumentParser(prog="many-noah")
    commands = parser.add_subparsers(dest="cmd", required=True)
    sub = commands.add_parser("keygen-identity", help="create the owner's recovery identity (keep it off hosts)")
    sub.add_argument("out", type=Path)
    sub = commands.add_parser("keygen-host", help="create a host signing key")
    sub.add_argument("out", type=Path)
    sub = commands.add_parser("host-key-public")
    sub.add_argument("key", type=Path)
    sub = commands.add_parser("host-check", help="compare this machine with a size profile")
    sub.add_argument("profile", choices=sorted(h.PROFILES))
    sub.add_argument("--path", action="append", default=None)
    for name in ("host-plan", "host-apply", "host-cycle", "snapshot"):
        sub = commands.add_parser(name)
        sub.add_argument("definition", type=Path)
        if name == "host-apply":
            sub.add_argument("--skip", action="append", default=[], choices=system_steps())
        if name in ("host-cycle", "snapshot"):
            sub.add_argument("--allow-unscanned", action="store_true")
        if name == "snapshot":
            sub.add_argument("--store", type=Path, required=True)
            sub.add_argument("--signing-key", type=Path, required=True)
    sub = commands.add_parser("request-snapshot")
    sub.add_argument("--trigger-dir", type=Path, default=Path("/var/lib/many-noah/trigger"))
    sub.add_argument("--status", type=Path, default=Path("/var/lib/many-noah/status.json"))
    sub.add_argument("--wait", type=int, default=0, help="seconds to wait for a run that covers this request")
    for name in ("store-verify", "offsite-fetch", "restore-host"):
        sub = commands.add_parser(name)
        if name == "offsite-fetch":
            sub.add_argument("remote")
            sub.add_argument("dest", type=Path)
            sub.add_argument("host")
        else:
            sub.add_argument("store", type=Path)
            sub.add_argument("host")
        if name == "restore-host":
            sub.add_argument("out", type=Path)
            sub.add_argument("--identity", type=Path, required=True)
            sub.add_argument("--grant", action="append", default=[], help="ROOT=USER: hand that root's files to USER")
            sub.add_argument("--allow-older", action="store_true",
                             help="restore the newest intact generation even if a newer index file is not restorable")
        if name != "store-verify":
            sub.add_argument("--seq", type=int)
            sub.add_argument("--min-seq", type=int, help="refuse generations older than this (known from another mirror)")
        else:
            sub.add_argument("--no-objects", action="store_true")
        sub.add_argument("--trust", action="append", help="HOST=ed25519:BASE64")
        sub.add_argument("--trust-file", type=Path)
        sub.add_argument("--retired", action="append", help="HOST=SEQ:HASH: accept only that entry of a lost host and what its chain reaches")
    sub = commands.add_parser("offsite-push")
    sub.add_argument("store", type=Path)
    sub.add_argument("remote")
    sub.add_argument("host")
    sub = commands.add_parser("place")
    sub.add_argument("staging", type=Path)
    sub.add_argument("--map", action="append", required=True, help="ROOT=/absolute/path")
    sub.add_argument("--replace", action="store_true")
    sub.add_argument("--dry-run", action="store_true")
    sub = commands.add_parser("apply-repo")
    sub.add_argument("staging", type=Path)
    sub.add_argument("root")
    sub.add_argument("path")
    sub.add_argument("clone", type=Path)
    sub.add_argument("--allow-other-remote", action="store_true")
    sub = commands.add_parser("store-prune")
    sub.add_argument("store", type=Path)
    sub.add_argument("host")
    sub.add_argument("--keep", type=int, required=True)
    sub.add_argument("--require-remote", action="append", required=True)
    sub.add_argument("--apply", action="store_true")
    a = parser.parse_args(argv)
    try:
        result = _run_host(a)
    except Exception as error:  # reported as a reason code; tracebacks would echo inputs
        code, status = _host_failure(error)
        print(json.dumps({"error": code, "detail": _detail(error)}), file=sys.stderr)
        return status
    print(json.dumps(result, sort_keys=True))
    return 0 if not isinstance(result, dict) or result.get("ok", True) else FAILED


def system_steps():
    from .system import STEPS
    return STEPS


def _detail(error):
    known = (h.BoundaryRefused, h.Unverified, r.CapacityReached, r.ScannerRejected, h.StoreBusy)
    if isinstance(error, known) or type(error) is ValueError:
        return str(error)[:500]
    return type(error).__name__


def _host_failure(error):
    from .offsite import TransferFailed
    from .agefmt import AgeError
    if isinstance(error, r.ScannerRejected):
        return "scanner", SCANNER_REJECTED
    if isinstance(error, r.CapacityReached):
        return "capacity", CAPACITY_REACHED
    if isinstance(error, (h.Unverified, AgeError, InvalidTag, InvalidSignature)):
        return "unverified", KEY_OR_DATA_MISMATCH
    if isinstance(error, h.StoreBusy):
        return "busy", STORE_BUSY
    if isinstance(error, (h.BoundaryRefused, PermissionError)):
        return "denied", DENIED
    if isinstance(error, TransferFailed):
        return "transfer", TRANSFER_FAILED
    return "failed", FAILED


def _run_host(a):
    from . import agefmt
    from . import offsite
    if a.cmd == "keygen-identity":
        identity, recipient = agefmt.generate_identity()
        _write_secret(a.out, f"# Many Noah recovery identity. Keep it off every host.\n# public key: {recipient}\n{identity}\n".encode())
        return {"recipient": recipient}
    if a.cmd == "keygen-host":
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        key = Ed25519PrivateKey.generate()
        _write_secret(a.out, key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                               serialization.NoEncryption()))
        return {"public": h.public_text(key)}
    if a.cmd == "host-key-public":
        return {"public": h.public_text(h.load_signing_key(a.key))}
    if a.cmd == "host-check":
        return h.check_profile(a.profile, h.observe_host(tuple(a.path or ["/"])))
    if a.cmd == "request-snapshot":
        from . import system
        return system.request_snapshot(a.trigger_dir, a.status, a.wait)
    if a.cmd in ("host-plan", "host-apply", "host-cycle", "snapshot"):
        if a.cmd in ("host-apply", "host-cycle"):
            from . import system
            system.check_definition_file(a.definition)
        definition = _host_definition(a.definition)
        if a.cmd == "snapshot":
            return h.snapshot(definition, a.store, h.load_signing_key(a.signing_key), allow_unscanned=a.allow_unscanned)
        if a.cmd == "host-cycle":
            return offsite.serve(definition, allow_unscanned=a.allow_unscanned)
        from . import system
        return system.plan(definition) if a.cmd == "host-plan" else system.apply(definition, skip=a.skip)
    if a.cmd == "store-verify":
        return h.verify_store(a.store, a.host, _trust(a), check_objects=not a.no_objects)
    if a.cmd == "offsite-push":
        return offsite.push(a.store, a.remote, a.host)
    if a.cmd == "offsite-fetch":
        return offsite.fetch(a.remote, a.dest, a.host, _trust(a), seq=a.seq, min_seq=a.min_seq)
    if a.cmd == "restore-host":
        identities = agefmt.parse_identities(r.bounded_read(a.identity, 65536).decode("ascii"))
        grant = dict(item.partition("=")[::2] for item in a.grant)
        return h.restore(a.store, a.host, identities, _trust(a), a.out, seq=a.seq, grant=grant, min_seq=a.min_seq,
                         allow_older=a.allow_older)
    if a.cmd == "place":
        mapping = {}
        for item in a.map:
            name, _, path = item.partition("=")
            if not path or not Path(path).is_absolute() or name in mapping:
                raise ValueError("expected ROOT=/absolute/path once per root")
            mapping[name] = Path(path)
        return h.place(a.staging, mapping, replace=a.replace, dry_run=a.dry_run)
    if a.cmd == "apply-repo":
        return h.apply_repo(a.staging, a.root, a.path, a.clone, allow_other_remote=a.allow_other_remote)
    if a.cmd == "store-prune":
        return h.prune_local(a.store, a.host, a.keep, [offsite.remote(x) for x in a.require_remote], apply=a.apply)
    raise ValueError("unknown command")


def main(argv=None):
    argv = sys.argv[1:] if argv is None else list(argv)
    if argv and argv[0] in HOST_COMMANDS:
        return host_main(argv)
    parser = argparse.ArgumentParser(prog="many-noah", epilog="host commands: " + ", ".join(sorted(HOST_COMMANDS)))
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
