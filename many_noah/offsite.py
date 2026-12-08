"""Copy-only off-site mirrors of a host store, verified by downloading.

Noah does not hold remote credentials. It runs rclone with a configured remote
name and fixed flags: copy never deletes, --immutable refuses to change an
object that already exists remotely, and check --download compares the bytes
that were read back. Deleting remote generations is an owner task with separate
credentials and is outside this module.
"""
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from . import host as h

_REMOTE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_. -]{0,63}:[^\x00-\x1f,=]{0,400}|[^:\x00-\x1f,=][^\x00-\x1f,=]{0,500}")


class TransferFailed(RuntimeError):
    """rclone could not copy or verify the requested files."""


def remote(text):
    """Accept a named rclone remote (name:path) or a local directory. Reject inline credentials."""
    if not isinstance(text, str) or text.startswith(":") or "," in text or "=" in text or not _REMOTE.fullmatch(text):
        raise ValueError("use a configured rclone remote name or a local directory")
    return text


def _rclone():
    executable = shutil.which("rclone")
    if not executable:
        raise TransferFailed("rclone is not installed")
    return executable


def _run(args, timeout=3600):
    # Remote credentials stay in rclone's own configuration or environment.
    # Command-line flags given here take precedence over environment options.
    result = subprocess.run([_rclone(), *args, "--ask-password=false", "--log-level", "ERROR"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout, check=False)
    return result.returncode


def _with_list(names, callback):
    with tempfile.TemporaryDirectory() as work:
        listing = Path(work) / "files.txt"
        listing.write_text("".join(n + "\n" for n in names), encoding="utf-8", newline="\n")
        return callback(str(listing))


def _entries(store, host):
    directory = store / "index" / host
    for path in sorted(directory.glob("*.json")) if directory.is_dir() else []:
        if re.fullmatch(r"\d{8}\.json", path.name):
            entry, _ = h._read_entry(path)
            yield int(path.stem), entry


def push(store, target, host):
    """Copy every local generation not yet verified on this remote, then verify it by download."""
    store = Path(store)
    target = remote(target)
    h.identifier(host)
    rid = h.remote_id(target)
    pending = []
    for seq, entry in _entries(store, host):
        if h._offsite_marker(store, rid, host, seq).exists():
            continue
        if not (store / entry["object"]).is_file():
            continue  # pruned locally after an earlier verified copy elsewhere
        pending.append((seq, [entry["object"], f"index/{host}/{seq:08d}.json"]))
    names = [n for _, pair in pending for n in pair]
    if not names:
        return {"remote_id": rid, "pushed": [], "verified": True}
    code = _with_list(names, lambda listing: _run(["copy", "--immutable", "--no-traverse", "--files-from-raw", listing,
                                                    str(store), target]))
    if code:
        raise TransferFailed("copy failed; local generations stay pending")
    code = _with_list(names, lambda listing: _run(["check", "--one-way", "--download", "--files-from-raw", listing,
                                                    str(store), target]))
    if code:
        raise TransferFailed("read-back verification failed; local generations stay pending")
    for seq, _ in pending:
        marker = h._offsite_marker(store, rid, host, seq)
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text("verified\n", encoding="ascii")
    return {"remote_id": rid, "pushed": [seq for seq, _ in pending], "verified": True}


def fetch(source, dest, host, trust, *, seq=None):
    """Download the index of one host and the newest object that verifies, into an empty directory."""
    source = remote(source)
    dest = Path(dest)
    h.identifier(host)
    if dest.exists() and any(dest.iterdir()):
        raise ValueError("fetch destination must be empty")
    dest.mkdir(parents=True, exist_ok=True)
    if _run(["copy", source, str(dest), "--include", f"/index/{host}/*.json"]):
        raise TransferFailed("index download failed")
    report = h.verify_store(dest, host, trust, check_objects=False)
    usable = [g["seq"] for g in report["generations"] if g["status"] == "signed" and g["chain"] is not False]
    candidates = [seq] if seq is not None else sorted(usable, reverse=True)
    tried = []
    for candidate in candidates:
        if candidate not in usable:
            raise h.Unverified("requested generation is not signed by the pinned key")
        entry, _ = h._read_entry(dest / "index" / host / f"{candidate:08d}.json")
        code = _with_list([entry["object"]], lambda listing: _run(["copy", "--files-from-raw", listing, source, str(dest)]))
        obj = dest / entry["object"]
        if not code and obj.is_file() and h.sha256_file(obj) == entry["object_sha256"]:
            return {"host": host, "seq": candidate, "tried": tried, "generations": len(report["generations"]),
                    "missing": report["missing"]}
        tried.append(candidate)
        if obj.exists():
            obj.unlink()
    raise h.Unverified("no signed generation could be downloaded intact")


def cycle(definition, *, allow_unscanned=False):
    """Snapshot, mirror to every configured remote and prune verified local objects."""
    system = definition.get("system") or {}
    store = Path(system.get("store", "/var/lib/many-noah/store"))
    key = h.load_signing_key(system.get("signing_key", "/etc/many-noah/host.sign"))
    remotes = [remote(r) for r in system.get("remotes", [])]
    result = {"snapshot": h.snapshot(definition, store, key, allow_unscanned=allow_unscanned), "remotes": {}}
    for target in remotes:
        try:
            result["remotes"][h.remote_id(target)] = push(store, target, definition["host"])
        except (TransferFailed, OSError, subprocess.TimeoutExpired) as error:
            result["remotes"][h.remote_id(target)] = {"error": type(error).__name__}
    if remotes:
        keep = h.PROFILES[definition["profile"]]["local_generations"]
        result["pruned"] = h.prune_local(store, definition["host"], keep, remotes, apply=True)
    result["ok"] = all("error" not in r for r in result["remotes"].values())
    return result


def _request_mark(path):
    try:
        return os.stat(path).st_mtime_ns
    except FileNotFoundError:
        return 0


def _write_status(path, status):
    path = Path(path)
    tmp = path.with_name("." + path.name + ".tmp")
    tmp.write_text(json.dumps(status, sort_keys=True), encoding="utf-8")
    tmp.chmod(0o644)
    os.replace(tmp, path)


def serve(definition, *, allow_unscanned=False, max_runs=3):
    """Run cycles until no request arrived during the last one, and publish a status file.

    A request written while a run is active would otherwise be lost, because a
    path unit does not queue changes made while its service runs. The status
    file holds times, sequence numbers and remote ids only, and is readable by
    the work account so that `request-snapshot --wait` can confirm its request.
    """
    system = definition.get("system") or {}
    request = Path(system.get("trigger_dir", "/var/lib/many-noah/trigger")) / "request"
    status_path = Path(system.get("status_path", "/var/lib/many-noah/status.json"))
    result = None
    for _ in range(max_runs):
        mark = _request_mark(request)
        started = time.time()
        try:
            result = cycle(definition, allow_unscanned=allow_unscanned)
        except Exception as error:
            _write_status(status_path, {"format": "noah-status/v1", "host": definition["host"], "covers_request_ns": mark,
                                        "started": started, "finished": time.time(), "ok": False,
                                        "error": type(error).__name__, "seq": None})
            raise
        _write_status(status_path, {"format": "noah-status/v1", "host": definition["host"], "covers_request_ns": mark,
                                    "started": started, "finished": time.time(), "ok": result["ok"], "error": None,
                                    "seq": result["snapshot"]["seq"],
                                    "remotes": {k: ("verified" if "error" not in v else "failed")
                                                for k, v in result["remotes"].items()}})
        if _request_mark(request) == mark:
            break
    return result
