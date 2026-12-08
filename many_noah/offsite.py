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
import stat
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


def _remote_index(target, host):
    """Names of the index files present on a remote, or None if the listing failed."""
    result = subprocess.run([_rclone(), "lsf", "--files-only", "--max-depth", "1", f"{target.rstrip('/')}/index/{host}",
                             "--ask-password=false", "--log-level", "ERROR"],
                            capture_output=True, timeout=600, check=False)
    if result.returncode == 3:  # directory not found: nothing pushed yet
        return set()
    if result.returncode:
        return None
    return {line.strip() for line in result.stdout.decode("utf-8", "replace").splitlines() if line.strip()}


def push(store, target, host):
    """Copy every local generation not yet verified on this remote, then verify it by download.

    Each run also lists the remote index. A generation whose verified copy has
    disappeared is copied again if it is still local, and reported otherwise.
    """
    store = Path(store)
    target = remote(target)
    h.identifier(host)
    rid = h.remote_id(target)
    present = _remote_index(target, host)
    if present is None:
        raise TransferFailed("could not list the remote index")
    pending = []
    lost = []
    for seq, entry in _entries(store, host):
        marker = h._offsite_marker(store, rid, host, seq)
        name = f"{seq:08d}.json"
        if marker.exists() and name in present:
            continue
        if marker.exists():
            marker.unlink()  # the remote lost a copy it had verified
            if not (store / entry["object"]).is_file():
                lost.append(seq)
                continue
        if not (store / entry["object"]).is_file():
            continue  # pruned locally after an earlier verified copy elsewhere
        pending.append((seq, [entry["object"], f"index/{host}/{seq:08d}.json"]))
    names = [n for _, pair in pending for n in pair]
    if names:
        code = _with_list(names, lambda listing: _run(["copy", "--immutable", "--no-traverse", "--files-from-raw",
                                                        listing, str(store), target]))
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
    result = {"remote_id": rid, "pushed": [seq for seq, _ in pending], "verified": True}
    if lost:
        result["lost_on_remote"] = lost
        raise TransferFailed(f"generations {lost[:20]} disappeared from the remote and are no longer local")
    return result


def fetch(source, dest, host, trust, *, seq=None, min_seq=None):
    """Download the index of one host and the newest object that verifies, into an empty directory.

    The report carries the highest index file present, problems and the age of
    the fetched generation. Compare `highest_present` across mirrors and pass
    the larger value as `min_seq` to restore.
    """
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
    if seq is not None and seq not in usable:
        raise h.Unverified("requested generation is not signed by the pinned key")
    candidates = [seq] if seq is not None else sorted(usable, reverse=True)
    if min_seq is not None:
        candidates = [c for c in candidates if c >= min_seq]
    tried = []
    for candidate in candidates:
        entry, _ = h._read_entry(dest / "index" / host / f"{candidate:08d}.json")
        code = _with_list([entry["object"]], lambda listing: _run(["copy", "--files-from-raw", listing, source, str(dest)]))
        obj = dest / entry["object"]
        if not code and obj.is_file() and h.sha256_file(obj) == entry["object_sha256"]:
            return {"host": host, "seq": candidate, "tried": tried, "generations": len(report["generations"]),
                    "highest_present": report["highest_present"], "problems": report["problems"],
                    "missing": report["missing"], "age_seconds": h._age(entry["created"])}
        tried.append(candidate)
        if obj.exists():
            obj.unlink()
    raise h.Unverified("no signed generation could be downloaded intact"
                       + (" at or after the required sequence" if min_seq is not None else ""))

def cycle(definition, *, allow_unscanned=False):
    """Snapshot, mirror to every configured remote and prune verified local objects."""
    system = definition.get("system") or {}
    store = Path(system.get("store", "/var/lib/many-noah/store"))
    key = h.load_signing_key(system.get("signing_key", "/etc/many-noah/host.sign"))
    remotes = [remote(r) for r in system.get("remotes", [])]
    profile = h.PROFILES[definition["profile"]]
    if store.exists() and shutil.disk_usage(store).free // h.MIB < profile["min_free_disk_mib"]:
        raise h.CapacityReached("free disk is below the profile minimum; no snapshot was taken")
    result = {"snapshot": h.snapshot(definition, store, key, allow_unscanned=allow_unscanned), "remotes": {}}
    for target in remotes:
        try:
            result["remotes"][h.remote_id(target)] = push(store, target, definition["host"])
        except (TransferFailed, OSError, subprocess.TimeoutExpired) as error:
            result["remotes"][h.remote_id(target)] = {"error": type(error).__name__}
    result["pruned"] = h.prune_local(store, definition["host"], profile["local_generations"], remotes, apply=True,
                                     without_remotes=not remotes)
    result["ok"] = all("error" not in r for r in result["remotes"].values())
    return result


REQUEST_RESET = 4096  # bytes of pending requests after which a run empties the request file


def _request_size(path):
    try:
        info = os.stat(path, follow_symlinks=False)
    except FileNotFoundError:
        return 0
    return info.st_size if stat.S_ISREG(info.st_mode) else 0


def _consume_request(path, epoch):
    """Record how much of the request file this run covers. Returns (epoch, covered size).

    Callers append to the file, so within one epoch its size only grows and a size
    says which requests came before this run. Sizes replace clock readings, which can
    step backwards. The file is emptied only after it has grown past REQUEST_RESET;
    that starts a new epoch, and callers that saw the old one ask again.
    """
    try:
        fd = os.open(path, os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except (FileNotFoundError, PermissionError, OSError):
        return epoch, _request_size(path)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            return epoch, 0
        if info.st_size >= REQUEST_RESET and (os.name == "nt" or info.st_uid == os.geteuid()):
            os.ftruncate(fd, 0)
            return epoch + 1, 0
        return epoch, info.st_size
    finally:
        os.close(fd)


def read_status(path):
    try:
        status = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return status if isinstance(status, dict) else {}

def _settle(status_path, min_gap):
    """Wait so that runs start at least min_gap seconds apart. Requests in between are coalesced."""
    try:
        finished = json.loads(Path(status_path).read_text(encoding="utf-8")).get("finished", 0)
    except (FileNotFoundError, ValueError, AttributeError):
        return
    wait = min_gap - (time.time() - float(finished or 0))
    if 0 < wait <= min_gap:
        time.sleep(wait)


def _write_status(path, status):
    path = Path(path)
    tmp = path.with_name("." + path.name + ".tmp")
    tmp.write_text(json.dumps(status, sort_keys=True), encoding="utf-8")
    tmp.chmod(0o644)
    os.replace(tmp, path)


def serve(definition, *, allow_unscanned=False, max_runs=3, min_gap=60):
    """Run cycles until no request arrived during the last one, and publish a status file.

    A request written while a run is active would otherwise be lost, because a
    path unit does not queue changes made while its service runs. The status
    file holds counters, times, sequence numbers and remote ids only, and is
    readable by the work account so that `request-snapshot --wait` can confirm
    its request: `run` counts runs, `epoch` counts resets of the request file and
    `covers_size` is the size of the request file that the run covered.
    """
    system = definition.get("system") or {}
    request = Path(system.get("trigger_dir", "/var/lib/many-noah/trigger")) / "request"
    status_path = Path(system.get("status_path", "/var/lib/many-noah/status.json"))
    previous = read_status(status_path)
    run = previous.get("run") if isinstance(previous.get("run"), int) else 0
    epoch = previous.get("epoch") if isinstance(previous.get("epoch"), int) else 0
    result = None
    for _ in range(max_runs):
        _settle(status_path, min_gap)
        run += 1
        epoch, covered = _consume_request(request, epoch)
        base = {"format": "noah-status/v1", "host": definition["host"], "run": run, "epoch": epoch,
                "covers_size": covered, "started": time.time()}
        try:
            result = cycle(definition, allow_unscanned=allow_unscanned)
        except Exception as error:
            _write_status(status_path, {**base, "finished": time.time(), "ok": False, "error": type(error).__name__,
                                        "seq": None})
            raise
        _write_status(status_path, {**base, "finished": time.time(), "ok": result["ok"], "error": None,
                                    "seq": result["snapshot"]["seq"],
                                    "remotes": {k: ("verified" if "error" not in v else "failed")
                                                for k, v in result["remotes"].items()}})
        if _request_size(request) <= covered:
            break
    return result