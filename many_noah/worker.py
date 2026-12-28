"""Reconcile an administrator-owned, dedicated CLI directory from an offline cache."""
import hashlib
import gzip
import json
import os
import platform
import re
import shutil
import stat
import tarfile
import tempfile
from contextlib import contextmanager, nullcontext
from pathlib import Path

MODULES = ("codex", "claude", "devin")
ARCHES = {"amd64": "x86_64", "arm64": "aarch64"}
MAX_CONFIG = 16384
_BUNDLES = ".noah-bundles"
_MAX_ARCHIVE = 160 << 20
_MAX_CONTENT = 384 << 20
_MAX_MEMBERS = 2048
_MAX_RELEASES = 4
_WINDOWS_RESERVED = {"CON", "NUL", "AUX", "PRN"} | {
    f"{kind}{i}" for kind in ("COM", "LPT") for i in range(1, 10)
}


def unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate JSON field")
    return fields


def decode_config(data):
    if len(data) > MAX_CONFIG:
        raise ValueError("input exceeds limit")
    return json.loads(data, object_pairs_hook=unique_fields)


def parse_config(config):
    if not isinstance(config, dict) or set(config) != {"version", "arch", "modules"}:
        raise ValueError("invalid worker configuration")
    if type(config["version"]) is not int or config["version"] != 1 or config["arch"] not in ("amd64", "arm64"):
        raise ValueError("unsupported configuration version or architecture")
    modules = config["modules"]
    if not isinstance(modules, dict) or not set(modules).issubset(MODULES):
        raise ValueError("unknown CLI module")
    for name, entry in modules.items():
        if not isinstance(entry, dict):
            raise ValueError("invalid module declaration")
        fields = {"version", "sha256"}
        if name == "devin" and entry.get("format") == "tar.gz":
            fields.add("format")
        if set(entry) != fields:
            raise ValueError("expected version and sha256 for each module")
        if not isinstance(entry["version"], str) or not re.fullmatch(r"[0-9][A-Za-z0-9.+-]{0,63}", entry["version"]):
            raise ValueError("invalid module version")
        if not isinstance(entry["sha256"], str) or not re.fullmatch("[a-f0-9]{64}", entry["sha256"]):
            raise ValueError("invalid binary digest")
    return modules


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _link(path):
    return path.is_symlink() or (hasattr(path, "is_junction") and path.is_junction())


def _command_directory(path, apply):
    """Worker accounts need search permission on the path to each executable."""
    if not path.exists():
        if not apply:
            return
        path.mkdir(mode=0o755)
        path.chmod(0o755)
    if os.name != "nt" and not path.stat().st_mode & stat.S_IXOTH:
        raise ValueError("managed command directory requires worker search permission")


@contextmanager
def _worker_lock(dest):
    # The administrative bin and cache must be inaccessible to worker writes.
    # OS locks are released even if provisioning dies during extraction.
    lock = dest.parent / ("." + dest.name + ".noah-lock")
    if _link(lock) or (lock.exists() and (not lock.is_file() or lock.stat().st_size)):
        raise ValueError("unexpected worker lock")
    with lock.open("a+b") as stream:
        if os.name == "nt":
            import msvcrt
            stream.seek(0)
            msvcrt.locking(stream.fileno(), msvcrt.LK_LOCK, 1)
        else:
            import fcntl
            fcntl.flock(stream, fcntl.LOCK_EX)
        yield


def _safe_parts(member):
    parts = member.name.split("/")
    if (len(member.name) > 240 or len(parts) > 16 or
            any(not re.fullmatch(r"[A-Za-z0-9_@+.-]+", p) or p.endswith(".") or
                p.split(".")[0].upper() in _WINDOWS_RESERVED
                for p in parts)):
        raise ValueError("unsafe bundle path")
    return parts


def _inspect_bundle(compressed, directory, write):
    # Parse only ordinary tar headers. In particular, never let an extended
    # header select a path or allocate memory before its size has been checked.
    seen = {}
    declared = set()
    total = 0
    count = 0
    if directory is not None and os.name != "nt" and stat.S_IMODE(directory.stat().st_mode) != 0o755:
        raise ValueError("unexpected bundle root permissions")
    with gzip.GzipFile(fileobj=compressed, mode="rb") as data:
        while True:
            header = data.read(512)
            if len(header) != 512:
                raise ValueError("truncated tar header")
            if header == bytes(512):
                tail = data.read(65537)
                if len(tail) < 512 or len(tail) > 65536 or any(tail):
                    raise ValueError("invalid tar terminator")
                break
            member = tarfile.TarInfo.frombuf(header, "ascii", "strict")
            parts = _safe_parts(member)
            count += 1
            total += member.size
            if (count > _MAX_MEMBERS or member.size < 0 or total > _MAX_CONTENT or
                    member.type not in (tarfile.DIRTYPE, tarfile.REGTYPE, tarfile.AREGTYPE) or
                    member.linkname or member.mode & ~0o777 or (member.isdir() and member.size)):
                raise ValueError("unsupported bundle entry or capacity exceeded")
            if member.name in declared:
                raise ValueError("duplicate bundle entry")
            declared.add(member.name)
            for i in range(1, len(parts) + 1):
                name = "/".join(parts[:i])
                is_dir = i < len(parts) or member.isdir()
                identity = name, is_dir
                if seen.setdefault(name.casefold(), identity) != identity:
                    raise ValueError("conflicting bundle paths")
                if directory is None:
                    continue
                target = directory / name
                if _link(target):
                    raise ValueError("unexpected link in bundle generation")
                if is_dir:
                    if write:
                        target.mkdir(exist_ok=True)
                        target.chmod(0o755)
                    if not target.is_dir() or (os.name != "nt" and stat.S_IMODE(target.stat().st_mode) != 0o755):
                        raise ValueError("unexpected bundle directory or permissions")
            if member.isdir():
                continue
            mode = 0o755 if member.mode & 0o111 else 0o644
            if member.name == "bin/devin" and mode != 0o755:
                raise ValueError("bundle CLI is not executable")
            checksum = hashlib.sha256()
            output = (directory / member.name).open("xb") if write else None
            try:
                remaining = member.size
                while remaining:
                    chunk = data.read(min(remaining, 1 << 20))
                    if not chunk:
                        raise ValueError("truncated bundle file")
                    remaining -= len(chunk)
                    checksum.update(chunk)
                    if output:
                        output.write(chunk)
                if output:
                    # Otherwise the published name can outlive the content in a power loss.
                    output.flush()
                    os.fsync(output.fileno())
            finally:
                if output:
                    output.close()
            padding = (-member.size) % 512
            if data.read(padding) != bytes(padding):
                raise ValueError("invalid tar padding")
            if directory is not None:
                target = directory / member.name
                if write:
                    target.chmod(mode)
                elif (not target.is_file() or target.stat().st_size != member.size or
                      (os.name != "nt" and stat.S_IMODE(target.stat().st_mode) != mode) or digest(target) != checksum.hexdigest()):
                    raise ValueError("bundle generation differs from pinned artifact")
    if seen.get("bin/devin") != ("bin/devin", False):
        raise ValueError("bundle missing CLI")
    if directory is not None and not write:
        actual = {path.relative_to(directory).as_posix() for path in directory.rglob("*")}
        if actual != {name for name, _ in seen.values()}:
            raise ValueError("unknown entries in bundle generation")


def _verify_artifact(cache, wanted, directory=None, *, write=False):
    path = cache / wanted
    if _link(path) or not path.is_file() or path.stat().st_size > _MAX_ARCHIVE:
        raise ValueError("expected a bounded regular cache artifact")
    # Validate the exact compressed bytes we will parse, not an earlier open.
    with path.open("rb") as source, tempfile.TemporaryFile() as copy:
        remaining = _MAX_ARCHIVE
        checksum = hashlib.sha256()
        while chunk := source.read(1 << 20):
            remaining -= len(chunk)
            if remaining < 0:
                raise ValueError("bundle archive too large")
            checksum.update(chunk)
            copy.write(chunk)
        if checksum.hexdigest() != wanted:
            raise ValueError("bundle checksum mismatch")
        copy.seek(0)
        try:
            _inspect_bundle(copy, directory, write)
        except (tarfile.TarError, UnicodeError, EOFError) as error:
            raise ValueError("invalid bundle") from error


def _bundle(cache, dest, entry, apply):
    store, target = dest / _BUNDLES, dest / "devin"
    if _link(dest) or _link(store) or (store.exists() and not store.is_dir()):
        raise ValueError("unexpected bundle store")
    _command_directory(store, apply)
    old = None
    if _link(target):
        link = target.readlink().as_posix()
        match = re.fullmatch(r"\.noah-bundles/([a-f0-9]{64})/bin/devin", link)
        if not match:
            raise ValueError("unmanaged CLI link")
        old = match[1]
    elif target.exists():
        raise ValueError("existing CLI requires administrator migration")
    wanted = entry["sha256"] if entry else None
    if old:
        previous = store / old
        if _link(previous) or not previous.is_dir():
            raise ValueError("invalid active bundle generation")
        _verify_artifact(cache, old, previous)
    if wanted == old:
        return "ready" if old else "absent"
    if not wanted:
        if apply:
            target.unlink()
        return "remove"
    generation = store / wanted
    if _link(generation) or (generation.exists() and not generation.is_dir()):
        raise ValueError("unexpected bundle generation")
    present = generation.is_dir()
    if not present and store.exists() and sum(1 for p in store.iterdir()) >= _MAX_RELEASES:
        raise ValueError("bundle generation limit reached; review retained versions")
    if not apply or present:
        _verify_artifact(cache, wanted, generation if present else None)
    if apply:
        with tempfile.TemporaryDirectory(dir=store, prefix=".pending-") as tmp:
            stage = Path(tmp)
            if not present:
                files = stage / "files"
                files.mkdir(mode=0o755)
                files.chmod(0o755)
                _verify_artifact(cache, wanted, files, write=True)
                files.rename(generation)
            pointer = stage / "active"
            pointer.symlink_to(Path(_BUNDLES) / wanted / "bin/devin")
            pointer.replace(target)
    return "install"


def _read_owners(path):
    if _link(path):
        raise ValueError("unexpected ownership receipt")
    if not path.exists():
        return {}
    if not path.is_file() or path.stat().st_size > 4096:
        raise ValueError("invalid ownership receipt")
    data = json.loads(path.read_bytes())
    if not isinstance(data, dict) or data.get("format") != "noah-owned-v1":
        raise ValueError("invalid ownership receipt")
    owners = data.get("digests")
    if (set(data) != {"format", "digests"} or not isinstance(owners, dict) or set(owners) - set(MODULES)
            or any(not isinstance(hashes, list) or len(hashes) > 2 or
                   any(not isinstance(h, str) or not re.fullmatch("[a-f0-9]{64}", h) for h in hashes)
                   for hashes in owners.values())):
        raise ValueError("invalid ownership receipt")
    return owners


def _cached_binary(cache, checksum):
    path = cache / checksum
    return not _link(path) and path.is_file() and digest(path) == checksum


def _reconcile(modules, cache, dest, apply):
    results = {}
    devin = modules.get("devin", {})
    bundle = devin.get("format") == "tar.gz" or _link(dest / "devin") or (not devin and (dest / _BUNDLES).exists() and not (dest / "devin").exists())
    if bundle and devin and "format" not in devin:
        raise ValueError("remove the active bundle before selecting a single executable")
    receipt = dest.parent / ("." + dest.name + ".noah-owned.json")
    owners = _read_owners(receipt)
    next_owners = dict(owners)
    for name in MODULES:
        if name == "devin" and bundle:
            continue
        target = dest / name
        if _link(target) or (target.exists() and not target.is_file()):
            raise ValueError("unexpected entry in managed directory")
        current = digest(target) if target.exists() else None
        wanted = modules[name]["sha256"] if name in modules else None
        if current and current != wanted and current not in owners.get(name, ()):
            # An older worker has no receipt. Only adopt bytes present in the
            # administrator's verified offline cache under their content hash.
            if not _cached_binary(cache, current):
                raise ValueError("unrecognized existing CLI; administrator review required")
        if name not in modules:
            results[name] = "remove" if target.exists() else "absent"
            continue
        # Recording both versions before publication makes interrupted updates
        # restartable even if the administrator has retired the old cache.
        next_owners[name] = sorted({h for h in (current, wanted) if h})
        results[name] = ("ready" if current == wanted
                         and (os.name == "nt" or stat.S_IMODE(target.stat().st_mode) == 0o755)
                         else "install")
        if results[name] == "install" and not _cached_binary(cache, wanted):
            raise ValueError("artifact checksum mismatch")
    if bundle:
        results["devin"] = _bundle(cache, dest, devin, apply)
    if apply:
        if next_owners != owners:
            with tempfile.NamedTemporaryFile(dir=receipt.parent, delete=False) as tmp:
                tmp_path = Path(tmp.name)
            try:
                tmp_path.write_text(json.dumps({"format": "noah-owned-v1", "digests": next_owners}), encoding="ascii")
                tmp_path.replace(receipt)
            finally:
                tmp_path.unlink(missing_ok=True)
        for name, status in results.items():
            if name == "devin" and bundle:
                continue
            target = dest / name
            if status == "remove":
                target.unlink(missing_ok=True)
            elif status == "install":
                wanted = modules[name]["sha256"]
                with tempfile.NamedTemporaryFile(dir=dest, delete=False) as tmp:
                    tmp_path = Path(tmp.name)
                try:
                    shutil.copyfile(cache / wanted, tmp_path)
                    if digest(tmp_path) != wanted:
                        raise ValueError("artifact changed during copy")
                    tmp_path.chmod(0o755)
                    tmp_path.replace(target)
                finally:
                    tmp_path.unlink(missing_ok=True)
    return results


def reconcile(config, cache, dest, *, apply=False):
    modules = parse_config(config)
    for path in (dest, dest.parent, cache, dest / _BUNDLES):
        if _link(path) or (path.exists() and (not path.is_dir() or (os.name != "nt" and path.stat().st_mode & 0o022))):
            raise ValueError("expected a dedicated administrator-controlled directory")
    if apply:
        dest.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    with _worker_lock(dest) if apply else nullcontext():
        _command_directory(dest, apply)
        return _reconcile(modules, cache, dest, apply)


def cloud_init(config):
    parse_config(config)
    # cloud-init accepts JSON as YAML. No user-supplied shell commands.
    base = "/opt/many-noah"
    payload = {
        "write_files": [
            {"path": base + "/worker.py", "permissions": "0644",
             "content": Path(__file__).read_text(encoding="utf-8")},
            {"path": base + "/worker.json", "permissions": "0644",
             "content": json.dumps(config, sort_keys=True)},
        ],
        "runcmd": [["/usr/bin/python3", base + "/worker.py"]],
    }
    return "#cloud-config\n" + json.dumps(payload, indent=2) + "\n"


if __name__ == "__main__":
    base = Path("/opt/many-noah")
    with (base / "worker.json").open("rb") as stream:
        config = decode_config(stream.read(MAX_CONFIG + 1))
    parse_config(config)
    if platform.freedesktop_os_release().get("VERSION_ID") != "24.04" or platform.freedesktop_os_release().get("ID") != "ubuntu":
        raise SystemExit("supported worker image: Ubuntu 24.04")
    if platform.machine() != ARCHES[config["arch"]]:
        raise SystemExit("worker architecture mismatch")
    print(json.dumps(reconcile(config, base / "cache", base / "bin", apply=True)))
