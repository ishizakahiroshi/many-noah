"""Host snapshots for replacing a lost machine.

A host definition names what to keep: configuration files, selected data
trees and Git working copies under named roots. A snapshot copies only that
allowlist, refuses credential stores and operator-denied paths, scans the copy,
and seals it as a standard age file to recipients whose identities never live
on the host. Each generation gets a signed, hash-chained index entry. The
store is a plain directory tree that any copy-only transfer tool can mirror.
Restoring reads only such a mirror, the owner's identity and the pinned host
signing key.
"""
import base64
import contextlib
import fnmatch
import hashlib
import io
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from . import agefmt
from .recovery import CapacityReached, ScannerRejected, bounded_read, identifier

try:
    from ntpath import isreserved as _windows_reserved
except ImportError:  # Python 3.11 and 3.12
    from pathlib import PureWindowsPath

    def _windows_reserved(name):
        return PureWindowsPath(name).is_reserved()

HOST_FORMAT = "noah-host/v1"
SNAPSHOT_FORMAT = "noah-snapshot/v1"
INDEX_FORMAT = "noah-index/v1"
MIB = 1024 * 1024

# Starting budgets for common VPS memory classes. `min_memory_mib` accepts the
# usable memory a provider reports for the class (a "1 GB" machine can show
# about 950 MiB). Work limits leave room for the OS, SSH, a VPN client and the
# snapshot itself. They are operating defaults, not measured guarantees.
PROFILES = {
    "1g": {"min_memory_mib": 900, "swap_mib": 1024, "work_memory_high_mib": 512, "work_memory_max_mib": 640,
           "work_tasks_max": 512, "journal_max_mib": 64, "max_parallel_sessions": 1,
           "snapshot_interval_minutes": 30, "max_total_bytes": 64 * MIB, "local_generations": 3,
           "min_free_disk_mib": 2048},
    "2g": {"min_memory_mib": 1800, "swap_mib": 1024, "work_memory_high_mib": 1280, "work_memory_max_mib": 1536,
           "work_tasks_max": 1024, "journal_max_mib": 128, "max_parallel_sessions": 1,
           "snapshot_interval_minutes": 15, "max_total_bytes": 128 * MIB, "local_generations": 5,
           "min_free_disk_mib": 4096},
    "4g": {"min_memory_mib": 3600, "swap_mib": 2048, "work_memory_high_mib": 2816, "work_memory_max_mib": 3328,
           "work_tasks_max": 2048, "journal_max_mib": 256, "max_parallel_sessions": 2,
           "snapshot_interval_minutes": 15, "max_total_bytes": 256 * MIB, "local_generations": 8,
           "min_free_disk_mib": 8192},
}
DEFAULT_LIMITS = {"max_file_bytes": 16 * MIB, "max_files": 20000}
HARD_LIMITS = {"max_total_bytes": 1024 * MIB, "max_file_bytes": 256 * MIB, "max_files": 100000}
MAX_INDEX_BYTES = 16384
MAX_REPOS = 64

# Credential stores are never copied. A tree that contains one must exclude it
# explicitly, so the omission is visible in the host definition.
_CREDENTIAL_DIRS = {".ssh", ".gnupg", ".aws", ".azure", ".kube", ".docker", ".password-store",
                    ".cloudflared", ".pki", "keyrings", ".tailscale", "wireguard", "system-connections"}
_CREDENTIAL_PAIRS = {(".config", "gcloud"), (".config", "gh"), (".config", "rclone"), (".config", "kinko"),
                     ("lib", "tailscale"), (".config", "op"), (".config", "hub")}
_CREDENTIAL_NAMES = {".netrc", "_netrc", ".git-credentials", ".npmrc", ".pypirc", ".env", ".credentials.json",
                     "auth.json", "oauth_creds.json", "rclone.conf", "shadow", "gshadow", "master.key",
                     "known_hosts", "authorized_keys", ".pgpass", ".vault-token", ".s3cfg", ".dockercfg"}
_CREDENTIAL_GLOBS = (".env.*", "*.pem", "*.key", "*.p12", "*.pfx", "*.kdbx", "*.jks", "*.keystore",
                     "id_rsa*", "id_dsa*", "id_ecdsa*", "id_ed25519*", "*.agekey", "*.sign", "ssh_host_*",
                     "credentials*", "*.nmconnection")
_MARKERS = re.compile(rb"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|AGE-SECRET-KEY-1[0-9A-Z]{20}|PuTTY-User-Key-File-")
_NAME = re.compile(r"[a-z][a-z0-9-]{0,47}")


class BoundaryRefused(ValueError):
    """A selected path is a credential store, denied by the host definition or unsafe."""


class Unverified(ValueError):
    """A signature, chain link, digest or sealed object failed verification."""


class StoreBusy(RuntimeError):
    """Another snapshot holds the store lock."""


def _now():
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _canonical(doc):
    return json.dumps(doc, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def _unique(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate JSON field")
    return fields


def load_json(path, limit=65536):
    return json.loads(bounded_read(Path(path), limit), object_pairs_hook=_unique)


def sha256_file(path):
    with open(path, "rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def relpath(text):
    """A portable repository- or root-relative POSIX path."""
    if not isinstance(text, str) or not 0 < len(text) <= 1024 or "\\" in text or text.startswith("/"):
        raise BoundaryRefused("expected a relative POSIX path")
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        raise BoundaryRefused("expected a UTF-8 path") from None
    parts = text.split("/")
    for part in parts:
        if (part in ("", ".", "..") or part.endswith((".", " ")) or part.casefold() == ".git"
                or re.search(r'[:<>"|?*\x00-\x1f\x7f]', part) or _windows_reserved(part)):
            raise BoundaryRefused("expected a portable relative path")
    return tuple(parts)


def credential_rule(parts):
    lowered = [p.casefold() for p in parts]
    if any(p in _CREDENTIAL_DIRS for p in lowered[:-1]) or lowered[-1] in _CREDENTIAL_DIRS:
        return "credential directory"
    if any(pair == (a, b) for a, b in zip(lowered, lowered[1:]) for pair in _CREDENTIAL_PAIRS):
        return "credential directory"
    name = lowered[-1]
    if name in _CREDENTIAL_NAMES or any(fnmatch.fnmatchcase(name, g) for g in _CREDENTIAL_GLOBS):
        return "credential file"
    return None


def _matches(patterns, parts):
    joined = "/".join(parts)
    prefixes = ["/".join(parts[:i]) for i in range(1, len(parts) + 1)]
    return any(fnmatch.fnmatchcase(joined, p) or any(fnmatch.fnmatchcase(x, p) for x in prefixes)
               or (("/" not in p) and any(fnmatch.fnmatchcase(c, p) for c in parts)) for p in patterns)


# Host definition -------------------------------------------------------------------------

def parse_hostdef(doc):
    allowed = {"format", "host", "profile", "recipients", "roots", "files", "repos", "exclude", "deny",
               "limits", "system"}
    if not isinstance(doc, dict) or not set(doc) <= allowed or not {"format", "host", "profile", "recipients", "roots"} <= set(doc):
        raise ValueError("invalid host definition fields")
    if doc["format"] != HOST_FORMAT:
        raise ValueError("unsupported host definition format")
    identifier(doc["host"])
    if doc["profile"] not in PROFILES:
        raise ValueError("unknown size profile")
    recipients = doc["recipients"]
    if not isinstance(recipients, list) or not 1 <= len(recipients) <= 4 or len(set(recipients)) != len(recipients):
        raise ValueError("expected one to four distinct recipients")
    for recipient in recipients:
        agefmt.parse_recipient(recipient)
    roots = doc["roots"]
    if not isinstance(roots, dict) or not 1 <= len(roots) <= 16:
        raise ValueError("expected one to sixteen roots")
    for name, path in roots.items():
        if not _NAME.fullmatch(name) or not isinstance(path, str) or not Path(path).is_absolute() or ".." in Path(path).parts:
            raise ValueError("invalid root")
    selections = []
    for entry in doc.get("files", []):
        if not isinstance(entry, dict) or not {"root", "path"} <= set(entry) <= {"root", "path", "tree"}:
            raise ValueError("invalid file selection")
        if entry["root"] not in roots or not isinstance(entry.get("tree", False), bool):
            raise ValueError("invalid file selection")
        selections.append((entry["root"], relpath(entry["path"]), entry.get("tree", False)))
    repos = []
    for entry in doc.get("repos", []):
        if not isinstance(entry, dict) or set(entry) != {"root", "path"} or entry["root"] not in roots:
            raise ValueError("invalid repository selection")
        repos.append((entry["root"], relpath(entry["path"])))
    if len(repos) > MAX_REPOS or len(set(repos)) != len(repos):
        raise ValueError("too many or duplicate repositories")
    patterns = {}
    for key in ("exclude", "deny"):
        value = doc.get(key, [])
        if not isinstance(value, list) or len(value) > 256 or not all(isinstance(p, str) and 0 < len(p) <= 256 for p in value):
            raise ValueError("invalid path patterns")
        patterns[key] = tuple(value)
    limits = {"max_total_bytes": PROFILES[doc["profile"]]["max_total_bytes"], **DEFAULT_LIMITS}
    override = doc.get("limits", {})
    if not isinstance(override, dict) or not set(override) <= set(HARD_LIMITS):
        raise ValueError("invalid limits")
    for key, value in override.items():
        if type(value) is not int or not 0 < value <= HARD_LIMITS[key]:
            raise ValueError("invalid limit value")
        limits[key] = value
    if not selections and not repos:
        raise ValueError("select at least one file, tree or repository")
    return {"host": doc["host"], "profile": doc["profile"], "recipients": list(recipients), "roots": dict(roots),
            "files": selections, "repos": repos, "exclude": patterns["exclude"], "deny": patterns["deny"],
            "limits": limits, "system": doc.get("system")}


# Safe reading beneath a root -------------------------------------------------------------

_POSIX_FDS = os.name != "nt" and os.open in os.supports_dir_fd and hasattr(os, "O_NOFOLLOW")
_DIR_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)


def _reparse(info):
    return bool(getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def _open_absolute(path):
    """Open a directory from the filesystem root one component at a time, never through a link."""
    path = Path(path)
    if _POSIX_FDS:
        fd = os.open("/", _DIR_FLAGS)
        try:
            for part in path.parts[1:]:
                nxt = _no_links(os.open, part, _DIR_FLAGS, dir_fd=fd)
                os.close(fd)
                fd = nxt
        except BaseException:
            os.close(fd)
            raise
        return fd
    current = Path(path.anchor)
    for part in path.parts[1:]:
        current = current / part
        info = current.lstat()
        if not stat.S_ISDIR(info.st_mode) or _reparse(info) or stat.S_ISLNK(info.st_mode):
            raise BoundaryRefused("link or non-directory in a selected path")
    return None


class _Root:
    """Opens paths beneath a root without following links in any component, including the root's own path."""

    def __init__(self, path):
        self.path = Path(path)
        self.fd = _open_absolute(self.path)
        info = os.fstat(self.fd) if self.fd is not None else self.path.lstat()
        if not stat.S_ISDIR(info.st_mode):
            raise BoundaryRefused("root is not a plain directory")
        self.uid = info.st_uid

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None

    @contextlib.contextmanager
    def _dir(self, parts):
        if self.fd is not None:
            fd = os.dup(self.fd)
            try:
                for part in parts:
                    nxt = _no_links(os.open, part, _DIR_FLAGS, dir_fd=fd)
                    os.close(fd)
                    fd = nxt
                yield fd
            finally:
                os.close(fd)
        else:
            current = self.path
            for part in parts:
                current = current / part
                info = current.lstat()
                if not stat.S_ISDIR(info.st_mode) or _reparse(info):
                    raise BoundaryRefused("path component is not a plain directory")
            yield current

    def is_link(self, parts):
        with self._dir(parts[:-1]) as parent:
            try:
                if self.fd is not None:
                    info = os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)
                else:
                    info = (parent / parts[-1]).lstat()
            except FileNotFoundError:
                return False
        return stat.S_ISLNK(info.st_mode) or _reparse(info)

    def read(self, parts, limit, sink):
        """Copy one regular file into sink. Returns (sha256, size, mode)."""
        with self._dir(parts[:-1]) as parent:
            if self.fd is not None:
                parent_info = os.fstat(parent)
                fd = _no_links(os.open, parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
            else:
                target = parent / parts[-1]
                before = target.lstat()
                if not stat.S_ISREG(before.st_mode) or _reparse(before):
                    raise BoundaryRefused("expected a regular file")
                parent_info = parent.lstat()
                fd = os.open(target, os.O_RDONLY | getattr(os, "O_BINARY", 0))
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise BoundaryRefused("expected a regular file")
            # A hard link to a file owned by someone else (for example a system
            # credential linked into a user's tree) is refused.
            if info.st_nlink > 1 and info.st_uid != parent_info.st_uid:
                raise BoundaryRefused("hard link to a file owned by another account")
            if info.st_size > limit:
                raise CapacityReached("file exceeds the per-file limit")
            digest = hashlib.sha256()
            size = 0
            while chunk := stream.read(1 << 20):
                size += len(chunk)
                if size > limit:
                    raise CapacityReached("file grew beyond the per-file limit")
                digest.update(chunk)
                sink.write(chunk)
        return digest.hexdigest(), size, stat.S_IMODE(info.st_mode) & 0o777

    def walk(self, parts, prune):
        """Yield (relative parts, kind) beneath parts without following links.

        `prune(parts)` returns a reason to skip a directory (kind "pruned:<reason>").
        """
        stack = [tuple(parts)]
        while stack:
            current = stack.pop()
            with self._dir(current) as handle:
                with os.scandir(handle) as entries:
                    listed = sorted((e.name, e.is_symlink() or getattr(e, "is_junction", lambda: False)(),
                                     e.is_dir(follow_symlinks=False), e.is_file(follow_symlinks=False)) for e in entries)
            for name, link, is_dir, is_file in listed:
                child = current + (name,)
                if link:
                    yield child, "link"
                elif is_dir:
                    reason = prune(child)
                    if reason:
                        yield child, "pruned:" + reason
                    else:
                        stack.append(child)
                elif is_file:
                    yield child, "file"
                else:
                    yield child, "special"


def _no_links(opener, *args, **kwargs):
    try:
        return opener(*args, **kwargs)
    except OSError as error:
        import errno
        if error.errno in (errno.ELOOP, errno.ENOTDIR, getattr(errno, "EMLINK", -1)):
            raise BoundaryRefused("link or non-directory in a selected path") from None
        raise


# Git (run as the owner of the working copy, never with its hooks or helpers) -------------

_GIT_SAFE = ["-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-c", "core.quotePath=false",
             "-c", "core.untrackedCache=false", "-c", "core.autocrlf=false", "-c", "log.showSignature=false"]
GIT_DEADLINE = 600


def _owner_kwargs(info):
    if os.name == "nt" or os.geteuid() != 0 or info.st_uid == 0:
        return {}
    import pwd
    record = pwd.getpwuid(info.st_uid)
    return {"user": info.st_uid, "group": record.pw_gid, "extra_groups": [],
            "env": {"PATH": "/usr/bin:/bin", "HOME": record.pw_dir, "LC_ALL": "C", "GIT_TERMINAL_PROMPT": "0",
                    "GIT_CONFIG_NOSYSTEM": "1", "GIT_OPTIONAL_LOCKS": "0"}}


def _git_dir_belongs_to_owner(fd, label, repo):
    """Git runs as the owner of the working copy and reads .git/config, which can name programs.

    Refuse a .git directory or configuration that another account owns or can change, and a
    working copy whose path another account could rearrange between this check and git's
    start, so that running as root never executes a configuration written by someone else.
    """
    owner = os.fstat(fd).st_uid
    chain = [os.lstat(p) for p in (Path(repo), *Path(repo).parents)] + [os.fstat(fd)]
    if not all(_only_changeable_by(info, {0, owner}, allow_sticky=True) for info in chain):
        raise BoundaryRefused(f"{label}: another account can change the path to this working copy")
    git_fd = os.open(".git", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
    try:
        checks = [os.fstat(git_fd)]
        for name in ("config", "config.worktree", "commondir"):
            try:
                checks.append(os.stat(name, dir_fd=git_fd, follow_symlinks=False))
            except FileNotFoundError:
                continue
        if not all(_only_changeable_by(info, {owner}) for info in checks):
            raise BoundaryRefused(f"{label}: .git must belong to the owner of the working copy")
    finally:
        os.close(git_fd)


def _group_private(gid, uid):
    """True only for a user private group: the account's primary group, named after it, used by no one else.

    Anything that cannot be confirmed from the account databases counts as shared.
    """
    import grp
    import pwd
    try:
        account = pwd.getpwuid(uid)
        group = grp.getgrgid(gid)
    except KeyError:
        return False
    if gid != account.pw_gid or group.gr_name != account.pw_name or set(group.gr_mem) - {account.pw_name}:
        return False
    return all(p.pw_uid == uid for p in pwd.getpwall() if p.pw_gid == gid)


def _only_changeable_by(info, owners, *, allow_sticky=False):
    """True if only the given accounts can change this file, or add, remove or rename entries of this directory.

    With allow_sticky, a sticky directory (such as /tmp) on the path counts, because others cannot move
    entries they do not own. It never counts for the contents of .git, where adding a file is enough.
    """
    if info.st_uid not in owners or stat.S_ISLNK(info.st_mode):
        return False
    mode = stat.S_IMODE(info.st_mode)
    sticky = allow_sticky and stat.S_ISDIR(info.st_mode) and mode & stat.S_ISVTX
    if mode & 0o002 and not sticky:
        return False
    return not (mode & 0o020 and not sticky and not _group_private(info.st_gid, info.st_uid))

def _git(repo, args, *, limit=4 * MIB, sink=None, check=True, fd=None, deadline=GIT_DEADLINE):
    """Run git with bounded output and a wall-clock deadline.

    With `fd` (an open working-copy directory), git starts in that exact
    directory through /proc/self/fd, runs as its owner and uses only its .git,
    so no link in the path can redirect it.
    """
    import threading
    if fd is not None:
        kwargs = _owner_kwargs(os.fstat(fd))
        env = kwargs.pop("env", None) or {**{k: v for k, v in os.environ.items() if not k.startswith("GIT_")},
                                          "LC_ALL": "C", "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0"}
        env.update({"GIT_DIR": ".git", "GIT_WORK_TREE": "."})
        kwargs.update(cwd=f"/proc/self/fd/{fd}", pass_fds=(fd,))
        command = ["git", *_GIT_SAFE, *args]
    else:
        kwargs = {}
        env = {**{k: v for k, v in os.environ.items() if not k.startswith("GIT_")},
               "LC_ALL": "C", "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0"}
        command = ["git", *_GIT_SAFE, "-C", str(repo), *args]
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
                          env=env, **kwargs) as proc:
        timer = threading.Timer(deadline, proc.kill)
        timer.start()
        size = 0
        collected = [] if sink is None else None
        try:
            while chunk := proc.stdout.read(1 << 16):
                size += len(chunk)
                if size > limit:
                    proc.kill()
                    raise CapacityReached("git output exceeds the snapshot limit")
                (sink.write if sink is not None else collected.append)(chunk)
            code = proc.wait(timeout=deadline)
        except BaseException:
            proc.kill()
            raise
        finally:
            timer.cancel()
    if code < 0:
        raise ValueError("git command was stopped at its deadline")
    if check and code:
        raise ValueError("git command failed")
    return (b"".join(collected) if collected is not None else size), code

_USERINFO = re.compile(r"^(?P<scheme>[a-z][a-z0-9+.-]*://)(?P<user>[^@/]*)@(?P<rest>.*)$", re.IGNORECASE)


def sanitize_remote(url):
    """Drop credentials from a remote URL. Returns (url, removed)."""
    match = _USERINFO.match(url)
    if not match:
        return url, False
    user = match["user"]
    scheme = match["scheme"].lower()
    if scheme.startswith("ssh") and user and ":" not in user:
        return url, False
    return match["scheme"] + match["rest"], True


# Snapshot ---------------------------------------------------------------------------------

@contextlib.contextmanager
def _store_lock(store):
    lock = store / ".lock"
    with open(lock, "a+b") as stream:
        try:
            if os.name == "nt":
                import msvcrt
                stream.seek(0)
                msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise StoreBusy("store is locked by another snapshot") from None
        yield


def _private_dir(path):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name != "nt":
        path.chmod(0o700)
    return path


def _sync(path):
    if os.name == "nt":
        return
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _publish(target, source):
    """Link a complete, synced file to a new name. Never replaces different data."""
    _sync(source)
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.link(source, target)
    except FileExistsError:
        if sha256_file(target) != sha256_file(source):
            raise ValueError("destination already holds different data") from None
    _sync(target.parent)


class _Collector:
    def __init__(self, definition, payload):
        self.d = definition
        self.payload = payload
        self.limits = definition["limits"]
        self.total = 0
        self.count = 0
        self.scan_bytes = 0
        self.files = []
        self.skipped = {"links": 0, "special": 0, "excluded": 0, "git": 0, "unportable": 0}
        self.roots = {}
        self.warnings = []

    def root(self, name):
        if name not in self.roots:
            self.roots[name] = _Root(self.d["roots"][name])
        return self.roots[name]

    def close(self):
        for root in self.roots.values():
            root.close()

    def check(self, name, parts):
        rule = credential_rule(parts)
        if rule:
            raise BoundaryRefused(f"{name}/{'/'.join(parts)}: {rule}")
        if _matches(self.d["deny"], parts):
            raise BoundaryRefused(f"{name}/{'/'.join(parts)}: denied by the host definition")

    def account(self, size):
        self.total += size
        self.count += 1
        if self.count > self.limits["max_files"] or self.total > self.limits["max_total_bytes"]:
            raise CapacityReached("selection exceeds the snapshot limits")

    def account_scan(self, size):
        self.scan_bytes += size
        if self.scan_bytes > self.limits["max_total_bytes"]:
            raise CapacityReached("changed files exceed the snapshot limits")

    def copy(self, name, parts, destination):
        destination.parent.mkdir(parents=True, exist_ok=True)
        with open(destination, "xb") as out:
            digest, size, mode = self.root(name).read(parts, self.limits["max_file_bytes"], out)
        self.account(size)
        return digest, size, mode

    def add_file(self, name, parts):
        self.check(name, parts)
        digest, size, mode = self.copy(name, parts, self.payload / "files" / name / Path(*parts))
        self.files.append({"root": name, "path": "/".join(parts), "sha256": digest, "size": size, "mode": mode})

    def add_tree(self, name, parts):
        self.check(name, parts)

        def prune(child):
            if child[-1].casefold() == ".git":
                return "git"  # select working copies under "repos"
            return "excluded" if _matches(self.d["exclude"], child) else None

        for child, kind in self.root(name).walk(parts, prune):
            if kind.startswith("pruned:"):
                self.skipped[kind[7:]] += 1
            elif _matches(self.d["exclude"], child):
                self.skipped["excluded"] += 1
            elif kind != "file":
                self.skipped["links" if kind == "link" else "special"] += 1
            else:
                try:
                    relpath("/".join(child))
                except BoundaryRefused:
                    self.skipped["unportable"] += 1  # a name that cannot be restored everywhere
                    continue
                self.add_file(name, child)


def _decoded(raw):
    try:
        return relpath(raw.decode("utf-8"))
    except (UnicodeDecodeError, BoundaryRefused):
        return None


def _repo_state(collector, index, name, parts, scan_extra):
    root = collector.root(name)
    collector.check(name, parts)
    label = f"{name}/{'/'.join(parts)}"
    with root._dir(parts) as handle:
        fd = handle if root.fd is not None else None
        repo = root.path.joinpath(*parts)
        try:
            info = os.stat(".git", dir_fd=fd, follow_symlinks=False) if fd is not None else (repo / ".git").lstat()
        except FileNotFoundError:
            raise ValueError("selected repository has no .git directory") from None
        if not stat.S_ISDIR(info.st_mode) or _reparse(info):
            raise BoundaryRefused(f"{label}: .git must be a directory (linked worktrees are not supported)")
        if fd is not None:
            _git_dir_belongs_to_owner(fd, label, repo)

        def git(args, **kwargs):
            return _git(repo, args, fd=fd, **kwargs)

        out = collector.payload / "repos" / str(index)
        _private_dir(out)
        head = git(["rev-parse", "--verify", "HEAD^{commit}"])[0].decode().strip()
        branch_raw, code = git(["symbolic-ref", "--quiet", "--short", "HEAD"], check=False)
        branch = branch_raw.decode().strip() if code == 0 else None
        upstream = None
        if branch:
            ref_raw, code = git(["rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{upstream}"], check=False)
            if code == 0:
                ref = ref_raw.decode().strip()
                remote_name = ref.split("/", 1)[0]
                url_raw, code = git(["remote", "get-url", remote_name], check=False)
                url, removed = sanitize_remote(url_raw.decode().strip()) if code == 0 else (None, False)
                sha = git(["rev-parse", "--verify", "@{upstream}^{commit}"])[0].decode().strip()
                upstream = {"ref": ref, "sha": sha, "remote_url": url, "credential_removed": removed}
        if upstream is None:
            url_raw, code = git(["remote", "get-url", "origin"], check=False)
            origin = sanitize_remote(url_raw.decode().strip()) if code == 0 else (None, False)
        else:
            origin = (upstream["remote_url"], upstream["credential_removed"])
        try:
            os.stat(".gitmodules", dir_fd=fd, follow_symlinks=False) if fd is not None else (repo / ".gitmodules").lstat()
            collector.warnings.append(f"{label}: submodule working trees are not captured")
        except FileNotFoundError:
            pass
        limit = collector.limits["max_total_bytes"]
        bundle = False
        if upstream is not None:
            unpushed = int(git(["rev-list", "--count", f"{upstream['sha']}..{head}"])[0].decode().strip())
            spec = [branch, f"^{upstream['sha']}"] if unpushed else None
        else:
            unpushed = int(git(["rev-list", "--count", head])[0].decode().strip())
            spec = [branch or "HEAD"]  # a bundle needs a ref; a detached HEAD is carried as HEAD
        if spec:
            # Scanned only: full text of every change, merges against their first parent.
            with open(scan_extra / f"repo-{index}-history.txt", "xb") as log:
                git(["log", "-p", "--text", "--no-ext-diff", "--no-textconv", "--diff-merges=first-parent", *spec],
                    limit=limit, sink=log)
            with open(out / "history.bundle", "xb") as sink:
                size, _ = git(["bundle", "create", "-", *spec], limit=limit, sink=sink)
            collector.account(size)
            bundle = True
        patch_args = ["diff", "--binary", "--full-index", "--no-ext-diff", "--no-textconv", "--no-renames",
                      "--no-color", head]
        status_args = ["diff", "--name-status", "-z", "--no-renames", head]
        patch, check_copy = out / "worktree.patch.new", out / "worktree.patch.check"
        for attempt in range(3):
            copies = scan_extra / f"repo-{index}-worktree-{attempt}"
            with open(patch, "wb") as sink:
                git(patch_args, limit=limit, sink=sink)
            changed_raw = git(status_args)[0]
            changed = []
            fields = changed_raw.split(b"\0")[:-1] if changed_raw else []
            for status_code, raw in zip(fields[0::2], fields[1::2]):
                rel = _decoded(raw)
                if rel is None:  # it would travel in the patch without a name check or a raw scan
                    raise BoundaryRefused(f"{label}: a changed file has a name that is not valid UTF-8; "
                                          "rename or commit it")
                if status_code == b"D":
                    changed.append({"path": "/".join(rel), "sha256": None})
                    continue
                full = parts + rel
                collector.check(name, full)
                if root.is_link(full):
                    changed.append({"path": "/".join(rel), "sha256": None, "link": True})
                    continue
                copy = copies.joinpath(*rel)
                copy.parent.mkdir(parents=True, exist_ok=True)
                with open(copy, "xb") as sink:  # raw content is scanned too; binary hunks hide it
                    digest, size, mode = root.read(full, collector.limits["max_file_bytes"], sink)
                collector.account_scan(size)
                changed.append({"path": "/".join(rel), "sha256": digest, "mode": mode})
            with open(check_copy, "wb") as sink:
                git(patch_args, limit=limit, sink=sink)
            if sha256_file(check_copy) == sha256_file(patch):
                break
            shutil.rmtree(copies, ignore_errors=True)
        else:
            raise ValueError("working copy kept changing during the snapshot")
        check_copy.unlink()
        patch_path = out / "worktree.patch"
        os.replace(patch, patch_path)
        collector.account(patch_path.stat().st_size)
        untracked = []
        listed = git(["ls-files", "--others", "--exclude-standard", "-z"])[0]
        for raw in (listed.split(b"\0")[:-1] if listed else []):
            if raw.endswith(b"/"):
                collector.warnings.append(f"{label}: a nested repository is not captured")
                continue
            rel = _decoded(raw)
            if rel is None:
                collector.skipped["unportable"] += 1
                continue
            if _matches(collector.d["exclude"], parts + rel):
                collector.skipped["excluded"] += 1
                continue
            collector.check(name, parts + rel)
            if root.is_link(parts + rel):
                collector.skipped["links"] += 1
                continue
            digest, size, mode = collector.copy(name, parts + rel, out / "untracked" / Path(*rel))
            untracked.append({"path": "/".join(rel), "sha256": digest, "size": size, "mode": mode})
    return {"index": index, "root": name, "path": "/".join(parts), "head": head, "branch": branch,
            "upstream": upstream, "origin_url": origin[0], "credential_removed": bool(origin[1]),
            "unpushed_commits": unpushed if upstream else None, "history_bundle": bundle,
            "patch_sha256": sha256_file(patch_path), "changed": changed, "untracked": untracked}

def _gitleaks_mode(executable):
    """Pick the directory scan command and whether inline allow comments can be ignored.

    Distribution builds may not report a version, so read the help text.
    """
    for command in (["dir"], ["detect", "--no-git", "--source"]):
        result = subprocess.run([executable, command[0], "--help"], capture_output=True, timeout=30, check=False)
        text = (result.stdout + result.stderr).decode("utf-8", "replace")
        if result.returncode == 0 and "--report-path" in text:
            return command, "--ignore-gitleaks-allow" in text
    raise ValueError("unsupported gitleaks version")


def scan_tree(directory, *, allow_unscanned=False):
    """Scan a staged copy. Returns the scanner used. Raises ScannerRejected with relative paths."""
    executable = shutil.which("gitleaks")
    command, ignores_allow = _gitleaks_mode(executable) if executable else (None, False)
    # Without --ignore-gitleaks-allow, an inline allow comment could hide a
    # finding, so such a file counts as a finding itself.
    markers = _MARKERS if ignores_allow or not executable else re.compile(_MARKERS.pattern + rb"|gitleaks:allow")
    hits = set()
    for path in sorted(p for p in directory.rglob("*") if p.is_file()):
        with open(path, "rb") as stream:
            tail = b""
            while chunk := stream.read(1 << 20):
                if markers.search(tail + chunk):
                    hits.add(path.relative_to(directory).as_posix())
                    break
                tail = chunk[-64:]
    used = "builtin"
    if executable:
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GITLEAKS_")}
        with tempfile.TemporaryDirectory() as reports:
            report = Path(reports) / "report.json"
            args = [executable, *command, str(directory)] + (["--ignore-gitleaks-allow"] if ignores_allow else [])
            result = subprocess.run(args + ["--redact", "--no-banner", "--exit-code", "7",
                                            "--report-format", "json", "--report-path", str(report)],
                                    cwd=reports, env=env, timeout=600, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, check=False)
            if result.returncode == 7:
                findings = json.loads(report.read_text(encoding="utf-8") or "[]")
                for finding in findings:
                    try:
                        hits.add(Path(finding["File"]).resolve().relative_to(directory.resolve()).as_posix())
                    except (KeyError, ValueError):
                        hits.add("(unattributed)")
            elif result.returncode:
                raise ValueError("secret scanner failed")
        used = "gitleaks"
    elif not allow_unscanned:
        raise ValueError("gitleaks is required on the host; pass --allow-unscanned to rely on built-in markers")
    if hits:
        raise ScannerRejected("scanner matched: " + ", ".join(sorted(hits)[:10]))
    return used


def _index_dir(store, host):
    return store / "index" / host


_ENTRY_TYPES = {"format": str, "host": str, "seq": int, "created": str, "profile": str, "object": str,
                "object_sha256": str, "object_bytes": int, "prev": (str, type(None)), "recipients": list,
                "scanned": str, "files": int, "repos": int, "noah": str}


def _read_entry(path):
    """Read one index file and check the type of every field. Raises Unverified."""
    try:
        doc = json.loads(bounded_read(path, MAX_INDEX_BYTES), object_pairs_hook=_unique)
    except (ValueError, UnicodeDecodeError) as error:
        raise Unverified("malformed index entry") from error
    if not isinstance(doc, dict) or set(doc) != {"entry", "sig"} or not isinstance(doc["sig"], str):
        raise Unverified("malformed index entry")
    entry = doc["entry"]
    if (not isinstance(entry, dict) or set(entry) != set(_ENTRY_TYPES)
            or any(not isinstance(entry[k], t) or type(entry[k]) is bool for k, t in _ENTRY_TYPES.items())
            or not re.fullmatch("[0-9a-f]{64}", entry["object_sha256"])
            or (entry["prev"] is not None and not re.fullmatch("[0-9a-f]{64}", entry["prev"]))
            or not 0 < entry["seq"] < 10 ** 8 or entry["object_bytes"] < 0):
        raise Unverified("malformed index entry")
    return entry, doc["sig"]


def entry_hash(entry):
    return hashlib.sha256(b"noah-index/v1\n" + _canonical(entry)).hexdigest()


def _local_head(store, host):
    directory = _index_dir(store, host)
    if not directory.is_dir():
        return 0, None
    seqs = sorted(int(p.stem) for p in directory.glob("*.json") if re.fullmatch(r"\d{8}", p.stem))
    if not seqs:
        return 0, None
    entry, _ = _read_entry(directory / f"{seqs[-1]:08d}.json")
    if entry.get("seq") != seqs[-1] or entry.get("host") != host:
        raise Unverified("local index head is inconsistent")
    return seqs[-1], entry_hash(entry)


def load_signing_key(path):
    return Ed25519PrivateKey.from_private_bytes(bounded_read(Path(path), 32))


def public_text(private):
    return "ed25519:" + base64.b64encode(private.public_key().public_bytes_raw()).decode()


def parse_public(text):
    if not isinstance(text, str) or not text.startswith("ed25519:"):
        raise ValueError("expected ed25519:<base64>")
    raw = base64.b64decode(text[8:], validate=True)
    if len(raw) != 32 or base64.b64encode(raw).decode() != text[8:]:
        raise ValueError("expected a 32-byte Ed25519 public key")
    return Ed25519PublicKey.from_public_bytes(raw)


def _noah_version():
    try:
        from importlib.metadata import version
        return version("many-noah")
    except Exception:
        return "source"


def _environment():
    info = {"arch": platform.machine(), "system": platform.system(), "python": platform.python_version()}
    try:
        release = platform.freedesktop_os_release()
        info.update({"os_id": release.get("ID"), "os_version": release.get("VERSION_ID")})
    except OSError:
        pass
    return info


def snapshot(definition, store, signing_key, *, allow_unscanned=False, clock=time.monotonic):
    """Collect, scan, seal and index one generation. Returns a summary without file names."""
    started = clock()
    store = Path(store)
    _private_dir(store)
    with _store_lock(store):
        seq, prev = _local_head(store, definition["host"])
        seq += 1
        tmp_root = _private_dir(store / "tmp")
        with tempfile.TemporaryDirectory(dir=tmp_root, prefix="snap-") as work:
            work = Path(work)
            payload = _private_dir(work / "payload")
            scan_extra = _private_dir(work / "scan-extra")
            collector = _Collector(definition, payload)
            try:
                for name, parts, tree in definition["files"]:
                    (collector.add_tree if tree else collector.add_file)(name, parts)
                repos = [_repo_state(collector, i, name, parts, scan_extra)
                         for i, (name, parts) in enumerate(definition["repos"])]
            finally:
                collector.close()
            scanner = scan_tree(work, allow_unscanned=allow_unscanned)
            # An unchanged selection does not need a new generation.
            content = hashlib.sha256(_canonical({"files": collector.files, "repos": repos,
                                                 "recipients": definition["recipients"]})).hexdigest()
            content_file = store / "state" / "content" / definition["host"]
            if seq > 1 and content_file.is_file() and content_file.read_text(encoding="ascii").strip() == content:
                return {"host": definition["host"], "seq": seq - 1, "unchanged": True, "files": len(collector.files),
                        "bytes": collector.total, "scanned": scanner, "skipped": collector.skipped,
                        "warnings": collector.warnings, "elapsed_ms": round((clock() - started) * 1000)}
            created = _now()
            manifest = {"format": SNAPSHOT_FORMAT, "host": definition["host"], "seq": seq, "created": created,
                        "profile": definition["profile"], "roots": sorted({f["root"] for f in collector.files} |
                                                                         {r["root"] for r in repos}),
                        "files": collector.files, "repos": repos, "environment": _environment(),
                        "noah": _noah_version()}
            archive = work / "snapshot.tar.gz"
            with open(archive, "xb") as raw, tarfile.open(fileobj=raw, mode="w:gz", format=tarfile.PAX_FORMAT) as tar:
                _add_bytes(tar, "noah/snapshot.json", _canonical(manifest), 0o600)
                for path in sorted(p for p in payload.rglob("*") if p.is_file()):
                    _add_path(tar, path.relative_to(payload).as_posix(), path)
            sealed = work / "snapshot.tar.gz.age"
            recipients = [agefmt.parse_recipient(r) for r in definition["recipients"]]
            with open(archive, "rb") as source, open(sealed, "xb") as sink:
                agefmt.encrypt_stream(recipients, source, sink)
            digest = sha256_file(sealed)
            size = sealed.stat().st_size
            obj = f"objects/{definition['host']}/{seq:08d}-{digest[:16]}.tar.gz.age"
            entry = {"format": INDEX_FORMAT, "host": definition["host"], "seq": seq, "created": created,
                     "profile": definition["profile"], "object": obj, "object_sha256": digest, "object_bytes": size,
                     "prev": prev, "recipients": definition["recipients"], "scanned": scanner,
                     "files": len(collector.files), "repos": len(repos), "noah": _noah_version()}
            signature = base64.b64encode(signing_key.sign(b"noah-index/v1\n" + _canonical(entry))).decode()
            index_tmp = work / "index.json"
            index_tmp.write_bytes(_canonical({"entry": entry, "sig": signature}))
            _publish(store / obj, sealed)
            _publish(_index_dir(store, definition["host"]) / f"{seq:08d}.json", index_tmp)
            _private_dir(content_file.parent)
            content_file.write_text(content + "\n", encoding="ascii")
    return {"host": definition["host"], "seq": seq, "unchanged": False, "object": obj, "object_sha256": digest,
            "object_bytes": size,
            "files": len(collector.files), "bytes": collector.total, "scanned": scanner,
            "repos": [{"root": r["root"], "path": r["path"], "head": r["head"], "unpushed_commits": r["unpushed_commits"],
                       "changed": len(r["changed"]), "untracked": len(r["untracked"])} for r in repos],
            "skipped": collector.skipped, "warnings": collector.warnings,
            "elapsed_ms": round((clock() - started) * 1000)}


def _member(name, size, mode):
    info = tarfile.TarInfo(name)
    info.size = size
    info.mode = mode & 0o777
    info.mtime = 0
    info.uid = info.gid = 0
    info.uname = info.gname = ""
    return info


def _add_bytes(tar, name, data, mode):
    tar.addfile(_member(name, len(data), mode), io.BytesIO(data))


def _add_path(tar, name, path):
    with open(path, "rb") as stream:
        tar.addfile(_member(name, os.fstat(stream.fileno()).st_size, 0o600), stream)


# Store verification and restore ---------------------------------------------------------

def _trusted(trust, host):
    """Return (public key, last accepted seq or None) for a host.

    A trust value is a key, or {"key": key, "until_seq": N, "until_hash": H}
    for a host that was lost or retired. Then only entry N with entry hash H
    and the entries its chain reaches are accepted, so a stolen key can neither
    add later generations nor replace earlier ones.
    """
    value = trust.get(host) if trust else None
    until = None
    if isinstance(value, dict):
        if (set(value) != {"key", "until_seq", "until_hash"} or type(value["until_seq"]) is not int
                or value["until_seq"] < 1 or not isinstance(value["until_hash"], str)
                or not re.fullmatch("[0-9a-f]{64}", value["until_hash"])):
            raise ValueError("trust entry must be {\"key\": ..., \"until_seq\": N, \"until_hash\": HASH}")
        value, until = value["key"], (value["until_seq"], value["until_hash"])
    return (parse_public(value) if isinstance(value, str) else value), until


def _load_index(store, host, trust):
    """Read and verify every index entry of a host once. Malformed entries become problems."""
    identifier(host)
    key, until = _trusted(trust, host)
    directory = _index_dir(Path(store), host)
    entries = {}
    problems = []
    highest = None
    for path in sorted(directory.iterdir()) if directory.is_dir() else []:
        if not re.fullmatch(r"\d{8}\.json", path.name):
            problems.append({"file": path.name[:80], "problem": "unexpected file in index"})
            continue
        seq = int(path.stem)
        highest = seq if highest is None or seq > highest else highest
        try:
            entry, signature = _read_entry(path)
            if entry["format"] != INDEX_FORMAT or entry["host"] != host or entry["seq"] != seq:
                raise Unverified("index entry does not match its name")
            if key is None:
                status = "unverified"
            else:
                key.verify(base64.b64decode(signature, validate=True), b"noah-index/v1\n" + _canonical(entry))
                status = "signed"
            entries[seq] = {"entry": entry, "status": status, "hash": entry_hash(entry)}
        except InvalidSignature:
            problems.append({"seq": seq, "problem": "signature"})
        except (Unverified, ValueError, OSError) as error:
            problems.append({"seq": seq, "problem": str(error)[:200]})
    if until is not None:
        anchored = set()
        last, expected = until
        while last in entries and entries[last]["hash"] == expected:
            anchored.add(last)
            expected = entries[last]["entry"]["prev"]
            last -= 1
        for seq, item in entries.items():
            if item["status"] == "signed" and seq not in anchored:
                item["status"] = "after-retirement" if seq > until[0] else "unanchored"
    for seq, item in entries.items():
        if seq - 1 in entries:
            item["chain"] = item["entry"]["prev"] == entries[seq - 1]["hash"]
        else:
            item["chain"] = (item["entry"]["prev"] is None) if seq == 1 else None
    return key, entries, problems, highest


def _expected_newest(trust, host, highest):
    """The newest generation that should be restorable: the highest present, capped at a retirement."""
    _, until = _trusted(trust, host)
    if highest is not None and until is not None:
        return min(highest, until[0])
    return highest


def _gaps(seqs):
    """Missing sequence numbers between the lowest and highest, as [first, last] ranges."""
    ranges = []
    for previous, current in zip(seqs, seqs[1:]):
        if current > previous + 1:
            ranges.append([previous + 1, current - 1])
    return ranges


def _age(created):
    try:
        moment = datetime.strptime(created, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    return round((datetime.now(timezone.utc) - moment).total_seconds())


def _object_ok(store, host, seq, entry):
    obj = Path(store) / entry["object"]
    pattern = rf"objects/{re.escape(host)}/{seq:08d}-[0-9a-f]{{16}}\.tar\.gz\.age"
    return bool(re.fullmatch(pattern, entry["object"]) and obj.is_file()
                and obj.stat().st_size == entry["object_bytes"] and sha256_file(obj) == entry["object_sha256"])


def verify_store(store, host, trust, *, check_objects=True):
    """Report every generation of one host, the newest restorable one and whether anything is off.

    `ok` is false when an index file is malformed or unsigned, a generation is
    missing between others, an object fails its digest, or the newest index
    file present is not the newest restorable generation. A deleted newest
    generation leaves no trace here: compare `latest` and `age_seconds` with
    another mirror or with the expected snapshot interval.
    """
    key, entries, problems, highest = _load_index(store, host, trust)
    expected_newest = _expected_newest(trust, host, highest)
    report = []
    for seq in sorted(entries):
        item = entries[seq]
        entry = item["entry"]
        object_ok = _object_ok(store, host, seq, entry) if check_objects else None
        report.append({"seq": seq, "created": entry["created"], "status": item["status"], "chain": item["chain"],
                       "object": object_ok, "object_bytes": entry["object_bytes"], "hash": item["hash"]})
    restorable = [r["seq"] for r in report if r["status"] == "signed" and r["object"] is not False and r["chain"] is not False]
    latest = restorable[-1] if restorable else None
    gaps = _gaps(sorted(entries))
    created = entries[latest]["entry"]["created"] if latest else None
    ok = (key is not None and not problems and not gaps and latest is not None and latest == expected_newest
          and all(r["object"] is not False for r in report))
    return {"host": host, "ok": ok, "generations": report, "missing": gaps, "problems": problems[:100],
            "highest_present": highest, "latest": max(entries) if entries else None,
            "latest_restorable": latest, "latest_created": created, "age_seconds": _age(created) if created else None,
            "bytes": sum(r["object_bytes"] for r in report)}


_MEMBER = re.compile(r"(noah/snapshot\.json|files/[a-z][a-z0-9-]{0,47}/.+|repos/\d{1,2}/(worktree\.patch|history\.bundle|untracked/.+))")


def _fresh_output(out):
    """Create the restore directory, or accept an empty one that only this account can use."""
    out = Path(out)
    try:
        out.mkdir(mode=0o700)
    except FileExistsError:
        info = out.lstat()
        if not stat.S_ISDIR(info.st_mode) or _reparse(info) or any(out.iterdir()):
            raise ValueError("restore output must be a new or empty directory") from None
        if os.name != "nt" and (info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077):
            raise BoundaryRefused("restore output must be owned by this account and private") from None
    if os.name != "nt":
        out.chmod(0o700)
    return out


def restore(store, host, identities, trust, out, *, seq=None, grant=None, min_seq=None, allow_older=False,
            limit=HARD_LIMITS["max_total_bytes"]):
    """Verify one generation and unpack it into a new private staging directory.

    The newest index file present must be the generation restored, unless
    `allow_older` is set or a specific `seq` is requested. `min_seq` refuses
    anything older than a sequence known from outside this store.
    """
    started = time.monotonic()
    store = Path(store)
    key, entries, problems, highest = _load_index(store, host, trust)
    if key is None:
        raise Unverified("a pinned host signing key is required to restore")
    usable = sorted(s for s, item in entries.items() if item["status"] == "signed" and item["chain"] is not False)
    if seq is not None:
        if seq not in usable:
            raise Unverified("requested generation is not signed by the pinned key or breaks the chain")
        candidates = [seq]
    else:
        candidates = sorted(usable, reverse=True)
    if min_seq is not None:
        candidates = [c for c in candidates if c >= min_seq]
    out = Path(out)
    chosen = entry = None
    skipped = []
    with tempfile.TemporaryDirectory(dir=out.parent, prefix=".noah-open-") as work:
        work = Path(work)
        sealed = work / "snapshot.tar.gz.age"
        for candidate in candidates:
            found = entries[candidate]["entry"]
            # Copy the object once while hashing it, then use only the private copy.
            source = store / found["object"]
            if re.fullmatch(rf"objects/{re.escape(host)}/{candidate:08d}-[0-9a-f]{{16}}\.tar\.gz\.age", found["object"]) \
                    and source.is_file():
                with open(source, "rb") as stream:
                    digest = _write_new(sealed, _Bounded(stream, found["object_bytes"]))
                if digest == found["object_sha256"] and sealed.stat().st_size == found["object_bytes"]:
                    chosen, entry = candidate, found
                    break
                sealed.unlink()
            skipped.append(candidate)
        if chosen is None:
            raise Unverified("no signed generation with an intact sealed object is available"
                             + (" at or after the required sequence" if min_seq is not None else ""))
        newest = _expected_newest(trust, host, highest) or chosen
        if seq is None and chosen != newest and not allow_older:
            raise Unverified(f"the newest generation {newest} is not restorable; generation {chosen} is. "
                             "Check the other mirror, or pass allow-older to restore it")
        archive = work / "snapshot.tar.gz"
        with open(sealed, "rb") as source, open(archive, "xb") as sink:
            try:
                agefmt.decrypt_stream(identities, source, sink)
            except agefmt.AgeError as error:
                raise Unverified(str(error)) from None
        _fresh_output(out)
        manifest = _extract(archive, out, limit)
    if manifest["host"] != host or manifest["seq"] != chosen or manifest["created"] != entry["created"]:
        raise Unverified("snapshot does not match its index entry")
    granted = _grant(out, manifest, grant or {})
    return {"host": host, "seq": chosen, "created": entry["created"], "age_seconds": _age(entry["created"]),
            "highest_present": highest, "fell_back_from": highest if highest is not None and highest != chosen else None,
            "skipped_generations": skipped, "index_problems": len(problems),
            "files": len(manifest["files"]), "repos": [{"root": r["root"], "path": r["path"], "head": r["head"],
                                                        "branch": r["branch"]} for r in manifest["repos"]],
            "roots": manifest["roots"], "granted": granted, "missing_generations": _gaps(sorted(entries)),
            "elapsed_ms": round((time.monotonic() - started) * 1000)}


class _Bounded:
    """A reader that refuses to deliver more than the expected number of bytes."""

    def __init__(self, stream, size):
        self.stream = stream
        self.left = size + 1

    def read(self, n=-1):
        if self.left <= 0:
            return b""
        chunk = self.stream.read(min(n if n > 0 else self.left, self.left))
        self.left -= len(chunk)
        return chunk

def _grant(out, manifest, grant):
    """Move the verified parts of one root into a staging tree owned by its account.

    Each grant gets `grant-<root>/` with a manifest filtered to that root and
    the matching files and repositories, so the account can place them itself.
    Ownership is handed over bottom-up through directory descriptors without
    following links, and the grant directory itself last, so the account cannot
    change the tree while root is still working in it. The full manifest and
    other roots stay readable by root only.
    """
    if not grant:
        return {}
    if os.name == "nt" or os.geteuid() != 0:
        raise PermissionError("granting staged roots needs root on a POSIX host")
    import pwd
    if set(grant) - set(manifest["roots"]):
        raise ValueError("granted root is not in the snapshot")
    granted = {}
    out.chmod(0o711)  # traversal only; nothing inside is listable by others
    for name, user in grant.items():
        record = pwd.getpwnam(user)
        if record.pw_uid == 0:
            raise ValueError("grant to root is unnecessary")
        target = out / f"grant-{name}"
        target.mkdir(mode=0o700)
        repos = [r for r in manifest["repos"] if r["root"] == name]
        part = dict(manifest, files=[f for f in manifest["files"] if f["root"] == name], repos=repos, roots=[name])
        _private_parents(target, ["noah"])
        _write_new(target / "noah" / "snapshot.json", io.BytesIO(_canonical(part)))
        if (out / "files" / name).exists():
            _private_parents(target, ["files"])
            os.rename(out / "files" / name, target / "files" / name)
        for repo in repos:
            _private_parents(target, ["repos"])
            os.rename(out / "repos" / str(repo["index"]), target / "repos" / str(repo["index"]))
        fd = os.open(target, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            for _, dirnames, filenames, dirfd in os.fwalk(dir_fd=fd, topdown=False, follow_symlinks=False):
                for entry in dirnames + filenames:
                    os.chown(entry, record.pw_uid, record.pw_gid, dir_fd=dirfd, follow_symlinks=False)
            os.fchown(fd, record.pw_uid, record.pw_gid)
        finally:
            os.close(fd)
        granted[name] = {"user": user, "staging": str(target)}
    return granted

def _expected_members(manifest):
    expected = {}
    for item in manifest["files"]:
        relpath(item["path"])
        expected[f"files/{item['root']}/{item['path']}"] = item["sha256"]
    for repo in manifest["repos"]:
        base = f"repos/{repo['index']}"
        expected[f"{base}/worktree.patch"] = repo["patch_sha256"]
        if repo["history_bundle"]:
            expected[f"{base}/history.bundle"] = None
        for item in repo["untracked"]:
            relpath(item["path"])
            expected[f"{base}/untracked/{item['path']}"] = item["sha256"]
    return expected


def _private_parents(base, parts):
    current = base
    for part in parts:
        current = current / part
        try:
            current.mkdir(mode=0o700)
        except FileExistsError:
            if current.is_symlink() or not current.is_dir():
                raise Unverified("unexpected entry in staging") from None
    return current


def _extract(archive, out, limit):
    total = 0
    seen = set()
    with tarfile.open(archive, mode="r:gz") as tar:
        first = tar.next()
        if first is None or first.name != "noah/snapshot.json" or not first.isreg() or first.size > 16 * MIB:
            raise Unverified("snapshot manifest must come first")
        manifest = json.loads(tar.extractfile(first).read(), object_pairs_hook=_unique)
        if manifest.get("format") != SNAPSHOT_FORMAT:
            raise Unverified("unsupported snapshot format")
        expected = _expected_members(manifest)
        _private_parents(out, ["noah"])
        _write_new(out / "noah" / "snapshot.json", io.BytesIO(_canonical(manifest)))
        while (member := tar.next()) is not None:
            name = member.name
            if not member.isreg() or not _MEMBER.fullmatch(name) or name not in expected or name in seen:
                raise Unverified("unexpected archive member")
            seen.add(name)
            relpath(name)
            total += member.size
            if total > limit:
                raise CapacityReached("archive exceeds the restore limit")
            parts = name.split("/")
            directory = _private_parents(out, parts[:-1])
            with tar.extractfile(member) as source:
                digest = _write_new(directory / parts[-1], source)
            if expected[name] is not None and digest != expected[name]:
                raise Unverified("archive member digest mismatch")
        if set(expected) != seen:
            raise Unverified("archive is missing members")
    return manifest


def _write_new(path, source, mode=0o600):
    """Create a new file (never through a link) and return the SHA-256 of what was written."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    digest = hashlib.sha256()
    with os.fdopen(os.open(path, flags, mode), "wb") as sink:
        while chunk := source.read(1 << 20):
            digest.update(chunk)
            sink.write(chunk)
        sink.flush()
        os.fsync(sink.fileno())
    return digest.hexdigest()


def _manifest(staging):
    return json.loads(bounded_read(Path(staging) / "noah" / "snapshot.json", 16 * MIB), object_pairs_hook=_unique)


def _require_owner(path):
    """Writers act as the owner of the destination, so a link cannot redirect a privileged write."""
    try:
        info = Path(path).lstat()
    except FileNotFoundError:
        raise ValueError("destination root does not exist; create it as its owner first") from None
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise BoundaryRefused("destination root must be a plain directory")
    if not _private_to_me(info):
        raise BoundaryRefused("run this step as the owner of the destination, which no other account may write to")


def _private_to_me(info):
    """True if only this account (or its own primary group) can change entries in a directory."""
    if os.name == "nt":
        return True
    mode = stat.S_IMODE(info.st_mode)
    return (info.st_uid == os.geteuid() and not mode & 0o002
            and (not mode & 0o020 or _group_private(info.st_gid, info.st_uid)))


def _write_restored(source, root, parts, mode, replace):
    target = root.joinpath(*parts)
    current = root
    for part in parts[:-1]:
        current = current / part
        try:
            info = current.lstat()
        except FileNotFoundError:
            current.mkdir(mode=0o700)
            continue
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode) or _reparse(info) or not _private_to_me(info):
            return "conflict"
    if target.exists() or target.is_symlink():
        if target.is_symlink() or not target.is_file():
            return "conflict"
        if sha256_file(target) == sha256_file(source):
            return "same"
        if not replace:
            return "conflict"
        backup = target.with_name(target.name + ".noah-prev")
        if backup.exists() or backup.is_symlink():
            return "conflict"
        os.replace(target, backup)
    tmp = target.with_name(f".{target.name}.noah-{os.getpid()}")
    with open(source, "rb") as stream:
        _write_new(tmp, stream, mode & 0o777 if os.name != "nt" else 0o600)
    try:
        os.link(tmp, target)
    except FileExistsError:
        return "conflict"
    finally:
        tmp.unlink()
    return "written"


def place(staging, mapping, *, replace=False, dry_run=False):
    """Copy restored files of the mapped roots. Run as the owner of each destination root.

    Existing different files are left alone unless replace is set, which keeps
    the previous file as <name>.noah-prev. Roots without a mapping are skipped
    and listed so that their owner can place them.
    """
    staging = Path(staging)
    manifest = _manifest(staging)
    unknown = set(mapping) - set(manifest["roots"])
    if unknown:
        raise ValueError("mapped root is not in the snapshot")
    for name in mapping:
        _require_owner(mapping[name])
    results = {"written": 0, "same": 0, "conflict": 0}
    conflicts = []
    for item in manifest["files"]:
        if item["root"] not in mapping:
            continue
        parts = relpath(item["path"])
        if credential_rule(parts):
            raise BoundaryRefused("restored file matches a credential rule")
        root = Path(mapping[item["root"]])
        target = root.joinpath(*parts)
        source = staging / "files" / item["root"] / Path(*parts)
        if dry_run:
            state = "same" if target.is_file() and sha256_file(target) == item["sha256"] else (
                "conflict" if target.exists() or target.is_symlink() else "written")
        else:
            state = _write_restored(source, root, parts, item["mode"], replace)
        results[state] += 1
        if state == "conflict":
            conflicts.append(f"{item['root']}/{item['path']}")
    skipped = sorted({f["root"] for f in manifest["files"]} - set(mapping))
    return {"dry_run": dry_run, **results, "conflicts": conflicts[:50], "unmapped_roots": skipped}


def apply_repo(staging, root, path, clone, *, allow_other_remote=False):
    """Recreate a captured working copy inside a clean clone. Run as the owner of the clone."""
    staging = Path(staging)
    clone = Path(clone)
    _require_owner(clone)
    manifest = _manifest(staging)
    matches = [r for r in manifest["repos"] if r["root"] == root and r["path"] == path]
    if len(matches) != 1:
        raise ValueError("repository not found in the snapshot")
    repo = matches[0]
    base = staging / "repos" / str(repo["index"])
    status = _git(clone, ["status", "--porcelain=v1", "-z", "--untracked-files=all"])[0]
    if status:
        raise ValueError("clone must be clean before applying a snapshot")
    if repo["origin_url"] and not allow_other_remote:
        url_raw, code = _git(clone, ["remote", "get-url", "origin"], check=False)
        current = sanitize_remote(url_raw.decode().strip())[0] if code == 0 else None
        if current != repo["origin_url"]:
            raise BoundaryRefused("clone origin differs from the captured remote")
    if repo["history_bundle"]:
        bundle = str((base / "history.bundle").resolve())
        _git(clone, ["bundle", "verify", "--quiet", bundle])
        heads = _git(clone, ["bundle", "list-heads", bundle])[0].decode().split("\n")
        refs = [line.split(" ", 1)[1] for line in heads if " " in line]
        if not refs or any(not re.fullmatch(r"HEAD|refs/heads/[A-Za-z0-9._/-]{1,200}", ref) for ref in refs):
            raise Unverified("unexpected references in the history bundle")
        _git(clone, ["fetch", "--no-tags", "--quiet", bundle,
                     *[f"+{ref}:refs/noah-restore/{'HEAD' if ref == 'HEAD' else ref[11:]}" for ref in refs]])
    if _git(clone, ["cat-file", "-e", repo["head"] + "^{commit}"], check=False)[1]:
        raise ValueError("captured HEAD is not present; fetch the upstream first")
    if repo["branch"]:
        _git(clone, ["checkout", "--quiet", "-B", repo["branch"], repo["head"]])
        if repo["upstream"] and not _git(clone, ["rev-parse", "--verify", "--quiet", repo["upstream"]["ref"]], check=False)[1]:
            _git(clone, ["branch", "--quiet", "--set-upstream-to", repo["upstream"]["ref"]])
    else:
        _git(clone, ["checkout", "--quiet", "--detach", repo["head"]])
    for ref in _git(clone, ["for-each-ref", "--format=%(refname)", "refs/noah-restore/"])[0].decode().split():
        _git(clone, ["update-ref", "-d", ref])
    patch = base / "worktree.patch"
    if patch.stat().st_size:
        _git(clone, ["apply", "--check", "--binary", "--whitespace=nowarn", str(patch.resolve())])
        _git(clone, ["apply", "--binary", "--whitespace=nowarn", str(patch.resolve())])
    for item in repo["untracked"]:
        parts = relpath(item["path"])
        target = clone.joinpath(*parts)
        if target.exists() or target.is_symlink():
            raise ValueError("untracked file already exists in the clone")
        state = _write_restored(base / "untracked" / Path(*parts), clone, parts, item["mode"], False)
        if state != "written":
            raise ValueError("could not restore an untracked file")
    mismatched = []
    for item in repo["changed"] + repo["untracked"]:
        target = clone.joinpath(*relpath(item["path"]))
        if item.get("link"):
            if not target.is_symlink():
                mismatched.append(item["path"])
            continue
        actual = sha256_file(target) if target.is_file() and not target.is_symlink() else None
        if actual != item["sha256"]:
            mismatched.append(item["path"])
    head = _git(clone, ["rev-parse", "HEAD"])[0].decode().strip()
    if head != repo["head"] or mismatched:
        raise Unverified("restored working copy differs from the snapshot: " + ", ".join(mismatched[:10]))
    return {"root": root, "path": path, "head": head, "branch": repo["branch"], "changed": len(repo["changed"]),
            "untracked": len(repo["untracked"]), "verified": True}


# Local retention and size check ---------------------------------------------------------

def _offsite_marker(store, remote_id, host, seq):
    return store / "state" / "offsite" / remote_id / host / f"{seq:08d}"


def remote_id(remote):
    return hashlib.sha256(remote.encode()).hexdigest()[:16]


def prune_local(store, host, keep, remotes, *, apply=False, without_remotes=False):
    """Remove local sealed objects already verified on every remote. Index entries stay.

    `without_remotes` is for a host that has no mirrors: it keeps the newest
    `keep` objects so that the local disk does not fill up.
    """
    store = Path(store)
    if keep < 1 or (not remotes and not without_remotes):
        raise ValueError("keep at least one generation and name every required remote")
    seqs = sorted(int(p.stem) for p in _index_dir(store, host).glob("*.json") if re.fullmatch(r"\d{8}", p.stem))
    removable = []
    for seq in seqs[:-keep]:
        entry, _ = _read_entry(_index_dir(store, host) / f"{seq:08d}.json")
        obj = store / entry["object"]
        if obj.exists() and all(_offsite_marker(store, remote_id(r), host, seq).exists() for r in remotes):
            removable.append((seq, obj))
    if apply:
        for _, obj in removable:
            obj.unlink()
    return {"host": host, "kept": seqs[-keep:], ("removed" if apply else "removable"): [s for s, _ in removable]}


def observe_host(paths=("/",)):
    observed = {"arch": platform.machine(), "cpus": os.cpu_count()}
    try:
        meminfo = Path("/proc/meminfo").read_text()
        values = dict(re.findall(r"^(\w+):\s+(\d+) kB$", meminfo, re.MULTILINE))
        observed["memory_mib"] = int(values["MemTotal"]) // 1024
        observed["swap_mib"] = int(values.get("SwapTotal", 0)) // 1024
    except (OSError, KeyError):
        observed["memory_mib"] = observed["swap_mib"] = None
    observed["disk_free_mib"] = {p: shutil.disk_usage(p).free // MIB for p in paths}
    try:
        release = platform.freedesktop_os_release()
        observed["os"] = f"{release.get('ID')} {release.get('VERSION_ID')}"
    except OSError:
        observed["os"] = platform.system()
    return observed


def check_profile(profile, observed):
    """Compare an observed host with a size profile. Findings are error/warning/info."""
    if profile not in PROFILES:
        raise ValueError("unknown size profile")
    limits = PROFILES[profile]
    findings = []
    memory = observed.get("memory_mib")
    if memory is None:
        findings.append({"level": "warning", "code": "memory-unknown"})
    elif memory < limits["min_memory_mib"]:
        findings.append({"level": "error", "code": "memory-below-profile", "observed": memory,
                         "required": limits["min_memory_mib"]})
    else:
        larger = [p for p, v in PROFILES.items() if v["min_memory_mib"] <= memory and v["min_memory_mib"] > limits["min_memory_mib"]]
        if larger:
            findings.append({"level": "info", "code": "larger-profile-fits", "profiles": larger})
    if observed.get("swap_mib") == 0:
        findings.append({"level": "warning", "code": "no-swap", "recommended_mib": limits["swap_mib"]})
    for path, free in (observed.get("disk_free_mib") or {}).items():
        if free < limits["min_free_disk_mib"]:
            findings.append({"level": "error", "code": "disk-below-profile", "path": path, "observed": free,
                             "required": limits["min_free_disk_mib"]})
    if observed.get("arch") not in ("x86_64", "aarch64", "AMD64", "arm64"):
        findings.append({"level": "warning", "code": "untested-architecture", "observed": observed.get("arch")})
    return {"profile": profile, "budget": limits, "observed": observed,
            "fits": not any(f["level"] == "error" for f in findings), "findings": findings}
