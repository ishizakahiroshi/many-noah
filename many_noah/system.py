"""Prepare a fresh Linux host: one unprivileged work account, size limits and periodic snapshots.

`plan` reads the machine and lists what `apply` would change. `apply` runs as
root, uses fixed commands without a shell, and leaves anything it cannot
classify for the operator. It does not install AI CLIs, sign in to providers,
open network ports or copy credentials.
"""
import os
import re
import stat
import subprocess
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import host as h
from . import offsite

ADMIN_GROUPS = {"root", "sudo", "admin", "wheel", "adm", "docker", "lxd", "incus", "incus-admin", "libvirt", "kvm",
                "disk", "shadow", "systemd-journal"}
STEPS = ("packages", "user", "swap", "limits", "journal", "store", "units")
DEFAULTS = {"store": "/var/lib/many-noah/store", "signing_key": "/etc/many-noah/host.sign",
            "definition_path": "/etc/many-noah/host.json", "trigger_dir": "/var/lib/many-noah/trigger",
            "status_path": "/var/lib/many-noah/status.json",
            "noah_command": "/usr/local/bin/many-noah", "packages": ["git", "rclone", "gitleaks"], "remotes": []}
_USER = re.compile(r"[a-z_][a-z0-9_-]{0,31}")
_PACKAGE = re.compile(r"[a-z0-9][a-z0-9+.-]{0,63}")


def parse_system(definition):
    raw = definition.get("system")
    if raw is None:
        raise ValueError("host definition has no system section")
    if not isinstance(raw, dict) or "user" not in raw or not set(raw) <= set(DEFAULTS) | {"user"}:
        raise ValueError("invalid system section")
    system = {**DEFAULTS, **raw}
    if not _USER.fullmatch(system["user"]) or system["user"] == "root":
        raise ValueError("invalid work account name")
    if not isinstance(system["packages"], list) or len(system["packages"]) > 64 or not all(
            isinstance(p, str) and _PACKAGE.fullmatch(p) for p in system["packages"]):
        raise ValueError("invalid package list")
    for key in ("store", "signing_key", "definition_path", "trigger_dir", "status_path", "noah_command"):
        value = system[key]
        if not isinstance(value, str) or not value.startswith("/") or ".." in value.split("/") or not re.fullmatch(r"[A-Za-z0-9_./-]+", value):
            raise ValueError("invalid system path")
    if not isinstance(system["remotes"], list) or len(system["remotes"]) > 4:
        raise ValueError("invalid remote list")
    for target in system["remotes"]:
        offsite.remote(target)
    return system


def units(definition, system):
    profile = h.PROFILES[definition["profile"]]
    snapshot_memory = 192 if definition["profile"] == "1g" else 384
    service = f"""[Unit]
Description=Many Noah host snapshot and off-site copy
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=oneshot
ExecStart={system['noah_command']} host-cycle {system['definition_path']}
Nice=10
IOSchedulingClass=idle
MemoryMax={snapshot_memory}M
TimeoutStartSec=30min
PrivateTmp=yes
NoNewPrivileges=yes
ProtectSystem=full
UMask=0077
"""
    timer = f"""[Unit]
Description=Periodic Many Noah host snapshot

[Timer]
OnBootSec=5min
OnUnitInactiveSec={profile['snapshot_interval_minutes']}min
RandomizedDelaySec=60

[Install]
WantedBy=timers.target
"""
    path = f"""[Unit]
Description=Many Noah snapshot on request from the work account

[Path]
PathModified={system['trigger_dir']}/request
Unit=many-noah-snapshot.service

[Install]
WantedBy=paths.target
"""
    return {"/etc/systemd/system/many-noah-snapshot.service": service,
            "/etc/systemd/system/many-noah-snapshot.timer": timer,
            "/etc/systemd/system/many-noah-snapshot.path": path}


def limits(definition, uid):
    profile = h.PROFILES[definition["profile"]]
    return {f"/etc/systemd/system/user-{uid}.slice.d/50-many-noah.conf":
            f"[Slice]\nMemoryHigh={profile['work_memory_high_mib']}M\nMemoryMax={profile['work_memory_max_mib']}M\n"
            f"TasksMax={profile['work_tasks_max']}\n",
            "/etc/systemd/journald.conf.d/50-many-noah.conf":
            f"[Journal]\nSystemMaxUse={profile['journal_max_mib']}M\n"}


def _run(*args, check=True):
    result = subprocess.run(list(args), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
                            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C",
                                 "DEBIAN_FRONTEND": "noninteractive"}, timeout=1800, check=False)
    if check and result.returncode:
        raise RuntimeError(f"{args[0]} failed")
    return result


def _account(name):
    import grp
    import pwd
    try:
        record = pwd.getpwnam(name)
    except KeyError:
        return None
    groups = {g.gr_name for g in grp.getgrall() if name in g.gr_mem} | {grp.getgrgid(record.pw_gid).gr_name}
    return record, groups


def _may_sudo(user):
    """True if sudo lists any rule for the account. Unknown sudo setups count as allowed."""
    if not Path("/usr/bin/sudo").exists():
        return False
    result = _run("sudo", "-n", "-l", "-U", user, check=False)
    text = result.stdout.decode("utf-8", "replace")
    return not ("is not allowed to run sudo" in text or "not allowed to execute" in text)


def check_definition_file(path):
    """The definition decides what root seals and where it goes. Only root may change it."""
    if os.name == "nt" or os.geteuid() != 0:
        return
    for target in (Path(path), Path(path).parent):
        info = target.lstat()
        if stat.S_ISLNK(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) & 0o022:
            raise PermissionError("the host definition and its directory must be owned by root and not writable by others")


def _write_if_changed(path, content, mode=0o644):
    target = Path(path)
    if target.is_file() and target.read_text(encoding="utf-8") == content:
        return False
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name("." + target.name + ".noah-tmp")
    tmp.write_text(content, encoding="utf-8")
    tmp.chmod(mode)
    os.replace(tmp, target)
    return True


def _missing_packages(names):
    missing = []
    for name in names:
        out = _run("dpkg-query", "-W", "-f=${Status}", name, check=False)
        if out.returncode or b"install ok installed" not in out.stdout:
            missing.append(name)
    return missing


def plan(definition):
    system = parse_system(definition)
    observed = h.observe_host((str(Path(system["store"]).anchor or "/"),))
    account = _account(system["user"])
    actions = []
    actions.append({"step": "packages", "install": _missing_packages(system["packages"])})
    if account is None:
        actions.append({"step": "user", "state": "create", "name": system["user"]})
    else:
        bad = sorted(account[1] & ADMIN_GROUPS)
        actions.append({"step": "user", "state": "refuse" if bad else "present", "name": system["user"],
                        "admin_groups": bad})
    swap = h.PROFILES[definition["profile"]]["swap_mib"]
    actions.append({"step": "swap", "state": "present" if observed.get("swap_mib") else "create", "size_mib": swap})
    uid = account[0].pw_uid if account else None
    actions.append({"step": "limits", "files": sorted(limits(definition, uid if uid is not None else "<uid>"))})
    actions.append({"step": "journal", "file": "/etc/systemd/journald.conf.d/50-many-noah.conf"})
    actions.append({"step": "store", "paths": [system["store"], system["trigger_dir"], system["signing_key"]],
                    "signing_key": "present" if Path(system["signing_key"]).exists() else "create"})
    actions.append({"step": "units", "files": sorted(units(definition, system))})
    return {"host": definition["host"], "profile": definition["profile"],
            "check": h.check_profile(definition["profile"], observed), "actions": actions}


def apply(definition, *, skip=()):
    if os.geteuid() != 0:
        raise PermissionError("host-apply runs as root on the target host")
    system = parse_system(definition)
    if not Path(system["definition_path"]).is_file():
        raise ValueError("copy the host definition to its system.definition_path first")
    unknown = set(skip) - set(STEPS)
    if unknown:
        raise ValueError("unknown step to skip")
    report = {"host": definition["host"], "steps": {}}
    reload_units = restart_journal = False
    if "packages" not in skip:
        missing = _missing_packages(system["packages"])
        if missing:
            _run("apt-get", "update")
            _run("apt-get", "install", "-y", "--no-install-recommends", *missing)
        report["steps"]["packages"] = {"installed": missing}
    account = _account(system["user"])
    if "user" not in skip:
        if account is None:
            _run("useradd", "--create-home", "--shell", "/bin/bash", "--user-group", system["user"])
            account = _account(system["user"])
            created = True
        else:
            created = False
        bad = sorted(account[1] & ADMIN_GROUPS)
        if bad:
            raise PermissionError("work account belongs to an administrative group: " + ", ".join(bad))
        if _may_sudo(system["user"]):
            raise PermissionError("work account has sudo rules")
        home = Path(account[0].pw_dir)
        home.chmod(0o700)
        report["steps"]["user"] = {"created": created, "uid": account[0].pw_uid, "home_mode": "0700"}
    if account is None:
        raise ValueError("work account is missing")
    if "swap" not in skip:
        observed = h.observe_host()
        size = h.PROFILES[definition["profile"]]["swap_mib"]
        if observed.get("swap_mib"):
            report["steps"]["swap"] = {"state": "present", "size_mib": observed["swap_mib"]}
        else:
            swapfile = Path("/swapfile")
            if not swapfile.exists():
                _run("fallocate", "-l", f"{size}M", str(swapfile))
                swapfile.chmod(0o600)
                _run("mkswap", str(swapfile))
            state = "enabled" if _run("swapon", str(swapfile), check=False).returncode == 0 else "failed"
            fstab = Path("/etc/fstab")
            line = "/swapfile none swap sw 0 0\n"
            text = fstab.read_text(encoding="utf-8") if fstab.exists() else ""
            if state == "enabled" and line not in text:
                fstab.write_text(text + ("" if text.endswith("\n") or not text else "\n") + line, encoding="utf-8")
            report["steps"]["swap"] = {"state": state, "size_mib": size}
    if "limits" not in skip:
        written = [p for p, c in limits(definition, account[0].pw_uid).items() if _write_if_changed(p, c)]
        reload_units |= bool(written)
        restart_journal |= any("journald" in p for p in written)
        report["steps"]["limits"] = {"written": written}
    if "store" not in skip:
        for directory in (Path(system["store"]), Path(system["signing_key"]).parent):
            directory.mkdir(parents=True, exist_ok=True, mode=0o700)
            os.chown(directory, 0, 0)
            directory.chmod(0o700)
        # Only root can create or replace entries in the trigger directory. The
        # work account may write to the root-owned request file through its
        # group, which is all the path unit watches for.
        trigger = Path(system["trigger_dir"])
        trigger.mkdir(parents=True, exist_ok=True)
        info = trigger.lstat()
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError("trigger path is not a directory")
        os.chown(trigger, 0, 0)
        trigger.chmod(0o755)
        request = trigger / "request"
        try:
            info = request.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != 0:
                request.unlink()  # left by an earlier layout; the directory is no longer writable by others
        except FileNotFoundError:
            pass
        try:
            fd = os.open(request, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            fd = os.open(request, os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            opened = os.fstat(fd)
            if not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1 or opened.st_uid != 0:
                raise ValueError("unexpected request file")
            os.fchown(fd, 0, account[0].pw_gid)
            os.fchmod(fd, 0o620)
        finally:
            os.close(fd)
        key_path = Path(system["signing_key"])
        if not key_path.exists():
            fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(Ed25519PrivateKey.generate().private_bytes(
                    serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()))
        key_path.chmod(0o600)
        os.chown(key_path, 0, 0)
        report["steps"]["store"] = {"signing_public_key": h.public_text(h.load_signing_key(key_path))}
    if "units" not in skip:
        written = [p for p, c in units(definition, system).items() if _write_if_changed(p, c)]
        reload_units |= bool(written)
        report["steps"]["units"] = {"written": written}
    if reload_units:
        _run("systemctl", "daemon-reload")
    if restart_journal:
        _run("systemctl", "restart", "systemd-journald", check=False)
    if "units" not in skip:
        _run("systemctl", "enable", "--now", "many-noah-snapshot.timer", "many-noah-snapshot.path")
    return report


REQUEST_LIMIT = 65536


def request_outcome(status, before, mark):
    """Decide from the public status whether a request is covered.

    `before` holds the run and epoch published before the request was appended,
    `mark` the request file size right after it. Only a later run of the same
    epoch whose covered size reaches the mark has seen the request. A new epoch
    means the file was emptied meanwhile, so the caller asks again.
    """
    run = status.get("run")
    if not isinstance(run, int) or run <= before["run"]:
        return "wait"
    if status.get("epoch") != before["epoch"]:
        return "again"
    covered = status.get("covers_size")
    return "done" if isinstance(covered, int) and covered >= mark else "wait"


def _append_request(request, status_path):
    from .offsite import read_status
    status = read_status(status_path)
    before = {"run": status.get("run") if isinstance(status.get("run"), int) else 0,
              "epoch": status.get("epoch") if isinstance(status.get("epoch"), int) else 0}
    fd = os.open(request, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != 0:
            raise ValueError("unexpected request file; rerun host-apply")
        if info.st_size >= REQUEST_LIMIT:
            raise ValueError("too many pending requests; the service empties the file at its next run")
        os.write(fd, b"1\n")
        return before, os.fstat(fd).st_size
    finally:
        os.close(fd)


def request_snapshot(trigger_dir=DEFAULTS["trigger_dir"], status_path=DEFAULTS["status_path"], wait=0):
    """Ask the root-owned snapshot service for a run. The caller needs no other privilege.

    With wait > 0, poll the public status file until a run that started after
    this request has finished, and report its outcome. Counters and sizes are
    compared, never clock readings.
    """
    import time
    from .offsite import read_status
    request = Path(trigger_dir) / "request"
    before, mark = _append_request(request, status_path)
    if wait <= 0:
        return {"requested": True}
    deadline = time.monotonic() + wait
    while time.monotonic() < deadline:
        status = read_status(status_path)
        outcome = request_outcome(status, before, mark)
        if outcome == "done":
            return {"requested": True, "completed": True, "ok": bool(status.get("ok")), "status": status}
        if outcome == "again":
            before, mark = _append_request(request, status_path)
        time.sleep(1)
    return {"requested": True, "completed": False, "ok": False}
