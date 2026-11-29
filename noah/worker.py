"""Reconcile an administrator-owned, dedicated CLI directory from an offline cache."""
import hashlib
import json
import os
import platform
import re
import shutil
import tempfile
from pathlib import Path

MODULES = ("codex", "claude", "devin")
ARCHES = {"amd64": "x86_64", "arm64": "aarch64"}


def parse_config(config):
    if not isinstance(config, dict) or set(config) != {"version", "arch", "modules"}:
        raise ValueError("invalid worker configuration")
    if type(config["version"]) is not int or config["version"] != 1 or config["arch"] not in ARCHES:
        raise ValueError("unsupported configuration version or architecture")
    modules = config["modules"]
    if not isinstance(modules, dict) or not set(modules).issubset(MODULES):
        raise ValueError("unknown CLI module")
    for entry in modules.values():
        if not isinstance(entry, dict) or set(entry) != {"version", "sha256"}:
            raise ValueError("expected version and sha256 for each module")
        if not re.fullmatch(r"[0-9][A-Za-z0-9.+-]{0,63}", entry["version"]):
            raise ValueError("invalid module version")
        if not re.fullmatch("[a-f0-9]{64}", entry["sha256"]):
            raise ValueError("invalid binary digest")
    return modules


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def reconcile(config, cache, dest, *, apply=False):
    modules = parse_config(config)
    results = {}
    for name in MODULES:
        target = dest / name
        if target.is_symlink() or (target.exists() and not target.is_file()):
            raise ValueError("unexpected entry in managed directory")
        if name not in modules:
            results[name] = "remove" if target.exists() else "absent"
            continue
        wanted = modules[name]["sha256"]
        results[name] = ("ready" if target.exists() and digest(target) == wanted
                         and (os.name == "nt" or target.stat().st_mode & 0o777 == 0o755)
                         else "install")
        if results[name] == "install" and digest(cache / wanted) != wanted:
            raise ValueError("artifact checksum mismatch")
    if apply:
        dest.mkdir(parents=True, exist_ok=True)
        for name, status in results.items():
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
    config = json.loads((base / "worker.json").read_text())
    parse_config(config)
    if platform.freedesktop_os_release().get("VERSION_ID") != "24.04" or platform.freedesktop_os_release().get("ID") != "ubuntu":
        raise SystemExit("supported worker image: Ubuntu 24.04")
    if platform.machine() != ARCHES[config["arch"]]:
        raise SystemExit("worker architecture mismatch")
    print(json.dumps(reconcile(config, base / "cache", base / "bin", apply=True)))
