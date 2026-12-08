"""Build an offline installation kit for Linux hosts.

The kit holds the committed source, the locked dependency wheels for the
selected Python versions and architectures, an installer and SHA256SUMS. Keep
a copy next to the off-site store so a replacement host can install Noah
without reaching GitHub or PyPI. The printed fingerprint (SHA-256 of
SHA256SUMS) belongs in a trusted place outside the kit; install.sh refuses to
run without it. Run from a clean checkout:

    python scripts/make_kit.py OUT --python 3.12 --python 3.14 --arch x86_64
"""
import argparse
import hashlib
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PLATFORMS = {"x86_64": ["manylinux_2_28_x86_64", "manylinux_2_17_x86_64", "manylinux2014_x86_64"],
             "aarch64": ["manylinux_2_28_aarch64", "manylinux_2_17_aarch64", "manylinux2014_aarch64"]}


def run(*args, **kwargs):
    return subprocess.run(list(args), check=True, **kwargs)


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("out", type=Path)
    parser.add_argument("--python", action="append", required=True, help="target CPython version, e.g. 3.12")
    parser.add_argument("--arch", action="append", choices=sorted(PLATFORMS), required=True)
    a = parser.parse_args(argv)
    if a.out.exists():
        raise SystemExit("output directory must not exist")
    if run("git", "status", "--porcelain", cwd=ROOT, capture_output=True).stdout.strip():
        raise SystemExit("commit or stash changes first; the kit is built from HEAD")
    commit = run("git", "rev-parse", "HEAD", cwd=ROOT, capture_output=True).stdout.decode().strip()
    wheels = a.out / "wheels"
    wheels.mkdir(parents=True)
    with tempfile.TemporaryDirectory() as work:
        requirements = Path(work) / "requirements.txt"
        exported = run("uv", "export", "--locked", "--no-dev", "--no-emit-project", "--format", "requirements-txt",
                       cwd=ROOT, capture_output=True).stdout
        requirements.write_bytes(exported)
        for version in a.python:
            tag = "cp" + version.replace(".", "")
            for arch in a.arch:
                platform_args = [x for p in PLATFORMS[arch] for x in ("--platform", p)]
                run(sys.executable, "-m", "pip", "download", "--quiet", "--no-deps", "--require-hashes",
                    "--only-binary=:all:", "--implementation", "cp", "--python-version", version,
                    "--abi", tag, "--abi", "abi3", "--abi", "none", *platform_args,
                    "-r", str(requirements), "-d", str(wheels))
    with open(a.out / "many-noah-src.tar.gz", "wb") as stream:
        run("git", "archive", "--format=tar.gz", "--prefix=many_noah_src/", commit, "many_noah", "LICENSE",
            "README.md", "docs", cwd=ROOT, stdout=stream)
    (a.out / "install.sh").write_bytes(run("git", "show", f"{commit}:scripts/kit-install.sh", cwd=ROOT,
                                          capture_output=True).stdout)
    (a.out / "COMMIT").write_text(commit + "\n", encoding="ascii")
    sums = []
    for path in sorted(p for p in a.out.rglob("*") if p.is_file()):
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        sums.append(f"{digest}  {path.relative_to(a.out).as_posix()}\n")
    (a.out / "SHA256SUMS").write_text("".join(sums), encoding="ascii", newline="\n")
    fingerprint = hashlib.sha256((a.out / "SHA256SUMS").read_bytes()).hexdigest()
    print(f"kit {commit} with {len(list(wheels.iterdir()))} wheels in {a.out}")
    # Record this value outside the kit (for example next to the trust file); install.sh requires it.
    print(f"fingerprint {fingerprint}")


if __name__ == "__main__":
    main()
