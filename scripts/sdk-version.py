#!/usr/bin/env python3
"""Synchronize the workspace patch version with the last finalized SDK source tree."""
import argparse
import fcntl
import hashlib
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
STATE = ROOT / "sdk-version.json"
MANIFEST = ROOT / "Cargo.toml"
# Match only the version in [workspace.package], never rust-version or a dependency.
VERSION = re.compile(r'(?m)(^\[workspace\.package\][^\[]*?^version\s*=\s*")(\d+\.\d+\.\d+)(")')


def fingerprint(manifest):
    """Hash SDK implementation paths and content independently of checkout and target."""
    files = [MANIFEST, ROOT / "rust-toolchain.toml", ROOT / "Cargo.lock"]
    files.extend((ROOT / "include").glob("*.h"))
    files.extend((ROOT / "bindings/dart/lib").rglob("*.dart"))
    for package in [*sorted((ROOT / "crates").glob("*/Cargo.toml")),
                    ROOT / "tools/mpc-phone-demo/Cargo.toml"]:
        files.append(package)
        directory = package.parent
        if (directory / "build.rs").is_file():
            files.append(directory / "build.rs")
        files.extend((directory / "src").rglob("*.rs"))

    digest = hashlib.sha256()
    for path in sorted(files):
        data = VERSION.sub(r'\g<1>PATCH\3', manifest).encode() if path == MANIFEST else path.read_bytes()
        if path.name == "Cargo.lock":
            # Normalize only local workspace versions. All upstream versions, checksums
            # and dependency edges participate in the fingerprint.
            packages = data.split(b"[[package]]")
            for i, package in enumerate(packages):
                if b'\nsource = ' not in package and re.search(rb'(?m)^name = "mpc[-_]', package):
                    packages[i] = re.sub(rb'(?m)^version = "[^"]+"$', b'version = "PATCH"', package)
            data = b"[[package]]".join(packages)
        digest.update(path.relative_to(ROOT).as_posix().encode() + b"\0")
        digest.update(hashlib.sha256(data).digest())
    return digest.hexdigest()


def replace(path, data):
    """Atomically publish text; an interrupted sync can resume from its recorded version."""
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as out:
        tmp = Path(out.name)
        try:
            out.write(data)
            out.flush()
            os.chmod(tmp, path.stat().st_mode & 0o777 if path.exists() else 0o644)
            os.replace(tmp, path)
        finally:
            if tmp.exists():
                tmp.unlink()


def synchronize(check):
    manifest = MANIFEST.read_text()
    match = VERSION.search(manifest)
    if not match:
        raise SystemExit("Expected a numeric major.minor.patch in [workspace.package].")
    current = match[2]
    state = json.loads(STATE.read_text())
    previous = state["version"]
    digest = fingerprint(manifest)
    if digest == state["sha256"] and current == previous:
        return current
    if check:
        raise SystemExit("SDK inputs changed. Run ./scripts/sdk-version.py before submitting.")
    needs_bump = current == previous
    if needs_bump:
        major, minor, patch = previous.split(".")
        current = f"{major}.{minor}.{int(patch) + 1}"
        replace(MANIFEST, manifest[:match.start(2)] + current + manifest[match.end(2):])
    elif tuple(map(int, current.split("."))) < tuple(map(int, previous.split("."))):
        raise SystemExit("Workspace version is older than sdk-version.json.")
    # Cargo owns its lockfile. Advance the checkpoint last, so retrying after an
    # interrupted Cargo command uses the version already written to the manifest.
    try:
        subprocess.run(["cargo", "update", "--workspace"], cwd=ROOT, check=True)
    except (OSError, subprocess.CalledProcessError):
        if needs_bump:
            replace(MANIFEST, manifest)
        raise
    digest = fingerprint(MANIFEST.read_text())
    replace(STATE, json.dumps({"version": current, "sha256": digest}, indent=2) + "\n")
    return current


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="report a pending change without bumping")
    args = parser.parse_args()
    # One lock per checkout, including simultaneous Android, iOS and host packagers.
    lock = ROOT / "target/sdk-version.lock"
    lock.parent.mkdir(exist_ok=True)
    with lock.open("a") as stream:
        fcntl.flock(stream, fcntl.LOCK_EX)
        print(synchronize(args.check))
