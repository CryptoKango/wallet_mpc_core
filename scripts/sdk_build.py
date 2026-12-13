"""Shared build checks and staging for packages exposing the host C ABI."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile

ROOT = Path(__file__).resolve().parents[1]
LIB = "libcndt_mpc_host.so"
HEADER = "cndt_mpc_host.h"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def run(*args, stdin=None, env=None):
    return subprocess.run(args, input=stdin, stdout=subprocess.PIPE, text=True,
                          env=env, check=True, cwd=ROOT).stdout.strip()


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_header(work):
    generator = os.getenv("CBINDGEN", "target/sdk-tools/bin/cbindgen")
    if not shutil.which(generator) or run(generator, "--version") != "cbindgen 0.29.2":
        raise ValueError("请安装 cbindgen 0.29.2 或设置 CBINDGEN")
    run(generator, "--config", "crates/mpc-host-ffi/cbindgen.toml",
        "--crate", "mpc-host-ffi", "--output", work / HEADER)
    require((work / HEADER).read_bytes() == (Path("include") / HEADER).read_bytes(),
            "C 头文件与当前 Rust 导出不一致")


def features_for(target):
    features = run("cargo", "tree", "--locked", "--target", target, "-p", "mpc-host-ffi",
                   "-e", "normal,build", "--prefix", "none", "--format", "{p} [{f}]").replace(str(ROOT), ".")
    require("demo-share-view" not in features, "禁止打包明文查看功能")
    return features


def header_symbols(declarations):
    return set(re.findall(r"\b(cndt_host_\w+)\s*\(", declarations))


def cargo_library(messages, kind="cdylib", name=LIB):
    """Use this invocation's artifact, including when Cargo reuses a fresh build."""
    paths = []
    for line in messages.splitlines():
        item = json.loads(line)
        if item.get("reason") == "compiler-artifact":
            require("demo-share-view" not in item["features"], "构建启用了明文查看功能")
            if (item["target"]["name"] == "cndt_mpc_host" and
                    kind in item["target"]["crate_types"] and not item["profile"]["test"]):
                paths.extend(Path(p) for p in item["filenames"] if Path(p).name == name)
    require(len(paths) == 1, "Cargo 未返回唯一的目标库")
    return paths[0]


def publish(pkg, dist):
    (pkg / "SHA256SUMS").write_text("".join(
        f"{digest(p)}  {p.relative_to(pkg)}\n" for p in sorted(pkg.rglob("*")) if p.is_file()))
    archive = pkg.parent / (pkg.name + ".tar.gz")
    with tarfile.open(archive, "w:gz") as out:
        out.add(pkg, arcname=pkg.name)
    checksum = archive.parent / (archive.name + ".sha256")
    checksum.write_text(f"{digest(archive)}  {archive.name}\n")
    archive.replace(dist / archive.name)
    checksum.replace(dist / checksum.name)
    print(dist / archive.name)
