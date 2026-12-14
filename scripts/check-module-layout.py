#!/usr/bin/env python3
"""Check the workspace's file layout and thin Rust module entry points."""
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
VIS = r"pub(?:\([^)]*\))?\s+"
DECLARATION = re.compile(rf"(?:{VIS})?mod\s+\w+;")
REEXPORT = re.compile(rf"{VIS}use\s+[\w\s:{{}},]+;")


def check_entry(path):
    """Check rustfmt-formatted entry declarations, including grouped re-exports."""
    pending = ""
    for number, line in enumerate(path.read_text().splitlines(), 1):
        line = line.partition("//")[0].strip()
        if not line or line.startswith(("#[", "#![")):
            continue
        pending += " " + line
        if not pending.endswith(";"):
            continue
        if not (DECLARATION.fullmatch(pending.strip()) or REEXPORT.fullmatch(pending.strip())):
            yield f"{path}:{number}: 入口只允许模块声明和显式再导出"
        pending = ""
    if pending:
        yield f"{path}: 请将类型、实现或宏移入具名文件"


def check_file(path, roots):
    """Cargo targets are entry points even when their source lives in a directory."""
    if path.name in ("lib.rs", "mod.rs"):
        yield from check_entry(path)
    elif path not in roots and re.search(rf"(?m)^\s*(?:{VIS})?mod\s+\w+;", path.read_text()):
        yield f"{path}: 文件子模块应由 {path.stem}/mod.rs 管理"
    if path.with_suffix("").is_dir():
        yield f"{path}: 模块入口与同名目录并存"
    if re.search(r"(?m)^\s*#\[path\s*=", path.read_text()):
        yield f"{path}: 请使用目录模块代替 #[path]"


def main():
    workspace = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--no-deps", "--locked", "--format-version", "1"], cwd=ROOT))
    roots = {Path(t["src_path"]) for p in workspace["packages"] for t in p["targets"]}
    files = set(roots)
    for p in workspace["packages"]:
        for folder in ("src", "tests", "examples", "benches"):
            files.update((Path(p["manifest_path"]).parent / folder).rglob("*.rs"))
    errors = []
    for path in sorted(files):
        errors.extend(check_file(path, roots))
    for folder in sorted({p.parent for p in files}):
        if not any(p.parent == folder for p in roots) and not (folder / "mod.rs").is_file():
            errors.append(f"{folder}: 缺少 mod.rs")
    if errors:
        sys.exit("\n".join(errors))
    print(f"OK: {len(workspace['packages'])} crates, {len(files)} Rust files, "
          f"{sum(p.name == 'mod.rs' for p in files)} mod.rs")


if __name__ == "__main__":
    main()
