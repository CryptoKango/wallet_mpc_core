"""Build only the Flutter lab bridge and optional desktop peer."""
import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

from mobile_targets import ANDROID, IOS, android_env, android_tools, ios_minimum, verify_target
from sdk_build import ROOT, digest, require, run

DESKTOP = {"aarch64-apple-darwin", "x86_64-apple-darwin", "aarch64-unknown-linux-gnu",
           "x86_64-unknown-linux-gnu"}


def targets_for(request, host):
    groups = {"android": list(ANDROID), "ios": list(IOS), "host": [host]}
    groups["all"] = [host, *ANDROID, *(IOS if host.endswith("apple-darwin") else [])]
    targets = list(dict.fromkeys(t for arg in request or ["all"] for t in groups.get(arg, [arg])))
    for target in targets:
        require(target in ANDROID or target in IOS or target in DESKTOP, f"不支持的目标 {target}")
    return targets


def profile(value):
    require(value in ("0", "1"), "CNDT_DEMO_SHARE_VIEW 必须为 0 或 1")
    root = Path(os.getenv("CARGO_TARGET_DIR", "target"))
    if value == "1":
        return "demo-share-view", Path("dist/mpc-phone-example-inspection/native"), root / "inspection"
    return "standard", Path("dist/mpc-phone-example/native"), root


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="预检，不编译或更新版本")
    parser.add_argument("targets", nargs="*", help="android, ios, host, all 或 Rust 目标")
    args = parser.parse_args()
    os.chdir(ROOT)
    flavor, out, build = profile(os.getenv("CNDT_DEMO_SHARE_VIEW", "0"))
    host = re.search(r"(?m)^host: (.+)$", run("rustc", "-vV"))[1]
    targets = targets_for(args.targets, host)
    envs = {}
    for target in targets:
        verify_target(target)
        variables = {}
        if target in ANDROID:
            tools, _, api = android_tools()
            variables = android_env(target, tools, api)
        elif target in IOS:
            variables["IPHONEOS_DEPLOYMENT_TARGET"] = ios_minimum(target)
        envs[target] = dict(os.environ, CARGO_TARGET_DIR=str(build), **variables)
        print(f"OK {target} ({flavor})", flush=True)
    run("./scripts/generate-phone-header.sh", "--verify")
    if args.check:
        run("./scripts/sdk-version.py", "--check")
        return
    version = run("./scripts/sdk-version.py")
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
        stage = Path(tmp)
        for target in targets:
            ext = "dylib" if "-apple-" in target else "so"
            files = ["libmpc_phone_demo." + ext]
            cmd = ["cargo", "build", "--locked", "--release", "--target", target,
                   "-p", "mpc_phone_demo", "--lib", "--no-default-features"]
            if flavor == "demo-share-view":
                cmd += ["--features", flavor]
            if target in DESKTOP:
                cmd += ["--bin", "hardware-a"]
                files.append("hardware-a")
            run(*cmd, env=envs[target])
            folder = stage / target
            folder.mkdir()
            for name in files:
                shutil.copy2(build / target / "release" / name, folder / name)
            (folder / "SDK_VERSION").write_text(version + "\n")
            (folder / "BUILD_PROFILE").write_text(flavor + "\n")
            (folder / "SHA256SUMS").write_text("".join(
                f"{digest(folder / f)}  {f}\n" for f in files + ["SDK_VERSION", "BUILD_PROFILE"]))
        (stage / "include").mkdir()
        shutil.copyfile("include/cndt_mpc_phone_demo.h", stage / "include/cndt_mpc_phone_demo.h")
        # Do not touch the other targets when refreshing just one platform.
        for folder in stage.iterdir():
            dest = out / folder.name
            dest.mkdir(exist_ok=True)
            for path in folder.iterdir():
                path.replace(dest / path.name)
    print(f"Artifacts: {out.resolve()}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"Flutter 联调包构建未完成: {error}")
