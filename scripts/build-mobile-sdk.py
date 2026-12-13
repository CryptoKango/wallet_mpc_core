#!/usr/bin/env python3
"""Build the Android/iOS native cndt_host_* SDK. See docs/mobile-sdk-build.md."""
import argparse
import os
from pathlib import Path
import plistlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile

from mobile_targets import ANDROID, IOS, android_env, android_tools, ios_minimum, verify_target
from sdk_build import (HEADER, LIB, ROOT, cargo_library, digest, features_for, header_symbols,
                       publish, require, run, verify_header)

STATIC = "libcndt_mpc_host.a"
FRAMEWORK = "CndtMpcHost.xcframework"
PROBE = ROOT / "tests/interop/rv1106_version.c"


def compile_library(target, variables, android):
    print(f"Building {target}", flush=True)
    env = os.environ.copy()
    env.update(variables)
    kind, name = ("cdylib", LIB) if android else ("staticlib", STATIC)
    args = ["cargo", "rustc", "--release", "--locked", "-p", "mpc-host-ffi", "--lib",
            "--target", target, "--crate-type", kind, "--message-format=json-render-diagnostics"]
    if android:
        args += ["--", "-Clink-arg=-Wl,-soname," + LIB, "-Clink-arg=-Wl,-z,max-page-size=16384"]
    return cargo_library(run(*args, env=env), kind, name)


def check_exports(names, expected):
    actual = {s.lstrip("_") for s in names.splitlines() if s.lstrip("_").startswith("cndt_")}
    require(expected and actual == expected, f"C ABI 导出差异 {sorted(actual ^ expected)}")


def check_android(target, header, info, api):
    abi, elf_class, machine = ANDROID[target]
    require(len(header) >= 20 and header[:6] == b"\x7fELF" + bytes([elf_class, 1]) and
            struct.unpack_from("<HH", header, 16) == (3, machine), f"{abi} ELF 架构不符")
    needed = set(re.findall(r"\(NEEDED\).*?\[([^]]+)\]", info))
    require("libc.so" in needed and needed <= {"libc.so", "libdl.so", "libm.so", "liblog.so"},
            f"{abi} 发现非预期动态依赖 {sorted(needed)}")
    require(re.search(r"\(SONAME\).*?\[" + re.escape(LIB) + r"\]", info)
            and not re.search(r"\b(INTERP|RPATH|RUNPATH|TEXTREL)\b", info), f"{abi} 动态库加载信息异常")
    loads = re.findall(r"(?m)^\s*LOAD\s+.*?\s+(0x[\da-fA-F]+)\s*$", info)
    require(loads and all(int(value, 16) >= 16384 for value in loads), f"{abi} LOAD 段未按 16 KB 对齐")
    note = re.search(r"NT_ANDROID_TYPE_IDENT\s+description data: ((?:[\da-fA-F]{2} ){4})", info)
    require(note and int.from_bytes(bytes.fromhex(note[1]), "little") == int(api),
            f"{abi} Android API 标记与 {api} 不一致")


def android_package(pkg, work, expected):
    tools, revision, api = android_tools()
    records = [f"NDK={revision}", f"ANDROID_API_LEVEL={api}"]
    for target, (abi, _, _) in ANDROID.items():
        variables = android_env(target, tools, api)
        clang = variables["CC_" + target.replace("-", "_")]
        so = pkg / "jniLibs" / abi / LIB
        so.parent.mkdir(parents=True)
        shutil.copyfile(compile_library(target, variables, True), so)
        info = run(tools / "llvm-readelf", "-W", "-d", "-l", "-n", so)
        with so.open("rb") as f:
            check_android(target, f.read(20), info, api)
        check_exports(run(tools / "llvm-nm", "-D", "--defined-only", "-j", so), expected)
        run(clang, "-std=c99", "-I", pkg / "include", PROBE, so, "-o", work / abi)
        records.append(f"{target} {abi} C_LINK=ok")
        (pkg / f"{abi}.elf.txt").write_text(info + "\n")
    return records


def ios_slices(plist):
    entries = plist["AvailableLibraries"]
    require(len(entries) == 2, "需要 iOS 真机和模拟器两组库")
    result = {}
    for entry in entries:
        variant = entry.get("SupportedPlatformVariant", "device")
        require(entry["SupportedPlatform"] == "ios" and variant in ("device", "simulator"),
                "XCFramework 平台错误")
        sdk = "iphoneos" if variant == "device" else "iphonesimulator"
        expected = {arch for platform, arch in IOS.values() if platform == sdk}
        require(sdk not in result and set(entry["SupportedArchitectures"]) == expected
                and entry["LibraryPath"] == STATIC, f"{sdk} XCFramework 切片不完整")
        result[sdk] = entry
    return result


def ios_package(pkg, work, expected):
    records = [run("xcodebuild", "-version"), "LINK=-liconv"]
    libraries = {}
    for target in IOS:
        libraries[target] = compile_library(target, {"IPHONEOS_DEPLOYMENT_TARGET": ios_minimum(target)}, False)
    sim = work / "simulator" / STATIC
    sim.parent.mkdir()
    run("xcrun", "lipo", "-create", libraries["aarch64-apple-ios-sim"],
        libraries["x86_64-apple-ios"], "-output", sim)
    headers = pkg / "include"
    (headers / "module.modulemap").write_text('module CndtMpcHost {\n  header "' + HEADER +
                                               '"\n  link "iconv"\n  export *\n}\n')
    framework = pkg / FRAMEWORK
    run("xcodebuild", "-create-xcframework", "-library", libraries["aarch64-apple-ios"],
        "-headers", headers, "-library", sim, "-headers", headers, "-output", framework)
    slices = ios_slices(plistlib.loads((framework / "Info.plist").read_bytes()))
    for target, (sdk, arch) in IOS.items():
        entry = slices[sdk]
        folder = framework / entry["LibraryIdentifier"]
        inc = folder / entry["HeadersPath"]
        for filename in (HEADER, "module.modulemap"):
            require(digest(inc / filename) == digest(headers / filename), f"{sdk} 头文件不一致")
        minimum = ios_minimum(target)
        triple = f"{arch}-apple-ios{minimum}" + ("-simulator" if sdk == "iphonesimulator" else "")
        exe = work / target
        # Link each public function, even when the C program uses only version queries.
        run("xcrun", "--sdk", sdk, "clang", "-target", triple, "-I", inc, PROBE,
            *(f"-Wl,-u,_{s}" for s in sorted(expected)), folder / STATIC, "-liconv", "-o", exe)
        check_exports(run("xcrun", "nm", "-gjU", exe), expected)
        records.append(f"{target} {triple} SDK={run('xcrun', '--sdk', sdk, '--show-sdk-version')} C_LINK=ok")
    return records


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("platform", choices=("android", "ios", "all"), nargs="?", default="all")
    parser.add_argument("--check", action="store_true", help="仅检查当前平台的构建条件")
    args = parser.parse_args()
    os.chdir(ROOT)
    require(os.getenv("CNDT_DEMO_SHARE_VIEW", "0") == "0", "正式 SDK 不允许 CNDT_DEMO_SHARE_VIEW")
    platforms = ["android", "ios"] if args.platform == "all" else [args.platform]
    version = run("./scripts/sdk-version.py", "--check")
    rustc = run(os.getenv("RUSTC", "rustc"), "-vV")
    pin = re.search(r'channel\s*=\s*"([^"]+)"', Path("rust-toolchain.toml").read_text())[1]
    require(f"release: {pin}" in rustc.splitlines(), f"需要 Rust {pin}")
    dist = ROOT / "dist"
    if not args.check:
        dist.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="mobile-", dir=None if args.check else dist) as tmp:
        work = Path(tmp).resolve()
        verify_header(work)
        expected = header_symbols((work / HEADER).read_text())
        features = {}
        for platform in platforms:
            targets = ANDROID if platform == "android" else IOS
            if platform == "android":
                tools, _, api = android_tools()
            for target in targets:
                verify_target(target)
                if target in ANDROID:
                    android_env(target, tools, api)
                features[target] = features_for(target)
                print(f"OK {target}", flush=True)
        if args.check:
            return
        packages = []
        for platform in platforms:
            pkg = work / f"cndt-mpc-{platform}-{version}"
            (pkg / "include").mkdir(parents=True)
            shutil.copyfile(work / HEADER, pkg / "include" / HEADER)
            records = [f"SDK={version}", "ABI=1", "PROFILE=release", "DEVICE_TEST=not-run",
                       "Cargo.lock SHA256=" + digest(Path("Cargo.lock")), rustc, run("cargo", "-V")]
            if platform == "android":
                records += android_package(pkg, work, expected)
                targets = ANDROID
            else:
                records += ios_package(pkg, work, expected)
                targets = IOS
            (pkg / "BUILD.txt").write_text("\n".join(records) + "\n")
            (pkg / "SDK_VERSION").write_text(version + "\n")
            (pkg / "FEATURES.txt").write_text("".join(f"[{t}]\n{features[t]}\n" for t in targets))
            packages.append(pkg)
        for pkg in packages:
            publish(pkg, dist)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        sys.exit(f"手机 SDK 构建未完成: {error}")
