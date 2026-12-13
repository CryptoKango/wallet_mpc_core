#!/usr/bin/env python3
"""Cross-build the RV1106 Linux host library. See docs/rv1106-so-build.md."""
import argparse
import os
from pathlib import Path
import re
import shlex
import shutil
import struct
import subprocess
import sys
import tempfile

from sdk_build import (HEADER, LIB, ROOT, cargo_library, digest, features_for, header_symbols,
                       publish, require, run, verify_header)

TARGET = "armv7-unknown-linux-uclibceabihf"
PREFIX = "arm-rockchip830-linux-uclibcgnueabihf-"
CARGO_ARGS = ["--locked", "--target", TARGET, "-p", "mpc-host-ffi"]


def check_inputs(work):
    """Check independent prerequisites together, even before receiving the BSP."""
    version = run("./scripts/sdk-version.py", "--check")
    rustc = os.getenv("RUSTC", "rustc")
    rust_version = run(rustc, "-vV")
    pin = re.search(r'channel\s*=\s*"([^"]+)"', Path("rust-toolchain.toml").read_text())[1]
    require(f"release: {pin}" in rust_version.splitlines(), f"需要 Rust {pin}")
    rustflags = ["-Ctarget-cpu=cortex-a7"]
    if os.getenv("RV1106_RUST_SYSROOT"):
        rustflags.append("--sysroot=" + str(Path(os.environ["RV1106_RUST_SYSROOT"]).resolve()))
    libdir = Path(run(rustc, "--target", TARGET, *rustflags, "--print", "target-libdir"))
    errors = []
    if not any(libdir.glob("libstd-*.rlib")):
        errors.append(f"缺少 {TARGET} Rust std，检查 RV1106_RUST_SYSROOT 或自建工具链 ({libdir})")
    prefix = os.getenv("CROSS_COMPILE") or PREFIX
    for tool in ("gcc", "ar", "readelf"):
        if not shutil.which(prefix + tool):
            errors.append(f"找不到 {prefix + tool}，检查 CROSS_COMPILE")
    try:
        verify_header(work)
    except ValueError as error:
        errors.append(str(error))
    features = features_for(TARGET)
    require(not errors, "\n".join(errors))
    return version, rustc, rust_version, rustflags, prefix, features


def cross_config(prefix, rustflags):
    """Keep the C sysroot out of rustc's --sysroot and target flags off host build scripts."""
    cc = os.path.abspath(shutil.which(prefix + "gcc"))
    machine = run(cc, "-dumpmachine")
    require(re.fullmatch(r"arm[\w.-]*linux-uclibc\w*eabihf", machine),
            f"交叉编译器目标不是 ARM uClibc hard-float: {machine}")
    root = os.getenv("RV1106_SYSROOT") or run(cc, "-print-sysroot")
    require(root and Path(root).is_dir() and Path(root).resolve() != Path("/"),
            "请设置有效的 RV1106_SYSROOT，不能使用宿主根目录")
    sysroot = str(Path(root).resolve())
    cflags = shlex.split(os.getenv("RV1106_CFLAGS", "-mcpu=cortex-a7 -mfloat-abi=hard"))
    ldflags = shlex.split(os.getenv("RV1106_LDFLAGS", ""))
    require(not any("sysroot" in arg for arg in cflags + ldflags),
            "请仅通过 RV1106_SYSROOT 指定 C sysroot")
    cflags += ["--sysroot=" + sysroot, "-fPIC"]
    run(cc, *cflags, "-E", "-x", "c", "-", stdin="""
#include <features.h>
#if !defined(__UCLIBC__) || __UCLIBC_MAJOR__ != 1 || __UCLIBC_MINOR__ != 0 || __UCLIBC_SUBLEVEL__ != 31
#error Expected uClibc-ng 1.0.31
#endif
#if !defined(__ARM_PCS_VFP) || !defined(__ARM_ARCH_7A__) || !defined(__ARMEL__)
#error Expected ARMv7-A little-endian hard-float
#endif
""")
    # GCC also needs the CPU/ABI flags when selecting multilib startup objects.
    link = [a for a in cflags if a.startswith(("-m", "--sysroot="))]
    rustflags = [*rustflags, "-Clinker=" + cc,
                 *("-Clink-arg=" + a for a in link + ldflags + ["-Wl,-z,defs", "-Wl,-soname," + LIB])]
    env = os.environ.copy()
    for name in ("CC", "AR", "CFLAGS", "ARFLAGS", "LDFLAGS", "RUSTFLAGS"):
        for key in (name, "TARGET_" + name, name + "_" + TARGET, name + "_" + TARGET.replace("-", "_")):
            env.pop(key, None)
    key = TARGET.replace("-", "_")
    env.update({"CC_" + key: cc, "AR_" + key: os.path.abspath(shutil.which(prefix + "ar")),
                "CFLAGS_" + key: shlex.join(cflags), "CC_SHELL_ESCAPED_FLAGS": "1",
                "CARGO_TARGET_" + key.upper() + "_LINKER": cc,
                "CARGO_ENCODED_RUSTFLAGS": "\x1f".join(rustflags)})
    return cc, cflags, ldflags, rustflags, env


def validate_elf(header, info, symbols, declarations):
    """Check binary ELF fields independently of the readelf display language."""
    require(len(header) >= 52 and header[:6] == b"\x7fELF\x01\x01" and
            struct.unpack_from("<HH", header, 16) == (3, 40) and
            struct.unpack_from("<I", header, 36)[0] & 0xff000600 == 0x05000400,
            "需要 ELF32 小端 ARM ET_DYN EABI5 hard-float")
    require(re.search(r"(?:Tag_CPU_arch:\s*v7|TagName: CPU_arch\s+Description: ARM v7)\b", info),
            "缺少 ARMv7 架构属性")
    require(not re.search(r"\b(INTERP|RPATH|RUNPATH|TEXTREL)\b", info),
            "动态库不允许解释器、内嵌搜索路径或文本重定位")
    needed = re.findall(r"\(NEEDED\).*?\[([^]]+)\]", info)
    require(len(set(needed) & {"libc.so.0", "libc.so.1"}) == 1 and not any(
        "/" in name or "musl" in name or name in ("libc.so", "libc.so.6") for name in needed),
        f"动态依赖不匹配 uClibc: {needed}")
    require(re.search(r"\(SONAME\).*?\[" + re.escape(LIB) + r"\]", info), "SONAME 不匹配")
    expected = header_symbols(declarations)
    exported = set(re.findall(r"\bFUNC\s+GLOBAL\s+DEFAULT\s+\d+\s+(cndt_\w+)\b", symbols))
    require(expected and expected == exported, f"C ABI 导出差异: {sorted(expected ^ exported)}")


def build(work, check_only):
    version, rustc, rust_version, flags, prefix, features = check_inputs(work)
    cc, cflags, ldflags, flags, env = cross_config(prefix, flags)
    # Link a tiny cdylib to catch mismatched rustc/std, startup objects and linker flags early.
    run(rustc, "--target", TARGET, *flags, "--crate-type", "cdylib", "-", "-o", work / "probe.so",
        stdin='#[no_mangle] pub extern "C" fn probe() -> usize { std::mem::size_of::<usize>() }')
    if check_only:
        print(f"SDK {version} / {TARGET} 环境检查通过。尚未构建 SDK 或上板。")
        return
    messages = run("cargo", "rustc", *CARGO_ARGS, "--release", "--lib", "--crate-type", "cdylib",
                   "--message-format=json-render-diagnostics", env=env)
    pkg = work / f"cndt-mpc-rv1106-{version}-{TARGET}"
    for folder in ("include", "lib", "examples"):
        (pkg / folder).mkdir(parents=True)
    so = pkg / "lib" / LIB
    shutil.copyfile(cargo_library(messages), so)
    shutil.copyfile(work / HEADER, pkg / "include" / HEADER)
    info = run(prefix + "readelf", "-W", "-h", "-l", "-d", "-A", so)
    symbols = run(prefix + "readelf", "-W", "--dyn-syms", so)
    with so.open("rb") as stream:
        validate_elf(stream.read(52), info, symbols, (work / HEADER).read_text())
    example = pkg / "examples/rv1106_version.c"
    shutil.copyfile("tests/interop/rv1106_version.c", example)
    executable = pkg / "examples/rv1106-version"
    run(cc, *cflags, "-std=c99", "-I", pkg / "include", example, *ldflags,
        "-Wl,--no-allow-shlib-undefined", so, "-o", executable)
    loader = run(prefix + "readelf", "-W", "-l", "-d", executable)
    require("ld-uClibc" in loader and f"[{LIB}]" in loader and
            any(f"[{lib}]" in info and f"[{lib}]" in loader for lib in ("libc.so.0", "libc.so.1")),
            "C 示例加载器、libc 或 SDK 依赖不匹配")
    (pkg / "ELF.txt").write_text(info + "\n" + symbols + "\n\nrv1106-version\n" + loader + "\n")
    (pkg / "FEATURES.txt").write_text(features + "\n")
    (pkg / "SDK_VERSION").write_text(version + "\n")
    (pkg / "BUILD.txt").write_text(
        f"SDK={version}\nABI=1\nTARGET={TARGET}\nPROFILE=release\nBOARD_TEST=not-run\n"
        f"Cargo.lock SHA256={digest(Path('Cargo.lock'))}\n{rust_version}\n{run('cargo', '-V')}\n"
        f"{run(cc, '--version').splitlines()[0]}\n{run(cc, '-dumpmachine')}\nuClibc-ng=1.0.31\n"
        f"CFLAGS={shlex.join(cflags)}\nLDFLAGS={shlex.join(ldflags)}\nRUSTFLAGS={shlex.join(flags)}\n")
    publish(pkg, Path("dist"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="仅检查依赖、目标和最小链接，不打包")
    args = parser.parse_args()
    os.chdir(ROOT)
    os.environ["LC_ALL"] = "C"
    dist = Path("dist")
    if not args.check:
        dist.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="rv1106-", dir=None if args.check else dist) as tmp:
        build(Path(tmp).resolve(), args.check)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"RV1106 构建未完成: {error}\n请参阅 docs/rv1106-so-build.md")
