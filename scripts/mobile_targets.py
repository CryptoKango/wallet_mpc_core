"""Target metadata and host tool discovery shared by mobile builds."""
import os
from pathlib import Path
import platform
import re
import shutil

from sdk_build import require, run

# Rust target -> Android ABI, ELF class and e_machine.
ANDROID = {
    "aarch64-linux-android": ("arm64-v8a", 2, 183),
    "armv7-linux-androideabi": ("armeabi-v7a", 1, 40),
    "x86_64-linux-android": ("x86_64", 2, 62),
}
IOS = {
    "aarch64-apple-ios": ("iphoneos", "arm64"),
    "aarch64-apple-ios-sim": ("iphonesimulator", "arm64"),
    "x86_64-apple-ios": ("iphonesimulator", "x86_64"),
}
NDK_VERSION = "28.2.13676358"


def android_tools():
    system = platform.system()
    require(system in ("Darwin", "Linux"), "Android 构建需要 macOS 或 Linux NDK")
    default = "Library/Android/sdk" if system == "Darwin" else "Android/Sdk"
    sdk = os.getenv("ANDROID_HOME") or os.getenv("ANDROID_SDK_ROOT") or Path.home() / default
    ndk = Path(os.getenv("ANDROID_NDK_HOME") or Path(sdk) / "ndk" / NDK_VERSION).resolve()
    host = "darwin-x86_64" if system == "Darwin" else "linux-x86_64"
    tools = ndk / "toolchains/llvm/prebuilt" / host / "bin"
    require(tools.is_dir(), f"找不到 {tools}，请设置 ANDROID_NDK_HOME")
    revision = re.search(r"(?m)^Pkg.Revision\s*=\s*([\d.]+)", (ndk / "source.properties").read_text())
    require(revision, "无法读取 NDK 版本")
    api = os.getenv("ANDROID_API_LEVEL", "24")
    require(re.fullmatch(r"[1-9][0-9]*", api), "ANDROID_API_LEVEL 必须是正整数")
    return tools, revision[1], api


def android_env(target, tools, api):
    clang = tools / (target.replace("armv7-", "armv7a-") + api + "-clang")
    for path in (clang, tools / "llvm-ar", tools / "llvm-readelf", tools / "llvm-nm"):
        require(os.access(path, os.X_OK), f"缺少 NDK 工具 {path}，请检查 API 及 NDK")
    key = target.replace("-", "_")
    return {"CC_" + key: str(clang), "AR_" + key: str(tools / "llvm-ar"),
            "CARGO_TARGET_" + key.upper() + "_LINKER": str(clang)}


def ios_minimum(target):
    requested = os.getenv("IPHONEOS_DEPLOYMENT_TARGET", "13.0")
    require(re.fullmatch(r"[1-9][0-9]*\.[0-9]+", requested), "iOS 最低版本格式应为 13.0 等")
    version = tuple(map(int, requested.split(".")))
    require(version >= (13, 0), "本打包配置的 iOS 最低版本为 13.0")
    if target == "aarch64-apple-ios-sim" and version < (14, 0):
        return "14.0"
    return requested


def verify_target(target):
    libdir = Path(run(os.getenv("RUSTC", "rustc"), "--print", "target-libdir", "--target", target))
    require(any(libdir.glob("libstd-*.rlib")), f"缺少 Rust 目标，请运行 rustup target add {target}")
    if target in IOS:
        require(shutil.which("xcrun") and shutil.which("xcodebuild"), "iOS 构建需要完整 Xcode")
        run("xcrun", "--sdk", IOS[target][0], "--find", "clang")
        ios_minimum(target)
