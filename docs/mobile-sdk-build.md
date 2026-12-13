# Android 与 iOS 原生 SDK 构建

[手机 SDK 构建脚本](../scripts/build-mobile-sdk.py) 从 `mpc-host-ffi` 编译手机 B 的原生库，与 [RV1106 版本](rv1106-so-build.md) 共用 `cndt_mpc_host.h` 和 C ABI 1。Rust 源码只在本仓库编译。手机工程集成二进制和头文件，按[主机 SDK 接入规范](host-sdk.md)调用 `cndt_host_*`。

## 在仓库根目录运行

```sh
# 同时检查两个平台，缺少依赖时退出
./scripts/build-mobile-sdk.py all --check

# 同时打包，或按需选择下方其中一个平台
./scripts/build-mobile-sdk.py all
./scripts/build-mobile-sdk.py android
./scripts/build-mobile-sdk.py ios
```

各平台均支持 `--check`。选择 `android` 时无需 Xcode，选择 `ios` 时无需 Android SDK。预检核对 SDK 版本、Rust 工具链、目标标准库、对应平台工具、C 头文件和依赖功能。构建时使用 Cargo.lock 和 release 模式。同批构建共享 SDK 版本。若改过 SDK 源码，请先执行 `./scripts/sdk-version.py`。

## 构建环境

- 需要 Python 3.9 以上、仓库指定的 Rust 1.99.1、cbindgen 0.29.2。可设置 `CBINDGEN` 指向已有程序。首次准备时按所选平台安装目标。
- Android 可在 macOS 或 Linux 构建。默认 NDK 28.2.13676358，API 24。优先读取 `ANDROID_NDK_HOME`，也可以用 `ANDROID_HOME` 或 `ANDROID_SDK_ROOT` 指向安装了该 NDK 的 SDK 目录。通过 `ANDROID_API_LEVEL` 调整 API，需与 App 的最低系统版本和 NDK 编译器匹配。
- iOS 需要安装完整 Xcode 和 iPhoneOS、iPhoneSimulator SDK 的 Mac。默认 iPhone 和 x86_64 模拟器使用 iOS 13.0，arm64 模拟器使用 14.0。可用 `IPHONEOS_DEPLOYMENT_TARGET=15.0` 等值提高最低版本。脚本不修改全局工具链设置。

```sh
cargo install --locked --version 0.29.2 --root target/sdk-tools cbindgen
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
rustup target add aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios
```

## 交付与接入

构建成功后脚本打印归档路径。各包提供 `include/cndt_mpc_host.h`、`SDK_VERSION`、`BUILD.txt`、`FEATURES.txt` 和 `SHA256SUMS`。跨端联调前请确认两端版本和会话协议一致。在 macOS 上可按以下方式核验并解包，Linux 可把 `shasum -a 256` 换为 `sha256sum`。

```sh
platform=android  # 或 ios
name="cndt-mpc-$platform-$(./scripts/sdk-version.py --check)"
(cd dist && shasum -a 256 -c "$name.tar.gz.sha256" &&
 tar -xzf "$name.tar.gz" && cd "$name" && shasum -a 256 -c SHA256SUMS)
```

### Android

将包内 `jniLibs/` 中所需的 ABI 子目录复制到 Android 模块的 `src/main/jniLibs/`，保留各 ABI 的目录名。C/C++ 封装层使用包内头文件。JNI 包装和 App 的业务调用由客户端实现。

| 目录 | Rust 目标 |
| --- | --- |
| `arm64-v8a/libcndt_mpc_host.so` | `aarch64-linux-android` |
| `armeabi-v7a/libcndt_mpc_host.so` | `armv7-linux-androideabi` |
| `x86_64/libcndt_mpc_host.so` | `x86_64-linux-android` |

构建时逐个校验 ELF 架构、Android API 标记、SONAME、动态依赖、16 KB LOAD 段对齐、公开 C 函数并交叉链接 C 示例。客户端还需检查最终 APK 的打包对齐和整套原生依赖，参见 [Android 官方 16 KB 页面指南](https://developer.android.com/guide/practices/page-sizes)。

### iOS

在 Xcode 的应用目标中链接包内的 `CndtMpcHost.xcframework`，静态库选择 **Do Not Embed**。链接 `libiconv.tbd`。Swift 通过 `import CndtMpcHost` 引用模块，C/Objective-C 可包含 `cndt_mpc_host.h`。

| 平台 | Rust 目标 |
| --- | --- |
| iPhone arm64 | `aarch64-apple-ios` |
| 模拟器 arm64 与 x86_64 | `aarch64-apple-ios-sim`、`x86_64-apple-ios` |

仅将两个模拟器架构合并，真机和模拟器分别交给 `xcodebuild -create-xcframework`。脚本检查最终包的 Info.plist、模块声明和头文件，针对三种目标分别链接 C 示例。应用使用原生封装层直接引用所需函数。若使用动态符号查找，需在 App 链接阶段保留并导出对应静态符号，单独验证最终 App。

## 验收边界

构建及链接通过后，仍需在客户端调用 `cndt_host_abi_version()` 和 `cndt_host_sdk_version()`，再用合成数据验证 DKG、签名、恢复和取消。手机 B 的身份材料与本地封装密钥由原生端管理，双端调用需要原生层接入已认证的设备通道。交付包不含 App、设备驱动或签名发布流程。

Flutter 实验工程使用独立的 [Demo 脚本](../scripts/package-phone-example.sh) 和 `cndt_demo_*` 接口。它支持 `--check android ios`、`android`、`ios`、`host` 和具体目标，默认目标保持不变。仅在实验目录使用明文查看构建。正式打包发现 `CNDT_DEMO_SHARE_VIEW=1` 或依赖启用 `demo-share-view` 时会退出。

用 `python3 -B -m unittest discover -s tests -p 'test_*.py'` 运行脚本回归。该命令不需要真机。
