# RV1106 Linux 动态库构建与加载验证

[构建脚本](../scripts/build-rv1106-so.py) 供 SDK 团队使用。目标是将 `mpc-host-ffi` 编译成 ARMv7-A 32 位、硬浮点、uClibc-ng 1.0.31 的 `libcndt_mpc_host.so`，由 U 盾 Linux 进程通过 [C ABI](../include/cndt_mpc_host.h) 调用。此流程不生成 OP-TEE TA。板端独立自测使用[另一条 musl 构建路线](rv1106-firmware-integration.md#armv7-板端自测)。

**验证进度**　已在开发机验证缺少工具链时的预检、脚本测试、合成 ARM ELF 检查和 macOS C 版本示例。Rockchip 工具链、目标标准库、实际固件加载及设备运行待验证。仓库没有据此认证过的板端动态库。

## 1. 准备构建机

在仓库根目录执行。优先使用能运行固件工具链的 Linux 构建机。若收到 Linux x86_64 工具链，请在匹配的 Linux 环境内构建。先加载固件团队提供的初始化脚本，随后明确传入目标编译参数。

| 提供方 | 所需输入 |
| --- | --- |
| 硬件团队 | 根据[资料清单](rv1106-so-build-checklist.md)提供交叉 GCC、ar、readelf、匹配的 C sysroot、编译参数和动态加载方式。 |
| SDK 团队 | Python 3.9 以上、仓库固定的 Rust 1.99.1 及 Cargo、cbindgen 0.29.2、Cargo.lock 对应依赖、目标 Rust 标准库。 |

如本机还没有指定版本的 cbindgen，可在项目内安装。

```sh
cargo install --locked --version 0.29.2 --root target/sdk-tools cbindgen
```

**Rust 标准库单独准备。** 目标 `armv7-unknown-linux-uclibceabihf` 属于 Tier 3。可按 [Rust 官方目标说明](https://doc.rust-lang.org/rustc/platform-support/armv7-unknown-linux-uclibceabihf.html) 在匹配版本的 Rust 源码树中配置目标和 Rockchip GCC，构建包含该目标标准库的 stage2 工具链。将构建出的匹配编译器设置为 `RUSTC`，用 `"$RUSTC" -vV` 核对 release 与仓库版本一致。若使用与当前编译器完全匹配的独立 Rust sysroot，则设置下表中的 `RV1106_RUST_SYSROOT`。脚本不自动下载或替换系统工具链。

## 2. 配置与构建

以下为路径示例。编译器前缀保留末尾的连字符。工具链已在 PATH 且名称与默认前缀一致时，可省略第一行。

```sh
export CROSS_COMPILE=/opt/rockchip/bin/arm-rockchip830-linux-uclibcgnueabihf-
# 仅当 GCC 没有返回有效的板端 sysroot 时手动指定
# export RV1106_SYSROOT=/opt/rockchip/arm-sysroot
# 仅当 Rust 目标标准库单独存放时指定
# export RV1106_RUST_SYSROOT=/opt/rust-1.99.1-armv7

./scripts/build-rv1106-so.py --check &&
./scripts/build-rv1106-so.py
```

| 环境变量 | 含义与默认行为 |
| --- | --- |
| `CROSS_COMPILE` | 默认使用 PATH 中的 `arm-rockchip830-linux-uclibcgnueabihf-` 前缀。可用绝对路径。 |
| `RV1106_SYSROOT` | 交叉 GCC 的目标系统根目录，默认读取 `gcc -print-sysroot`。包含 uClibc 头文件、启动文件和链接库。 |
| `RV1106_RUST_SYSROOT` | Rust 根目录，包含 `lib/rustlib/armv7-unknown-linux-uclibceabihf/lib/libstd-*.rlib`。默认跟随 rustc。不能指向 C sysroot。 |
| `RV1106_CFLAGS` | 默认 `-mcpu=cortex-a7 -mfloat-abi=hard`。显式设置时替换默认值，按 BSP 确认的参数填写。脚本补充 PIC 和 sysroot，并转发机器参数给链接器。 |
| `RV1106_LDFLAGS` | 额外 GCC 链接参数，默认空。请勿重复传入 sysroot 或把静态链接、主机库搜索路径带入此处。 |
| `CBINDGEN` | 默认 `target/sdk-tools/bin/cbindgen`。可指定已有的可执行文件。 |

脚本单独设置目标 CC、AR、Cargo linker 和 Rust 参数。请将 BSP 所需的 CFLAGS、LDFLAGS 显式填入对应的 RV1106 变量。切换 BSP 或原地替换 sysroot 后建议使用新的 `CARGO_TARGET_DIR`，避免沿用旧的本地依赖缓存。构建记录会包含本地路径与参数，请勿在参数中传入凭据。

- **预检** 核对 SDK 版本、Rust 版本、标准库、工具、头文件和依赖功能。工具齐备后检查目标三元组、uClibc 头文件版本及 CPU 宏，并用 Rust 链接一个临时动态库。缺少依赖时返回非零状态。
- **构建** 自动重复预检，用锁定依赖构建 release cdylib。只接收本次 Cargo 报告的目标库，拒绝明文查看功能。检查 ELF32、ARMv7、EABI5、硬浮点、SONAME、动态依赖和公开函数，交叉链接 [C 加载示例](../tests/interop/rv1106_version.c) 并核对加载器。全部通过后才打包。
- **版本** 此入口仅校验版本。若 SDK 源码有未同步的修改，先按项目规则执行 `./scripts/sdk-version.py`。脚本失败时请勿把上次留下的同名包当成本轮结果。

## 3. 产物与板端验证

成功时脚本打印 `dist/cndt-mpc-rv1106-<版本>-armv7-unknown-linux-uclibceabihf.tar.gz`，同目录提供 `.sha256`。在 Linux 构建机校验并解压。

```sh
version=$(./scripts/sdk-version.py --check)
name="cndt-mpc-rv1106-$version-armv7-unknown-linux-uclibceabihf"
(cd dist && sha256sum -c "$name.tar.gz.sha256" && tar -xzf "$name.tar.gz")
```

交付包包括 `lib/libcndt_mpc_host.so`、`include/cndt_mpc_host.h`、版本示例源码及程序、`SDK_VERSION`、`BUILD.txt`、`FEATURES.txt`、`ELF.txt` 和 `SHA256SUMS`。用 `ELF.txt` 的 NEEDED 列表核对板端实际安装的依赖。

将解压目录复制到测试板上的受控目录，保留示例可执行权限。在该目录内执行以下命令，临时库搜索路径只对这个进程生效。

```sh
sha256sum -c SHA256SUMS &&
LD_LIBRARY_PATH="$PWD/lib" ./examples/rv1106-version "$(cat SDK_VERSION)"
```

成功时输出当前 SDK 版本和 ABI 1，退出码为 0。示例不打开钱包，不需要密钥。加载成功后，再按[固件接入指南](rv1106-firmware-integration.md)单独验收双端 DKG、签名、分片校验、恢复、持久化和峰值内存。

## 4. 无板回归

```sh
python3 -B tests/test_rv1106_so.py
```

测试以合成输入覆盖工具链目标、参数隔离、Cargo 产物选择、动态库校验及归档摘要。实际 BSP 和板端验收需另行记录。
