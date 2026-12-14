# SDK 0.1.3 整改与验收记录

2026-12-13，主机为 macOS ARM64，Rust 1.99.1。验收对象为当前工作区，含未提交修改。所有验证使用合成钱包。主机功能回归通过。生产发布仍需板端、可信存储、真实通信与独立审计证据。

## 1. 评审问题和回归证据

| 问题 | 行为与边界 | 测试入口 |
| --- | --- | --- |
| 目录变化和误用旧状态 | 保持目录 fd 和独占锁，按 fd 进行文件操作。在打开的句柄内固定最新签名记录摘要。 | locked_directory_survives_path_replacement、live_record_rollback_is_rejected |
| 错误设备密钥仍可激活 | 重新打开、激活、存活端签发恢复票据前均验证本机密文。 | invalid_device_key_fails_before_activation |
| 恢复替换端重置 | 存活端在 Recovering 核对旧承诺、再次批准并换票。旧票据不能完成联合刷新。 | replace_recovery_is_conditional_and_durable |
| 未决签名被覆盖 | 已占位与已有未确认结果均限制下一次请求。单端结果可对账，双方无结果时允许经批准共同封存。 | pending_result_blocks_new_sign_until_reconciled、one_reservation_can_be_retired_but_never_replayed、interrupted_backend_requires_explicit_retirement |
| DKG 单端落盘失败 | 增加候选落盘确认。初始未提交候选可显式中止。发送提交摘要前写入标记，阻止中断后误清理。 | failed_dkg_write_requires_explicit_abort、commit_interruption_disables_aborting_candidate |
| 会话阻塞 | 增加通信总时限与工作线程外取消。检查取消后能否继续使用钱包。 | deadline_is_bounded、cancellation_is_scoped_to_current_operation |
| 存储升级 | 验证 v1 签名记录能读出且默认需要对账。 | legacy_result_requires_confirmation |
| 发布版本 | 检查依赖变化对摘要的影响，工作区自增不会再次触发递增。 | [Python 测试](../tests/test_sdk_version.py) |

[生命周期故障测试](../crates/mpc-host-sdk/tests/cases/faults.rs) · [兼容读取与签名存储](../crates/mpc-host-sdk/src/store/storage.rs) · [外部 C 调用程序](../tests/interop/host_lifecycle.c) · [版本迁移与协议](host-sdk.md)

## 2. 本次执行结果

| 项目 | 结果 |
| --- | --- |
| 格式、编译、Clippy | `cargo fmt --all -- --check`、`cargo check --workspace --locked`、`cargo clippy --workspace --all-targets --locked -- -D warnings` 均通过 |
| 默认测试 | `cargo test --workspace --locked` 49 项通过，含主机生命周期 24 项。USB 测试使用本机回环。 |
| 独立 C 调用方 | 对最终归档执行 `sh examples/check_host.sh`，6 个配置分别替换 A、B，12 项通过。包含读取版本、签名阶段和恢复票据承诺。 |
| 隔离的验收构建 | `mpc-crypto` 的 demo-share-view 单元测试 1 项通过，`mpc_phone_demo` 启用该特性的库测试 2 项通过。默认主机依赖树排除该特性。 |
| 联调二进制 | 普通产物覆盖 Apple Silicon 主机、Android 三个 ABI、iPhone 和两个模拟器目标。明文查看构建本次只打包 Apple Silicon。两套 macOS 库分别验证关闭及启用标记。逐个核对 SHA256SUMS、SDK_VERSION、BUILD_PROFILE。 |
| RV1106 | 交叉编译 24 项生命周期自测程序。ELF32、小端 ARM、EABI5、硬浮点，未发现 INTERP 或 NEEDED。未在目标板运行。 |

归档位于本地 dist，未使用组织发布私钥签名。

| 产物 | SHA-256 |
| --- | --- |
| `cndt-mpc-host-sdk-0.1.3-aarch64-apple-darwin.tar.gz` | `10d303457e31e7b6aa60a37606b8caac0bf8ca75b8f74262cdece1e379ccff07` |
| `rv1106-tests-0.1.3/mpc-lifecycle`，4,164,608 字节 | `db04d0feb0036d00382611b77b9a323c6bdb46a8f388027f64aaab5a31306f41` |

## 3. ARMv7 自测程序复建

使用 [build-rv1106-tests.sh](../scripts/build-rv1106-tests.sh) 从 Cargo JSON 确认本轮测试程序路径并核对 ELF。通用构建环境须提供 armv7-unknown-linux-musleabihf 的 Rust 标准库、匹配的 C 交叉工具链和 readelf。已有这些工具时按本地配置设置 CC、AR 和 linker。以下为本轮 macOS 临时交叉环境的等效配置。

- `ARM_RUST_SYSROOT` 指向 Rust 1.99.1 目标标准库解包后含 lib/rustlib 的组件目录。校验来源为本机 rustup 发布清单，目标 tar.xz 的 SHA-256 为 `edccfaef9195cb74b5c33541e587629f92433f59fb5e4bbb7b8293f966ecd60a`。
- `ARM_MUSL_INCLUDE` 为 musl 1.2.5 经 `make ARCH=arm prefix="$PWD/stage" install-headers` 生成的 stage/include。源码包 SHA-256 为 `a9a118bbe84d8764da0ea0d28b3ab3fae8477fc7e4085d90102b8596fc7c75e4`。
- `LLVM_BIN` 提供 llvm-ar 和 llvm-readelf。本次使用 NDK 28.2.13676358 附带的这两个文件工具。C 代码由 Apple Clang 针对 Linux musl 编译，不链接 Android libc。

```sh
export CC_armv7_unknown_linux_musleabihf="$(xcrun -f clang)"
export AR_armv7_unknown_linux_musleabihf="$LLVM_BIN/llvm-ar"
export CFLAGS_armv7_unknown_linux_musleabihf="--target=armv7-unknown-linux-musleabihf -mcpu=cortex-a7 -mfloat-abi=hard -nostdlibinc -isystem $ARM_MUSL_INCLUDE"
export CARGO_TARGET_ARMV7_UNKNOWN_LINUX_MUSLEABIHF_LINKER="$(rustc --print sysroot)/lib/rustlib/aarch64-apple-darwin/bin/rust-lld"
export CARGO_TARGET_ARMV7_UNKNOWN_LINUX_MUSLEABIHF_RUSTFLAGS="--sysroot=$ARM_RUST_SYSROOT -C target-cpu=cortex-a7 -C target-feature=+crt-static -C linker-flavor=ld.lld -C link-self-contained=yes"
export READELF="$LLVM_BIN/llvm-readelf"
./scripts/build-rv1106-tests.sh
```

## 4. 正式发布前仍需的证据

1. 固件团队按 [RV1106 指南](rv1106-firmware-integration.md) 验证运行、熵源、峰值内存和文件系统掉电行为。若选择同进程接入，还需使用 Rockchip BSP 的 uClibc-ng 1.0.31 sysroot、工具链和对应 Rust std 编译并上板加载库。
2. 可信存储实现需要将记录与不可回滚版本原子绑定，验证整盘历史快照和删除检测。普通文件端口只在句柄存活期检测记录替换。OP-TEE 1M 为整个安全内存，尚无 TA 可用堆栈及运行峰值数据。
3. 在真实 CNDT App、U 盾安全通道和备份服务上确认许可签发、消息认证与保密、事务审批、异常换票、断电对账、升级以及六种配置的 32/64 位互操作。主机检查点仅限单次运行，禁止从历史帧恢复密码学会话。
4. 独立审计方复核门限后端及依赖、随机源、恢复授权与票据失效、签名请求生命周期、设备可信边界和发布制品。审计结论、问题关闭记录与发布签名需另行归档。当前测试和交叉构建不代表这些验收已经通过。

## 手机原生 SDK 补充构建记录（2026-12-13）

运行[手机 SDK 构建脚本](mobile-sdk-build.md)的 `all --check` 和 `all`，使用 Rust 1.99.1、cbindgen 0.29.2，构建 SDK 0.1.3、C ABI 1。以下摘要对应此次归档。重新打包时以新产物旁的校验文件为准。

| 本次归档 | SHA-256 |
| --- | --- |
| `cndt-mpc-android-0.1.3.tar.gz` | `8cfdc0e83926a33602d617173cf21654e0ff6cd9067f8dca68be9cb6825c7803` |
| `cndt-mpc-ios-0.1.3.tar.gz` | `01a97c2d95bb068ad410324e3f4844cd6420005399ed03ae32251420c85f9078` |

两个归档及包内 SHA256SUMS 均通过复核，解包后头文件与仓库一致。使用解包后的库重新交叉链接 C 版本查询示例，六个目标通过。Android 使用 NDK 28.2.13676358、API 24，三个 ABI 均通过 ELF 与 16 KB 段对齐检查。iOS 使用 Xcode 26.6、SDK 26.5，iPhone arm64 和两种模拟器架构均通过 Swift 模块导入及版本函数类型检查。脚本回归共 15 项通过。标准 Flutter 联调包的 7 个目标重新构建，校验和通过。

本次只验证构建、链接和包内容。未运行 Android 或 iOS 真机与模拟器，未验收最终 App 安装包。Xcode 构建时无法连接 CoreSimulator 服务，未影响生成和检查 XCFramework。
