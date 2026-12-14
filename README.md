# CNDT MPC Core

固定 2-of-2 的五链 Rust 主机 SDK 已提供 DKG、密文备份、签名、验签、分片校验和单端 R1 恢复。每个端点持有自己的份额；EVM、TRON、BTC ECDSA、BTC Taproot、SOL、SUI 分别创建独立密钥组。原生调用方负责交易解析、展示、签名输入构造及广播。[主机 SDK 接入与验收](docs/host-sdk.md)

`scripts/package-host-sdk.sh` 生成当前主机架构的 C 静态库、动态库、头文件、Rust 源码、C 双进程示例和 SHA-256 清单。Rust 入口是 `mpc-host-sdk`，主机 C ABI 使用 `cndt_host_*`。下文的 `mpc-lab` 用于协议和交易夹具实验。

## 主机 SDK 接入与验收

**0.1.4** 统一使用 `mod.rs` 管理 Rust 目录模块，SDK 公开调用路径和 C ABI 1 保持不变。开发时可执行 `./scripts/check-module-layout.py`，详见 [Rust 模块约定](AGENTS.md#5-rust-和平台工程)。

**从 0.1.2 升级至 0.1.3 或之后版本时需要双端同步升级。** 0.1.3 保留 C ABI 1，更新会话认证域和本地签名记录格式。请在升级前处理未决操作。详见[升级与故障处理](docs/host-sdk.md#013-升级注意事项)和[整改及验收记录](docs/sdk-0.1.3-validation.md)。Rust 通过 `mpc_host_sdk::SDK_VERSION` 查询发布版本，C 通过 `cndt_host_sdk_version()` 查询。

U 盾固件工程师请从 [RV1106 U 盾固件接入指南](docs/rv1106-firmware-integration.md) 开始，按板端资源、字节收发、SDK 调用和实机验收顺序对接。同进程接入可先执行 `./scripts/build-rv1106-so.py --check`，详见 [RV1106 动态库构建与加载验证](docs/rv1106-so-build.md)。

SDK 发布版本取自根 `Cargo.toml` 的 `[workspace.package].version`。完成一批源码修改后运行 `./scripts/sdk-version.py`，脚本将补丁号加 1，并同步 Cargo 锁文件和源码摘要。运行 `./scripts/sdk-version.py --check` 可核对并打印当前版本，发现待递增的修改时以非零状态退出。

版本检查覆盖核心 crates 与 Flutter 原生桥接的 Rust 源码、构建入口和清单，以及依赖锁文件（忽略工作区自身版本字段）、工具链声明、公开 C 头文件和 Dart 库绑定。纯文档修改和重复打包沿用原版本。主机和手机打包脚本均自动执行同步，主机包文件名包含版本，手机联调包的每个目标目录提供 `SDK_VERSION`。直接使用 Cargo 开发时，在这一批修改完成后执行同步命令。

Rust 调用方使用 `mpc_host_sdk::Wallet`，C 调用方包含 `cndt_mpc_host.h`。硬件 A 和手机 B 各自在宿主指定的私有目录执行同一个 `Wallet::create()`，由已签名的 `Permit.profile` 选择链。一次创建一组。收齐两端的公开描述符后，宿主分别备份、读回密文，再由双方调用 `commit()` 激活。[主机 SDK 接入文档](docs/host-sdk.md) · [C 头文件](include/cndt_mpc_host.h)

| 要验证的内容 | 入口 |
| --- | --- |
| Rust 主机生命周期 | 仓库根目录执行 `cargo test --locked -p mpc-host-sdk --test lifecycle`，覆盖六种配置、丢 A 和丢 B 的 R1 恢复，以及恢复后再次签名 |
| 外部 C 程序接入 | 用 `scripts/package-host-sdk.sh` 构建，解包后执行 `sh examples/check_host.sh`，校验摘要并运行 12 个双进程场景 |
| 双端 DKG 公开结果和收款地址 | 运行下节的实验，逐项对照 A、B 的公开结果 |

2026-12-13 的 macOS ARM64 主机版验收已完成。ARMv7 musl 独立测试程序通过交叉构建与 ELF 检查。RV1106 与 iOS/Android 真机、BLE/二维码链路和板端性能单独验收。[验收范围与复测命令](docs/host-sdk.md#构建与验收) · [实际目录与产品规划](docs/mpc-core-architecture-v0.1.md)

手机从本端组公钥计算地址，U 盾独立计算并在设备屏幕上显示，供用户在首次收款前核对。[从创建钱包到首次收款地址核对](docs/host-sdk.md#从创建钱包到首次收款地址核对)

## 手机原生 SDK

[Android 和 iOS 构建与接入](docs/mobile-sdk-build.md) 使用 `mpc-host-ffi` 和 `cndt_mpc_host.h`。Android 交付三个 ABI 的 `libcndt_mpc_host.so`，iOS 交付含真机、模拟器的静态 `CndtMpcHost.xcframework`。每个平台单独打包到 `dist/`。SDK 的原生调用与 Flutter 示例的接口不同，两种产物不可互换。

```sh
./scripts/build-mobile-sdk.py all --check
./scripts/build-mobile-sdk.py all
# 需要单独构建时，把 all 换成 android 或 ios
```

## Flutter 示例的预编译产物

Flutter 联调桥接、地址编码、USB 传输与电脑模拟器的源码统一在 `tools/mpc-phone-demo/`，直接依赖本工作区的 `mpc-host-sdk`。Flutter 工程只消费 `dist/mpc-phone-example/native/`。示例保留一次性 DKG 入口。交互页面由 `cndt_demo_open` 建立临时会话，`cndt_demo_operation` 在同一组上调用状态、分片和备份校验、测试消息签名/验签/对账、R1 替换 A/B 及诊断，`cndt_demo_close` 释放会话。USB 两端使用相同版本的联调包；旧的一次性 DKG 客户端仍可连接新版模拟器。恢复依次授权、导入、刷新和提交，保持组公钥和地址，epoch 加一。测试凭证和模拟的备份介质仅用于本轮联调。

```sh
# 在本仓库运行，Mac 默认构建当前主机、三个 Android ABI、iPhone 及两种 iOS 模拟器架构
./scripts/package-phone-example.sh
# 预检和按平台更新，桌面模拟端可用 host
./scripts/package-phone-example.sh --check android ios
./scripts/package-phone-example.sh android
./scripts/package-phone-example.sh ios
# 仅更新指定目标时可列出 Rust target
./scripts/package-phone-example.sh aarch64-linux-android
# 复制到 Flutter 示例（目标路径可以不同）
rsync -a dist/mpc-phone-example/native/ ../mpc_phone_example/native/
```

构建方安装相应的 Rust targets。Android 默认使用 NDK 28.2.13676358、API 24，可设置 `ANDROID_NDK_HOME`、`ANDROID_API_LEVEL`。Apple 目标需要 Xcode；在 Apple Silicon 上另需 Intel Mac 产物时，安装 `x86_64-apple-darwin` 并显式传入该 target。每个目标目录含原生库及 SHA-256 清单，桌面目标还含 `hardware-a`。在 Flutter 项目运行 `flutter test`，或用 `./scripts/hardware-a.sh android` 配合手机 USB 联调。原生 USB 回归命令为 `cargo test --locked -p mpc_phone_demo --test usb`。

Flutter 联调 ABI 的 C 声明由 `./scripts/generate-phone-header.sh` 从 Rust 导出函数生成，保存为 `include/cndt_mpc_phone_demo.h`。构建机使用 cbindgen 0.29.2，可运行 `cargo install --locked --version 0.29.2 --root target/sdk-tools cbindgen` 安装。打包脚本会校验声明，并将其随库交付到 `native/include/`。复制后在 Flutter 示例根目录运行 `flutter pub get` 和 `dart run ffigen --config ffigen.yaml` 即可更新 Dart 绑定。

### 硬件 A 终端日志

每组 DKG 和每条已收齐的操作指令各输出一行结果。链名和操作名与手机选择项一致。以下为格式示例，耗时仅作演示。

```text
[硬件 A] EVM | 签名测试消息 | 结果 成功 | 耗时 52.371 ms | epoch 1
[硬件 A] BTC Taproot | R1 恢复手机 B | 结果 成功 | 耗时 38.210 ms | epoch 2 → 3
[硬件 A] Solana | 校验备份 | 结果 失败 | 耗时 0.145 ms
```

计时使用 A 端单调时钟。创建按组计时，从初始化到双方确认激活，包含备份和提交。交互操作从收齐指令计到写出回执或遇到错误，包含通信等待，排除等待用户操作的时间。若 A 已执行但写回失败，显示“执行成功，回执发送失败”，需核对双方状态。手机本地拦截的请求不会出现在 A 端。每次启动模拟器加载当前二进制，已运行的会话沿用启动时的版本。

## 查看双方 DKG 的完整公开结果

手机 B 的明文验收使用独立的联调构建。运行 `CNDT_DEMO_SHARE_VIEW=1 ./scripts/package-phone-example.sh`，只从 `dist/mpc-phone-example-inspection/native/` 同步该测试构建。每个目标目录的 `BUILD_PROFILE` 应为 `demo-share-view`，普通构建应为 `standard`。不要混合复制两套 ABI。同步完成后重新生成 Flutter 绑定，并以 `--debug --dart-define=CNDT_DEMO_SHARE_VIEW=true` 启动示例。新建测试组后点「查看分片信息」→「查看手机 B 恢复分片明文（仅测试）」。DKLs23 显示序列化的完整 Keyshare，FROST 显示本端 KeyPackage 及配套 PublicKeyPackage。正式 R1 仍按原备份密文摘要、恢复凭证和存活端授权导入。

在 macOS 或 Linux 的仓库根目录运行以下测试。每种配置使用独立的临时钱包目录和 Unix 通道，在主机上分别模拟 U 盾 A 与手机 B，通过测试签发方验证创建许可。每端返回自己的公开组描述符，实验层分别编码地址并逐字段比较。测试还用固定公钥检查六种地址编码。

```sh
CNDT_DKG_REPORT="$PWD/target/dkg-public-report.json" cargo test --locked -p mpc-lab --test dkg_public_report -- --nocapture
```

终端显示 JSON，环境变量指定的文件仅保存 JSON。省略环境变量可只查看终端。六组分别为 EVM、TRON、BTC P2WPKH、BTC Taproot、SOL、SUI。每组含 `hardware_A` 和 `phone_B`，包括 `group`、`generation`、`epoch`、`profile`、双方身份公钥（按 A/B 顺序）、组公钥、收款地址及阶段。公钥和标识使用十六进制。BTC 使用 regtest，EVM 地址使用小写十六进制。此实验停在 `Candidate`，每次运行使用新份额，完成后清理临时钱包目录。份额、恢复凭证、私钥和原始协议消息均不写入报告。

## 调试日志

两端可分别开启 INFO 或 DEBUG。DEBUG 可核对 DKG、签名、恢复和帧收发的阶段与耗时。运行打包示例时设置 `CNDT_EXAMPLE_LOG=1`，控制台会显示两端的记录。[C、Rust 与移动端读取方式](docs/host-sdk.md#双端调试日志)

## 产品 SDK 能力查询

在项目根目录运行 `cargo build --release --locked -p mpc-ffi`。本机目标由 Cargo 选择，macOS 生成 `target/release/libcndt_mpc.a` 和 `target/release/libcndt_mpc.dylib`。工具链文件固定 Rust 1.99.1，产品 SDK 的当前构建只依赖工作区内的 crate。

[C 头文件](include/cndt_mpc.h)和[Dart 绑定](bindings/dart/lib/cndt_mpc_bindings.dart)提供两个无状态查询。两个函数可并发调用，参数和返回值均为固定宽度整数。

| 函数 | 返回值 |
| --- | --- |
| `cndt_mpc_abi_version()` | 当前进程内 SDK ABI 修订号 1 |
| `cndt_mpc_supports_dkg(suite_id)` | 本构建可用于钱包创建时返回 1。当前三个候选套件和所有未知编号均返回 0 |

套件编号使用头文件中的 `CNDT_MPC_SUITE_*` 常量，其作用域限于此 ABI。查询能力与用户或设备授权独立。

## 重新生成绑定

需有 Dart SDK 与 libclang，本机验证使用 Dart 3.12.2。以下命令从仓库根目录执行，生成器输出随源码维护。

```sh
cargo install cbindgen --version 0.29.2 --locked --root target/sdk-tools
(cd bindings/dart && dart pub get --enforce-lockfile)
./scripts/generate-bindings.sh
```

## 能力查询 ABI 的 C 与 Dart 冒烟测试

在 macOS 主机完成上述构建与 Dart 依赖解析后执行。C 程序链接静态库，Dart 程序通过动态库检查 ABI 版本及当前构建对已知与未知套件的响应。

```sh
cc -std=c11 -Wall -Wextra -Werror -Iinclude tests/interop/sdk_smoke.c target/release/libcndt_mpc.a -o target/sdk-smoke
./target/sdk-smoke
dart run bindings/dart/tool/smoke.dart "$PWD/target/release/libcndt_mpc.dylib"
```

## 双进程消息实验

在仓库根目录运行以下命令。每个场景启动两个独立的 Rust 子进程，A 模拟 U 盾，B 模拟手机。测试进程经标准输入和输出转发公开的两轮实验消息，两端分别持有自己的接收序号和模拟存储。

```sh
cargo test --locked -p mpc-lab --test exchange
```

`mpc-engine::SessionInbox` 按会话、发送角色和连续序号检查消息，保存检查点后才报告接收。最近一条消息的相同重传允许重发同一实验响应，标识冲突、旧消息和跳号返回错误。调用方负责验证对端身份并将消息标识绑定至全部内容。实验直接依赖引擎，模拟存储和明文测试管道仅位于 `tools/mpc-lab`。

实验覆盖正常双向传递、错误会话/角色、重复和乱序，以及两个存储故障点。写入前明确失败可以重投同一消息。写入后丢失确认会锁住本端接收，后续消息返回 `ReconciliationRequired`。当前检查点位于进程内存，退出即丢失。主机钱包的许可校验、持久化和重启对账由独立的 `mpc-host-sdk` 提供。

## FROST Ed25519 主机实验

在 macOS 或 Linux 主机执行以下命令。启动进程扮演硬件 A，子进程扮演手机 B，两端分别从操作系统获取随机种子，在本进程执行固定 2-of-2 的 DKG。进程间独占继承的 Unix socketpair，连接仅服务于这一次实验。第二轮定向包只经该连接传递。每次运行生成新测试组，结束后丢弃全部本地密钥状态。

```sh
cargo run --release --locked -p mpc-lab --bin frost-ed25519-lab
cargo test --locked -p mpc-crypto -p mpc-lab
```

原生适配器使用 crates.io 发布的 `frost-ed25519 3.0.0`，上游包记录的 Git commit 为 `2016e44ba4a4757a996300350063b937a2ad33e8`，发布包校验和与传递依赖见 [Cargo.lock](Cargo.lock)。[适配入口](crates/mpc-crypto/src/ed25519/mod.rs) 将 DKG 轮次和签名状态分开管理。A、B 核对组公钥，各自产生一次性承诺，签署程序内置的公开测试消息。两端独立聚合签名并调用 `ed25519-dalek::VerifyingKey::verify_strict` 验证。

成功输出 A、B 各自的 DKG 与签名墙钟耗时、发送总字节数（含实验帧头）、最大单帧载荷，以及公开测试组公钥和最终签名。DKG 计时包含协议交换、公钥比对及等待对端，签名计时包含本地验签。进程启动时间差会影响等待时长。工作内存和 RV1106 真机指标待测。

本实验验证临时候选份额的联合签名能力。进程身份由主机启动方式限定，实验只签固定消息。主机钱包已实现许可验签、独立密文备份和双端提交。正式 App 身份证明、硬件确认、设备安全通道和交易解析由产品集成层接入。

## BTC Taproot 主机实验

在 macOS 或 Linux 主机运行。每次启动创建临时 2-of-2 测试密钥组。A、B 从各自的系统随机源执行 DKG，通过专用的本地进程连接交换协议包。

```sh
cargo run --release --locked -p mpc-lab --bin frost-taproot-lab
cargo test --locked -p mpc-lab --test frost_taproot
```

实验使用 `frost-secp256k1-tr 3.0.0`（发布包对应 commit `2016e44ba4a4757a996300350063b937a2ad33e8`）。此版本的 `post_dkg` 已为无脚本树的密钥路径执行 TapTweak。两端用第一轮公开承诺得到内部公钥，再用 `rust-bitcoin 0.32.8` 计算预期输出公钥，校验 DKG 公钥的坐标与奇偶性。签名和聚合直接使用 DKG 得到的密钥包。[Taproot 套件源码](https://docs.rs/frost-secp256k1-tr/3.0.0/src/frost_secp256k1_tr/lib.rs.html) · [BIP341](https://bips.dev/341/)

实验工具的 `mpc_lab::btc::taproot::SigningPlan::prepare` 接收单输入未签名交易、完整前序交易和 DKG 内部公钥。它按 txid 和 vout 找到前序输出，检查金额并核对空脚本树对应的 P2TR 锁定脚本，然后计算 BIP341 的 `SIGHASH_DEFAULT`。两端各自准备计划并联合签名。`finalize` 用输出公钥验签，把 64 字节签名写入 witness。最后双方核对 wtxid。A 输出内部公钥、输出公钥、签名和交易十六进制。[签名计划](tools/mpc-lab/src/btc/taproot.rs) · [双进程集成测试](tools/mpc-lab/tests/frost_taproot.rs)

主机实验使用合成前序交易。前序交易与 outpoint 的一致性由链模块验证，资金来源和链上可花费状态由调用方确认。主机钱包通过双端备份提交激活。产品 PSBT 解析、硬件交易确认和板端资源测量属于设备接入范围。

## DKLs23 ECDSA 与 BTC P2WPKH 主机实验

在 macOS 或 Linux 主机运行。父进程 A 和子进程 B 各自生成临时 Ed25519 通信身份，经实验专用的 Unix socketpair 交换身份公钥，然后分别运行上游 DKG，门限固定为 2-of-2。身份密钥用于协议消息认证，DKG 产生的 secp256k1 分片始终由各端持有。DKG 和签名实例使用分开的标识，签名实例绑定本次交易摘要。

```sh
cargo run --locked --release -p mpc-lab --bin dkls23-lab
cargo test --locked -p mpc-lab --test dkls23
```

`mpc-crypto` 的 `dkls23` feature 启用实验适配器。使用 crates.io 发布包 `sl-dkls23 1.0.1-beta`，以 Cargo.lock 的包校验和固定源码。包内记录的 Git 基线为 `e199368b476c0db6af31d711327e8c82363ef839`，并标注 `dirty: true`，因此复现以发布包为准。原 RV1106 报告未提供精确版本。[上游仓库](https://github.com/silence-laboratories/dkls23) · [适配器](crates/mpc-crypto/src/dkls23/mod.rs)

双进程实验通过 `mpc-runtime` 的 `dkls23-lab` feature 装配 DKLs23。两端各自运行一个 runtime。它先把收到的协议帧交给 `mpc-engine` 校验会话、对端角色和顺序，提交接收记录后才把载荷交给上游后端。相邻的相同重复帧只交付一次，冲突帧或提交失败会终止本次协议。该适配器依赖实验专用的私有直连推送通道。[运行时](crates/mpc-runtime/src/dkls23/session.rs) · [收包适配器](crates/mpc-runtime/src/dkls23/relay/envelope.rs)

两端各做一次 DKG，随后用各自的候选份额签两笔花费不同前序输出的交易。每笔签名独立创建协议实例，绑定密钥组、请求 ID 与摘要，并从本端 RNG 取得新种子。同一请求 ID 和摘要重投时返回已完成的公开签名，更换摘要会触发冲突；中断的请求保留占位。实验每组最多记录 256 个签名请求，满额后仍可重放已完成结果。这个交易实验的份额、请求记录和收包检查点随进程销毁。主机钱包的跨重启持久化和签名对账见[主机 SDK 接入契约](docs/host-sdk.md)。[请求记录](crates/mpc-engine/src/requests.rs) · [两端调用流程](tools/mpc-lab/src/bin/dkls23-lab/participant.rs)

实验工具的 P2WPKH 签名计划接收未签名交易、前序交易和压缩组公钥，核对 txid、vout、锁定脚本及金额，计算 BIP143 `SIGHASH_ALL`。签名返回后，使用 libsecp256k1 验签并恢复公钥，再写入 witness。实验两端独立核对两笔交易的 wtxid，集成测试从最终交易中取出 witness 验签，并检查修改前序金额或交易输出会导致验证失败。[签名计划](tools/mpc-lab/src/btc/p2wpkh.rs) · [集成测试](tools/mpc-lab/tests/dkls23.rs)

实验传输支持较大的 DKLs23 消息。每条实验消息限定为 512 KiB，每端接收的协议载荷累计限定为 4 MiB，队列有数量上限。该帧格式仅用于本机双进程实验。固件的 65535 字节数据域、BLE/QR 分帧和正式认证通道仍按设备协议设计接入。每次实验结束即丢弃候选份额。EVM 和 TRON 的交易编码、摘要、签名封装及设备确认须各自验收。

下表保留旧版单笔签名实验的一次 macOS ARM64 release 记录。当前程序输出两笔各自的签名及验证时间，发送量覆盖整个双笔实验。时间单位为微秒，包含本地计算及等待对端的墙钟时间。发送量包含实验帧头、身份交换和结果核对，最大载荷只计帧内数据。

| 端 | DKG µs | 签名及验证 µs | 发送 bytes | 最大载荷 bytes |
| --- | ---: | ---: | ---: | ---: |
| A | 133878 | 9432 | 114850 | 49572 |
| B | 133863 | 9433 | 114850 | 49572 |

以上为一个样本。峰值工作内存、稳态分布和 RV1106 真机指标待测。
