# CNDT MPC 核心分层架构与技术选型 v0.1

截至 2026-12-13，五链 Rust 核心与 macOS ARM64 主机 SDK 已按约定范围完成验收。手机与 RV1106 的产品交付仍有待完成项。第 3 节对照现有实现与目标结构，第 10 节列出各项验收状态。主机 API 以[主机 SDK 接入契约](host-sdk.md)为准，工程规则见 [AGENTS.md](../AGENTS.md)。

Rust MPC 核心位于独立仓库 `cndt-mpc-core`。手机和 U盾共用协议引擎与密码学适配，分别构建平台产物。`cndt_client` 保留 Flutter 业务编排、设备连接和 SDK 调用适配，不复制 Rust 源码或引入第二套密码学实现。

本文确定研发分层、模块职责、技术路线、SDK 交付和第一阶段任务。此前暂缓的量产安全执行边界、恢复授权最终方案和审计工作继续保留边界，不在本轮替用户作出产品决定。密码学库采用候选适配方式，主机依赖版本由 Cargo.lock 固定，量产许可评审另行开展。

配套设计：[整体技术方案](mpc-wallet-technical-design-v0.2.md)、[API 与设备协议](mpc-api-and-device-protocol-v0.1.md)。本文补充分仓和实现结构，不替代已有 API 的授权、备份及提交约束；冲突项先统一契约，再实现。

## 1 研发基线

| 项目 | 基线 |
| --- | --- |
| 门限 | 固定 2-of-2；U盾 A 与手机 B 各执行自己的 DKG |
| 链 | EVM、TRON、BTC、SOL、SUI；BTC P2WPKH 与 Taproot key-path 同期覆盖 |
| 密钥 | 每端只持有本端长期密钥包；不提供重构完整私钥的产品 API |
| 算法 | ECDSA 使用 DKLs23 候选；Ed25519 与 Taproot 使用对应 FROST 套件 |
| 创建准入 | 只有获得验证的 CNDT App 请求可在 CNDT U盾启动 DKG；生产入口不得绕过已有准入契约 |
| 备份 | 服务端保存双方密文备份，不参与签名；支持单端丢失恢复 |
| 当前主控 | RV1106，ARMv7-A 32 位，256 MB DDR2，128 MB SPI NAND |
| 固件工具链 | 用户提供前缀 `arm-rockchip830-linux-uclibcgnueabihf`；实际 GCC、binutils 版本需从 SDK 记录 |
| C 标准库 | uClibc-ng 1.0.31 |
| 传输限制 | 单个现有报文数据域最大 65535 字节，不含头尾 |
| 安全内存 | 整个 OP-TEE 安全内存共 1M；不能当作 TA 可用堆 |
| 初始设备交付 | 优先延续已有 musl 静态可执行程序路线；`.a`、`.so` 为后续可选适配 |

用户提供的性能报告记录：DKLs23 主机侧 DKG 约 3.57 秒，签名约 229 ms；FROST Taproot 和 Ed25519 稳态签名约 14.53 ms、12.04 ms。测试为 Windows—USB—RV1106，FROST 使用 trusted-dealer，没有测真正两方 DKG。这些是报告中的初步基线，不是手机、BLE、QR 或 TEE 的验收值。[原测试报告](mpc-3-protocols-timing.md)

报告记录的 DKLs23 序列化 keyshare 为 65968 字节，超过现有数据域上限；不能要求密文备份单帧传完，也不能把该大小视为运行时内存峰值。

## 2 仓库边界与交付关系

| 仓库或工程 | 拥有的内容 | 接入边界 |
| --- | --- | --- |
| `cndt-mpc-core` | Rust 核心、五链签名与验签、平台适配、C ABI、设备进程、协议契约与测试向量 | 发布带版本的 SDK 与清单 |
| `cndt_client`，现有 | 页面、业务编排、链节点访问、广播、设备连接、移动端 SDK 适配 | 消费 Android/iOS 产物及生成绑定 |
| U盾固件工程，名称待定 | BLE/USB/QR 驱动、显示输入、启动服务、固件打包、板级存储和安全能力 | 消费设备程序或匹配 ABI 的 C 库 |
| 服务端工程，沿用既有安排 | 创建授权与密文备份服务 | 按协议提供授权工件和密文，不链接签名引擎 |

建议通过内部制品仓库或受控 Release 分发，不用浮动 Git 分支作为生产依赖。首期不强制 Git submodule；本地联调可以显式指定 SDK 路径，正式构建必须使用锁定版本与摘要。

```mermaid
flowchart LR
  repo["独立 Rust 仓库"] --> mobile["Android 与 iOS SDK"]
  repo --> device["RV1106 可执行程序"]
  repo --> cSdk["可选 C 库与头文件"]
  repo --> contracts["协议契约与测试向量"]
  mobile --> flutter["cndt_client"]
  device --> firmware["U盾固件工程"]
  cSdk --> firmware
  contracts --> flutter
  contracts --> firmware
```

独立工程的 `AGENTS.md` 约定 Rust 分层、秘密处理、FFI 和测试要求。Flutter 的 MVVM、Melos 和组件生成规则只用于 `cndt_client` 的接入改动，不机械套用到独立 Rust 工程。本文已迁入 `cndt-mpc-core/docs` 并作为后续维护版本；`cndt_client` 中的副本为迁移时快照。

## 3 Rust 项目结构

**现有 Cargo workspace** 包含 7 个库 crate 和 1 个实验工具。手机或固件接入时需先区分主机验证入口与产品入口。[workspace 清单](../Cargo.toml)

| 职责 | 仓库中的实现 | 当前边界 |
| --- | --- | --- |
| 类型、密码学与协议 | `mpc-types`、`mpc-crypto`、`mpc-engine`、`mpc-runtime` | 引擎包含轮次消息、请求与检查点逻辑。主机钱包的持久化、恢复和提交编排位于主机 SDK。 |
| BTC 交易实验 | [mpc-lab 的 btc 模块](../tools/mpc-lab/src/btc/) | 覆盖 P2WPKH 和 Taproot。主机 SDK 的五链支持按六种签名配置验收，交易构造、展示和广播由上层负责。 |
| 主机 Rust / C 接入 | `mpc-host-sdk`、`mpc-host-ffi` | 通过 Unix stream 运行两方 DKG、签名、校验和 R1 恢复。C 宿主使用 [cndt_mpc_host.h](../include/cndt_mpc_host.h)。 |
| 产品接入与实验工具 | `mpc-ffi`、`tools/mpc-lab` | 产品 C ABI 提供能力查询和本地诊断，当前 [DKG 套件列表](../crates/mpc-runtime/src/capabilities.rs)为空。实验工具独立运行。 |

**当前仓库目录（2026-12-11）**。以下列出工程入口和源码布局；本地生成的 `dist/` 存放主机 SDK 发布包，`target/` 存放 Cargo 构建产物。

```text
cndt-mpc-core/
├── README.md
├── AGENTS.md
├── .agents/skills/             # 项目开发技能
├── .codex/config.toml          # 项目工具配置
├── Cargo.toml                  # workspace 成员与共享依赖
├── Cargo.lock
├── rust-toolchain.toml
├── cbindgen.toml               # 产品 C 头文件生成配置
├── crates/
│   ├── mpc-types/              # 参与方角色与套件标识
│   ├── mpc-crypto/             # DKLs23、FROST 及备份加密
│   ├── mpc-engine/             # 轮次消息、请求记录与检查点
│   ├── mpc-runtime/            # DKLs23 消息转发、诊断日志与产品能力声明
│   ├── mpc-ffi/                # 产品 C ABI 能力查询与本地诊断
│   ├── mpc-host-sdk/           # 主机钱包、传输、存储、恢复与提交
│   └── mpc-host-ffi/           # 主机 SDK 的 C ABI
├── tools/mpc-lab/              # 两方协议实验
│   ├── src/btc/                # P2WPKH 与 Taproot 签名计划
│   └── tests/                  # 双端 DKG 地址报告、签名计划与双进程实验测试
├── bindings/dart/              # 产品能力查询与诊断的 Dart 绑定
├── include/                    # 产品与主机两套 C 头文件
├── tests/interop/              # C 接口冒烟测试与双进程生命周期测试
├── scripts/                    # 生成绑定、打包主机 SDK
└── docs/                       # 设计文档、设备协议与主机 SDK 契约
```

**已实现的主机调用路径**

[创建](../crates/mpc-host-sdk/src/wallet/create.rs) · [提交](../crates/mpc-host-sdk/src/wallet/commit.rs) · [签名与对账](../crates/mpc-host-sdk/src/wallet/sign.rs) · [存储适配](../crates/mpc-host-sdk/src/store/filesystem.rs) · [验收记录](sdk-0.1.3-validation.md)

从 0.1.4 起，库入口 `lib.rs` 与目录入口 `mod.rs` 仅管理模块声明及显式导出。单一职责的叶子模块保留独立文件。详见 [工程约定](../AGENTS.md#5-rust-和平台工程)。

| 调用阶段 | 入口和实现 |
| --- | --- |
| 本机 C 调用 | [命令分发](../crates/mpc-host-ffi/src/command.rs) 处理 `cndt_host_call` 提交的命令，通过 `cndt_host_read` 读取结果。 |
| 钱包生命周期 | [wallet/mod.rs](../crates/mpc-host-sdk/src/wallet/mod.rs) 导出 `Wallet`。[端点](../crates/mpc-host-sdk/src/wallet/endpoint.rs) 负责打开、状态读取和本机包解封，[R1 恢复](../crates/mpc-host-sdk/src/wallet/recovery.rs) 独立编排。 |
| 密码学适配 | [backend/mod.rs](../crates/mpc-host-sdk/src/backend/mod.rs) 管理密钥类型、DKG、签名、验签、备份和刷新。SDK 导出路径保持 `mpc_host_sdk::verify`。 |
| 签名记录 | [存储](../crates/mpc-host-sdk/src/store/storage.rs) 兼容 v1 读取和 v2 写入。[文件系统](../crates/mpc-host-sdk/src/store/filesystem.rs) 通过目录句柄定位文件。`Wallet::open_with_storage` 可注入 `EndpointStorage`，跨重启防回滚由平台提供。 |
| 双端通信 | [传输](../crates/mpc-host-sdk/src/transport/pipe.rs) 负责本机 Unix 流交换，[读取线程](../crates/mpc-host-sdk/src/transport/reader.rs) 同时监听协议流和取消通道。 |

**原规划与当前落点**

| 原规划目录 | 当前实现或文档位置 | 剩余工作 |
| --- | --- | --- |
| `contracts/` | [设备协议草案](mpc-api-and-device-protocol-v0.1.md)、[主机 SDK 字节契约](host-sdk.md)、[C 头文件](../include/) | 尚无独立契约目录；产品兼容矩阵与版本化存储格式仍需落实。 |
| `crates/mpc-wire/` | [主机传输](../crates/mpc-host-sdk/src/transport/pipe.rs) 使用 Unix stream | 设备协议编解码、认证通道及分块重组待实现。 |
| `crates/mpc-platform/`、`apps/mpcd/` | [主机存储](../crates/mpc-host-sdk/src/store/storage.rs) 和主机 SDK 提供本地验证环境 | 手机平台适配、RV1106 常驻进程和固件 IPC 待实现。 |
| `tests/vectors/`、`fuzz/`、`benches/` | 现有用例位于各 crate、[实验工具测试](../tools/mpc-lab/tests/) 和 [C 互操作测试](../tests/interop/) | 三个规划目录均未建立，专用向量集、模糊测试和基准套件仍待落实。 |

### 3.1 产品目标分层职责

| 层 | 模块 | 负责 | 不负责 |
| --- | --- | --- | --- |
| 公共类型 | `mpc-types` | keyGroupId、epoch、角色、版本、错误码、公开结果 | Flutter 模型、存储 IO、私钥公开序列化 |
| 密码学 | `mpc-crypto` | 后端 DKG、签名、刷新调用；秘密对象生命周期；后端能力声明 | 钱包页面、设备驱动、HTTP、业务授权决策 |
| 协议引擎 | `mpc-engine` | 两方会话、轮次、准入证据检查结果绑定、一次性材料状态、候选与提交状态 | BLE、文件路径、UI、操作系统线程 |
| 链语义 | 产品调用方 | 交易本地解析、摘要、签名项、地址与确认内容校验 | RPC 查询、广播、行情、账户业务策略 |
| 消息与通道 | `mpc-wire` | CBOR 契约、限长检查、重组、通道记录、已选 profile 的接入 | 自创密钥交换、直接调用 BLE、后端 HTTP |
| 平台 | `mpc-platform` | 熵源、封装存储、身份密钥、持久化、时钟、本地确认接口实现 | 修改协议轮次或降低授权门槛 |
| 运行时 | `mpc-runtime` | 装配引擎、通道、平台；串行调度和资源预算 | 引入另一个钱包业务 Service |
| 接入 | `mpc-ffi`、`mpcd` | 参数验证、生命周期、库或 IPC 接口、公开事件输出 | 实现第二套密码学或恢复流程 |

协议状态机是密码学会话和安全提交顺序，不等于 Flutter 的钱包业务状态机。`app_services` 决定先创建哪些密钥组、如何展示多组进度、何时上传备份；每端 Rust 决定本端是否有充分证据推进对应密码学和持久化状态。

### 3.2 产品目标依赖方向

下图箭头表示规划的源码依赖；公共叶子 `mpc-types` 的边在图中省略，其他 crate 可按需依赖它。

```mermaid
flowchart TD
  ffi["mpc-ffi"] --> runtime["mpc-runtime"]
  daemon["mpcd"] --> runtime
  lab["mpc-lab"] --> runtime
  runtime --> engine["mpc-engine"]
  runtime --> wire["mpc-wire"]
  runtime --> platform["mpc-platform"]
  engine --> crypto["mpc-crypto"]
```

平台端口所需的非秘密描述放在 `mpc-types`，秘密类型仅留在原生内部模块；不能为复用而把长期密钥包变成公共 DTO。运行时将平台实现注入各模块，禁止底层反向依赖 `mpc-runtime`、`mpc-ffi` 或 `mpcd`。`mpc-crypto` 不依赖五链业务模块，交易解析由集成层处理。

初版生产运行采用 `std`。公共类型和编码尽量减少系统依赖，但不承诺全部上游库支持 `no_std`，也不将“可编译 ARMv7”解释为“可直接运行 OP-TEE”。

## 4 技术选型

### 4.1 基础技术

| 能力 | 初版选择 | 实施约束 |
| --- | --- | --- |
| 语言与构建 | Rust，Cargo workspace；新代码采用 Edition 2024 | 仓库工具链固定 Rust 1.99.1，构建使用 Cargo.lock |
| 后端接口 | 主机 SDK 通过 Profile 和内部 Key 枚举分派 | 公共语义统一，内部轮数和消息格式由各后端实现决定 |
| 调度 | 消息驱动状态机，原生串行工作队列 | 重计算不在 Flutter UI 线程或固件通信回调内执行；首期不为核心引入 Tokio |
| C 交付 | `extern "C"`、`staticlib` / `cdylib`、`cbindgen` | 仅导出明确的 C ABI，生成头文件，不公开 Rust 内存布局 |
| Flutter 调用 | `dart:ffi` + `ffigen` | 由同一头文件生成绑定，外层异步桥接；不另建一套 Rust 专属业务 API |
| 编码 | 主机命令使用显式字节布局，内部状态使用 postcard；设备 CBOR 为规划项 | 编码器本身不保证项目的排序、拒绝未知字段等规则，须显式验证 |
| 错误 | Rust 结构化错误，`thiserror` 可用于内部定义 | FFI 与协议输出稳定错误码；不导出 panic、原始输入或底层秘密错误文本 |
| 秘密内存 | `zeroize` 及最小化复制的秘密包装 | 不派生 Debug/Clone，不经过日志；清零不能替代运行时隔离 |
| 随机数 | 平台熵源，适配锁定后端需要的 `rand_core` 接口 | 系统熵失败即失败；不得以时间、设备序列号或固定种子回退 |
| 测试 | `cargo test`、`proptest`、`cargo-fuzz` | 状态机、编码、故障恢复和跨实现验签优先 |
| 性能 | `Criterion` 微基准 + `mpc-lab` 端到端记录 | 墙钟、CPU、内存、等待、传输分开统计 |

`cbindgen` 负责 Rust 到 C 头文件生成，Dart 官方推荐用 `ffigen` 从 C 头文件生成 FFI 绑定。[cbindgen](https://github.com/mozilla/cbindgen)、[Dart C interop](https://dart.dev/interop/c-interop)

`minicbor` 提供按类型编码、解码并可用于 `no_std` 环境，但项目仍需实现自身的规范化检查。[minicbor](https://docs.rs/minicbor/latest/minicbor/)。`zeroize` 用于避免清零被优化掉，不保证清除所有历史复制、寄存器或磁盘痕迹。[zeroize](https://docs.rs/zeroize/latest/zeroize/)

### 4.2 密码学适配

| 已实现模块 | 锁定的上游包 | 主机签名配置 |
| --- | --- | --- |
| `mpc-crypto::dkls23` | `sl-dkls23 1.0.1-beta` | EVM、TRON、BTC ECDSA |
| `mpc-crypto::ed25519` | `frost-ed25519 3.0.0` | SOL、SUI |
| `mpc-crypto::taproot` | `frost-secp256k1-tr 3.0.0` | BTC Taproot 空脚本树 key-path |

上述版本用于本仓库的主机构建。历史 RV1106 报告未记录 DKLs23 的精确 commit。[依赖清单](../Cargo.toml) · [锁文件](../Cargo.lock)

不使用 GG18 作为首期默认后端；保留其报告作性能对照。普通 `frost-secp256k1` 不替代 ECDSA 或专用 Taproot 套件。上游具备导出完整私钥等能力，不代表 CNDT SDK 应暴露这些 API。

后端必须声明 DKG、签名、刷新、长期密钥包验证等能力。无法实现的操作返回明确的不支持错误，不能用手改份额、重新 DKG 或恢复完整私钥伪装为刷新／恢复。接口可替换不意味着不同后端的旧钱包分片可直接互换。

套件复用与密钥复用分别管理：SOL/SUI 共用 Ed25519 实现但隔离密钥组，BTC ECDSA/Taproot 初版按不同组建模。A、B 代表完整的协议密钥包，不要求都是单一标量。多账户和 HD 派生策略仍需单独确定，不能对两端份额分别执行普通 BIP32/SLIP-0010 派生；原型使用明确标识的独立测试密钥组，不据此承诺完整多地址钱包能力。

### 4.3 链适配与通道

产品调用方负责本地交易解析和签名输入构建。实验工具使用 `rust-bitcoin` 准备 P2WPKH 和 Taproot 的单输入签名计划、组装 witness 并验证结果。[BTC 实验模块](../tools/mpc-lab/src/btc/)

SOL 使用序列化 Message；SUI 按 Intent 与 BCS 规则处理后形成 Ed25519 消息，不使用 Ed25519ph。EVM、TRON、BTC 分别实现各自的摘要和签名封装规则，不能共用一个“hash 后直接签名”的通用入口。各链的详细交易范围沿用接口草案，超出范围明确返回不支持。[Solana 交易](https://solana.com/developers/docs/core/transactions/transaction-structure)、[Sui 签名](https://docs.sui.io/develop/transactions/transaction-auth/auth-overview)、[rust-bitcoin](https://github.com/rust-bitcoin/rust-bitcoin)

安全通道 profile、身份工件算法和备份加密 profile 仍为独立决策项；当前建立可注入接口与测试实现，不自行选择“X25519 加某种 AEAD”拼装生产握手。实验通道仅在测试程序可用，生产 SDK 不允许因 profile 缺失而静默明文通信。

## 5 核心契约与数据流

### 5.1 内部接口职责

以下是职责设计，不是已经冻结的函数签名或新的设备命令码。

| 契约 | 必须表达的能力 |
| --- | --- |
| `CryptoBackend` | 启动本端 DKG/签名/刷新，接收已验证来源消息，输出下一步消息或候选结果 |
| `SessionEngine` | 绑定角色、组、epoch、配置、授权和 transcript；推进状态，拒绝跨会话输入 |
| `ChainAdapter`（产品集成层） | 从原始交易与必要上下文得到签名项、确认内容及其承诺；校验最终签名封装 |
| `ChannelAdapter` | 身份与会话绑定、认证加密、序号、重放检查；只向引擎交付认证后的消息 |
| `SecurePlatform` | 熵源、身份签名、密钥封装、本地确认、可信状态能力；不伪造缺失硬件能力 |
| `DurableStore` | 读、带预期版本的写、稳定保存确认、恢复查询；保存密文与必要非秘密元数据 |
| `Runtime` | 调用顺序、任务和事件队列、互斥、限额；平台完成前不放行依赖其结果的消息 |

长期密钥包、nonce、预签名与解封后的备份只存在于本端原生计算边界。`keyHandle`、`sessionHandle` 是进程内引用，不能当持久化主键；重启后依据 keyGroupId、epoch 和受保护存储重新建立句柄。

### 5.2 DKG 与签名执行原则

DKG：准入验证和设备确认 → 双方各自运算 → 验证候选 → 本端封装与备份 → 双方准备回执 → 提交对账 → 激活。产生公钥或本端算法结束都不能直接上报“钱包创建成功”。原型可以验证到候选阶段；未完成产品提交条件时不得冒充 ACTIVE。

签名：接收原始交易及上下文 → 两端独立形成签名计划 → 硬件确认绑定计划 → 双方执行签名 → 验签 → App 构造最终交易并广播。链解析不能只在手机做一次；硬件若仅盲签手机传来的摘要，就无法核对用户实际确认内容。

密钥状态由原生端管理，Dart Provider 只是业务进度投影，不能用一个 `approved=true` 或 `completed=true` 推进安全状态。一次性材料消费记录必须在相关消息发出前稳定保存；状态不明则废弃该材料，不能靠重试获得第二次签名。

### 5.3 持久化顺序

```mermaid
flowchart LR
  input["已验证输入"] --> step["引擎计算下一步"]
  step --> pending["形成待提交状态"]
  pending --> persist["平台封装并稳定保存"]
  persist --> check{"保存成功"}
  check -->|"是"| send["放行相关协议消息"]
  check -->|"否"| halt["停止推进并进入对账"]
```

普通加密文件只能作为原型存储实现，不能声明具备防回滚能力。持久化接口需要支持故障注入；运行时要区分“写入已排队”“写调用返回”和“已稳定保存”。刷新、恢复采用配套方案的 epoch 和双方提交清单，不另设更简单但不兼容的路径。

## 6 硬件和手机交付方式

| 平台 | 目标及产物 | 初版定位 |
| --- | --- | --- |
| RV1106 独立进程 | `armv7-unknown-linux-musleabihf`，`cndt-mpcd` | 第一条硬件联调路线；检查 ELF 确认为预期的静态产物 |
| RV1106 C 库 | `armv7-unknown-linux-uclibceabihf`，`.a` 或 `.so` + `.h` | 按固件集成需求开启；匹配 Rockchip sysroot 和硬浮点 ABI |
| Android | `libcndt_mpc_host.so`，arm64-v8a、armeabi-v7a、x86_64 | [手机 SDK 脚本](mobile-sdk-build.md) 用 Android NDK 构建，按 jniLibs 目录分发 |
| iOS | `CndtMpcHost.xcframework`，静态库 | iPhone arm64，模拟器 arm64 和 x86_64，使用与 Android 一致的 C ABI |
| 开发测试 | Linux/macOS 主机，Windows 按原报告复现需要支持 | 两方模拟、C ABI 测试、性能记录 |
| OP-TEE | 后续独立 TA 工具链与平台实现 | Linux ELF 或 `.so` 不能直接作为 TA 使用 |

Rust uClibc ARMv7 目标属于 Tier 3，需要维护目标标准库与交叉构建；不能只改 linker 就假定与 glibc 目标兼容。[Rust uClibc 目标](https://doc.rust-lang.org/rustc/platform-support/armv7-unknown-linux-uclibceabihf.html)

musl 独立程序在 CPU、内核及系统调用匹配时，可与 uClibc 主程序通过 IPC 配合；不要把 musl `.a` 直接混链进 uClibc 主程序。所有 C/C++ 原生依赖必须匹配所选 target/sysroot。[Rust 链接规则](https://doc.rust-lang.org/reference/linkage.html)

设备进程通过 Unix Domain Socket 与现有 C 程序交换有边界的字节消息，采用访问权限与对端身份检查，限制长度及队列。IPC 权限不替代手机授权或用户确认，也不提供对已失陷内核的隔离。生产准入仍在原生协议入口验证。

启动脚本和进程监管属于固件工程；`mpcd` 不访问云端服务。进程重启后查询持久状态，不能恢复使用不确定的 nonce；手机侧常驻进程不是默认方案，而是库内工作队列。

## 7 C ABI 与字节协议边界

保持三个独立契约：C ABI 用于同一进程，设备 RPC 用于两端交互，本机 IPC 用于固件与 `mpcd`。它们可以复用业务消息模型，但不能把 C 结构体内存直接作为网络报文。

已交付的主机 ABI v1 使用同步的 `cndt_host_open/call/read/close` 和独立验签等函数。[主机 ABI 头文件](../include/cndt_mpc_host.h)

产品异步 C ABI 的规划入口围绕 `engine_create`、`submit`、`poll`、`cancel`、`engine_destroy` 和 `abi_version` 设计；下一阶段再冻结函数原型。遵循以下规则：

- 使用不透明、带失效检查的句柄；句柄不能跨进程传递，也不代表持有授权。
- 传入字节在调用期间有效；异步接收成功前完成必要复制，不在后台借用 Dart/C 的临时指针。
- 输出采用调用方缓冲区；容量不足时返回所需长度且不消费队列事件，成功复制才取走。
- `submit` 只表示接收；完成、失败和待发送消息通过结构化事件通知。按现有 API 区分公开事件与封装的 wire bytes。
- 长度、状态码和版本用明确类型；本机指针只留在 ABI，持久化与 wire 不使用 `usize`、指针值或平台结构体布局。
- `destroy` 与运行任务不能竞态释放；同一引擎串行调用，取消的可执行性取决于当前协议阶段。
- Rust panic 不得跨 C ABI 展开；返回错误的包装必须作废受影响会话。无法捕获的 OOM/abort 由崩溃恢复处理，不能承诺全部错误都可转换。
- 不向 Dart、C 通信主程序暴露分片、nonce 或解密后的秘密协议 payload；需要转发的是原生安全通道已经封装的消息。

## 8 复用现有 Flutter 工程

以下放置方案遵循当前 `cndt_client/AGENTS.md`。新增包只是架构建议，本轮不生成模板或改依赖。

| 位置 | MPC 接入职责 |
| --- | --- |
| `packages/app_mpc`，建议新增 | 平台 SDK 装载、生成 FFI 绑定的薄包装、异步任务及句柄、原生公开事件适配 |
| `packages/app_services` | 创建、签名、恢复业务编排；与现有链构造、广播、备份服务衔接 |
| `packages/app_ukey` | 复用设备连接和字节发送；承载封装后的 MPC 数据，保持驱动与算法分离 |
| `packages/lib_domain` | 公开的钱包、进度、能力和错误等领域模型，不包含秘密对象 |
| `packages/lib_storage` | 手机密钥持久化的唯一入口及封装数据存储适配 |
| `packages/lib_wallet_core` | 复用已验证的交易工具和独立验签，保持纯能力，不承载原生进程或业务会话 |
| `features/*` | 消费 Service 的状态与 Effect，不直接调用 MPC FFI 或接触份额 |

`app_services` 依赖 `app_mpc`、`app_ukey` 和存储能力并负责装配；`app_mpc` 不反向依赖 `app_services`，也不另建钱包数据库。手机平台密钥操作通过 `lib_storage` 所属安全密钥层的原生适配完成，Dart 仅传封装数据与句柄。若当前存储 API 只能返回明文字符串，应扩展原生端口，不为兼容它而把分片明文送入 Dart。

现有脚手架没有已确认的 `app_mpc` 插件生成入口；真正新增包前先扩展本地生成流程，再生成平台适配包，不能把 Flutter 平台插件伪装成纯 Dart `lib_*`。此包扩展同时更新权威架构约定。

当前文件核对结果：

- `packages/lib_wallet_core/lib/src/crypto/mpc_sign_verify.dart` 提供 EVM 地址恢复与 SOL 验签，可作为结果交叉校验候选，不包含两方 DKG 引擎。
- `packages/app_ukey/lib/src/protocol/ukey_frame.dart` 已有 `FE FD | MsgID(1B) | MsgType(1B) | DataSize(2B 小端) | Data | XOR(1B)`。这是客户端当前实现证据，仍需固件确认；XOR 是差错检测，不是密码学认证。
- 仓库存在 `wallet_engine` 等既有模块；本轮不迁移它们，不把图谱中的旧分支结构当作新的权威架构。接入时确认现有签名路由复用点，避免并行维护两套交易执行链。

MPC 命令码、域内封装、分块和 BLE/QR 参数尚未冻结。沿用外层数据域上限，内部认证标签与元数据也占该预算。逐轮消息和备份支持受限重组，不能因为长度类型更大就接受无限分配。

## 9 版本和发布契约

SDK 版本、C ABI 版本、设备协议版本、密钥包格式版本与 keyEpoch 分开管理。keyEpoch 是同一组份额的生命周期状态，不是软件版本。

每个 Release 至少交付：平台产物、C 头文件、生成的 Dart 绑定、公共测试向量、依赖清单、兼容矩阵、构建清单、文件摘要和发布签名。清单记录 Rust 精确版本、target、C 工具链/sysroot、Cargo.lock 摘要、上游 commit、启用 features 与构建配置。

客户端与固件固定 SDK 版本并验证制品。握手核对协议、suite、存储格式和 profile 的兼容集合；不兼容明确失败，不能静默降为单签、换套件或重新生成钱包。旧备份迁移需专门测试，不因升级 SDK 自动改写不可逆格式。

## 10 第一阶段研发任务和验收

下表保留初始路线。按 2026-12-13 核对的交付范围，各项进展如下。

| 对应任务 | 当前验收状态 |
| --- | --- |
| 1 仓库与契约 | 主机 workspace、Rust/C 接口及 macOS ARM64 SDK 包已落地。 |
| 2 实验与引擎 | 已有两进程实验、消息顺序检查和主机故障注入用例。产品运行时与设备通道的端到端接入仍待实现。 |
| 3 三套件 DKG 与签名 | 三种套件均有主机两方 DKG 与签名验证。本版本仍缺 RV1106 真机的分项耗时、峰值内存及消息大小验收。 |
| 4 硬件与手机产物 | 已交叉构建 ARMv7 musl 静态生命周期自测程序，ELF 检查通过，未上板。已提供 Linux uClibc 动态库及 Android、iOS 的打包脚本。RV1106 实际工具链构建、常驻进程和 IPC、手机真机签名、32 位硬件与 64 位手机跨端联调仍待验收。 |
| 5 链能力 | 主机已覆盖 EVM、TRON、BTC ECDSA、BTC Taproot、SOL、SUI 六种签名配置。按已确认的分工，交易解析与签名输入构造归上层，链上交易验收由相应集成负责。 |
| 6 准入、通道与备份 | 主机已验证签发许可、备份读回和双端提交。官方 App 身份证明的签发链路、设备认证加密通道、真实备份服务接入仍待产品集成。 |
| 7 单端恢复 | Rust 和包外 C 程序均覆盖六种配置分别丢 A 或丢 B，刷新后复核组公钥并重新签名。真机掉电、防回滚和固件升级恢复仍待验证。 |

| 顺序 | 交付 | 验收依据 |
| --- | --- | --- |
| 1 | 建立独立仓库、workspace、依赖规则与 SDK 契约 | 主机空壳构建、头文件和绑定生成可复现；无虚假的 DKG 成功实现 |
| 2 | `mpc-lab`、模拟平台与消息驱动引擎 | 两个独立进程持有各自状态；乱序、重复、错误会话、存储失败可注入 |
| 3 | 三种套件的真正两方 DKG 与签名 | FROST 禁用 trusted-dealer 替代；独立验签；记录两方耗时、内存与消息大小 |
| 4 | RV1106 `mpcd` 与手机 SDK 产物 | 原板复现、ARMv7/ARM64 互通；随机源与关键平台能力实测 |
| 5 | 五链签名计划和本地校验 | P2WPKH 与 Taproot 同期覆盖，链 SDK/节点独立验证；多输入 BTC 按签名项计时 |
| 6 | 生产授权通道、密文备份和提交接入 | 依赖相应 profile 冻结；两端候选一致，备份读回和提交对账后才 ACTIVE |
| 7 | 单端恢复、刷新和异常测试 | 依赖恢复授权方案确定；丢 A、丢 B、旧备份、掉电、升级和重传均有结果 |

任务 1—5 可以在合成测试密钥和明确实验环境下推进；第 6—7 项的产品行为不能用测试适配器替代。恢复和刷新端口及状态模型从任务 1—2 开始建立，不留到签名业务全部上线后才设计。

首轮基准报告至少包含：精确构建版本、设备频率和固件、双方起止计时口径、DKG/签名/刷新分项、冷启动与稳态、原始样本、峰值 RSS/堆、最大单消息与总收发字节、密钥包/备份大小。报告中的约 3.6 秒不作为完整五链钱包创建 SLA。

核心测试必须覆盖：门限和角色错误、跨组/跨 epoch 消息、畸形 CBOR、超限重组、重放、nonce 消费持久化失败、双方提交中断、进程崩溃、FFI 缓冲区不足与句柄失效。跨平台测试覆盖编码一致性和 32/64 位差异，不以“双方使用同一个库且验签通过”替代独立实现验证。

## 11 本轮决策记录

| 决策 | 状态 |
| --- | --- |
| Rust 核心单独 Git 仓库 | 用户已明确 |
| Rust 核心共享，平台和交付入口分离 | 本轮研发架构建议 |
| 手机采用 C ABI + Dart FFI，硬件先采用 musl 独立进程 | 本轮接入建议；已有硬件测试路线可复用 |
| 通信和业务编排保留在各自工程 | 按现有工程边界执行 |
| 不自行实现密码学协议，适配候选上游库 | 主机使用锁定的上游包；生产授权待评审 |
| 不因现有性能报告直接升级硬件 | 沿用当前 RV1106 基线，依据后续测量再决定 |
| 安全执行、恢复最终授权、审计和生产 profile | 保留待决策边界，不阻塞无关的核心原型研发 |

从主机验收推进到产品验收，下一条集成链路是让 CNDT App 与 RV1106 各持一个分片，走实际设备协议完成授权创建、备份提交和联合签名，再在替换一端后重复 R1 恢复验收。
