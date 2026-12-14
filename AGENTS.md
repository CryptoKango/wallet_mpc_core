# CNDT MPC Core 工程约定

本文件适用于 `cndt-mpc-core` 独立 Rust 工程。用户当前明确指令优先；Flutter 仓库的 MVVM、Melos、Dart 包和脚手架约定不适用于本工程。

## 1 项目与事实来源

本工程向手机和 U盾交付共用的 MPC 核心。固定 U盾 A、手机 B 两方 2-of-2，双方独立执行 DKG；支持 EVM、TRON、BTC、SOL、SUI。服务器只保存加密备份，不是签名参与方。

开始任务先区分“文档规划”“现有实现”和“已验证能力”。检查 `Cargo.toml`、实际目录和测试结果；只有文档时，不声称存在 Rust 模块、可运行 SDK 或已通过的构建。

面向集成方的规范与流程图以正式 CNDT App、手机原生端和 U 盾受保护端为参与方。图中标出已实现的 SDK 方法，以及需要由 App 或固件实现的跨设备交互。联调示例的按钮、操作码和回执限于示例说明，主机测试结果放在验收记录中。

按任务读取相关部分，不要求每次通读所有文档：

- [分层架构与技术选型](docs/mpc-core-architecture-v0.1.md)：目录、模块职责、目标平台和交付路线。
- [API 与设备协议](docs/mpc-api-and-device-protocol-v0.1.md)：逻辑接口、授权、传输、恢复、提交及错误语义。
- [整体技术方案](docs/mpc-wallet-technical-design-v0.2.md)：密码学、密钥组织、硬件和故障边界。
- [已有性能报告](docs/mpc-3-protocols-timing.md)：Windows—USB—RV1106 基线；其中 FROST 为 trusted-dealer 测试，不能视为两方 DKG 实测。

工程组织以本文件为准，协议字段以评审后的契约为准；文档冲突不能默默合并成新的产品行为。已有明确要求直接落实；未决策略只在影响当前实现时澄清，同时继续不依赖它的工作。

## 2 分层与依赖

当前五链主机 SDK 的交付边界以用户确认的范围为准。Rust 与 C 宿主入口负责准入、2-of-2 DKG、按用途隔离密钥组、签名/验签、分片校验、密文备份、R1 恢复及刷新提交。转账解析、本地展示与用户批准、链上封装和广播由上层处理。BTC 交易签名计划位于 `tools/mpc-lab/src/btc/`，用于实验与集成测试。变更主机 API 时以[主机 SDK 接入契约](docs/host-sdk.md)为准。

以下为目标结构，目录是否已经创建以文件系统为准。

| 模块 | 职责 | 边界 |
| --- | --- | --- |
| `mpc-types` | 公共标识、版本、能力、结构化错误与公开事件 | 不含分片明文 DTO，不依赖业务或平台 |
| `mpc-crypto` | DKLs23、FROST 后端适配及秘密生命周期 | 不做 IO、交易业务或平台调度 |
| `mpc-engine` | DKG/签名/刷新会话、一次性材料和安全提交状态机 | 不依赖 BLE、文件路径、FFI 或 UI |
| `mpc-host-sdk`、`mpc-host-ffi` | 五链主机钱包生命周期及其 C ABI | 链上交易语义由原生调用方处理 |
| `mpc-wire` | 编码、限长、重组及安全通道 profile 适配 | 不实现 BLE 驱动，不自创握手协议 |
| `mpc-platform` | 熵源、封装存储、身份、时钟和确认能力 | 不改变协议规则 |
| `mpc-runtime` | 依赖装配、任务队列、资源限制、平台结果路由 | 不承载钱包业务网络编排 |
| `mpc-ffi` | C ABI 与内存所有权边界 | 不另写一套密码学或会话流程 |
| `apps/mpcd` | RV1106 常驻程序及本机 IPC | 不访问云端，不把 IPC 权限当钱包授权 |
| `tools/mpc-lab` | 两进程实验、BTC 签名计划与故障注入 | 测试适配器不得成为生产授权旁路 |

依赖方向：交付入口 → `mpc-runtime` → engine / wire / platform；engine → crypto；各层可依赖 types。通过端口注入平台能力，禁止底层反向依赖入口层。不要为了同名类型建立循环依赖。

手机页面、链节点访问、广播和备份上传编排属于客户端工程；固件驱动、显示输入与启动监管属于固件工程。修改其他工程必须属于当前用户任务，不因本工程可访问相邻目录就顺带修改。

## 3 密码学与秘密处理

- 使用上游密码学实现及明确适配，不自行发明门限算法。DKLs23、FROST 为候选；锁定 commit、依赖和 features，不擅自追随 main 升级。
- 真正 DKG 必须双方独立生成各自材料；trusted-dealer 只可作为明确隔离的测试夹具，不能替代创建验收。
- 产品不提供完整私钥重构或明文分片导出。A、B 是完整长期协议密钥包，不能简化成所有套件通用的两个标量。
- 分片、nonce、预签名、恢复凭证与秘密协议 payload 不进入日志、panic 文本、Dart、公开 C 输出或通信主程序。对外仅返回句柄、公开结果及认证封装后的消息。
- 秘密对象最小化复制；不随意派生 `Debug` / `Clone` / 通用 `Serialize`。必要的备份序列化只在原生内部进行并立即封装；零化不是对历史复制或内核攻击的保证。
- 熵源失败必须显式失败；生产中禁止固定种子、时间戳或设备编号回退。
- nonce / 预签名一次性使用，失败或使用状态不明也不能复用；关联消费记录须在依赖它的消息发送前稳定保存。
- SOL 与 SUI 复用实现但隔离密钥组；BTC ECDSA 与 Taproot 独立建模。HD 派生不能对两份分片各跑一次普通 BIP32/SLIP-0010 来替代门限派生设计。

## 4 协议与状态

- DKG 准入必须绑定正式 CNDT App 的可验证证据、设备及会话；包名、自报公钥或远程布尔值不能替代验证。
- 签名先解析原始交易与必要上下文，硬件独立绑定确认内容和签名计划。不能把只签手机摘要的测试入口当作产品签名入口。
- 明确 keyGroupId、keyEpoch、角色、物理身份、sessionId、suite/profile、requestId 的不同含义；校验跨会话、跨角色与跨 epoch 混用。
- DKG 完成只形成候选；按既有备份与双方提交条件激活。刷新提交不确定时先对账，不能回滚到旧材料继续签名。
- A 单独不能恢复 B；恢复依赖正确密文、凭证和版本。备份不携带 nonce、预签名或 DRBG 快照。待决的恢复授权不能默认为“另一份分片足以解密”。
- `submit` / `ACCEPTED` 表示接收，不表示用户已批准、签名完成或份额已稳定保存。
- 对未知版本、未支持套件和资源超限返回明确错误；不能静默降级门限、改算法、盲签或重新创建钱包。
- 现有报文数据域最大 65535 字节，域内标签和元数据也占预算；逻辑消息、备份、BLE MTU 和二维码帧上限分别管理。解析前检查长度、溢出、重组总量和数量限制。
- 设备 RPC、本机 IPC、C ABI 和存储格式分别版本化；不发送 Rust/C 结构体内存或指针作为 wire。

## 5 Rust 和平台工程

Rust 函数和方法的文档注释按签名写明入参与返回值。按声明顺序说明参数名、类型、用途及长度、单位等适用约束；说明返回类型、元组各项、空值和错误的语义。FFI 另须说明输出指针、所需容量、所有权，并保留 `# Safety`。变更签名时同步更新注释与生成绑定。

**Rust 模块布局**。以下规则覆盖整个 workspace，包括核心库、FFI、实验工具和测试辅助目录。

- 每个库以 `src/lib.rs` 为 crate 入口。含文件子模块的普通模块统一使用 `name/mod.rs` 作为目录入口。上级仍声明 `mod name;` 或 `pub mod name;`，不要同时保留 `name.rs`，不要用 `#[path]` 绕过目录入口。
- `lib.rs` 与 `mod.rs` 只放模块文档、属性、模块声明和显式再导出。按需选择私有、`pub(super)`、`pub(crate)` 或 `pub`，不要用通配符再导出。类型、常量、宏、函数、`impl` 和测试实现放在具名文件中。
- 单一职责且没有文件子模块时保留 `name.rs`，允许在叶子文件保留内联 `#[cfg(test)] mod tests`。新增文件子模块时将原实现按职责迁入同名目录，例如 `backend/mod.rs` 管理 `key.rs`、`dkg.rs`、`sign.rs`、`verify.rs`、`backup.rs`、`refresh.rs`。
- Cargo 独立目标保持原入口，包括 `main.rs`、`src/bin/` 的二进制目标、`build.rs`、集成测试、示例和基准。其下的普通目录模块仍使用 `mod.rs`。文件迁移保留外部 Rust 路径、条件编译、C 符号及数据格式，更新文档链接，核对生成头文件。
- 提交前运行 `./scripts/check-module-layout.py` 检查布局，再按第 8 节验证受影响目标。

- 用 Cargo workspace 管理 Rust 模块，依赖集中声明，提交 `Cargo.lock`，固定精确工具链。创建新 crate 可使用 `cargo new`，不套用 Flutter 生成脚本。
- 不假定整套依赖支持 `no_std` 或 OP-TEE；先验证选定依赖和目标工具链。
- 外部输入、存储及 FFI 路径使用可恢复的结构化错误，禁止以 `unwrap`、`expect`、`todo!` 或 `unimplemented!` 作为正常处理。测试和有证明的不变量使用需说明语境。
- `unsafe` 局限于必要的 FFI/系统边界，每处写明指针有效性、长度、对齐、生命周期和并发前提；不能只以“输入来自 App”证明安全。
- Rust panic 不跨 C ABI 展开。缓冲区归属、句柄失效、取消与销毁竞态必须有契约；输出容量不足不消费队列消息。
- 原生工作队列承担重计算；不阻塞 Flutter UI 或固件收包回调。异步接口不能借用调用结束即失效的缓冲区。
- RV1106 是 ARMv7 32 位；手机主要目标为 ARM64。持久化和 wire 使用固定宽度编码，不依赖 `usize` 或指针大小。
- 当前固件 uClibc-ng 1.0.31，工具链前缀 `arm-rockchip830-linux-uclibcgnueabihf`。独立 musl 程序与 uClibc `.a` / `.so` 是不同构建路线，不混用 sysroot 和 libc。
- 整个安全内存 1M 不等于 TA 堆；普通 Linux 跑通不能证明 TEE 可用。CPU、内核、链接、运行时内存和安全边界分别验收。

## 6 代码与性能优化

- 日常实现优先清晰的控制流、明确的所有权和已有模块复用；消除当前任务涉及的重复计算与无用转换，不为假设的复用引入抽象或顺带重构无关代码。
- 有性能需求或测得瓶颈时使用 `mpc-performance`：建立可复现基线 → 定位瓶颈 → 小范围优化 → 对比收益 → 正确性与安全回归。普通功能开发不强制开展完整性能专项。
- 依据 profiling 或定向测量选择热点；按证据减少分配、复制、重复解析和往返。缓存、预计算、并发、零拷贝或新增依赖须说明资源成本、生命周期及失效条件，不能凭经验宣称更快。秘密处理仍遵守第 3 节。
- 比较同目标、同构建模式、同工作负载及安全语义下的结果。记录代码版本、工具链、后端/features、设备条件、样本量与原始数据；区分冷启动、稳态、端到端耗时与各阶段耗时。桌面或模拟结果不能替代 RV1106 / 手机实测。
- 性能预算按平台、套件和操作定义，覆盖 DKG/签名耗时、峰值内存、产物体积及允许回退幅度；明确测量口径、基线和验收状态。尚无可信实测时标记“待测/待定”，不编造数值或将建议值当已确认门槛。
- 不以优化为由跳过证明、输入或交易校验，复用 nonce/预签名，降低随机数质量，泄露秘密或省略必要持久化。保持所用密码学实现的常数时间等侧信道防护假设，不引入依赖秘密的分支、访存或提前返回；密码学热点改动不能仅凭结果正确与速度提升验收。
- 每次优化报告前后数据、收益、代价及验证范围；没有可重复收益时不宣称性能提升。与性能无关的代码简化可按可维护性收益独立说明。性能回归检查只用于相关热点或已建立的预算，避免给低影响修改增加无关测试。

## 7 TokenSave 检索

优先使用本工程 TokenSave 索引定位符号和关系；MCP 未加载时使用等价 CLI，无需等待客户端重启。初始化与连接说明见 [开发工具配置](docs/development-tools.md)。

```bash
tokensave tool status --json
tokensave tool context --args '{"task":"定位当前任务的实现入口","mode":"plan","include_code":true,"max_code_blocks":3,"max_code_lines":25}' --json
tokensave tool search --args '{"query":"SessionEngine","limit":10}' --json
```

1. 核对 cwd 和索引范围，不能把相邻 `cndt_client` 的结果当作本项目实现。
2. 先 context/search；追踪实现关系用 callers/callees/implementations。修改已有共享逻辑前，用 impact/affected 识别依赖与测试。
3. 零命中先换一次符号或同义词，检查索引是否过期；仍无结果或解析不支持时，用 `rg` 精确定位并读取相关片段，不能因无索引阻止新模块研发。
4. 文档节点不是代码实现；动态分派、宏、FFI 和外部调用可能没有图边，空结果不能证明无影响。
5. 源码变更后执行 `tokensave sync .`。若已经初始化 Git，切换分支后核对 `tokensave branch list`，必要时按 CLI 帮助追踪当前分支。
6. `.tokensave` 是本地索引，不提交数据库；真实密钥与备份不得放入索引范围。实验仅用合成材料。

## 8 验证与交付

每完成一批 SDK 源码修改，先运行 `./scripts/sdk-version.py`，再运行带 `--locked` 的验收命令。SDK 补丁版本每批递增 1，将 `Cargo.toml`、`Cargo.lock`、`sdk-version.json` 与源码一起提交。交付时运行 `./scripts/sdk-version.py --check` 核对。同批修改跨平台打包共用一个版本。ABI、设备协议与存储格式继续按各自的兼容性契约管理。

仅文档或 skills 变更检查结构、引用和 skill 校验；没有 Cargo workspace 时不伪报 Rust 编译或测试通过。

存在 workspace 后，按受影响 crate 运行格式检查、编译、Clippy 和逻辑测试；交付前做范围适当的 workspace 验证：

```bash
cargo fmt --all -- --check
cargo check --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

feature/target 互斥时按平台矩阵运行，不能盲目 `--all-features`。交叉编译成功不等于板端运行成功；缺失设备、NDK、Xcode、sysroot 或依赖下载条件时，报告具体限制并完成不依赖它们的验证。

重点测试状态转换、异常输入、一次性材料、存储顺序、掉电/崩溃恢复、FFI 生命周期及跨平台字节一致性。签名用独立实现或链节点交叉验证；不只用同一个后端自签自验。性能拆分算法、等待、传输和持久化，保留原始样本。

最终说明改动、验证和未解决项；不把原型、测试替身或未评审的协议称为量产实现。不自动提交、推送或发布制品，除非当前任务已授权。

## 9 项目 skills

skills 位于 `.agents/skills/`，按任务匹配读取，不要求每次加载全部：

| Skill | 适用任务 |
| --- | --- |
| [mpc-code-locate](.agents/skills/mpc-code-locate/SKILL.md) | 定位符号、模块职责和调用关系 |
| [mpc-core-dev](.agents/skills/mpc-core-dev/SKILL.md) | 实现或修改 Rust 核心、后端适配及状态机 |
| [mpc-protocol-ffi](.agents/skills/mpc-protocol-ffi/SKILL.md) | 定义或实现协议、编码、C ABI 与接入契约 |
| [mpc-debug-trace](.agents/skills/mpc-debug-trace/SKILL.md) | 分析错误、回归、签名与恢复故障；仅诊断请求不擅自修复 |
| [mpc-platform-build](.agents/skills/mpc-platform-build/SKILL.md) | RV1106 / Android / iOS 构建、链接与平台验证 |
| [mpc-performance](.agents/skills/mpc-performance/SKILL.md) | 性能基线、耗时/内存瓶颈分析、优化及回归验证 |
