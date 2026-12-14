# CNDT MPC 钱包 · RV1106 U 盾固件接入指南

**读者**为负责 RV1106 板级支持、固件通信、可信存储及原生进程集成的工程师。U 盾固定为参与方 A，CNDT App 固定为参与方 B，签名门限固定为 2-of-2。A 在设备内生成并保管自己的分片，通过字节通道与 B 完成协议。U 盾可保持离线。

**当前可用的接口**是 Rust `Wallet` 和 Unix 主机 C ABI v1。RV1106 常驻进程、固件 IPC、正式设备安全通道及 BLE/二维码承载需要集成和上板验证。下文凡写出 `cndt_host_*` 的地方，均指设备内的本机调用；跨设备箭头描述集成职责。设备 RPC 仍在评审，联合校验的线上命令码和完成回执格式待冻结。[主机 C 头文件](../include/cndt_mpc_host.h) · [设备协议草案](mpc-api-and-device-protocol-v0.1.md)

## 1. 板端构建与资源边界

| 已知条件 | 固件工程师需要确认的事项 |
| --- | --- |
| RV1106，单核 Cortex-A7，ARMv7-A 32 位；256 MB DDR2；128 MB SPI NAND | 用实际 BSP 检查 ELF 架构、浮点 ABI、解释器和依赖库。上板记录可执行文件大小、运行峰值内存、状态及备份占用。 |
| 工具链前缀 `arm-rockchip830-linux-uclibcgnueabihf`，uClibc-ng 1.0.31 | 优先验证 ARMv7 musl 静态独立进程与现有固件经本机 IPC 对接。若选择同进程链接 C 库，使用匹配 Rockchip sysroot 的 uClibc hard-float 产物。两条路线分别验证。 |
| OP-TEE 整个安全内存共 1M | 测出内核及已有 TA 占用、目标 TA 可用堆栈，以及 DKG、签名、刷新各自的峰值。普通 Linux 上的联通结果只覆盖该执行环境；正式分片执行位置须结合实测与安全评审确定。 |

首轮上板先确认系统熵源、持久化目录权限、独占锁和断电后的写入语义，再引入双端协议。当前仓库的主机打包脚本产出构建机架构的库；RV1106 安装包和 TA 的构建、签名及装载需要板级交付。[平台产物路线与现状](mpc-core-architecture-v0.1.md)

### Linux 动态库接入

同进程使用 `libcndt_mpc_host.so` 时，请先按[编译资料清单](rv1106-so-build-checklist.md)提供 BSP 环境。SDK 团队使用[专用构建脚本](rv1106-so-build.md)预检和打包，固件团队在板端执行包内版本示例。当前尚未使用实际 BSP 验证动态库。

### ARMv7 板端自测

本仓库提供 [交叉构建脚本](../scripts/build-rv1106-tests.sh)。SDK 0.1.3 已生成 `dist/rv1106-tests-0.1.3/mpc-lifecycle`。该文件是 ARMv7 Linux musl 静态测试程序，使用合成材料在板上同时运行 A、B。它不能供 uClibc 固件直接链接，也不含常驻服务、真实设备授权和 BLE 驱动。

把测试目录复制到受控测试板，进入该目录。确保有可用的系统随机源、单调时钟、Unix 域套接字、可写私有临时目录和文件锁。用单线程测试调度控制峰值，每个双端用例仍会启动多个工作线程。

```sh
sha256sum -c SHA256SUMS
umask 077
export TMPDIR="$(mktemp -d /tmp/cndt-test.XXXXXX)"
./mpc-lifecycle --list
./mpc-lifecycle --test-threads=1
```

预期共 24 个测试。记录固件版本、板型、文件系统、峰值 RSS、耗时和失败阶段。测试包含故障注入，禁止把临时目录指向真实钱包。整套测试耗时包含双方计算，不代表量产单端延迟。详见[构建条件与待验收项](sdk-0.1.3-validation.md)。

## 2. 收到一段 bytes 后，硬件如何处理

1. **收帧。** 检查现有外层报文的头尾、实际长度与声明长度。数据域最大 **65,535 字节**，头尾另计。数据域内的会话元数据、分帧信息和认证标签占用这个额度。
2. **重组与认证。** 按协商的单帧上限、总长度上限和超时重组记录，在受保护边界内认证、解密，再解析业务操作。跨会话、超限或认证失败的输入在分发前拒绝。BLE 单次写入和单帧二维码各有自己的有效载荷上限。
3. **选本地端点。** 根据已认证的请求和本地登记的组标识、profile、代次选择 A 的钱包句柄。创建钱包时，由受信许可验证 CNDT App 的创建资格并绑定本设备、本次挑战和配置；已配对本身不足以启动 DKG。
4. **驱动协议。** 双端操作在工作线程调用 SDK。通信适配层同时收发各轮协议字节，把本次操作的专用本地 Unix 流连接到设备安全通道。让 BLE 回调或二维码接收线程保持可用，否则 A、B 会相互等待。
5. **返回结果。** 把执行结果绑定到原请求和会话，再编码、认证加密并分帧发送。App 分别处理请求送达、操作成功和结果待确认三种状态。

**最容易混淆的两个长度。** 当前 2-of-2 EVM 实现中，65,968 字节是一个端点的完整 DKLs23 长期协议包大小。B 持有的这份明文无需发给 A，A 独立生成自己的包。硬件收发缓冲区应依据实际协议消息、记录封装和承载分片测量。A 的备份密文如经手机中转，应作为限额分块的密文对象传输，并保留原始字节供读回校验。[设备分帧与内存预算](mpc-api-and-device-protocol-v0.1.md) · [SDK 备份实现](../crates/mpc-crypto/src/dkls23/maintenance.rs)

## 3. U 盾端应接哪些方法

启动时检查 `cndt_host_abi_version()` 与 `cndt_host_sdk_version()`。0.1.3 的主机会话认证域已更新，两端必须同步升级。对每个密钥组，以 `CNDT_HOST_ROLE_HARDWARE` 调用 `cndt_host_open`，提供 A 的独占存储目录、身份种子、本机封装密钥及受信许可签发公钥。各密钥组独立维护句柄与持久化状态。EVM、TRON、BTC SegWit 使用 DKLs23，BTC Taproot 使用 FROST secp256k1-TR，Solana、Sui 使用 FROST Ed25519，共六种用途配置。

| 操作 | A 端调用顺序（Rust 方法） | 硬件完成条件 |
| --- | --- | --- |
| 创建和激活 | `identity()`、`challenge()` → `create()` → `backup()` → `validate_backup()` → `commit()` | 创建后为 Candidate。A 备份密文经独立介质读回，两端完成提交并确认 Active 后才开放签名。首次收款时，A 从本地组公钥独立计算并显示地址。 |
| 分片校验 | 单端 `validate_share()`；双端并发 `validate_pair()` | 本地校验核对 A 的协议包与角色。联合校验需要 A、B 为本次挑战产生有效组签名，见下图。 |
| 签名与中断对账 | `sign()`；结果不确定时 `reconcile_sign()` | 可信交互层先核对签名输入并取得用户批准。两端绑定同一请求号、代次和批准上下文。签名结果丢失时先对账。 |
| R1 恢复手机 B | A 执行 `authorize_recovery()`；B 执行 `import_recovery()`；双方 `refresh_recovery()` → 备份读回 → `commit()` | A 核准替换 B 的新身份。刷新后组公钥和地址保持一致，epoch 加一，双方用新代次复核签名。 |
| R1 恢复 U 盾 A | 新 U 盾生成新身份与挑战；B 授权；新 A 执行 `import_recovery()`，随后双方刷新、备份并提交 | 新 A 取得与票据对应的原 A 端备份密文和独立恢复凭证。导入后处于 Recovering，完成刷新与提交才回到 Active。 |

C 宿主通过 `cndt_host_call` 分发上述命令。协议输入的字段顺序、宽度和每条命令的返回格式见[主机 C ABI 字节契约](host-sdk.md#c-abi-字节契约)。

## 4. 双端分片校验时序

下图采用 C ABI 接入。B 和 A 都在本地调用相同的 Rust 校验方法。线上只交换已认证的操作请求、协议轮次消息与结果。

```mermaid
sequenceDiagram
    participant B as 手机 B 原生端
    participant F as U 盾 A 固件宿主
    participant A as U 盾 A 本地 SDK
    B->>F: 通过设备安全通道请求校验目标密钥组和预期 epoch
    F->>F: 核对请求上下文，选择本地 handleA 和专用 fdA
    par 手机工作线程
        B->>B: cndt_host_call → Wallet::validate_pair
    and U 盾工作线程
        F->>A: cndt_host_call(handleA, CNDT_HOST_VALIDATE_PAIR, fdA, data, 8)
        A->>A: Wallet::validate_pair → Wallet::state → Key::open
    end
    Note over B,A: 两端均要求 Active 且代次匹配，各自解封本地协议包
    Note over B,A: Wallet::channel 先通过 Pipe::exchange 互换随机数，绑定本次组描述符与双方身份
    B->>A: Pipe::exchange 发送 B 对会话标识的身份签名
    A->>B: Pipe::exchange 发送 A 对会话标识的身份签名
    Note over B,A: 双方调用 verify_strict 校验对端身份签名
    Note over B,A: Key::sign 使用各自分片，对本次会话的专用挑战执行门限签名
    B->>B: verify 用本地组公钥验签
    A->>A: verify 用本地组公钥验签
    Note over B,A: Pipe::agree 交换并比对签名摘要
    A-->>F: 校验成功，cndt_host_call 返回 CNDT_HOST_OK
    F->>A: cndt_host_read 读取本端公开 Descriptor
    F-->>B: 通过设备安全通道返回本次请求的完成结果
    B->>B: cndt_host_read 取得 B 端结果，双方均成功后报告通过
```

**本机调用示例。** 当预期 `epoch = 1` 时，`data` 是 8 字节 `00 00 00 00 00 00 00 01`。本机操作常量 `CNDT_HOST_VALIDATE_PAIR` 的值为 12。固件从设备线上请求解码、查找本端句柄后才构造此调用；设备命令编号与本机 ABI 各自维护。fd 原件由宿主关闭，SDK 在调用内复制后使用。[C 接口声明](../include/cndt_mpc_host.h) · [命令分发](../crates/mpc-host-ffi/src/command.rs)

| 本机返回 | 固件处理 |
| --- | --- |
| `CNDT_HOST_OK` | 用 `cndt_host_read` 取结果。`Descriptor` 顺序为 profile（1 字节）、epoch（8 字节大端）、group（32）、generation（32）、A/B 身份公钥（各 32）、组公钥（剩余字节）。 |
| `CNDT_HOST_BUFFER` / `CNDT_HOST_BUSY` | 读取缓冲区不足时，按返回长度重新 read；句柄忙时等待在途调用完成或先取走上次结果。无需重跑已成功的协议。 |
| 状态、身份、协议或 I/O 错误 | 记录本端阶段和错误类别；App 与固件核对目标组、代次、设备身份和链路。缺少对端结果时报告未完成，重新校验使用新会话。 |

双方使用相同地址也可能校验失败，例如 R1 后一端仍使用旧代次。验收依据是本轮挑战的验签结果和双方完成状态。[双端逐方法调用图](host-sdk.md#双端分片联合校验) · [Rust 校验实现](../crates/mpc-host-sdk/src/wallet/validate.rs)

## 5. 存储、掉电与诊断

- **长期保存。** A 的身份和设备封装密钥由设备受保护存储管理。长期协议包以密文保存；异地备份保存 A 的备份密文。恢复凭证独立保管。重启后以相同角色、目录、身份和封装密钥打开端点。
- **中断控制。** 工作线程之外可调用 `cndt_host_cancel`。配置 `cndt_host_set_timeout_ms` 时单位为毫秒，默认总通信 300 秒，单次空闲 45 秒。取消成功只表示已请求断开。必须等待工作线程退出后再根据双方状态继续。
- **异常操作。** 初次候选未发起提交时才考虑 `ABORT_CREATION`。遇到 PENDING 先查 `SIGN_STATUS`。任一端有结果使用 `RECONCILE_SIGN`，双方无结果且完成业务确认后才允许 `ABANDON_SIGN`。R1 期间再次更换设备先查询 `RECOVERY_ID`，重新审批后调用 `REPLACE_RECOVERY`。具体请求和返回长度见[主机字节契约](host-sdk.md#c-abi-字节契约)。
- **掉电恢复。** 当前主机实现先写临时文件、同步、原子替换，再同步目录。固件需在实际 SPI NAND 文件系统验证断电语义和防回滚机制。若一端已提交而另一端待确认，读取双方状态，在同一代用原备份重试提交；签名已占位且结果未知时走签名对账。[持久化实现](../crates/mpc-host-sdk/src/store/storage.rs)
- **诊断。** 使用 `cndt_host_log_set_level` 和 `cndt_host_log_read` 在本地读取阶段、方向、帧长度与错误类别。记录每个 profile 的 DKG、签名和刷新耗时。串口、崩溃日志和发布固件日志均应排除分片明文、恢复凭证、nonce 与原始协议负载。

## 6. 板端交付与验收

| 联调项目 | 固件侧应交付的证据 |
| --- | --- |
| 工具链与安装 | BSP、编译器和 sysroot 版本，实际 target、ELF 检查、板端启动记录；量出普通内存与安全内存可用余量。 |
| 收发边界 | 与 App 共同冻结外层封装、设备操作及回执编码、安全通道 profile、BLE/二维码有效帧长、重组上限和超时。覆盖超长、截断、重复、乱序、断连，记录各轮最大帧、总字节数与峰值内存。 |
| 六种配置 | 真实 CNDT App 与 RV1106 各自独立 DKG，分别读回备份、激活；逐组比对公开描述符和地址、完成联合校验及签名验签。硬件记录板型、固件版本与测量条件。 |
| 恢复与掉电 | 分别替换 A、B。验证恢复后地址与组公钥保持一致、epoch 加一、新分片可签名。测试旧代次、错误恢复凭证、掉电和确认丢失，核对状态及对账结果。 |

当前仓库提供主机层的实现与验收记录。上述板端证据需由固件与 App 在选定的正式执行环境、实际 BLE/二维码链路上取得。[主机验收记录](host-sdk.md#本次主机验收记录) · [RV1106 项目边界](mpc-core-architecture-v0.1.md)
