# CNDT 五链 Rust 核心与主机 SDK 接入规范

主机 SDK 为每个逻辑角色管理一个独立的原生端点。A 与 B 固定为 2-of-2，各自执行 DKG，本机生成的完整长期协议包仅以密文保存。创建返回含组公钥的公开描述符。签名接收已获上层批准的输入，返回签名字节和适用的 recovery ID。交易解析、收款地址、金额展示、手续费、链上封装与广播由调用方负责。

本文面向 CNDT App 和 U 盾固件的集成方。手机原生端持有 B，U 盾受保护端持有 A。Rust 与 C 方法名对应仓库已实现的本机接口；跨设备交互按产品职责描述。BLE 和二维码承载、设备 RPC 编码及实机验收进度以[设备协议草案](mpc-api-and-device-protocol-v0.1.md)和本文末尾的验收记录为准。

## 0.1.3 升级注意事项

**手机 B 和 U 盾 A 要一起升级。** C ABI 仍为 1，原有符号和命令编号保留。新增命令和错误码见下表。双端会话使用新的 `session-v2` 认证域，创建协议增加落盘确认，旧端无法完成新握手。产品设备 RPC 仍需独立评审。Rust 调用方要补齐新增的 `Error` 和 `Stage` 匹配分支。

- Rust 的 `mpc_host_sdk::SDK_VERSION` 和 C 的 `cndt_host_sdk_version()` 返回发布版本。C 返回以 NUL 结尾的静态只读字符串，在库卸载前有效，调用方不得释放。旧动态库没有该符号，应通过部署清单或动态符号检查确认可用性。
- 文件名仍为 `group.v1`，避免旧端把已初始化的钱包当空目录。新版在签名覆盖的正文前写入 `CNDT` 和单字节 `0x02`，正文包含原状态及签名对账、提交起始和作废票据记录。读取时先验签。旧记录只读打开不会改写，下次成功保存迁移为 v2。旧程序无法读取已迁移的记录。禁止通过恢复旧状态文件进行降级。
- v1 已有签名的记录按 Stored 处理，需按原输入执行对账。v1 仅有占位的记录按 Reserved 处理。旧候选缺少尚未准备提交的证据，因此不能直接中止。升级前先处理进行中的创建、签名与恢复，保存上层请求号、消息与确认上下文的安全引用。
- 备份密文格式、原有组公钥和地址算法保持不变。R1 替换需要新的设备身份，旧备份凭证须由对应角色独立保管。

## 接入范围

| Profile | 后端 | 传给 sign 的字节 | 公开结果 |
| --- | --- | --- | --- |
| 1 EVM | DKLs23 secp256k1 | 上层计算的 32 字节摘要 | 压缩公钥 33，r/s 各 32，恢复 ID |
| 2 TRON | DKLs23 secp256k1 | 上层计算的 32 字节摘要 | 同上 |
| 3 BTC ECDSA | DKLs23 secp256k1 | 对应输入的 32 字节 sighash | 同上 |
| 4 BTC Taproot | FROST secp256k1-TR | 对应输入的 32 字节 sighash | 已经空树 tweak 的压缩输出公钥 33，BIP340 签名 64 |
| 5 SOL | FROST Ed25519 | 原始非空消息，本主机接口上限 65535 字节 | 公钥 32，Ed25519 签名 64 |
| 6 SUI | FROST Ed25519 | 上层计算的 32 字节 intent 消息摘要 | 公钥 32，Ed25519 签名 64 |

一个 profile、一个目录、一组独立份额。ECDSA 恢复 ID 由签名后端返回，经 libsecp256k1 核对。Taproot 输出公钥已经包含 tweak，BIP340 验签使用其 x-only 形式。SOL 和 SUI 使用标准 Ed25519。SDK 内部不再次哈希传入的签名消息。多签名项由上层为每项分配独立请求号和确认上下文。主机 ABI v1、目录签名记录 v2、文档中的设备 RPC 各自版本化。

## Rust 调用顺序

| 操作 | 两端如何调用 | 完成条件 |
| --- | --- | --- |
| 打开与创建 | 每端 `Wallet::open(dir, role, identity, device_key, issuer)`，取 `identity()`、`challenge()`。许可签发后，两端并发调用 `create(socket, &permit, &signature, &recovery)` | 每端返回 `Descriptor` 并持久化为 `Candidate`。全部五链需要分别创建六个 profile |
| 备份与激活 | 每端 `backup()`，宿主保存密文并读回，单端可先 `validate_backup()`。双方分别用对应读回数据调用 `commit()` | 两端提交成功，`status()` 均为 `Active` |
| 校验与签名 | `validate_share()` 核对本端，`validate_pair()` 联合证明双方持有兼容份额。双方 `sign()`，调用方可单独 `mpc_host_sdk::verify()` | 已完成请求可按相同输入重取。结果不确定时用 `reconcile_sign()` 对账 |
| 单端丢失 | 存活端 `authorize_recovery()`，替换端 `import_recovery()`，双方 `refresh_recovery()` | 原组公钥保持一致，epoch 加一。新备份读回、双方再次 `commit()` 后恢复签名 |

`Descriptor` 的 Rust 字段为 `group`、`generation`、`epoch`、`profile`、`identities`（A、B 身份公钥）和 `public_key`。地址由上层按链编码。C 端序列化字段顺序见下文的字节契约。

## 从创建钱包到首次收款地址核对

**手机 B 从自己收到的 `Descriptor.public_key` 计算收款地址；U 盾 A 从本地保存的同组公钥独立计算。** 两端的 `create()` 都返回公开描述符。无论哪端先返回，地址的来源和核对顺序都相同。

| 步骤 | 两端动作 | App 可以向用户显示什么 |
| --- | --- | --- |
| 1. 选组并取得许可 | 分别打开 A、B 的私有目录。按 A、B 顺序收集身份公钥和挑战，由受信签发方对含本次 profile 的许可签名。每个 profile 单独创建一组 | 正在创建选定的链账户 |
| 2. 并发创建 | A 和 B 各自调用 `create()` 并保存自己的分片。SDK 在返回前交换并核对完整描述符，包括组标识、代次、profile、双方身份和组公钥。各端成功后处于 `Candidate` | 正在备份。此时虽可计算地址，收款入口仍待激活 |
| 3. 备份并激活 | 每端调用 `backup()`。宿主分别保存 A、B 的密文并从备份介质读回。两端用自己的读回密文与恢复凭证调用 `commit()`。双方都成功后，该组为 `Active` | 可进入首次地址核对 |
| 4. 两端独立显示 | B 根据本端组公钥生成地址文本。A 读取本端活动组的公钥，按相同链、网络和地址类型编码。两端均显示网络、地址类型和完整地址 | 待核对的收款地址 |
| 5. 用户核对 | 用户以 U 盾屏幕为依据，逐字核对手机上的完整地址，同时确认网络和地址类型。核对一致后，App 用已核对的地址生成收款二维码，开放复制和分享 | 已核对的收款地址 |

**两个确认点由不同组件负责。** 第 2 步是 SDK 内置的描述符比对，B 无需再向 A 请求一份公钥。第 4、5 步是 App 和固件的首次收款交互建议。地址还取决于编码上下文，例如 BTC 的主网或 regtest、P2WPKH 或 Taproot。Taproot 应使用 SDK 返回的已 tweak 输出公钥直接编码。U 盾应显示自己算出的地址；回显手机传来的字符串无法发现手机展示错误。

**异常处理。** 只有一端 `commit()` 成功或回执丢失时，App 保持“激活待确认”，读取双方 `status()`，按下节流程对账。如果两端已激活但地址不同，则暂停该地址的收款展示与分享，先核对所选密钥组、网络、地址类型及编码规则。地址核对属于展示层，不触发重新 DKG，也不改变 SDK 的 `Active` 状态。

## 首次运行与持久化

1. 可信原生宿主为 A、B 分别提供身份种子、独立的本机封装密钥、受信 CNDT 许可签发公钥和私有存储目录。三个公钥或种子字段均为 32 字节。目录每次只能打开一次，串行执行修改操作。一个签名工作线程对应一个端点。
2. 分别取得两个端点的身份公钥和新鲜挑战，按 A、B 固定顺序组成 Permit。集成方的可信签发端须先验证 CNDT App 的身份、设备和请求授权，再对许可摘要作 Ed25519 签名。SDK 检查签名、profile、角色身份、挑战和 Unix 秒有效期。SDK 的信任锚必须来自本机受信配置，主机库本身无法证明加载它的进程是官方 App。
3. 每项双端操作独占一个协议会话。两端的原生宿主分别给本端 SDK 提供已连接的 Unix 流，传输适配层通过设备安全通道转发两端协议字节。双方分别用已登记的身份私钥签署与操作和两端随机数绑定的会话摘要。在独立工作线程或进程调用两端；协议会等待对端。一次调用结束时，SDK 通过独立的本地取消通道唤醒读线程并回收它，再 shutdown 该次协议连接。跨设备链路的保密性和记录认证由设备安全通道提供。
4. DKG 完成后两端处于 Candidate。取得各自的备份密文，由上层上传或写入独立备份介质，再读回。各端把自己实际读回的完整密文和自己的恢复凭证交给 commit，SDK 核对密文摘要与解封结果、互换回执、持久写入 Prepared，再进入 Active。只有两端 commit 都成功上层才报告完成。status 表示本端状态；遇到 Prepared/Active 不一致，可用同一代和同一备份重试 commit。
5. 每个端点原子替换状态文件并同步文件和目录，状态以设备身份签名。本机份额密文和备份使用不同的绑定域。宿主分别保管设备封装密钥和独立的 256 位高熵恢复凭证 RA/RB；PIN、口令、分片、公钥、设备编号均不能直接代替这些密钥。服务端仅保存备份密文和公开版本。进程重启后以同一目录、角色和本端秘密重新 open。正式设备防整盘回滚需要可信单调存储，主机文件签名仅能检测内容或身份被改动。

宿主为**每个角色的每个密钥组**指定一个本地路径。SDK 创建目录并锁定 `endpoint.lock`，新状态先写入 `group.pending`，同步后原子替换 `group.v1` 并同步目录。宿主负责保管重开所需的身份密钥和设备封装密钥，并为备份密文选择独立保存位置。

### 本地存储与创建中断

`Wallet::open` 持有目录文件描述符，以该目录为基准读取、创建和原子替换记录。新建目录时同步相关父目录。每次打开现存钱包、激活以及授权恢复前都要用本机封装密钥验证分片。恢复中验证保留的旧包。文件存储在句柄生命周期内核对当前记录摘要，检测记录被替换或删除。

Rust 固件可以通过 `Wallet::open_with_storage` 注入 `EndpointStorage`。平台必须独占对应角色和密钥组，`load(limit)` 只在从未初始化时返回 None，`save(record)` 仅在签名记录和可信版本一起持久化后成功返回。平台需处理掉电、删除和回滚。默认文件存储和当前 C open 不提供跨重启的可信单调版本。主机签名记录无法单独证明磁盘快照的新鲜性。

`create()` 先比对描述符，再分别持久化 Candidate，最后交换落盘确认。结果不确定时查询两端，不自动重建。

| 双端状态 | 原生宿主动作 |
| --- | --- |
| 两边都有同一组同代候选 | 校验本机分片，读回各自备份并提交。无需重跑 DKG。 |
| 一侧从未写入，另一侧为首次 DKG 候选 | 排除存储故障和旧状态回滚，核对双方未发起提交，经本地确认后仅在有候选的一端调用 `abort_creation(generation)`。 |
| 任一端已启动提交，或出现 Prepared / Active | 使用同代备份重试 `commit`。SDK 在发送本端备份摘要前记录提交已启动，即使仍显示 Candidate 也可能拒绝中止。 |
| 双方组或代次不一致、状态不可读 | 保持锁定，核实目录和持久化记录。不能把 IO、STORAGE 或 STATE 错误直接当成空钱包。 |

中止只接受首次创建、epoch 1、无恢复上下文且尚未发起提交的匹配代次。稳定保存 Aborted 记录时移除分片及备份密文，保留公开描述符；同代重复中止幂等。此操作不承诺物理擦除历史副本。重新创建必须获取新挑战与新许可，生成新的钱包。刷新候选不可中止为初始空钱包。

## 签名、校验与重试

上层调用 sign 前须完成交易策略检查和本地授权。两端提供相同 epoch、非零单调递增 request ID、消息字节和 32 字节 approval context。该上下文由原生集成绑定已批准的业务请求，例如网络、用途和用户确认内容。SDK 独立将它们与组标识、profile、公钥、参与方、generation 和 epoch 绑定，并通过双端握手核对。

每个 epoch 保留最近一次签名请求。原生宿主在首次提交前保存原始业务请求的安全引用，确保重启后可恢复相同的 request、payload 和 approval context。SDK 不保存原始消息、nonce、预签名或 DRBG 快照。签名先稳定保存 Reserved，双方确认后才启动密码学计算。签名经本地验签并落盘后为 Stored。双方核对签名且本地写入确认位后才是 Completed。

```mermaid
flowchart TD
    A["两端 Wallet::sign_status(epoch)"] --> B{"同一请求有签名结果吗"}
    B -->|一端或两端有| C["双方 Wallet::reconcile_sign 原输入"]
    C --> D{"本地验签和记录一致"}
    D -->|是| E["Completed，返回原签名"]
    D -->|否| F["停止并核对输入、代次和记录"]
    B -->|仅有占位| G["上层对账并取得放弃批准"]
    G --> H["双方 Wallet::abandon_sign 原输入"]
    H --> I["Abandoned，旧请求号不可复用"]
    B -->|状态未知| F
```

- `sign_status(epoch)` 返回最近请求号及本端阶段，无记录为 None。未决记录阻止更大请求号。已完成请求用同号同内容可取回结果，同号异内容、旧号和重跑同号占位均拒绝。
- 任一端持有签名时优先对账。仅一侧已有结果时，另一侧应有相同请求的占位。双方用同一输入和一次性连接调用 `reconcile_sign`。结果不一致时停止。
- 双方都没有持久化签名且至少一方有相应占位时，业务层完成独立对账和再次批准后，双方可用原始输入调用 `abandon_sign`。一侧尚未占位也可参加。确认中断可用原输入重试。封存不保证链上未执行，不得自动重签、广播。后续须另行批准新请求号。
- R1 是设备丢失处置路径。无法双端对账时，授权恢复前先冻结未决业务并保留外部记录。刷新会进入新 epoch，旧请求不能在新代次通过 SDK 对账。
- DKLs23 的会话内接收检查点只保存在内存。断连或崩溃后丢弃该会话，禁止从旧帧继续。先核对持久化的操作状态，再按上表或恢复规则建立新会话。

validate_share 解封并核对本端长期包、角色、2-of-2 配置、局部验证份额与公开组信息。validate_pair 另行核对两端确实能用当前份额为 SDK 生成的新鲜挑战联合签名，证明签名保留在 SDK 内部。validate_backup 离线核对读回密文和恢复凭证，不改变状态。公开 verify 可单独使用。

### 双端分片联合校验

CNDT App 对已激活的密钥组发起校验。手机 B 和 U 盾 A 各自从本地可信记录选定同一组、同一代，在受保护端解封各自的分片，联合签署一次性挑战。App 只展示本次校验结果，签名证明留在 SDK 内部。

**手机原生端与 U 盾固件的调用顺序**

下图采用已实现的主机 C ABI。两端各有本机钱包句柄和一个为本次操作建立的、已连接的 Unix 流文件描述符。集成方负责将本地流接入经过认证加密的设备通道，并把启动请求和完成结果关联到同一次校验。图中的跨设备箭头表示逻辑交互；联合校验的设备 RPC 编码及完成回执格式仍待协议评审。[C 头文件](../include/cndt_mpc_host.h) · [命令分发](../crates/mpc-host-ffi/src/command.rs) · [端点及字节协议边界](mpc-api-and-device-protocol-v0.1.md)

```mermaid
sequenceDiagram
    participant App as CNDT App
    participant B as 手机 B 原生端
    participant A as U 盾 A 受保护端
    App->>B: 发起选定密钥组的联合校验
    B->>A: 经设备安全通道请求校验目标组和预期 epoch
    Note over B,A: 各端选定本地句柄，独立工作线程并发调用，通道适配层转发协议帧
    par 手机 B 本地调用
        B->>B: cndt_host_call(handleB, 12, fdB, epoch_be, 8)
        B->>B: Wallet::validate_pair(socketB, epoch)
    and U 盾 A 本地调用
        A->>A: cndt_host_call(handleA, 12, fdA, epoch_be, 8)
        A->>A: Wallet::validate_pair(socketA, epoch)
    end
    Note over B,A: 这两个阻塞调用中的双端交互见下图
    par 手机 B 取结果
        B->>B: call 成功后 cndt_host_read 取出本端 Descriptor
    and U 盾 A 取结果
        A->>A: call 成功后 cndt_host_read 取出本端 Descriptor
    end
    A-->>B: 通过已认证通道返回关联到本次校验的完成结果
    B-->>App: 双方均成功且结果与目标组和代次一致，报告校验通过
```

`12` 是本机命令常量 `CNDT_HOST_VALIDATE_PAIR`，`epoch_be` 为 8 字节大端代次。在线路上按设备协议传输认证加密的字节帧；句柄和 fd 只在所属端使用。Rust 宿主可直接并发调用两端的 `Wallet::validate_pair(socket, epoch)`，成功时直接取得 `Descriptor`。主机 C ABI 将描述符保留在句柄内，读取缓冲区不足时按返回长度重读。[主机 C 调用及读取实现](../crates/mpc-host-ffi/src/api.rs)

**Wallet::validate_pair 内部的身份验证和分片持有性证明**

```mermaid
sequenceDiagram
    participant B as 手机 B · Wallet::validate_pair
    participant A as 硬件 A · Wallet::validate_pair
    Note over B,A: 两端各执行 Wallet::state()，要求 Active 且本地 epoch 等于入参
    B->>B: Key::open 用 B 的设备密钥和角色绑定解封 B 分片
    A->>A: Key::open 用 A 的设备密钥和角色绑定解封 A 分片
    Note over B,A: Wallet::channel 绑定完整 Descriptor 和双方登记的身份公钥
    B->>A: Pipe::exchange 发送 B 新生成的 32 字节随机数
    A->>B: Pipe::exchange 发送 A 新生成的 32 字节随机数
    Note over B,A: 两端按 A、B 固定顺序计算 session，用本端身份密钥 sign(session)
    B->>A: Pipe::exchange 发送 B 的身份签名
    A->>B: Pipe::exchange 发送 A 的身份签名
    Note over B,A: 各用登记的对端身份公钥 verify_strict，再计算 hash("possession-proof", session)
    B->>B: Key::sign 用 B 的分片参与挑战签名
    A->>A: Key::sign 用 A 的分片参与挑战签名
    Note over B,A: 两端交换 DKLs23 或 FROST 的签名轮次消息
    B->>B: verify(profile, public_key, msg, sig) 用组公钥验签
    A->>A: verify(profile, public_key, msg, sig) 用组公钥验签
    B->>A: Pipe::agree 发送 B 验证过的签名摘要
    A->>B: Pipe::agree 发送 A 验证过的签名摘要
    Note over B,A: 各自逐字节比对摘要，成功后各自返回 Ok(d)
```

**异常与结果判定**

| 条件 | 正式宿主应如何处理 |
| --- | --- |
| 本端钱包未激活，或本端持久化代次与调用方传入的预期代次不同 | SDK 返回状态错误。App 提示核对钱包状态和代次。 |
| 双方各自通过本地检查，但描述符不同，或登记的对端身份无法通过会话验签 | 终止本次校验，核对设备身份、密钥组和分片代次。仅凭两端地址相同无法确认联合校验成功。 |
| 挑战验签失败或签名摘要比对失败 | 本端 SDK 返回错误，App 报告校验失败。 |
| 传输中断、超时或缺少对端完成结果 | App 标记本次校验未完成。恢复连接并核对目标组后，可发起新的校验，SDK 生成新的挑战。 |

联合校验只读取钱包状态，成功或失败均不触发 DKG、分片刷新或业务签名重试。[SDK 联合校验](../crates/mpc-host-sdk/src/wallet/validate.rs) · [会话认证](../crates/mpc-host-sdk/src/wallet/channel.rs) · [签名后端](../crates/mpc-host-sdk/src/backend/sign.rs) · [独立验签](../crates/mpc-host-sdk/src/backend/verify.rs) · [摘要比对](../crates/mpc-host-sdk/src/transport/pipe.rs)

## R1 单端恢复

1. 替换端使用新目录、新设备身份、本机封装密钥和原来的逻辑角色。取其公钥与挑战。
2. 存活端完成本地授权，核对当前 epoch，锁住普通签名，再签发绑定原组、双端备份摘要、丢失角色、新设备身份和新鲜挑战的恢复票据。同一授权可重取。空白替换端重启后，存活端可再次批准同一新身份的新挑战。
3. 替换端本地输入自己这一角色的 RA 或 RB，导入票据及该角色的密文。SDK 验证历史存活端签名、替换身份、挑战、密文摘要和 AEAD 绑定，核对解封后份额。错误不覆盖活动钱包。导入成功仅进入 Recovering。R1 的票据约束宿主流程；备份密文和对应恢复凭证同时泄露时，该角色备份可被独立解密。
4. 两端 refresh_recovery，使用各自恢复出的长期包运行上游两方刷新协议。核对原公钥，联合签署并验证内部挑战。新候选使用新 generation、epoch + 1 和替换后的身份表，各端生成新备份。恢复刷新阶段未进入 Prepared 时，双方可在新连接上重试；generation 防止不同刷新尝试的份额混合提交。
5. 上层备份、读回并再次双端 commit 后，使用新 epoch 签名。日常恢复不产生完整私钥。存活端同时丢失受信状态或身份、双端都丢失、恢复凭证也丢失，均超出该模型。旧 epoch 的两份完整材料若都被复制，链上同一公钥无法撤销它们。

### 替换设备在导入阶段再次丢失

原存活端必须仍在 Recovering。调用 `recovery_id()` 取得当前票据承诺。在独立可信界面重新核准替换端身份和新挑战后，调用 `replace_recovery(expected_epoch, current, replacement, challenge)`。存活端核对本机分片、原代次和当前票据，原子保存新票据与已作废承诺，随后返回新票据。返回丢失时用当前新身份和相同挑战调用 `authorize_recovery` 取回。旧票据即使能在旧替换端离线导入，也不能再与已换票的存活端完成刷新。这不撤销已泄露的备份或凭证。进入刷新候选、Prepared 或 Active 后不可走此换票路径。

## C ABI 字节契约

安装包提供 `include/cndt_mpc_host.h` 和 `lib/libcndt_mpc_host`。角色为 1=A、2=B。ABI 只交给可信原生宿主；身份种子、本机封装密钥和恢复凭证留在各自端。事务的 C 接口分为 call 和 read，避免输出空间不足导致 DKG、签名或刷新重跑。命令和结果字节串内的多字节整数均为大端，字段紧密排列。C 函数的标量参数和输出指针遵循本机 ABI。

| 调用或命令 | 请求参数或 data | 调用成功后的输出 |
| --- | --- | --- |
| open | 目录路径字节及长度、角色、身份种子 32、本机封装密钥 32、许可签发公钥 32 | 进程内非零 u64 句柄 |
| CHALLENGE (1) | 空 | 本机身份公钥 32 + 本机挑战 32 |
| CREATE (2) | PermitForm 137 + 许可签名 64 + 本端恢复凭证 32 | Descriptor |
| BACKUP (3) | 空 | 本端备份密文 |
| COMMIT (4) | 本端恢复凭证 32 + 实际读回密文 | 无 |
| STATUS (5) | 空 | 状态 u8 + Descriptor |
| VALIDATE (6) | 空 | Descriptor |
| SIGN (7) | epoch u64 + request u64 + approval context 32 + 消息 | 签名 64 + 恢复 ID u8，Ed25519/BIP340 为 255 |
| AUTHORIZE_RECOVERY (8) | 原 epoch u64 + 新端身份公钥 32 + 新端挑战 32 | 不透明恢复票据 |
| IMPORT_RECOVERY (9) | 恢复凭证 32 + 票据长度 u32 + 票据 + 备份密文 | 无 |
| REFRESH_RECOVERY (10) | 本端新备份的恢复凭证 32 | 新候选 Descriptor |
| RECONCILE_SIGN (11) | 与 SIGN 相同 | 经核对的已签结果 |
| VALIDATE_PAIR (12) | epoch u64 | Descriptor |
| VALIDATE_BACKUP (13) | 本端恢复凭证 32 + 实际读回密文 | Descriptor |
| RECOVERY_ID (14) | 空 | 存活端当前恢复票据承诺 32 |
| REPLACE_RECOVERY (15) | epoch u64 + 当前承诺 32 + 新端身份公钥 32 + 新挑战 32 | 新的不透明恢复票据 |
| SIGN_STATUS (16) | epoch u64 | 阶段 u8 + request u64，始终 9 字节。无记录为全零。1 Reserved、2 Stored、3 Completed、4 Abandoned |
| ABANDON_SIGN (17) | 同 SIGN，使用原请求字段 | 无，须双端同时调用 |
| ABORT_CREATION (18) | generation 32 | 无，须本地确认 |
| close | 有效句柄 | 成功后释放目录锁，重复 close 返回 INVALID |

PermitForm 为 profile u8、A 公钥 32、B 公钥 32、A 挑战 32、B 挑战 32、expires_unix u64。签发端调用 cndt_host_permit_digest 后签署返回的 32 字节。Descriptor 为 profile u8、epoch u64、group 32、generation 32、A 身份公钥 32、B 身份公钥 32、组公钥剩余全部字节。状态分别为 Candidate=1、Prepared=2、Active=3、Recovering=4、Aborted=5。

CREATE、COMMIT、SIGN、REFRESH_RECOVERY、RECONCILE_SIGN、VALIDATE_PAIR、ABANDON_SIGN 各传入一次性已连接 fd；其余操作传 -1。调用方仍拥有原 fd 并负责 close。每个句柄同一时间只执行一个调用，忙时返回 BUSY。非空输出在成功 read 前保留，新命令返回 BUSY。用 null 输出指针和零容量查询会返回 BUFFER 及所需长度，分配后再读。没有输出的成功命令可直接运行下一项。签名/备份的持久化结果可按上述重新取得，close 不删除钱包。

主机状态码使用 `CNDT_HOST_` 前缀。ABI v1 定义 `OK=0`、`INVALID=1`、`BUSY=2`、`STATE=3`、`UNAUTHORIZED=4`、`BACKUP_ERROR=5`、`CONFLICT=6`、`PROTOCOL=7`、`IO=8`、`BUFFER=9`、`PANIC=10`、`ENTROPY=11`。独立验签入口 `cndt_host_verify` 接收 profile、公钥及长度、消息及长度、65 字节签名结果，使用同一组状态码。UNAUTHORIZED 表示授权或对端证明失败，BACKUP_ERROR 表示备份校验失败，CONFLICT 表示请求号冲突或结果不确定，STATE 表示当前阶段不允许操作，IO 表示通信或套接字故障。中断后先重开本端、读取阶段、与对端对账。上层不把错误转换成自动重建密钥。

0.1.3 新增以下状态码。调用方遇到未知码要停止并查证 SDK 版本。

| C 后缀 | 含义与处置 |
| --- | --- |
| DEVICE_KEY = 12 | 本机密钥或本地协议包不匹配。核对封装密钥、身份和目录，不自动清空。 |
| STORAGE = 13 | 目录、锁、记录读写或同步失败。确认存储健康，重开并对账。 |
| PENDING = 14 | 存在未决签名，查询双方 SIGN_STATUS。 |
| TIMEOUT = 15 | 超出通信时间。查询当前操作状态。 |
| CANCELLED = 16 | 本端请求取消通信。检查工作线程最终结果和持久化阶段。 |

`cndt_host_set_timeout_ms(handle, millis)` 对应 `Wallet::set_timeout_ms`，在发起操作前配置非零 u32 毫秒值。默认整次通信 300 秒，单次空闲等待上限 45 秒。计时从建立本机协议流开始，覆盖后续收发等待。超时不会抢占计算或强制终止文件同步。板端与二维码实际预算仍需实测。

控制线程可以调用 `cndt_host_cancel(handle)` 或事先获取 `wallet.session_control()` 后调用 `cancel()`。无活动连接时 C 返回 STATE，Rust 返回 Ok(false)。中断请求成功不等于业务撤销。待工作线程返回后再查询状态、重试或关闭，停止旧操作的取消任务后再复用句柄。

## 双端调试日志

A（U 盾）和 B（手机）各有一个本地日志队列。打开钱包后默认关闭日志。开发者可在任一端独立启用，重新打开或替换端点后需再次启用。SDK 只在内存中保留记录，控制台输出由原生宿主选择。

| 级别 | 可见信息 |
| --- | --- |
| `OFF = 0` | 停止记录并清空当前队列 |
| `INFO = 1` | 钱包创建、签名、校验、备份、提交及 R1 操作的开始、完成和错误类别 |
| `DEBUG = 2` | 增加身份认证、收发方向和帧字节数、份额生成、签名请求落盘、验签及刷新等阶段 |

DEBUG 中的 `phase=Method(...)` 表示即将调用括号内的方法。FROST 的 `FirstRound::advance`、`SecondRound::finish`、签名份额计算和聚合都在对应的对端帧成功接收后标记；若一直停在发送阶段，可先核对另一端是否已发送。DKLs23 记录适配器的 DKG、签名和刷新入口，其内部协议流量另有帧收发记录。

`Store::write` 表示开始写入，`CandidateStored`、`RequestReserved`、`Active` 或 `RecoveryLocked` 表示相应状态已成功持久化。`ReplayLookup` 表示相同签名请求已占位，结合随后出现的 `Completed` 或 `Failed(Conflict)` 可区分已缓存结果与未决结果。方法名来自固定枚举，不记录调用参数或本地文件路径。

每行有本地序号 `seq`、距本端打开的单调时间 `ms`、角色、操作和阶段。创建、签名和恢复刷新会记录 profile 编号和 epoch；签名及其对账还记录调用方的 request ID。对照签名时先匹配两端的 request ID 和操作，再比较各自的阶段耗时。两端的时钟和序号各自独立。每队列保留最近 128 行，满时覆盖最早的记录；序号跳跃表示读者漏过了记录。单端使用一个读取者。

Rust 在启动阻塞的协议操作前获取 `let logs = wallet.diagnostics();`，调用 `logs.set_level(LogLevel::Debug)`。诊断线程可独立调用 `logs.next_line(256)`；`Ok(None)` 表示当前队列已读完。已返回的字符串归调用方所有。

C 宿主在每个端点打开后调用 `cndt_host_log_set_level(handle, CNDT_HOST_LOG_DEBUG)`。从诊断线程定期调用以下函数，或在操作结束后立即调用。使用长度输出文本，记录没有尾随换行或 NUL。

```c
static void print_available_logs(uint64_t handle) {
    uint8_t line[256];
    uint32_t n;
    while (cndt_host_log_read(handle, line, sizeof(line), &n) == CNDT_HOST_OK && n > 0) {
        fprintf(stderr, "%.*s\n", (int)n, (const char *)line);
    }
}
```

`cndt_host_log_read` 独立于签名结果队列，可以在同一钱包的 DKG 或 sign 正在等待对端时调用。容量不足返回 `CNDT_HOST_BUFFER`，通过 `n` 给出当前行所需容量，该调用保留记录。开启后先检查宿主调用的返回码；参数解析或无效句柄等发生在进入钱包之前的错误由 C ABI 直接报告。

固件联调可将行输出到守护进程 stderr 或本地串口。Android 原生接入可按长度写入 logcat 的 `CNDT-MPC` 标签，使用 `adb logcat -s CNDT-MPC` 查看。iOS 原生接入可将行交给统一日志，在 Xcode 控制台按 subsystem/category 过滤。这些输出端由各自工程接入。当前产品库的 `cndt_mpc_log_set_level`、`cndt_mpc_log_read` 及对应 Dart 绑定仅记录本库实际执行的能力查询（`role=local`）。主机两端完整的 MPC 调试使用 `cndt_host_*` 接口。

日志字段限于协议元数据，分片、挑战与 nonce 字节、恢复凭证、用户消息、签名摘要、签名、协议帧内容及备份密文均不进入队列。SDK 不自动将日志写入磁盘、传给对端或上传服务端。

## 构建与验收

打包使用 cbindgen 0.29.2。可在仓库根目录执行 `cargo install cbindgen --version 0.29.2 --locked --root target/sdk-tools`，或用 `CBINDGEN` 指向已安装的同版本可执行文件，再运行 `scripts/package-host-sdk.sh`。解包后 `SHA256SUMS` 覆盖包内文件，`BUILD.txt` 记录主机、Rust 和编译器版本，`DEPENDENCIES.tsv` 和 notices 记录依赖来源。Rust 调用方以 `rust/crates/mpc-host-sdk` 为 path 依赖，构建需可访问 Cargo.lock 对应包或本地缓存。C 调用方链接静态库或动态库。示例的 OpenSSL 3 用于独立签发测试许可和验签；库自身不依赖 OpenSSL。

```sh
sh examples/check_host.sh
```

在解包目录运行上述脚本。它校验包内文件摘要，编译外部 C 调用方并依次运行 12 个独立场景，首个错误使脚本以非零状态退出。脚本默认通过 pkg-config 查找 libcrypto。也可指定 OpenSSL 3 安装前缀，例如 macOS Homebrew 用户可运行 `OPENSSL_PREFIX=/opt/homebrew/opt/openssl@3 sh examples/check_host.sh`。设置 `CNDT_EXAMPLE_LOG=1` 可查看双端运行日志。单独编译示例后，`host_lifecycle PRIVATE_DIR 4 1` 只验证 BTC Taproot 丢失硬件；省略两个编号时默认验证 SOL 丢失手机。

Rust 验收运行 `cargo test --workspace --locked`。本版实测目标为 macOS ARM64。Unix 接口也有 Linux 实现路径，尚无 Linux 运行记录。包用于主机研发，未使用组织发布私钥签名。硬件可信输入、App 证明服务、云备份保管、真机抗回滚和生产安全审计由相应集成层验收。

### 本次主机验收记录

2026-12-13，SDK 0.1.3 在 macOS ARM64 完成工作区默认测试 49 项，其中主机生命周期 24 项。C 动态库在外部进程通过 6 种配置 × 2 种丢失角色共 12 个场景。新增 11 项生命周期异常测试及 1 项旧记录读取测试。ARMv7 静态测试程序仅完成交叉构建与 ELF 检查。设备掉电、真实链路和独立安全审计待验收。

主机测试 `dkg_public_report` 验证了六种配置的双端地址，BTC 使用 regtest，覆盖至 `Candidate` 阶段。备份和激活由 `lifecycle` 测试覆盖。正式 App 与 U 盾的双屏核对、BLE/二维码传输和端到端联合校验仍需实机验收。

### 历史基线

2026-12-11 的 macOS ARM64 验收记录对应归档 `cndt-mpc-host-sdk-0.1.0-aarch64-apple-darwin.tar.gz`，SHA-256 为 `6f1b018b6dba48eadb6c29d380893e8ea32b471f34da4fcd0ea60df6b397425e`。工作区 32 项测试全部通过；归档内动态库连续三轮通过 12 个双进程场景（36/36）。静态库单独通过 BTC Taproot 丢硬件后的恢复与重签，包内 Rust 源码通过锁定依赖的离线编译检查。修复收尾等待问题后，本机构建另跑 60 个场景全部通过。本次验收原始记录为 `dist/cndt-mpc-host-sdk-0.1.0-aarch64-apple-darwin.acceptance.txt`。重新打包的摘要以新制品随附的 `.sha256` 为准。

| 验收项 | 已验证结果 |
| --- | --- |
| 平台与工具链 | macOS 26.5、Apple Silicon、Rust 1.99.1。包内 BUILD.txt 给出编译器与部署目标；兼容性实测仅覆盖该主机。 |
| Rust 生命周期 | 6 个配置 × 丢硬件或丢手机两种方向。测试移除丢失端状态目录，新身份仅用该端密文和恢复凭证导入，刷新、公钥核对、双端备份提交后重新签名。 |
| 错误与中断 | 拒绝无效许可、伪造票据、错误凭证、损坏或过期备份、旧 epoch、同号异内容。注入 prepare 回执丢失后重放 commit；一端已落盘签名、另一端写入失败后，用 reconcile_sign 找回相同结果。 |
| 备份公开接口 | Rust 的两个角色分别直接调用 validate_backup，核对正确密文返回描述符。错误凭证、篡改密文和对端密文搭配其正确凭证均返回 Backup，本地仍处于原 Candidate。 |
| 传输收尾 | macOS 双进程联调发现，双方已收到最终确认时，旧读线程偶尔要等满 45 秒才退出，下一轮握手因此超时。独立取消通道覆盖帧头和帧体等待；回归用例在对端保持连接时取消未完成的读取。 |
| C 接入 | 外部 C 调用方链接包内动态库。6 个配置分别替换硬件和手机，共 12 个双进程场景。每个场景核对初代与刷新代的备份、提交、签名和结果对账；两代组公钥相同、generation 更新、epoch 递增，刷新后校验本端分片和双端配对。篡改消息后验签失败。SOL/SUI 额外使用 OpenSSL 验签。 |
