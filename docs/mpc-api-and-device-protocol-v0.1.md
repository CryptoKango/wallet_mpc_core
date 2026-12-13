# CNDT MPC API 与 App—U盾交互协议 v0.1

> 2026-12-13 实现说明。SDK 0.1.3 已在本机 C ABI 1 增加恢复换票、签名状态、请求封存、候选中止和会话取消。命令 14–18 仅在本机生效，不能直接用作设备 RPC 编号。双端会话需同步升级。具体字节契约见[主机 SDK 规范](host-sdk.md#c-abi-字节契约)。本草案中的设备通信与硬件授权要求仍按各自评审进度验收。

设备 RPC v0.1 仍处于评审阶段。2026-12-11 已按代码核对主机 SDK v0.1.0 与本草案的对应关系。

实现分层：[MPC 核心分层架构与技术选型 v0.1](mpc-core-architecture-v0.1.md)。Rust 核心独立建仓，通过版本化 SDK 接入手机和 U盾；逻辑 API、C ABI、本机 IPC 与设备 wire 协议分别管理。

配套方案：[五链 2-of-2 MPC 冷钱包技术方案](mpc-wallet-technical-design-v0.2.md)。本文用于客户端、Rust、固件和服务端联合评审，定义接口边界、请求响应、状态、错误和交互顺序。`必须`表示本草案的安全约束；推荐选型及待确认项不代表已经批准的产品行为。

阅读索引：第 2—4 章为公共数据结构；第 5—7 章为创建、协议交互和提交；第 8 章为五链签名；第 9—10 章为恢复刷新；第 11 章为 Flutter/Rust 接口；第 12—14 章为错误、时序与联调验收。

## 1. 范围与接口边界

已确认：硬件 A 与手机 B 固定 2-of-2；双方独立 DKG；支持 EVM、SOL、BTC、SUI、TRON；二维码/BLE 通信；仅 CNDT 官方 App 可请求 CNDT U盾启动 DKG；单端丢失可通过对应加密备份恢复协作能力，不重构完整私钥。

本轮决策更新：Taproot 与 P2WPKH 同期实现并独立验收；SUI 使用 Ed25519 + FROST；服务端保存双方加密分片备份，不能获得明文分片或恢复凭证。密码学库具体选型与许可证评审暂缓，继续 API 设计。独立恢复凭证的形式和最终恢复授权模型仍待确认。

| 接口面 | 调用者与接收者 | 协议 | 秘密边界 |
| --- | --- | --- | --- |
| Device RPC | App 原生协议层 → U盾受保护端 | 同一 RPC，经 BLE 或二维码送达 | Dart/通信适配只转发已加密的协议帧 |
| Native API | app_services → 本机 Rust 桥接 | FFI，不是 HTTP 或设备命令 | 返回句柄、非秘密状态、封装材料，不返回分片明文 |
| Authorization API | CNDT App → CNDT 授权服务 | HTTPS，推荐方案 | 服务验证应用身份并签发创建许可；无钱包份额 |
| Chain API | App 链适配 → 链节点 | 各链 RPC，沿用现有能力 | U盾不查询链节点、不广播交易 |

下文 Device RPC 的 JSON 是**端点解密后的逻辑结构**，便于阅读；实际业务消息须认证加密后传输。不要把示例理解成 BLE 上发送明文 JSON，也不要让 Dart 层解析 DKG 的秘密载荷。

硬件底层只接收和发送 byte 字节数组，与本文逻辑 API 并不冲突。`mpc.dkg.begin` 等是解码后用于分发的操作名称，不是要求 U盾提供 HTTP URL、接收 Dart 对象或直接调用 App 函数。字节入口与逻辑 API 的对应关系见第 3.6 节。

已确认：创建钱包时手机允许联网，U盾仍可离线。推荐利用联网能力取得官方 App 创建许可；Android 分发渠道、证明能力和授权服务具体实现仍待确认。接口已预留授权证据槽位，禁止用 `isOfficialApp=true`、包名或安装包内置共享私钥代替验证。授权服务限制的是 CNDT 硬件入口，不能限制开源算法在第三方设备上运行。

本文没有新增钱包余额、地址白名单、认证等级、盲签或远程自动确认规则。恢复、刷新和签名具有独立权限，创建许可不能复用到这些操作。

### 1.1 当前可调用的主机接口

| 设备草案中的操作 | 已交付的 Rust 主机入口 | 主机 C ABI v1 |
| --- | --- | --- |
| 创建挑战、许可、DKG | `identity()`、`challenge()`、`Wallet::create()`；签发方独立生成许可签名 | `CHALLENGE`、`cndt_host_permit_digest`、`CREATE` |
| 密钥状态、备份、激活 | `status()`、`backup()`、`validate_backup()`、`commit()` | `STATUS`、`BACKUP`、`VALIDATE_BACKUP`、`COMMIT` |
| 分片校验、签名与结果对账 | `validate_share()`、`validate_pair()`、`sign()`、`reconcile_sign()`、`verify()` | `VALIDATE`、`VALIDATE_PAIR`、`SIGN`、`RECONCILE_SIGN`、`cndt_host_verify` |
| 替换端导入和刷新 | `authorize_recovery()`、`import_recovery()`、`refresh_recovery()`，随后双方备份并提交 | `AUTHORIZE_RECOVERY`、`IMPORT_RECOVERY`、`REFRESH_RECOVERY`、`BACKUP`、`COMMIT` |

表内大写命令在头文件中使用 `CNDT_HOST_` 前缀，本机调用通过 `cndt_host_call` 传入。双端操作使用调用方提供的专用 Unix stream。App—U盾 的 BLE/QR 分帧、CBOR 信封、设备命令号及本地确认由设备集成阶段实现。主机接入所需的字节顺序、长度、返回值和错误码以主机契约为准。[主机 SDK 字节契约](host-sdk.md#c-abi-字节契约) · [主机 C 头文件](../include/cndt_mpc_host.h)

## 2. 数据类型、编码与公共信封

### 2.1 基础类型

以下类型可直接作为后续 JSON Schema、Dart DTO 与 Rust struct 的建模依据。`?` 表示可省略；其余必填。可选字段省略，不发送 null；只在显式 union 分支中出现该分支字段。接口请求不允许未知业务字段，未知主版本拒绝处理。

| 类型 | 定义 |
| --- | --- |
| Id | 16 字节 CSPRNG 随机标识；JSON 为 32 位小写十六进制；不同 ID 命名空间不混用 |
| Bytes | JSON 为不带 padding 的 base64url；CBOR 为 byte string；长度由各字段约束 |
| Hash32 | SHA-256 的 32 字节值；JSON 为 64 位小写十六进制；不是链交易哈希的统一替代 |
| U32 | 0 至 2^32−1 的无符号整数 |
| U64 | JSON 用十进制字符串，CBOR 用无符号整数，范围 0 至 2^64−1 |
| AtomicAmount | 最小单位非负整数的十进制字符串；禁止浮点、指数和前导加号 |
| Role | `A`：硬件；`B`：手机。逻辑角色不随物理设备替换改变 |
| ChainFamily | `EVM / SOL / BTC / SUI / TRON` |
| SessionKind | `DKG / SIGN / REFRESH / RECOVERY` |
| LocalHandle | 原生层内存句柄；仅本进程有效，重启失效，不跨设备传输 |
| BlobRef | `{blobId:Id, byteLength:U64, sha256:Hash32}`，仅指定端点、通道授权上下文有效 |
| SignedArtifact | COSE_Sign1 的原始 Bytes；正文是固定类型的确定性 CBOR，不能重新序列化后再验签 |

建议采用 RFC 8949 的 core deterministic encoding：定长容器、最短整数编码、确定性 map 排序，禁止重复键、浮点、未定义值和不明确的 tag。字符串为 UTF-8；作为安全标识的字符串按规范限制字符，不自行进行 Unicode 归一化。JSON 中的 U64/Bytes 先按 schema 转为对应 CBOR 类型，再计算摘要，不能直接 hash JSON 文本。[RFC 8949](https://www.rfc-editor.org/rfc/rfc8949.html)

应用控制摘要统一记为 `H(tag, object) = SHA256(deterministicCBOR([tag, object]))`。tag 为本文指定的 ASCII 常量，避免不同对象复用摘要。链签名输入仍按链规范计算，不能使用该函数代替 Keccak、链 sighash、SUI Intent 等。

签名工件推荐使用 COSE_Sign1，必须校验受保护头中的算法、类型与 key id；算法和受信任签发公钥由固定 profile 决定，不能信任工件自行带入的公钥。具体身份签名算法、设备证书链与密钥更新 profile 是联调前冻结项，不在本草案中假设某款安全芯片支持它们。[RFC 9052](https://www.rfc-editor.org/rfc/rfc9052.html)

### 2.2 Device RPC 请求

| 字段 | 类型 | 必填 | 规则 |
| --- | --- | --- | --- |
| protocolVersion | U32 | 是 | 本草案逻辑版本为 1；不表示线上已发布 |
| requestId | Id | 是 | 同一逻辑请求重传保持不变 |
| method | string | 是 | 本文注册的方法名，大小写敏感 |
| channelId | Id | 是 | 必须等于已建立安全通道 |
| sessionId | Id | 条件 | 操作既有 MPC 会话时必填；创建入口尚无会话时省略 |
| params | object | 是 | 方法对应的参数对象；无参数时为 `{}` |

`keyGroupId/keyEpoch` 放在具体方法参数或会话不可变配置中，不设置容易冲突的第二套信封默认值。requestId 不是认证 nonce，也不是链上 nonce。

### 2.3 Device RPC 响应

| 字段 | 类型 | 必填 | 规则 |
| --- | --- | --- | --- |
| protocolVersion、requestId、method | 同请求 | 是 | 关联请求，method 必须相同 |
| status | enum | 是 | `OK / ACCEPTED / ERROR` |
| result | 方法响应对象 | 条件 | OK 或 ACCEPTED 时必填；ERROR 时禁止 |
| error | Error | 条件 | ERROR 时必填；其余禁止 |

`ACCEPTED` 表示任务建立并等待确认或计算，绝不表示用户已批准或密钥已落盘；必须返回 sessionId 和 sessionState。`OK` 对查询只表示查询成功，对 `commit.apply` 也只表示本端提交成功，不能推断对方已提交。

```json
{
  "protocolVersion": 1,
  "requestId": "00112233445566778899aabbccddeeff",
  "method": "mpc.session.get",
  "channelId": "11223344556677889900aabbccddeeff",
  "sessionId": "22334455667788990011aabbccddeeff",
  "params": {}
}
```

```json
{
  "protocolVersion": 1,
  "requestId": "00112233445566778899aabbccddeeff",
  "method": "mpc.session.get",
  "status": "ERROR",
  "error": {
    "code": "SESSION_NOT_FOUND",
    "phase": "LOOKUP",
    "retryAction": "QUERY_DURABLE_STATE",
    "messageKey": "mpc.sessionNotFound"
  }
}
```

### 2.4 幂等与权限

幂等键为 `(已认证手机身份, requestId)`，请求摘要覆盖 method、sessionId 和规范化 params。相同键相同内容返回相同逻辑结果；相同键不同内容返回 `IDEMPOTENCY_CONFLICT`。不能为了重试生成新的 MPC 输出。

同一通道可重传缓存的相同加密帧；安全通道重新建立后，由原生端把相同逻辑响应重新封装，使用新通道密钥与序号，不能搬用旧通道 nonce。密码学状态已丢失时只查询持久化结果，不恢复未知的 nonce。幂等记录保留期限及资源上限需冻结；许可消费、提交决定等安全记录不能随普通响应缓存过期而消失。

权限上下文分为 `UNPAIRED`、`PAIRED`、`RECOVERY_PROVISIONAL`。UNPAIRED 仅允许受限 hello 和安全握手；PAIRED 不自动获得 DKG 权限；RECOVERY_PROVISIONAL 仅允许本地确认所授权的恢复、必要备份传输和查询，不能读取其他密钥或启动普通签名。所有权限在 U盾验证。

## 3. 连接、认证通道和分帧

### 3.1 `device.hello`：握手前能力发现

唯一非业务 RPC，使用受限 bootstrap 编码；没有 channelId。其响应在握手完成前都不可信，后续必须被握手 transcript 认证。

| 方向 | 字段与类型 | 说明 |
| --- | --- | --- |
| 请求 | requestId:Id、supportedVersions:U32[]、clientNonce:Bytes(32)、transport:`BLE/QR` | supportedVersions 不得为空；限制数量 |
| 响应 | requestId:Id、deviceNonce:Bytes(32)、supportedVersions:U32[]、channelProfileIds:string[]、capabilitiesHash:Hash32、bootstrapLimitBytes:U32 | 只用于协商；不返回钱包列表 |

### 3.2 `channel.exchange`：认证密钥交换适配

| 方向 | 字段与类型 | 说明 |
| --- | --- | --- |
| 请求 | requestId:Id、handshakeId:Id、profileId:string、step:U32、handshakeMessage:Bytes | 内容由选定成熟通道协议定义，不自行定义 DH 或密钥派生 |
| 响应 | requestId:Id、handshakeId:Id、state:`CONTINUE/WAITING_LOCAL_CONFIRMATION/ESTABLISHED`、nextMessage?:Bytes、channelId?:Id、transcriptHash?:Hash32 | ESTABLISHED 才返回 channelId 与 transcriptHash |

profile 必须绑定 hello、双方身份、应用实例通道公钥与密钥持有证明，并提供加密、完整性、重放防护和密钥更新。首次配对由 U盾本地显示/确认或核对码建立可信绑定；不存在允许手机远程提交 `approved=true` 的接口。BLE 自身配对不是这一层的替代。

通道 profile、QR 握手编码、BLE 服务/GATT UUID 与身份证书格式尚待硬件选型冻结。本文定义适配接口，不声称已经完成通道密码学设计。首次握手与恢复临时配对都必须有资源限制，不能借创建挑战接口绕过 DKG 准入。

### 3.3 `device.getCapabilities`：认证后的能力

请求：`{}`，权限 PAIRED 或经本地批准的 RECOVERY_PROVISIONAL。

响应字段：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| deviceIdentityHash | Hash32 | 与认证身份一致，不是用户可改的设备名 |
| firmwareVersion、protocolProfileId | string | 可验证发布版本与协议 profile |
| suites | SuiteCapability[] | 下表定义 |
| chainProfiles | string[] | 精确交易/消息解析 profile，不是笼统五链布尔值 |
| backupFormats | U32[] | 可生成和导入的备份格式在 SuiteCapability 中进一步限制 |
| limits | Limits | 本次连接可接受的明确上限 |
| securityProfile | string | 描述执行环境，不能把自报字符串当作硬件安全证明 |
| capabilitiesHash | Hash32 | 与经认证握手协商一致，否则终止通道 |

`SuiteCapability = {suiteId:string, backendId:string, backendVersion:string, packageSchema:U32, canDkg:bool, canSign:bool, canRefresh:bool, importBackupFormats:U32[], exportBackupFormat:U32}`。

`Limits` 必含 `maxDataFieldBytes:U32, maxFrameBytes:U32, maxMessageBytes:U32, maxBlobBytes:U64, maxChunkBytes:U32, maxProtocolMessagesPerCall:U32, maxEventsPerPage:U32, maxSignItems:U32, maxActiveSessions:U32, maxDecodeDepth:U32`。maxDataFieldBytes 表示现有报文数据域的协议上限，已确认为 65535 字节，不包含报文头尾；其余字段不能直接沿用这个值。实际接受范围取协议上限、本端资源配置和对端能力的交集，不协商出无限值；具体运行限额仍需板端测量。

已确认硬件条件：现有报文数据域最大为 65535 字节，不含报文头尾；U盾总 RAM 为 256 MB，整个安全内存总共 1M。1M 包含 OP-TEE 内核等安全世界占用，不是 MPC 专用堆。不能直接把 maxFrameBytes、maxMessageBytes、maxBlobBytes 都设成 65535。具体约束见第 3.5 节。

### 3.4 BLE/二维码分帧

认证后的完整 ChannelRecord 再分帧，接收方限额重组后交给安全通道验证。BLE 与二维码只改变承载方式，不改变业务 RPC、会话或签名含义。

| 分帧字段 | 类型 | 用途 |
| --- | --- | --- |
| frameVersion | U32 | v1 |
| channelId、recordId | Id | 归属通道和本条密文记录 |
| chunkIndex、chunkCount | U32 | 从 0 开始，index 必须小于 count |
| totalRecordBytes | U64 | 重组前限制分配 |
| recordHash | Hash32 | 完整密文记录 SHA-256，用于发现混帧，不代替认证 |
| payload | Bytes | 本帧密文片段 |

分帧元数据不作为授权依据；只有通道认证通过的完整记录才能影响业务状态。需限制未完成记录数量、总占用与超时；恶意重组失败最多造成限额内拒绝服务，不能执行部分请求。QR 帧文本编码和纠错方案为 transportProfile 的冻结项。

认证后的 `transport.ack` 参数为 `{recordId:Id, receivedChunks:U32[], complete:bool}`，响应 `{recordId:Id, accepted:bool}`。ACK 不触发密码学步骤，ACK 本身不再要求 ACK；是否启用逐帧 ACK 由 transportProfile 定义。complete 只表示传输层接收完成，不代表用户确认或密钥提交。

### 3.5 已提供的长度与内存约束

| 参数 | 当前信息 | 不应据此推断 |
| --- | --- | --- |
| 现有报文数据域最大长度 | 已确认 65535 字节，不含报文头尾；最大长度运行能力仍需验证 | BLE 单次写入或单帧二维码都能容纳这些数据 |
| U盾总 RAM | 256 MB | 全部 RAM 都可被可信应用安全使用 |
| OP-TEE 安全内存总量 | 已确认整个安全内存共 1M；需从配置读取准确字节数与分配明细 | MPC 可用堆等于安全内存总量，或 DKG 已被证明可以运行 |

完整报文长度 = 报文头长度 + 数据域长度 + 报文尾长度，数据域长度 ≤ 65535。头尾不占用该上限；放入数据域内的应用层信封、分片元数据、nonce 和认证标签等仍占用数据域空间，最终扣除哪些字段以实际封装布局为准。业务净载荷上限 = 数据域运行上限 − 域内封装开销；不能将 65535 字节业务明文再加密封装后直接当成合法数据域。编码后的字节长度才用于检查，JSON 示例字符数与原始字节数不可混用。一次 BLE 写入和一帧二维码仍需按实际承载能力进一步分片。

固件与 App 应明确区分：传输帧、现有报文、认证加密记录、完整 MPC 逻辑消息、分块 blob。对应关系冻结后再映射 Limits 字段。超过一个报文的逻辑消息是否可以重组、最大重组长度是多少，要由双方协议明确支持；不能因长度字段是 U32/U64 就接受无限消息，也不能默认大对象分块可以解决密码学库的整消息内存要求。

建议用单个 MPC 活动会话作为首轮内存测量基线，按密钥组串行测 DKG/签名/刷新；这不是已经确认的产品并发上限。重点测量可信应用代码与静态数据、堆、栈、解析对象、输入输出缓冲和后端临时工作区峰值。若同时保留密文、明文及解码对象的拷贝，内存消耗可能远大于报文长度。

普通系统可承担 BLE/二维码接收、限额重组和密文排队；解密、秘密消息验证和份额运算仍在可信边界。共享内存不等于安全内存，来自共享内存的数据须作为不可信输入处理，避免校验后被修改；认证通过前不把部分解密结果交给 MPC 状态机。不能为节省 TEE 内存而把硬件分片、签名 nonce 或秘密协议中间值交给普通系统。[OP-TEE 共享内存说明](https://optee.readthedocs.io/en/latest/architecture/globalplatform_api.html)

已确认 1M 是整个安全世界的总预算，必须共同容纳 OP-TEE 核心、实际驻留的 TA 代码/静态数据、堆栈、密码学工作区、消息缓冲及其他安全占用。当前不能承诺完整 MPC 引擎可以在这一预算内运行，也不能只根据报文长度推断足够。请固件团队提供实际内存布局，以及适用的 CFG_TZDRAM_SIZE、TEE_RAM/TA_RAM 区域、TA_DATA_SIZE、TA_STACK_SIZE、分页配置和运行时峰值；分页及物理/虚拟内存的影响需按该 BSP 核实。[OP-TEE 内存架构](https://optee.readthedocs.io/en/latest/architecture/core.html)、[可信应用配置](https://optee.readthedocs.io/en/latest/building/trusted_applications.html)

若实测不足，先评估是否能在现有 256 MB DDR 中重新规划受保护区域，并同步验证启动链、内存访问隔离和普通系统余量；增加 TA 堆配置或普通世界共享内存本身不会自动扩大可用安全内存。是否升级主控或 RAM，应在这一步之后决定。

### 3.6 byte 字节入口与逻辑 API 的对应关系

手机与 U盾在通信边界交换的都是字节。本文采用“逻辑接口 + 二进制编码 + 安全通道 + 现有硬件报文”的分层方式：

```text
App 侧逻辑请求（method、requestId、params）
  → 原生层按约定 schema 编码为 CBOR 字节
  → 安全通道认证加密，形成 ChannelRecord
  → 按已选传输 profile 分帧并装入现有报文数据域
  → BLE 发送字节／二维码承载编码后的帧

U盾收到字节
  → 现有报文解析器检查头尾、声明长度和完整性
  → 提取数据域，限额重组认证加密记录
  → 在约定安全边界内认证、解密、解码
  → 根据 method 与会话状态分发到 DKG／签名／恢复处理器
  → 将响应按反方向编码、加密、分帧和发送
```

该路径描述安全通道建立后的业务消息；hello 与 channel.exchange 使用第 3 章规定的 bootstrap 消息，不能在尚无通道密钥时假设已加密。硬件字节接收入口只负责交付数据，不能自动获得 DKG 创建权限。

| 文档里的写法 | 实际含义 |
| --- | --- |
| method = mpc.dkg.begin | 解码后识别为“开始 DKG”的操作；当前 schema 在 CBOR 中使用文本方法名 |
| params 对象 | 按 schema 序列化的二进制 map，不是 C 结构体内存转储 |
| Bytes | CBOR byte string，传原始字节，不把 JSON 展示用 base64url 文本再次当作原始数据 |
| U32 / U64 | 按 CBOR 整数规则编码，不依赖手机 64 位或 RV1106 32 位的本机布局 |
| result / error | 硬件构造的响应内容，同样编码成字节返回 |

以 `mpc.dkg.begin` 为例，App 原生层编码 method、requestId、channelId、sessionId，以及 params 中的 authorizationId、configHash；硬件解码后校验授权和会话，再调用本地 DKG 处理器。手机不会把 `mpc.dkg.begin()` 作为函数调用跨蓝牙执行，也不能直接发送分片内存结构。

若现有硬件协议已有数字命令码，可由外层命令码路由至 MPC 模块，模块内部再解码上述业务消息。也可以另行定义数字方法码的二进制 profile，但必须同时冻结映射与版本，不能在一端将文本方法名自行替换成整数。外层未认证命令码只用于路由，不能替代受认证的 method、会话和授权检查。

下面仅示意固件适配层入口，不是已有代码或最终 ABI：

```c
// 由现有报文解析器交付一个完整数据域；data_len <= 65535。
// 输入可能只是一个认证记录的片段，不保证是完整 MPC 消息。
int32_t cndt_mpc_accept_data(const uint8_t *data, uint32_t data_len);

// 从待发送队列取出一个已封装的数据域，交给现有报文发送器。
// 同时受已协商帧上限、运行内存限额及 65535 字节上限约束。
int32_t cndt_mpc_next_data(uint8_t *out, uint32_t capacity,
                           uint32_t *written);
```

入口返回“已接收”不表示 DKG 已完成；异步操作仍通过本文的响应和事件返回。缓冲所有权、队列满处理、取消、输出容量不足和线程模型需要与现有固件 SDK 对齐。不能把从 BLE 回调收到的一小段字节直接假定成完整报文。

当前客户端 `packages/app_ukey/lib/src/protocol/ukey_frame.dart` 已定义外层帧：`FE FD | MsgID(1B) | MsgType(1B) | DataSize(2B 小端) | Data | XOR(1B)`，XOR 覆盖 MsgID 至 Data、不含同步头。这是客户端实现证据，尚需固件确认兼容版本；XOR 不提供密码学认证。65535 已明确为数据域上限；MPC 命令码、域内认证封装和分块参数仍待双方冻结并补充逐字节测试向量。仅将 JSON 转成 UTF-8 字节，虽然也会得到 byte 数组，但不符合本文当前提出的 CBOR 二进制 profile。

## 4. 公共业务对象

### 4.1 `DkgConfig`

| 字段 | 类型 | 校验 |
| --- | --- | --- |
| keyGroupId | Id | App 为新组生成；已有组不能覆盖 |
| suiteId | string | 候选 `DKLS23_SECP256K1_ECDSA / FROST_ED25519 / FROST_SECP256K1_TR` |
| backendId、backendVersion | string | 与双方能力和锁定实现一致 |
| packageSchema | U32 | 长期包版本 |
| threshold、participantCount | U32 | 都必须为 2 |
| participants | Participant[2] | 角色 A/B 各一个，协议标识唯一 |
| chainFamily | ChainFamily | 本组主要用途；多链复用不自动开启 |
| allowedNetworkIds | string[] | 非空，稳定网络标识，不用可改显示名 |
| allowedSignProfiles | string[] | 精确支持的交易/消息类型 |
| derivationPolicy | object | v0.1 为 `{mode:"INDEPENDENT_GROUP"}`；HD 派生另立 profile，禁止擅自硬化派生 |

`Participant = {role:Role, protocolParticipantId:Bytes, identityKeyHash:Hash32}`。protocolParticipantId 编码由具体 suite profile 定义，不能在 FROST 与 DKLs23 之间直接互换。configHash 为 `H("CNDT/DKG_CONFIG/v1", DkgConfig)`。

### 4.2 `KeyGroupPublic`

`{keyGroupId:Id, suiteId:string, keyEpoch:U64, publicKey:Bytes, publicKeyEncoding:string, publicVerificationPackage:Bytes, participantSetHash:Hash32, configHash:Hash32, state:KeyState, manifestHash?:Hash32}`。

publicVerificationPackage 只包含该 suite 定义的公开验证材料及参与方公开信息，由后端专门序列化；不得直接序列化含秘密的完整 KeyPackage。长度受 suite profile 和 maxMessageBytes 限制。候选核对必须检查这些材料与本端 DKG/刷新结果一致，不能仅比较组公钥。localVerificationPackageHash 为其原始字节 SHA-256。participantSetHash 为 `H("CNDT/PARTICIPANTS/v1", participants)`；participants 固定按 A、B 排序。身份替换后的候选参与方集合与旧集合分开保存。

`KeyState = CANDIDATE / BACKUP_PENDING / PREPARED / COMMIT_PENDING / ACTIVE / RECOVERY_LOCKED`。返回 publicKey 不表示已激活；只有 ACTIVE 可用于普通签名。FROST、ECDSA 和 Taproot 的公钥编码由 suite profile 定义；Taproot 输出公钥与内部组公钥分开处理。

### 4.3 `ArtifactHeader` 与签名工件

所有可跨会话核验的 SignedArtifact payload 都包含：`artifactVersion:U32, artifactType:string, issuerIdentityHash:Hash32, artifactId:Id`，再包含类型专用字段。artifactType 参与签名，禁止跨类型复用。类型注册为 `DEVICE_CHALLENGE / DKG_PERMIT / DKG_ACCEPTANCE / PREPARE_RECEIPT / COMMIT_MANIFEST / COMMIT_RECEIPT / COMMIT_ACK / RECOVERY_TICKET / RECOVERY_ACCEPTANCE / SIGN_APPROVAL / REFRESH_APPROVAL`。

服务许可由 CNDT 授权根验证；设备与手机控制回执由已建立信任或经恢复批准的身份密钥验证。钱包公钥不用于签这些控制工件。未经授权的新手机公钥不能靠自签回执替代旧身份。具体各工件字段见对应接口。

### 4.4 `SessionInfo` 与事件

`SessionInfo = {sessionId:Id, kind:SessionKind, keyGroupId:Id, keyEpoch?:U64, state:SessionState, phase:string, cursor:U64, failure?:Error, durableResult?:KeyGroupPublic}`。

`SessionState = AWAITING_APPROVAL / AUTHORIZED / RUNNING / VERIFYING / CANDIDATE_READY / BACKUP_PENDING / PREPARED / COMMIT_PENDING / COMPLETED / FAILED / ABORTED`。不同 kind 只使用适用子集；不存在接收客户端任意 setState 的接口。

`Event = {eventId:Id, cursor:U64, sessionId:Id, type:string, data:object}`。注册事件：`APPROVAL_REQUIRED{operation,displayContextHash}`、`APPROVAL_GRANTED{approval:SignedArtifact}`、`PROTOCOL_OUTPUT{messages:ProtocolMessage[]}`、`CANDIDATE_READY{keyGroup:KeyGroupPublic}`、`STATE_CHANGED{state,phase}`、`SIGNATURE_READY{result:SignResult}`、`FAILED{error:Error}`。APPROVAL_REQUIRED 不含恢复秘密或份额，客户端不能伪造 APPROVAL_GRANTED。

## 5. 创建准入接口

### 5.1 `mpc.dkg.challenge`

权限 PAIRED；只生成授权挑战，不运行 DKG。

| 方向 | 参数 | 规则 |
| --- | --- | --- |
| 请求 | config:DkgConfig、appChannelPublicKeyHash:Hash32 | 公钥必须来自已认证通道，不能任意指定 |
| 响应 | creationSessionId:Id、deviceChallenge:SignedArtifact、configHash:Hash32 | 本次创建唯一；对应 SessionInfo 为 AWAITING_APPROVAL |

DEVICE_CHALLENGE 专用字段：`creationSessionId, deviceIdentityHash, deviceNonce:Bytes(32), bootId:Id, configHash, appChannelPublicKeyHash, channelTranscriptHash:Hash32`。挑战的有效性以设备当前记录为准，不以手机时间为准；未消费挑战跨重启失效。

### 5.2 Authorization HTTP：推荐在线方案

路径只定义相对路径，生产域名、账户登录要求和授权服务运维策略待确认，不虚构已有服务。HTTPS 不能代替应用证明。请求头为 `Content-Type: application/json`、`Idempotency-Key: Id`；账号 token 若产品要求另行定义，账号认证本身不证明官方 App。

HTTP 统一响应：`{requestId:Id,status:"OK",result:T}` 或 `{requestId:Id,status:"ERROR",error:Error}`。HTTP 400 参数错误，401 身份证据无效，403 未获授权，409 幂等冲突，429 资源限制，503 临时不可用；201 表示新建成功，200 表示查询或相同幂等请求返回已有结果。敏感请求正文不进入服务日志。

#### `POST /v1/mpc/app-challenges`

| 方向 | 字段 | 说明 |
| --- | --- | --- |
| 请求 | platform:`IOS/ANDROID`、appIdentity:AppIdentity、deviceChallenge:SignedArtifact | 服务先验设备挑战和大小；AppIdentity 是待验证声明 |
| 响应 | authChallengeId:Id、serverNonce:Bytes(32)、expiresAt:U64、proofProfileId:string | expiresAt 为服务端 Unix 秒；所需 proof profile 必须明确支持 |

`AppIdentity = {applicationId:string, version:string, distributionId:string}`。允许值来自服务配置；客户端提交合法字符串不等于通过验证。国内 Android 等不支持选定平台证明的渠道不能自动降级。

#### `POST /v1/mpc/dkg-permits`

| 请求字段 | 类型 | 说明 |
| --- | --- | --- |
| authChallengeId | Id | 一次挑战，服务校验有效期与消费状态 |
| deviceChallenge | SignedArtifact | 与申请挑战时一致 |
| config | DkgConfig | 服务计算 configHash 并与设备挑战核对 |
| appChannelPublicKey | Bytes | 校验其 hash 和设备通道绑定 |
| appKeyProof | Bytes | 对本次请求的私钥持有证明，profile 定义算法 |
| appProof | AppProof | 平台证明及注册关联 |

`AppProof = {profileId:string, mode:"ENROLL"|"ASSERT", keyId:string, evidence:Bytes, enrollmentEvidence?:Bytes}`。IOS/ANDROID 的不同字段内容、证书和 assertion 验证属于 proofProfile；不得允许客户端任选弱 profile。首次注册须验证证明与当前挑战及通道公钥的关系，后续 ASSERT 须找到已验证注册记录。

应用证明绑定摘要：`H("CNDT/APP_DKG_REQUEST/v1", {authChallengeId,serverNonce,deviceChallengeHash,configHash,appChannelPublicKeyHash})`，其中 deviceChallengeHash 是完整工件字节 SHA-256。不能只证明 App 启动过，而不绑定具体创建请求。iOS App Attest 和 Android Play Integrity 是候选，需按官方流程验证。[Apple 应用完整性](https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity)、[Android 请求绑定](https://developer.android.com/google/play/integrity/standard)

响应：`{permit:SignedArtifact, permitId:Id, configHash:Hash32}`。

DKG_PERMIT 专用字段：`operation:"DKG_CREATE", permitId, creationSessionId, deviceIdentityHash, deviceChallengeHash, appChannelPublicKeyHash, channelTranscriptHash, configHash, authorizedAppIdentity:AppIdentity, issuedAt:U64, expiresAt:U64`。一个许可只允许一个密钥组的一次 DKG；单次五链创建由多组任务组成，不隐式扩大许可。

服务必须验证证据而不是做通用签名代理。U盾没有可信时间时，服务侧过期检查不能替代设备挑战与消费记录；离线 U盾不保证即时吊销已签发许可。若需要服务退出后的长期自主创建能力，应另立离线注册 profile，当前不自动增加该业务。

### 5.3 `mpc.dkg.authorize`

信封 sessionId 必填且等于 creationSessionId。

请求：`{permit:SignedArtifact, config:DkgConfig, appKeyProof:Bytes}`。appKeyProof 绑定 permit 原始字节摘要、当前通道 transcript 和 creationSessionId。

响应 ACCEPTED：`{sessionId:Id,sessionState:"AWAITING_APPROVAL",configHash:Hash32}`。U盾验证官方授权、通道持有证明与配置后弹出本地确认；不接受手机传入 approved、PIN 或生物识别结果替代硬件确认。用户批准后生成 DKG_ACCEPTANCE：`{creationSessionId,permitId,configHash,deviceIdentityHash,appChannelPublicKeyHash,channelTranscriptHash,authorizationId:Id}`，状态变为 AUTHORIZED。

### 5.4 `mpc.dkg.begin`

请求：`{authorizationId:Id,configHash:Hash32}`，sessionId 为 creationSessionId。authorizationId 只在同一已授权身份与会话有效。

响应 ACCEPTED：`{sessionId:Id,sessionState:"RUNNING",cursor:U64}`。原子消费许可、持久化创建状态，然后启动硬件 DKG。手机 Rust 引擎只有验证 DKG_ACCEPTANCE 并收到 begin 成功或可靠查询到 RUNNING 后才启动本端 DKG。许可消费后未知状态先查询；重跑新 DKG 必须新挑战、新许可和新随机材料。

错误重点：`APP_NOT_AUTHORIZED / PERMIT_INVALID / PERMIT_ALREADY_USED / CONFIG_MISMATCH / APPROVAL_REQUIRED / DEVICE_BUSY / STORAGE_NOT_DURABLE`。

## 6. MPC 轮次、查询与中止

### 6.1 `ProtocolMessage`

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| protocolMessageId | Id | 一次生成，重传保持不变 |
| sessionId、keyGroupId | Id | 与外层会话一致 |
| operation | SessionKind | 不允许跨操作复用 |
| keyEpoch | U64 | DKG 候选为 0；签名为当前版本；刷新消息使用旧活动版本 |
| suiteId、backendVersion | string | 锁定实现 |
| sender、receiver | Role | 两方配置，仅 A→B 或 B→A |
| phase | string | suite adapter 的阶段名；不是全协议通用轮数 |
| round | U32 | 由后端状态机验证，不依客户端跳转 |
| payload | Bytes | 后端协议原始字节，可能含发给对方的秘密 |
| payloadHash | Hash32 | 原始 payload 摘要，不用于替代保密认证 |

消息只在双方原生/可信端解密，禁止进入 Dart 日志、HTTP 服务或分析埋点。应用层不重新编码后端内部字段。FROST 和 DKLs23 分别由 adapter 驱动，不能根据统一 API 推断它们具有相同轮次。[DKLs23](https://github.com/silence-laboratories/dkls23)、[FROST](https://github.com/ZcashFoundation/frost)

### 6.2 `mpc.session.exchange`

请求：`{messages:ProtocolMessage[]}`，数组非空且不超过能力上限；只送入同一会话的已接收对端消息。

响应：`{acceptedMessageIds:Id[],sessionState:SessionState,cursor:U64}`。本方法不直接附带新生成的消息；统一从事件接口读取，避免同一输出存在两套消费路径。数组按顺序提交；先完成所有外层结构与绑定校验，再推进协议。处理中遇到密码学失败终止会话，不回滚已消费材料；客户端以状态查询判断，不能假设批次事务会回退 nonce。

### 6.3 `mpc.session.events`

请求：`{afterCursor:U64,limit:U32}`。响应：`{events:Event[],nextCursor:U64,hasMore:bool,sessionState:SessionState}`。afterCursor 为已接收最后事件，初始为 0；相同查询可重复返回事件，客户端按 eventId 去重。cursor 只在本会话有效。单条 PROTOCOL_OUTPUT 的容量须受 limits 限制；不通过无限拉取累积内存。

读取事件不等于消费签名 nonce，也不能触发新的协议输出。私密事件缓存仅在受保护原生会话内，进程丢失时不从普通业务数据库恢复；返回 `SESSION_STATE_LOST` 后先查询 durable 结果，再决定重新操作。可用事件已被安全清理时返回 `CURSOR_EXPIRED`，不把空列表伪装为没有待处理步骤。

### 6.4 `mpc.session.get`

请求 `{}`，sessionId 必填。响应 SessionInfo。FAILED/ABORTED 返回终态与非敏感错误，COMPLETED 可包含 durableResult。设备重启后允许从持久化事务记录恢复提交进度，不承诺恢复正在进行的密码学计算。

### 6.5 `mpc.session.abort`

请求 `{reason:"USER_CANCELLED"|"TIMEOUT"|"PEER_FAILURE"}`。响应 `{sessionId:Id,sessionState:SessionState,temporaryMaterialDiscarded:bool}`。提交决定尚未形成且能安全中止时进入 ABORTED；一旦存在或无法排除提交决定，返回 `COMMIT_PENDING`，仅进入对账。temporaryMaterialDiscarded 不声称物理介质所有历史字节均不可恢复。

## 7. 密钥查询、备份和双方提交

### 7.1 `mpc.keyGroups.get` 与 `mpc.keyGroups.list`

get 请求 `{keyGroupId:Id}`，响应 KeyGroupPublic。list 请求 `{cursor?:string,limit:U32}`，响应 `{items:KeyGroupPublic[],nextCursor?:string}`。list 仅返回当前绑定身份有权访问的组；provisional 恢复通道不能枚举其他钱包。cursor 为不透明分页标识，不是会话事件 cursor。

不提供 `getPrivateKey`、`exportSharePlaintext`、`setKeyEpoch` 或远程删除活动份额的通用接口。

### 7.2 大对象接口 `blob.*`

交易、加密备份和公开提交工件可使用 blob；其内容仍经安全通道传输。v0.1 不用 blob 持久化 MPC nonce 或未完成协议快照。

| 方法 | 请求 params | 响应 result |
| --- | --- | --- |
| blob.open | purpose:`TRANSACTION/BACKUP_IMPORT/PUBLIC_ARTIFACT`、byteLength:U64、sha256:Hash32 | blobId:Id、maxChunkBytes:U32 |
| blob.put | blobId:Id、offset:U64、data:Bytes、chunkHash:Hash32 | blobId:Id、nextOffset:U64 |
| blob.seal | blobId:Id | blob:BlobRef |
| blob.get | blobId:Id、offset:U64、maxBytes:U32 | blobId:Id、offset:U64、data:Bytes、chunkHash:Hash32、eof:bool |
| blob.release | blobId:Id | released:bool |

put 首期顺序上传；相同 offset 与字节重复幂等，不同字节拒绝；nextOffset 为连续持久化或本会话已可靠接收的位置，具体耐久级别由 blob purpose 定义，不能被当成密钥提交回执。seal 验证总长度与完整摘要，不成功不得引用。get 只允许读取有权访问的公开对象、交易或备份密文。超时/重启丢失暂存 blob 时重新上传，不推断密钥状态丢失。

### 7.3 `mpc.backup.prepare`

请求：`{keyGroupId:Id,keyEpoch:U64,transitionId:Id,credentialMode:"USE_LOCAL_PROTECTED"|"ENTER_ON_DEVICE"}`；新建/刷新候选只允许匹配本次 transitionId。硬件仅为 A 生成备份；B 在手机 Native API 生成。

响应 ACCEPTED：`{sessionId:Id,sessionState:"AWAITING_APPROVAL"}`。硬件可信交互取得本端凭证或确认使用本地恢复封装能力；RA 不作为请求参数，首次生成 RA 的展示/备份介质另按硬件可信交互设计。完成后通过 `mpc.backup.get` 获取结果。

### 7.4 `mpc.backup.get` 与 `mpc.backup.verifyReadback`

get 请求 `{}`，sessionId 为 backup.prepare 返回的任务标识；响应 `{state:"WAITING_LOCAL_INPUT"|"PROCESSING"|"READY"|"FAILED",backup?:BackupDescriptor,error?:Error}`。READY 必有 backup，FAILED 必有 error。备份任务不使用 MPC SessionKind，和密码学会话分开管理。

`BackupDescriptor = {backupId:Id,keyGroupId:Id,role:Role,keyEpoch:U64,formatVersion:U32,transitionId:Id,publicKeyFingerprint:Hash32,blob:BlobRef}`。blob 内容为长期份额的加密备份；字段与总方案 ShareBackupEnvelope 对齐。这里的 fingerprint 统一为 `H("CNDT/PUBLIC_KEY/v1",{suiteId,publicKeyEncoding,publicKey})`。

verifyReadback 请求 `{backupId:Id,readbackBlob:BlobRef,storageClass:"USER_MEDIA"|"CIPHERTEXT_SERVICE"|"OTHER_APPROVED"}`，响应 `{backupId:Id,ciphertextHash:Hash32,verified:true}`。readbackBlob 是从实际保存位置重新取回并上传到端点的密文，端点校验后记录结果。客户端声称 readback=true 不够；但该检查仍不能证明介质真实独立或未来可靠，介质故障域与用户凭证保管须另行验收。

每个端点只验证自己的备份。手机 B 的 verifyReadback 在 Native API 执行；其准备回执包含相应备份摘要。备份禁止携带 nonce、预签名和 DRBG 快照。

### 7.5 `mpc.commit.prepare`

用于 DKG 首次激活和刷新后激活，双方采用相同控制契约。请求 `{transitionId:Id,configHash:Hash32,peerCandidate:KeyGroupPublic}`，sessionId 为 DKG/REFRESH 会话。

响应 `{receipt:SignedArtifact,sessionState:"PREPARED"}`。产生回执前，本端必须验证双方候选关系、自己候选份额已安全保存、自己的新版本备份已自检及读回通过；不能让客户端传入布尔值证明这些条件。

PREPARE_RECEIPT 专用字段：`transitionId,keyGroupId,operation:"CREATE"|"REFRESH",fromEpoch?:U64,toEpoch:U64,configHash,publicKeyFingerprint,participantSetHash,localRole,localVerificationPackageHash:Hash32,backupId,ciphertextHash`。CREATE 省略 fromEpoch、toEpoch=0；REFRESH 的 toEpoch=fromEpoch+1，溢出拒绝。验证包由后端生成，不是仅验证 scalar。

### 7.6 `mpc.commit.apply`

请求 `{manifest:CommitManifest}`。`CommitManifest = {manifestVersion:U32,transitionId:Id,keyGroupId:Id,operation:"CREATE"|"REFRESH",fromEpoch?:U64,toEpoch:U64,configHash:Hash32,publicKeyFingerprint:Hash32,participantSetHash:Hash32,prepareReceipts:SignedArtifact[2]}`。

两个回执角色必须各为 A/B，公共字段一致且签名有效；manifestHash 为 `H("CNDT/COMMIT_MANIFEST/v1", CommitManifest)`。这里的 CommitManifest 是包含双方签名回执的容器，不额外要求不存在的第三方签名；ArtifactHeader 的 COMMIT_MANIFEST 类型保留给未来明确的整体封装 profile，v0.1 不接受它替代这两个回执。

响应 `{commitReceipt:SignedArtifact,keyGroup:KeyGroupPublic,sessionState:"COMMIT_PENDING"}`。COMMIT_RECEIPT 专用字段 `{transitionId,keyGroupId,keyEpoch,manifestHash,localRole,state:"LOCALLY_COMMITTED"}`。本端记录不可逆提交决定并保存新版本后才返回；此时不启动普通签名。

### 7.7 `mpc.commit.confirm` 与 `mpc.commit.status`

confirm 请求 `{transitionId:Id,peerCommitReceipt:SignedArtifact}`，响应 `{ack:SignedArtifact,keyGroup:KeyGroupPublic,sessionState:"COMPLETED"}`。验证对方也已提交后本端组进入 ACTIVE，COMMIT_ACK 为 `{transitionId,manifestHash,keyGroupId,keyEpoch,localRole,state:"PEER_COMMIT_OBSERVED"}`。App 编排必须拿到两端 confirm 的成功结果后才向用户报告全部完成；丢失 ACK 可以重发原请求查询，不重新刷新。

status 请求 `{transitionId:Id}`，响应 `{state:"PREPARED"|"COMMIT_PENDING"|"COMPLETED",manifestHash?:Hash32,localCommitReceipt?:SignedArtifact,peerCommitObserved:bool,keyGroup:KeyGroupPublic}`。未发现事务返回 `TRANSITION_NOT_FOUND`；禁止把不存在自动解释为可以重新执行 DKG。

分布式提交可能因网络或设备故障停在 COMMIT_PENDING。超时不自动回退；manifest 已形成或可能已形成时，通过双方证据完成对账。两个准备回执不意味着双方永远可用，本协议不承诺任意设备永久损毁下的原子可用性。

## 8. 五链交易签名接口

### 8.1 `SignRequest`

| 字段 | 类型 | 必填 | 校验 |
| --- | --- | --- | --- |
| keyGroupId | Id | 是 | 已激活且有访问权限 |
| keyEpoch | U64 | 是 | 必须等于当前已提交版本 |
| chainFamily | ChainFamily | 是 | 与组用途和选定套件兼容 |
| networkId | string | 是 | 已配置网络标识；禁止用任意 RPC URL 代替 |
| signProfileId | string | 是 | capabilities 声明的具体解析/签名 profile |
| transaction | BlobRef | 是 | 原始交易或所选 profile 的原始载荷，不是手机给出的摘要 |
| chainContext | 下表对应对象 | 是 | 精确 union；不得混入其他链字段 |
| expectedPublicKey | Bytes | 是 | 必须与组或已批准的派生/修改公钥一致 |
| accountBinding | object | 是 | v0.1 `{mode:"GROUP_KEY"}`；未批准 HD 派生不得添加 path |

手机提供的 amount、toAddress 或 displayText 不作为可信签名依据。硬件从 transaction 和 chainContext 计算、校验、展示所需内容；不能只依赖客户端提取的金额和地址。

### 8.2 链 profile 与 `chainContext`

以下是待实现/验收的候选 profile ID，出现在文档不等于设备已经支持。`getCapabilities.chainProfiles` 只能返回真正实现并通过验收的项目。各网络 ID、支持交易/代币/指令范围及盲签策略仍需产品决策；不支持的 profile 返回明确错误，不能回退到通用 hash 签名。

| 链 | 候选 signProfileId | transaction 内容 | chainContext 请求字段 |
| --- | --- | --- | --- |
| EVM | `EVM_LEGACY_TX_V1`、`EVM_EIP1559_TX_V1` | 对应类型的规范未签名交易编码，类型与 chainId 从字节解析 | `{chainId:U64}`，与交易及 networkId 一致 |
| TRON | `TRON_RAW_DATA_V1` | 原始 protobuf raw_data 字节，不接受 JSON 重新序列化替代 | `{referenceBlockId:Bytes, observedBlockTimestampMs:U64}`，用于上下文核对，不当成完整链证明 |
| BTC | `BTC_P2WPKH_PSBT_V1` | 含足够前序输出信息的 PSBT；确切 PSBT 版本由 profile 固定 | `{inputIndexes:U32[], prevoutEvidence:PrevoutEvidence[], changeClaims:ChangeClaim[]}` |
| BTC | `BTC_P2TR_KEYPATH_PSBT_V1` | 与 P2WPKH 同期实现的 Taproot key-path PSBT，单独验收 | 前项字段加 `{taproot:TaprootContext}`；script-path 范围另定，未支持时明确拒绝 |
| SOL | `SOL_LEGACY_MESSAGE_V1`、`SOL_V0_MESSAGE_V1` | 原始 serialized Message，不包含任意替换后的消息 | `{signerIndex:U32, addressLookupTables:SolLookupTable[]}`；legacy 表数组为空 |
| SUI | `SUI_TRANSACTION_DATA_V1` | 已确认采用 Ed25519 + FROST；TransactionData 的 BCS 原始字节 | `{intent:Bytes(3), senderPublicKey:Bytes, objectContext:SuiObjectContext[]}`；Intent 必须是该 profile 允许值 |

共同附属类型：

| 类型 | 字段与要求 |
| --- | --- |
| PrevoutEvidence | `{inputIndex:U32,prevTxId:Bytes(32),outputIndex:U32,value:AtomicAmount,scriptPubKey:Bytes,previousTransaction?:BlobRef}`；与 PSBT/前交易核对，重复或矛盾字段拒绝 |
| ChangeClaim | `{outputIndex:U32,keyGroupId:Id,accountBinding:{mode:"GROUP_KEY"}}`；这是待核验声明，不能只凭手机声明隐藏找零输出 |
| TaprootContext | `{internalPublicKey:Bytes(32),merkleRoot?:Bytes(32)}`；缺少根与全零根不同；按规范计算 tweak，并核对输入输出公钥 |
| SolLookupTable | `{accountAddress:Bytes(32),accountData:Bytes,observedSlot:U64}`；应与 Message 引用核对，RPC 提供不等于链上可信证明 |
| SuiObjectContext | `{objectId:Bytes(32),version:U64,digest:Bytes(32),objectBcs?:Bytes}`；核对交易引用与可验证字段，不声称设备独立验证全链状态 |

BTC inputIndexes 不得重复，必须属于交易且与本组签名能力匹配。首期独立密钥组策略对 BTC 多地址/找零的覆盖有限，支持 HD 后要新增经评审的 accountBinding profile，而不是直接把普通 BIP32 派生套到分片上。

上述上下文中时间、槽位、对象信息和未附证明的 RPC 数据都不自动可信。离线设备验证的是能从已提供数据及受信配置推导出的内容，不等于运行完整轻客户端。

### 8.3 `mpc.sign.prepare`

请求：SignRequest。响应 ACCEPTED：`{sessionId:Id,sessionState:"AWAITING_APPROVAL",plan:SignPlan}`。

`SignPlan = {requestCommitment:Hash32,transactionHash:Hash32,displayContextHash:Hash32,items:SignItem[],publicKeyFingerprint:Hash32}`。

requestCommitment 使用 `H("CNDT/SIGN_REQUEST/v1", normalizedRequest)`；normalizedRequest 将请求内所有 BlobRef（包括 transaction 和 chainContext 内嵌引用）替换为 `{byteLength,sha256}`，排除仅本端有效的 blobId，其余字段按 schema 保留，包括全部上下文。两端先验证 blob 实际内容与摘要一致，不能只相信引用声明。transactionHash 在这里是原始待签载荷 SHA-256，仅为应用控制摘要，不是各链交易 ID。显示内容应绑定硬件实际解析的结构，displayContextHash 不能由手机填入。

`SignItem = {itemId:Id,inputIndex?:U32,signatureScheme:"ECDSA_SECP256K1"|"ED25519"|"BIP340",messageMode:"CHAIN_DIGEST32"|"RAW_MESSAGE",messageByteLength:U64,messageHash:Hash32,chainDigest?:Bytes(32),publicKey:Bytes}`。

messageHash 为实际签名消息字节 SHA-256，用于比较两端计算；CHAIN_DIGEST32 时 chainDigest 必填，RAW_MESSAGE 时省略且不能把 messageHash 当成消息交给 Ed25519。items 由硬件独立计算，手机本地引擎必须自行生成同样计划并逐项核对，不能照抄设备返回值来跳过本端验证。

itemId 由硬件在本会话首次生成并在重试时保持不变。手机独立计算输入集合及每项签名内容，按确定的输入顺序（BTC 按 inputIndex 升序，其余按 profile）验证后才关联硬件分配的 itemId；不要求两端随机生成相同 ID。手机重建包含这些已校验 ID 的 items 后计算 itemPlanHash，防止随机 ID 导致计划永远不一致。

| 链或套件 | 必须使用的签名输入与结果适配 |
| --- | --- |
| EVM | 对规范交易编码按类型生成 Keccak-256 摘要；恢复位与 low-S 规范化联动，不能写死 v |
| TRON | 对 raw_data 原始字节生成 SHA-256，按 TRON 格式组装签名；不复用 EVM 交易 v 编码 |
| BTC ECDSA | 每个输入按对应 sighash 规则计算；返回基础 r/s 后按 BTC 规则 DER 编码并附 sighash 类型 |
| BTC Taproot | 使用 BIP340/Taproot 适配套件，正确处理 tweak 和签名输出公钥，不用普通 ECDSA 或普通 Schnorr 替代 |
| SOL | 对原始 Message 执行标准 Ed25519，messageMode 为 RAW_MESSAGE；保留交易中其他已有签名 |
| SUI Ed25519 | Blake2b-256(Intent 与 BCS 组合)作为 Ed25519 消息，不能误用 Ed25519ph；按 scheme flag、签名、公钥封装 |

算法与链字节测试应以官方规范和 SDK 为准：[EIP-1559](https://eips.ethereum.org/EIPS/eip-1559)、[TRON 签名格式](https://developers.tron.network/docs/transaction-signature-validation)、[BIP143](https://github.com/bitcoin/bips/blob/master/bip-0143.mediawiki)、[BIP341](https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki)、[Solana 交易结构](https://solana.com/docs/core/transactions)、[SUI 签名](https://docs.sui.io/develop/transactions/transaction-auth/auth-overview)。SUI 的其他签名方案需单独 profile，不套用 Ed25519 的字段解释。

用户在 U盾确认后产生 SIGN_APPROVAL，字段 `{sessionId,keyGroupId,keyEpoch,requestCommitment,displayContextHash,itemPlanHash:Hash32}`，其中 itemPlanHash 为 `H("CNDT/SIGN_ITEMS/v1", items)`。可通过 session.events 查询该事件，不提供远程 approve 方法。

### 8.4 `mpc.sign.begin`

请求 `{requestCommitment:Hash32,itemPlanHash:Hash32}`，sessionId 必填。只接受已本地批准且本端、对端计划核对成功的会话，响应 `{sessionId:Id,sessionState:"RUNNING",cursor:U64}`。手机同时在本地 Rust 引擎验证 SIGN_APPROVAL 后启动 B 侧运算。

每个 SignItem 对应独立密码学实例，adapter 必须将 itemId 与协议子会话、一次性材料和输入绑定。批量交易一次展示确认不代表各输入可以共享 nonce。普通进程或可信端在无法确认材料是否使用时废弃该实例。

### 8.5 `mpc.sign.finalize`

协议指定由某端聚合；聚合结果以本接口交给 U盾核验并记录。本接口不产生新的部分签名，也不接受不同交易重新使用原会话。

请求 `{requestCommitment:Hash32,signatures:SignatureItem[]}`，响应 `{verified:true,result:SignResult}`。全部签名都必须在独立验证通过、itemId 集合恰好匹配后才返回 verified=true。

`SignatureItem = {itemId:Id,signatureScheme:string,signature:Bytes(64),publicKey:Bytes,recoveryId?:U32}`。ECDSA signature 为固定 32 字节 big-endian r 与 32 字节 s；recoveryId 仅在需要且能恢复预期公钥时给出，语义为库的恢复标识，不是链上 EVM v。Ed25519/BIP340 禁止 recoveryId。DER、sighash 后缀、EVM v、SUI flag 等由对应链适配器编码并独立验证。

`SignResult = {sessionId:Id,keyGroupId:Id,keyEpoch:U64,requestCommitment:Hash32,signatures:SignatureItem[]}`。响应中不返回份额、nonce 或预签名。App 必须再次验签并检查签名实际装入的交易字节，之后自行广播；不存在 U盾 `broadcast` 接口。

链上广播超时可查询后重广播相同已签交易，不重跑 MPC。交易过期或内容变化则重新 prepare、硬件确认并建立新的签名会话。

## 9. 单端丢失恢复接口

### 9.1 恢复授权模型

恢复目标为 A 或 B 的长期包，而不是钱包完整私钥。A 仅在替换 U盾解密，RA 只通过替换 U盾可信输入；B 仅在新手机原生安全层解密，RB 使用原生秘密输入句柄，不经过 Dart DTO。手机可中转 BackupA 密文，不能获得 RA 或 A 明文。

新设备首先处于 RECOVERY_PROVISIONAL。恢复票据由存活端本地明确批准后签发，绑定替换设备身份。新端解密备份后必须用备份内历史参与方身份与提交清单验证存活端，不能无条件信任新手机传来的公钥。存活端身份状态也丢失时不再属于本章的单端丢失路径。

R1 基线中的票据约束产品恢复流程，不使“备份密文 + 对应恢复凭证”在数学上无法被独立解密。若要求解密本身必须有存活端协作，需要另立受评审的 R2 协作解封协议，不能把票据当作已经实现的密码学门限。

已确认服务端保存 BackupA 和 BackupB；两份密文均由其所属端先加密，再上传。服务端不接收 RA/RB，登录找回只恢复取回密文的能力。推荐流程为存活 A 授权 + 服务端 BackupB + 用户 RB，在新手机恢复 B；或存活 B 授权 + 服务端 BackupA + 用户 RA，在新 U盾恢复 A。不存在只传 shareA 就输出 shareB、或反向操作的 API，也不使用存活份额单独导出的密钥交叉解锁另一份备份。

服务端保存精确版本与摘要，不静默覆盖旧记录；候选 epoch 的备份与已提交 epoch 分开标记。客户端从服务端读回密文后，仍需执行第 7 章端点校验与双端提交。服务端取回授权、冗余存储和灾难恢复应纳入后续服务接口设计，不把“上传成功”当作永久可恢复证明。

### 9.2 `mpc.recovery.prepare`：存活端发起恢复

此方法是两端对称的逻辑接口：A 存活时通过 Device RPC 调用；B 存活时由手机 Native API 调用，不能发给空白替换 U盾让它伪造存活端证据。

请求 `{keyGroupId:Id,expectedEpoch:U64,lostRole:Role,replacementIdentityKey:Bytes,replacementChannelTranscriptHash:Hash32,recoveryNonce:Bytes(32)}`。

响应 ACCEPTED `{sessionId:Id,sessionState:"AWAITING_APPROVAL"}`。存活端确认目标与替换身份后，RECOVERY_TICKET 经 session.events 返回；专用字段 `{recoveryId:Id,keyGroupId,keyEpoch,lostRole,survivorRole,publicKeyFingerprint,configHash,manifestHash,expectedBackupHash:Hash32,replacementIdentityKeyHash:Hash32,replacementChannelTranscriptHash,recoveryNonce}`。

票据 epoch 来自存活端受保护记录，不能由客户端选择更旧的版本。发现未完成刷新事务返回 COMMIT_PENDING，先对账；不直接签发旧版本恢复票据。

### 9.3 `mpc.recovery.import`：仅在替换端导入

| 字段 | 类型 | 规则 |
| --- | --- | --- |
| recoveryTicket | SignedArtifact | 绑定存活端、版本和替换端身份 |
| backup | BlobRef | 对应缺失角色的加密备份，需与 expectedBackupHash 一致 |
| committedManifest | CommitManifest | 与票据、备份及已签回执核对 |
| credentialMode | enum | 硬件 A 仅 `ENTER_ON_DEVICE`；手机 B 原生调用使用秘密输入句柄 |

响应 ACCEPTED `{sessionId:Id,sessionState:"AWAITING_APPROVAL"}`；硬件本地输入后验证 AEAD、完整长期包、角色、套件、公钥、epoch、参与方与历史身份。错误不覆盖活动份额。通过后产生 RECOVERY_ACCEPTANCE，字段 `{recoveryId,keyGroupId,keyEpoch,restoredRole,replacementIdentityKeyHash,publicKeyFingerprint,manifestHash,state:"RESTORED_LOCKED"}`，本端组保持 RECOVERY_LOCKED。

RECOVERY_ACCEPTANCE 由新端身份认证，它只确认该端的恢复处理结果，不单独证明份额数学有效。存活端还需验证已批准的替换身份，并通过后端验证/刷新交互验证双方份额关系；不得用新设备自签公钥替代这一步。

### 9.4 `mpc.recovery.acceptPeer`

在存活端调用，请求 `{recoveryId:Id,replacementAcceptance:SignedArtifact}`，响应 `{recoveryId:Id,state:"READY_FOR_REFRESH",replacementBindingHash:Hash32}`。会话继续绑定原逻辑角色和新物理身份，只授予本次恢复后的刷新能力，不立即放开普通签名。

身份变更必须经恢复票据绑定并完成验证，不能简单把配对数据库里的 deviceId 改成新值。刷新后产生的新参与方身份集合写入新的提交清单；组公钥应保持不变。后端不支持经验证的恢复后刷新路径时返回 `RECOVERY_PROFILE_UNSUPPORTED`，不能自行改写秘密标量。

### 9.5 `mpc.recovery.get`

请求 `{recoveryId:Id}`。响应 `{recoveryId:Id,keyGroupId:Id,lostRole:Role,keyEpoch:U64,state:"WAITING_APPROVAL"|"WAITING_CREDENTIAL"|"RESTORED_LOCKED"|"READY_FOR_REFRESH"|"REFRESHING"|"COMPLETED"|"FAILED",refreshSessionId?:Id,error?:Error}`。

COMPLETED 仅在后续刷新、新备份与双方提交全部完成后返回。恢复凭证和明文份额不属于可查询字段。双端同时丢失的恢复、客服重置、跨协议导入完整私钥均不在本接口范围。

## 10. 份额刷新与恢复完成

### 10.1 `mpc.refresh.prepare`

请求 `{keyGroupId:Id,expectedEpoch:U64,reason:"POST_RECOVERY"|"USER_REQUEST",recoveryId?:Id,peerIdentityKeyHash:Hash32}`。POST_RECOVERY 必须带 recoveryId，验证票据与替换身份；USER_REQUEST 表示主动操作能力，是否在产品中开放另行决定。

响应 ACCEPTED `{sessionId:Id,sessionState:"AWAITING_APPROVAL",transitionId:Id,targetEpoch:U64,candidateConfig:DkgConfig,candidateConfigHash:Hash32}`。正常刷新需要双方原身份和硬件确认；恢复刷新使用第 9 章已批准的身份替换关系。REFRESH_APPROVAL 绑定 `{sessionId,transitionId,keyGroupId,fromEpoch,toEpoch,reason,recoveryId?,peerIdentityKeyHash,candidateConfigHash}`。

candidateConfig 从原配置确定性产生：普通刷新保持配置；恢复刷新只替换票据已授权的对应身份公钥摘要，逻辑参与方、套件、阈值、组用途和派生策略保持不变。candidateConfigHash 按 DkgConfig 的同一规则计算。双方在刷新前校验该配置，候选 KeyGroupPublic、备份与提交回执使用候选配置摘要；旧活动记录和恢复票据仍指向旧配置，不原地覆盖。若更换后端版本或组用途，需要另行定义迁移流程。

### 10.2 `mpc.refresh.begin`

请求 `{transitionId:Id,approval:SignedArtifact}`，sessionId 为 refresh.prepare 的会话。approval 必须为本端可信确认产生或对端按流程核验的 REFRESH_APPROVAL，并与本端实际授权记录一致；单独提交对端签名不能跳过 U盾本地确认。

响应 `{sessionId:Id,sessionState:"RUNNING",targetEpoch:U64}`。双方执行所选库的刷新，沿用 session.exchange/events。验证公钥不变后生成 CANDIDATE_READY；分别生成新备份、读回、commit.prepare/apply/confirm。对普通签名锁定本组直到提交完成。

刷新不是重新 DKG；不会消费 DKG_CREATE 许可，也不能借刷新创建任意新公钥。完整旧 A+B 仍可对原组公钥签名，刷新和通信身份撤销不等于链上撤销；疑似双方旧份额泄露时需迁移资产至新公钥。

## 11. Flutter 与共享 Rust 核心 API

### 11.1 FFI 边界

此处为逻辑函数签名，不规定具体 Rust C ABI 或 Dart 生成器。实际桥接采用不透明句柄与异步任务，禁止跨 FFI 直接共享 Rust 布局、指针所有权或可复制秘密对象。所有返回值为 `Result<T, NativeError>`；NativeError 使用第 12 章 Error，不能把 panic 栈中的秘密导出。

| Native API | 请求参数 | 返回值 | 责任 |
| --- | --- | --- | --- |
| engine.open | `{profileId,platformAdapterHandle}` | `{engineHandle,capabilities}` | 加载锁定后端与平台能力 |
| channel.open | `{engineHandle,transportProfile,peerIdentityHint?}` | `{channelHandle,wireFrames:Bytes[]}` | 建立认证通道；wireFrames 已封装或为规定握手消息 |
| channel.receive | `{channelHandle,wireFrame:Bytes}` | `{wireFrames:Bytes[],publicEvents:NativeEvent[]}` | 原生内部重组、验密并路由秘密消息 |
| device.call | `{channelHandle,request:DeviceRpcRequest}` | `{callHandle,wireFrames:Bytes[]}` | 公共业务 RPC 编码发送；禁止业务层构造含秘密的 ProtocolMessage |
| dkg.startLocal | `{engineHandle,config,deviceAcceptance:SignedArtifact}` | `{sessionHandle}` | 验证硬件准入和创建会话后启动 B |
| sign.prepareLocal | `{engineHandle,keyHandle,request:SignRequest}` | `{localPlan:SignPlan}` | 手机独立计算签名输入 |
| sign.startLocal | `{keyHandle,deviceApproval:SignedArtifact,localPlan}` | `{sessionHandle}` | 验证硬件确认及计划，启动 B 侧签名 |
| session.pump | `{sessionHandle,channelHandle}` | `{wireFrames:Bytes[],publicEvents:NativeEvent[]}` | 在原生端传递/封装协议消息，Dart 不读取秘密 payload |
| session.status | `{sessionHandle}` | `SessionInfo` | 不导出内存状态快照 |
| backup.createLocal | `{keyHandle,transitionId,credentialHandle}` | `{taskHandle}` | 仅创建手机 B 的加密备份 |
| backup.resultLocal | `{taskHandle}` | `{state,descriptor?:BackupDescriptor}` | 不返回恢复凭证 |
| backup.verifyLocal | `{keyHandle,backupId,readbackBlob}` | `{backupId,ciphertextHash,verified:true}` | 手机 B 的读回校验 |
| recovery.prepareLocal | 第 9.2 节请求 | `{sessionHandle}` | B 存活时签发受本地授权的恢复票据 |
| recovery.importLocal | `{ticket,backup,manifest,credentialHandle}` | `{sessionHandle,keyHandle}` | 仅恢复 B；keyHandle 初始为 RECOVERY_LOCKED |
| recovery.acceptPeerLocal | 第 9.4 节请求 | `{state,replacementBindingHash}` | B 为存活端时确认新 A |
| refresh.startLocal | `{keyHandle,deviceApproval,candidateConfig,recoveryId?}` | `{sessionHandle}` | 核对候选配置，驱动 B 侧刷新并验证新旧公钥 |
| commit.prepareLocal | 第 7.5 节请求 | `{receipt:SignedArtifact}` | 手机检查自己的份额和备份耐久性 |
| commit.applyLocal | `{manifest:CommitManifest}` | `{commitReceipt,keyGroup}` | 手机本地提交 |
| commit.confirmLocal | `{transitionId,peerCommitReceipt}` | `{ack,keyGroup}` | 手机确认对端提交 |
| commit.statusLocal | `{transitionId}` | 第 7.7 节结果 | 重启后从受保护存储查询 |
| key.openLocal | `{engineHandle,keyGroupId}` | `{keyHandle,keyGroup:KeyGroupPublic}` | 通过平台密钥层解封，不向 Dart 返回明文 |
| key.listLocal | `{cursor?,limit}` | `{items:KeyGroupPublic[],nextCursor?}` | 只返回授权组的公开描述 |
| handle.close | `{handle}` | `{closed:true}` | 释放资源并清零；不删除持久化密钥或外部备份 |

NativeEvent 只包含公开状态、结构化错误、已签控制工件、SignResult 或加密备份描述，不把 Device RPC 中的 PROTOCOL_OUTPUT 原样送给 Dart。原生 channel 与 suite adapter 直接交付这种事件里的秘密消息。合法公开结果仍需隐私日志策略，不能默认全部记录。

本地 start 类函数以经验证授权工件中的 sessionId 和请求摘要做幂等绑定，重复调用返回原会话句柄或已持久化结果，不重新生成随机材料。LocalHandle 丢失不代表可以重新开始；重启后先按组和 transitionId 查询状态，再进行新的授权。

`credentialHandle` 由原生安全输入组件或本端受保护恢复封装能力生成，只允许本进程、限定用途使用；不定义通用 Dart `setRecoverySecret(string)`。设备 A 的凭证不走该手机接口。若实际产品输入路径必须让 Dart 接触 RB，需要显式重评秘密边界，不能仍宣称本草案的隔离保证。

### 11.2 平台适配契约

| 平台能力 | 输入 | 输出与顺序要求 |
| --- | --- | --- |
| secureRandom.fill | `{byteCount}` | 原生随机字节，直接交算法；不经 Dart |
| sealedStore.read | `{recordId}` | 封装字节或不存在；解封只在授权原生环境 |
| sealedStore.write | `{recordId,sealedBytes,expectedRevision}` | `{revision}`；CAS 冲突不可静默覆盖 |
| sealedStore.flush | `{revision}` | 稳定保存结果；关键协议消息发送前必须成功 |
| localApproval.request | `{operation,displayModel,commitment}` | 可信组件产生的绑定授权；远程布尔值不能替代 |
| identity.signControl | `{artifactType,payload}` | 身份签名，仅允许注册的控制用途 |

移动端密钥持久化访问继续经过 lib_storage 的安全密钥层，原生代码只通过平台适配访问封装存储，不另建绕过约定的明文文件。业务编排在 app_services，设备传输在 app_ukey，模型在 lib_domain，UI 只消费状态与 Effect。共享 Rust 通过专门原生基础设施包接入，不把平台依赖和恢复业务塞入纯 Dart 的 lib_wallet_core。

### 11.3 App 业务层入口建议

| Service 方法 | 请求 | 响应 |
| --- | --- | --- |
| createMpcWallet | `{deviceId,groupConfigs:DkgConfig[]}` | `{operationId,groups:[{keyGroupId,state,error?}]}`；各组独立，部分完成不报全部成功 |
| signMpcTransaction | `{walletId,request:SignRequest}` | `{operationId,signResult?:SignResult}`；异步状态由 Provider 管理 |
| recoverMpcParticipant | `{walletId,lostRole,replacementDeviceId?,backupLocation}` | `{operationId,state}`；凭证走安全输入，不在普通业务参数中 |
| getMpcOperation | `{operationId}` | `{state,phase,groups?,error?}`；由持久化记录及两端对账得出 |

这些是 app_services 的编排入口，不直接暴露为任意第三方 DApp 可调用的创建/恢复接口。客户端采用 flutter_spine 的 update/emit/run/mutate 规则，金额业务计算仍用 Decimal。

## 12. 错误码、状态和重试

### 12.1 `Error`

`{code:string,phase:string,retryAction:RetryAction,messageKey:string,details?:ErrorDetails}`。

RetryAction 为 `NONE / RETRY_SAME_REQUEST / QUERY_SESSION / QUERY_DURABLE_STATE / REPAIR_TRANSPORT / NEW_AUTHORIZATION / NEW_SESSION_AFTER_RECONCILE / USER_ACTION / UPGRADE_REQUIRED`。不提供笼统 retryable=true 让客户端盲目重跑所有步骤。

ErrorDetails 仅允许 `{field?:string,expectedVersion?:U32,actualVersion?:U32,expectedEpoch?:U64,actualEpoch?:U64,limitName?:string,limitValue?:U64,transitionId?:Id}`；不附带原始请求、协议 payload、分片、凭证、nonce 或堆栈。phase 与 messageKey 为受控字符串，不能插入秘密数据。

| code | 含义 | retryAction / 客户端动作 |
| --- | --- | --- |
| INVALID_ARGUMENT / UNSUPPORTED_FIELD | 参数或字段不符合 schema | NONE；修正请求 |
| UNSUPPORTED_VERSION / PROFILE_UNSUPPORTED | 协议或操作 profile 不支持 | UPGRADE_REQUIRED；不能静默降级 |
| AUTHENTICATION_FAILED / CHANNEL_BINDING_MISMATCH | 消息认证或通道绑定失败 | REPAIR_TRANSPORT；不推进协议 |
| APP_NOT_AUTHORIZED / PERMIT_INVALID | 官方 App 证据或创建许可失败 | NEW_AUTHORIZATION |
| PERMIT_ALREADY_USED | 许可已消费 | QUERY_DURABLE_STATE；先检查原创建会话 |
| CHALLENGE_STALE | 挑战已失效或启动代际不符 | NEW_AUTHORIZATION |
| APPROVAL_REQUIRED / USER_REJECTED | 未本地确认或被拒绝 | USER_ACTION；不能代替用户确认 |
| IDEMPOTENCY_CONFLICT / MESSAGE_CONFLICT | 相同 ID 对应不同内容 | NONE；协议消息冲突终止会话 |
| SESSION_NOT_FOUND / SESSION_STATE_LOST | 会话不存在或临时状态丢失 | QUERY_DURABLE_STATE；禁止复用原 nonce |
| CURSOR_EXPIRED | 事件已不在可读取窗口 | QUERY_SESSION；必要时对账后新会话 |
| ROUND_MISMATCH / PARTICIPANT_MISMATCH | 轮次或参与方不符 | QUERY_SESSION；不自动跳轮 |
| CONFIG_MISMATCH / KEY_EPOCH_MISMATCH | 配置或份额版本不符 | QUERY_DURABLE_STATE |
| KEY_NOT_ACTIVE / RECOVERY_LOCKED | 组尚未激活或处于恢复 | QUERY_DURABLE_STATE |
| DEVICE_BUSY / RESOURCE_LIMIT | 互斥操作或资源上限 | QUERY_SESSION 或 USER_ACTION；不创建并发写事务 |
| BLOB_NOT_FOUND / BLOB_HASH_MISMATCH | 暂存对象丢失或内容不符 | USER_ACTION；重新传输正确对象 |
| STORAGE_NOT_DURABLE | 必要状态未稳定保存 | QUERY_DURABLE_STATE；停止发出依赖该状态的消息 |
| BACKUP_NOT_VERIFIED | 当前 epoch 的本端备份未完成验收 | USER_ACTION；不能进入准备提交 |
| BACKUP_AUTH_FAILED | 凭证错误或密文损坏 | USER_ACTION；不区分泄露秘密比较结果 |
| BACKUP_ROLE_MISMATCH / BACKUP_EPOCH_MISMATCH | 缺失角色或版本不匹配 | USER_ACTION；不自动回退 |
| RECOVERY_PROFILE_UNSUPPORTED | 恢复/身份替换/刷新未获该套件支持 | UPGRADE_REQUIRED；不能手动修改标量 |
| SIGN_PLAN_MISMATCH / APPROVAL_MISMATCH | 两端输入或确认绑定不一致 | NONE；重新准备并明确确认 |
| TRANSACTION_EXPIRED | 可确认的链时效条件已失效 | NEW_SESSION_AFTER_RECONCILE |
| NONCE_STATE_UNCERTAIN / CRYPTO_PROTOCOL_FAILED | 一次性材料状态不明或协议失败 | NEW_SESSION_AFTER_RECONCILE；永久废弃原材料 |
| COMMIT_PENDING | 提交决定已形成或无法排除 | QUERY_DURABLE_STATE；不得回滚 |
| TRANSITION_NOT_FOUND | 未发现指定持久化事务 | QUERY_DURABLE_STATE；与对端核对，不自动重建 |
| SIGNATURE_INVALID | 聚合结果验签失败 | NONE；不广播、不复用原会话材料 |

同一 code 的 retryAction 仍须结合具体 phase 返回。例如等待用户的 DEVICE_BUSY 不能被解释成无延迟无限重试。超时阈值、重试退避和用户取消策略为交互配置，需与 QR 实测联合确定。

### 12.2 状态转换要求

```mermaid
stateDiagram-v2
  [*] --> AWAITING_APPROVAL
  AWAITING_APPROVAL --> AUTHORIZED: 本地确认及准入通过
  AUTHORIZED --> RUNNING: 消费授权并开始协议
  RUNNING --> VERIFYING: 协议输出完成
  VERIFYING --> CANDIDATE_READY: DKG 或刷新候选验证通过
  CANDIDATE_READY --> BACKUP_PENDING
  BACKUP_PENDING --> PREPARED: 本端份额与备份已保存
  PREPARED --> COMMIT_PENDING: 接受双方准备回执
  COMMIT_PENDING --> COMPLETED: 双方提交已确认
  VERIFYING --> COMPLETED: 签名验签通过
  RUNNING --> FAILED: 密码学协议失败
  AWAITING_APPROVAL --> ABORTED: 用户拒绝或取消
  FAILED --> [*]
  ABORTED --> [*]
  COMPLETED --> [*]
```

图只列主路径，不代表允许任意未列明跳转。AUTHORIZATION 与 SIGN_APPROVAL、REFRESH_APPROVAL 的授权来源不同；恢复、备份任务的状态按其专用接口解释。失败后重建的是新会话，不能把 FAILED 改回 RUNNING。

## 13. 完整交互时序

### 13.1 创建钱包：CNDT 准入 → DKG → 备份 → 激活

```mermaid
sequenceDiagram
  participant app as CNDT App 编排
  participant b as 手机 Rust B
  participant a as U盾 A
  participant server as CNDT 授权服务
  app->>a: hello 与 channel.exchange
  a->>app: 本地确认配对并建立认证通道
  app->>a: device.getCapabilities
  app->>a: mpc.dkg.challenge(config)
  a->>app: deviceChallenge 与 creationSessionId
  app->>server: app-challenges 与 dkg-permits
  server->>app: 绑定本次请求的 permit
  app->>a: mpc.dkg.authorize
  a->>a: 验证官方 App 授权并本地确认
  a->>app: 通过 events 返回 DKG_ACCEPTANCE
  app->>a: mpc.dkg.begin
  a->>app: RUNNING
  app->>b: dkg.startLocal
  loop 后端定义的轮次
    b->>a: 原生封装的 session.exchange
    a->>b: 原生读取并解密 PROTOCOL_OUTPUT
  end
  a->>a: 保存候选 A，创建并验收 A 备份
  b->>b: 保存候选 B，创建并验收 B 备份
  app->>a: commit.prepare
  app->>b: commit.prepareLocal
  app->>a: commit.apply(双回执 manifest)
  app->>b: commit.applyLocal(同一 manifest)
  app->>a: commit.confirm(B 的提交回执)
  app->>b: commit.confirmLocal(A 的提交回执)
  app->>app: 两端均完成后报告本组 ACTIVE
```

图中的 App→A 为逻辑 RPC，实际由原生安全通道封装；循环内秘密消息不进入 App 业务层。每个链密钥组独立完成本流程，UI 可显示总体进度，但不能将一组成功当作所有组成功。

### 13.2 签名与广播

```mermaid
sequenceDiagram
  participant app as App 链适配
  participant b as 手机 Rust B
  participant a as U盾 A
  participant chain as 链节点
  app->>chain: 查询交易构造上下文
  app->>a: 上传交易 blob，sign.prepare
  a->>a: 独立解析与本地确认
  a->>app: SignPlan 与 SIGN_APPROVAL
  app->>b: sign.prepareLocal 并核对计划
  app->>a: sign.begin
  app->>b: sign.startLocal
  loop 每个 item 的独立签名实例
    b->>a: session.exchange
    a->>b: events 中的原生协议消息
  end
  b->>b: 按协议聚合并独立验签
  app->>a: sign.finalize
  a->>app: 验证通过的 SignResult
  app->>app: 核对链编码与最终签名交易
  app->>chain: 广播
```

### 13.3 手机丢失：存活 U盾 A 与新手机 B

```mermaid
sequenceDiagram
  participant app as 新 CNDT App
  participant b as 新手机原生 B
  participant a as 存活 U盾 A
  app->>a: 物理确认恢复临时配对
  app->>a: recovery.prepare(lostRole B)
  a->>a: 本地确认替换身份与当前 epoch
  a->>app: RECOVERY_TICKET
  app->>b: recovery.importLocal(票据与 BackupB)
  b->>b: 原生秘密输入 RB，解密并验证 B
  b->>app: RECOVERY_ACCEPTANCE
  app->>a: recovery.acceptPeer
  app->>a: refresh.prepare 与 refresh.begin
  app->>b: refresh.startLocal
  b->>a: 执行刷新协议
  a->>b: 核对公钥不变及新候选
  app->>app: 双方更新备份并完成双端提交
  app->>app: 恢复完成，普通签名可用
```

### 13.4 U盾丢失：存活手机 B 与替换 U盾 A

```mermaid
sequenceDiagram
  participant app as CNDT App
  participant b as 存活手机原生 B
  participant a as 替换 U盾 A
  app->>a: 检查设备并物理确认临时配对
  app->>b: recovery.prepareLocal(lostRole A)
  b->>b: 本地授权并绑定替换硬件
  b->>app: RECOVERY_TICKET
  app->>a: 上传 BackupA 密文并 recovery.import
  a->>a: RA 直接输入硬件，解密验证 A
  a->>app: RECOVERY_ACCEPTANCE
  app->>b: recovery.acceptPeerLocal
  app->>a: refresh.prepare 与 refresh.begin
  app->>b: refresh.startLocal
  b->>a: 执行刷新协议
  a->>b: 核对公钥不变及新候选
  app->>app: 新备份与双端提交完成
```

## 14. 联调验收、版本与未决事项

### 14.1 必备联调样例

本草案的 JSON 示例是结构示例，不是可用于密码学联调的有效许可、签名或证明。正式 profile 冻结后需提供固定的非生产测试向量，包含规范 CBOR 十六进制、摘要、测试签名、编码前对象与预期错误；不能使用生产密钥。

| 用例 | 应验证的结果 |
| --- | --- |
| 一次正常创建 | 每个请求与响应字段匹配，官方授权→DKG→备份→提交顺序完整 |
| 第三方客户端 | 复制包名、协议、许可但无绑定私钥，均不能让 U盾进入 DKG |
| 许可替换与重放 | 替换硬件/配置/会话/应用公钥，重启后重放和并发复用均失败 |
| 编码一致性 | JSON U64/Bytes 转换后两端 CBOR、域分离摘要与签名验证一致 |
| 两端互通 | ARMv7、ARM64、Android、iOS 的后端消息和包格式互通 |
| 帧异常 | 丢帧、重复、乱序、巨大声明长度、混帧不触发错误协议推进 |
| 幂等 | 相同请求重发不生成新随机材料，同 ID 异内容被拒绝 |
| 五链签名 | 硬件与手机独立输入一致、外部 SDK 验签、链节点接受 |
| BTC 多输入 | item 与输入一一对应，每项独立 nonce，找零由硬件核验 |
| 人机确认 | 手机无法通过 approved=true 或重放旧 approval 授权新交易 |
| 备份 | 只可读密文，备份不含 nonce，未读回不能 prepare |
| 单端恢复 | 真正移除丢失端原份额，只靠对应备份和凭证恢复；另一端不获其明文 |
| 恢复身份 | 新设备身份不自授权；票据、历史身份、份额验证与刷新衔接正确 |
| 版本错误 | 旧备份不能静默配新 epoch，公钥相同也必须检查版本 |
| 提交断电 | 在每次保存/发送边界故障注入；不回退已决定提交、不双版本签名 |
| 服务不可用 | 不能拿 appId 降级通过；精确报告新建暂不可用，不影响已有权限边界 |
| 日志检查 | Dart、原生、固件、服务端与崩溃附件均无份额、恢复凭证和秘密载荷 |

本机联调的日志开关、读取 API、字段与容量见[双端调试日志](host-sdk.md#双端调试日志)。诊断记录留在产生记录的一端，设备 RPC 命令空间独立。

### 14.2 版本策略

文档版本 v0.1 与通信 protocolVersion=1 不等价；代码上线前必须冻结注册表与测试向量。协议版本、通道 profile、证明 profile、suite/backendVersion、链解析 profile、长期包 schema 和备份 formatVersion 分别管理。

不兼容字段、摘要规则、权限边界或签名语义的改动必须升级相应 profile，不能只改可选字段而让旧端继续接受。允许版本列表在认证 transcript 中绑定，禁止通信中途切换到较弱 profile。长期密钥包不能因固件升级静默改变解释方式。

### 14.3 联调前必须确认

| 决策 | 当前状态 | 影响 |
| --- | --- | --- |
| 创建手机是否允许联网 | 已确认允许；推荐在线申请创建许可 | U盾离线验签，手机访问授权服务 |
| iOS/Android 分发与应用证明 | 候选机制，需覆盖实际渠道 | 官方 App 准入强度与支持设备范围 |
| 通信安全配置与身份凭证格式（profile） | 需选定成熟实现及设备可用算法 | channel.exchange、COSE 算法、证书及公钥更新 |
| BLE/QR 传输参数 | 已确认数据域上限 65535 字节，不含头尾；实际单帧能力待实测 | 扣除域内封装开销，实测分片、缓存和超时 |
| 密码学引擎与商业使用授权 | 本阶段暂缓评审；不要求本轮决定 | 主机版本见 Cargo.lock，商业使用授权另行评审 |
| BTC 地址与派生 | Taproot 与 P2WPKH 同期实现已确认；派生与额外交易范围待定 | 多地址、找零、Taproot、HD 扩展 |
| SUI 最终套件 | 已确认 Ed25519 + FROST | 主机使用 frost-ed25519 3.0.0，已验证双向 R1 与恢复后签名。设备、链上集成待验收 |
| 备份介质和凭证输入 | 已确认服务端保存分片备份密文；独立凭证保管形式待定 | 服务端不持有 RA/RB；读回、版本一致性与恢复体验 |
| 份额恢复/刷新验证 | 三个后端均已通过主机 R1 | 设备身份替换、真实备份读回及掉电仍需真机联调 |
| 硬件可信存储与输入输出 | 总 RAM 256 MB，整个安全内存共 1M；MPC 可用余量待测 | 优先核实安全区域扩容条件、实际峰值及可信执行可行性 |

这些未决项不改变已确认的 2-of-2、官方 App 发起、五链范围及单端恢复要求。本文已经定义业务 API 和消息契约；密码学 profile 与传输参数未冻结前，不应将其标为量产可直接照抄的最终线协议。

### 14.4 选型术语解释与责任划分

| 术语或问题 | 具体指什么 | 由谁落实 |
| --- | --- | --- |
| 应用证明 | 服务端核验发起方是否为官方 App；包名是核验字段，自报包名不是证据 | App 与服务端团队根据实际 iOS/Android 分发渠道确定 |
| 通道 profile | 双方统一的握手、身份校验、加密、防重放和密钥更新规则及其版本 | 原生与固件团队共同选定成熟实现 |
| 身份工件 | 创建许可、提交回执等经过数字签名的凭证；并非钱包分片 | 服务端、App、固件约定格式和验签公钥 |
| BLE/QR 参数 | 每帧大小、完整消息上限、缓存、吞吐、分片和重传能力 | 固件提供硬件能力，App 实测手机限制，双方共同冻结 |
| 密码学后端 | 执行 DKG、门限签名和刷新的库，例如 DKLs23、FROST | Rust 与密码学团队；不是再增加一台签名服务器 |
| 许可证 | 库能否用于商业 App 和 U盾产品，以及授权条件 | 项目负责人核实供应方条款；开源可见不等于免费商用 |
| 地址派生 | 从一组账户密钥生成多个收款/找零地址，并确保恢复后仍可找回 | 密码学与链适配团队；MPC 不能照搬单私钥实现 |
| 备份介质 | 加密分片文件存在哪里，恢复凭证在哪里，是否能共同丢失 | 产品与安全团队确定保管体验及故障域 |
| 份额恢复/刷新验证 | 实际丢弃一端后能否恢复同地址签名，换新份额后旧新版本是否隔离 | Rust、固件与测试团队提供真实演练证据 |
| 可信存储和输入输出 | 手机不能读取硬件份额、伪造硬件确认；断电不把安全状态回退 | 硬件/BSP/固件团队提供实现和验收证据 |

这些项目中，协议编码、密码学库调用及缓存上限主要属于工程选型和验证责任，不要求产品方先掌握全部密码学细节。产品方重点决定用户覆盖、创建联网、备份保管体验和成本边界。
