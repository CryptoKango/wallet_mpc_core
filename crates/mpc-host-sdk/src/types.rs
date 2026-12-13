use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Profile {
    Evm = 1,
    Tron,
    BtcEcdsa,
    BtcTaproot,
    Sol,
    Sui,
}
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Role {
    Hardware = 1,
    Phone = 2,
}
impl Role {
    /// 将角色转换为两端固定数组的下标。
    ///
    /// # 入参
    ///
    /// - `self` 按值移入当前实例，调用后所有权已转移。
    ///
    /// # 返回值
    ///
    /// `usize`。角色在固定数组中的索引，硬件为 0，手机为 1。
    pub(crate) fn index(self) -> usize {
        self as usize - 1
    }
    /// 返回同一 2-of-2 组内的另一逻辑角色。
    ///
    /// # 入参
    ///
    /// - `self` 按值移入当前实例，调用后所有权已转移。
    ///
    /// # 返回值
    ///
    /// `Self`。与当前端点配对的另一逻辑角色。
    pub(crate) fn other(self) -> Self {
        match self {
            Self::Hardware => Self::Phone,
            Self::Phone => Self::Hardware,
        }
    }
    /// 转换为协议引擎使用的角色枚举。
    ///
    /// # 入参
    ///
    /// - `self` 按值移入当前实例，调用后所有权已转移。
    ///
    /// # 返回值
    ///
    /// `mpc_types::Role`。引擎枚举中对应同一端点的角色。
    pub(crate) fn engine(self) -> mpc_types::Role {
        match self {
            Self::Hardware => mpc_types::Role::Hardware,
            Self::Phone => mpc_types::Role::Phone,
        }
    }
}
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid argument, key package or encoding")]
    Invalid,
    #[error("permission, challenge or peer authentication failed")]
    Unauthorized,
    #[error("key group or operation state mismatch")]
    State,
    #[error("protocol or public result verification failed")]
    Protocol,
    #[error("request conflict or stale request")]
    Conflict,
    #[error("signature reconciliation required")]
    Pending,
    #[error("device key or local package mismatch")]
    DeviceKey,
    #[error("endpoint storage failure")]
    Storage(#[source] std::io::Error),
    #[error("transport failed: {0}")]
    Io(#[source] std::io::Error),
    #[error("session timeout")]
    Timeout,
    #[error("session cancelled")]
    Cancelled,
    #[error("system entropy unavailable")]
    Entropy,
    #[error("backup integrity or binding mismatch")]
    Backup,
}
impl From<std::io::Error> for Error {
    /// e（std::io::Error）为协议连接异常。返回超时、连接中止或普通传输错误。
    fn from(e: std::io::Error) -> Self {
        match e.kind() {
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => Self::Timeout,
            std::io::ErrorKind::ConnectionAborted
                if e.get_ref()
                    .is_some_and(|v| v.is::<crate::transport::Cancelled>()) =>
            {
                Self::Cancelled
            }
            std::io::ErrorKind::InvalidData => Self::Protocol,
            _ => Self::Io(e),
        }
    }
}
impl From<mpc_crypto::backup::Error> for Error {
    /// 区分备份认证失败与系统取熵失败。
    ///
    /// # 入参
    ///
    /// - `error`（`mpc_crypto::backup::Error`） 认证解封或系统取熵错误。
    ///
    /// # 返回值
    ///
    /// `Self`。映射到主机 SDK 的错误类别。
    fn from(error: mpc_crypto::backup::Error) -> Self {
        match error {
            mpc_crypto::backup::Error::Invalid => Self::Backup,
            mpc_crypto::backup::Error::Entropy => Self::Entropy,
        }
    }
}
impl<C: frost_core::Ciphersuite> From<frost_core::Error<C>> for Error {
    /// 将上游 FROST 错误归入对外协议错误类别。
    ///
    /// # 入参
    ///
    /// - `_`（`frost_core::Error<C>`） 上游 FROST 错误，统一映射为协议错误。
    ///
    /// # 返回值
    ///
    /// `Self`。映射到主机 SDK 的错误类别。
    fn from(_: frost_core::Error<C>) -> Self {
        Self::Protocol
    }
}
pub(crate) type Result<T> = std::result::Result<T, Error>;

/// 使用宿主格式序列化结构化数据。
///
/// # 入参
///
/// - `v`（`&T`） 按 postcard 格式编码的值。
///
/// # 返回值
///
/// `Result<Vec<u8>>`。成功返回 postcard 编码字节；序列化失败返回 Invalid。
pub(crate) fn encode<T: Serialize>(v: &T) -> Result<Vec<u8>> {
    postcard::to_allocvec(v).map_err(|_| Error::Invalid)
}
/// 完整解码一个宿主格式值并拒绝尾随字节。
///
/// # 入参
///
/// - `data`（`&'a [u8]`） 待完整解析的 postcard 字节串。
///
/// # 返回值
///
/// `Result<T>`。成功返回完整解码的值；内容无效或有尾随字节时返回 Invalid。
pub(crate) fn decode<'a, T: Deserialize<'a>>(data: &'a [u8]) -> Result<T> {
    let (v, rest) = postcard::take_from_bytes(data).map_err(|_| Error::Invalid)?;
    if !rest.is_empty() {
        return Err(Error::Invalid);
    }
    Ok(v)
}
/// 以用途域及带长度的字段计算 SHA-256，避免不同字段拼接产生歧义。
///
/// # 入参
///
/// - `domain`（`&[u8]`） 区分哈希或封装用途的域标签。
/// - `parts`（`&[&[u8]]`） 按调用顺序纳入哈希的字段。
///
/// # 返回值
///
/// `[u8; 32]`。对用途及有序字段计算出的 32 字节哈希。
pub(crate) fn hash(domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"CNDT/host-sdk/v1");
    h.update((domain.len() as u64).to_be_bytes());
    h.update(domain);
    for p in parts {
        h.update((p.len() as u64).to_be_bytes());
        h.update(p);
    }
    h.finalize().into()
}
/// 从操作系统取得 32 字节随机材料，取熵失败时中止操作。
///
/// # 入参
///
/// 无。
///
/// # 返回值
///
/// `Result<[u8; 32]>`。成功返回 32 字节新鲜随机材料；系统随机源失败返回 Entropy。
pub(crate) fn random() -> Result<[u8; 32]> {
    let mut b = [0; 32];
    OsRng.try_fill_bytes(&mut b).map_err(|_| Error::Entropy)?;
    Ok(b)
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Permit {
    pub profile: Profile,
    pub identities: [[u8; 32]; 2],
    pub challenges: [[u8; 32]; 2],
    pub expires_unix: u64,
}
impl Permit {
    /// 计算许可签发端和两方 DKG 验证时共同使用的摘要。
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    ///
    /// # 返回值
    ///
    /// `Result<[u8; 32]>`。成功返回待签名或校验的 32 字节域分离摘要；编码失败返回 Invalid。
    pub fn commitment(&self) -> Result<[u8; 32]> {
        Ok(hash(b"CNDT-app-DKG-permit", &[&encode(self)?]))
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Descriptor {
    pub group: [u8; 32],
    pub generation: [u8; 32],
    pub epoch: u64,
    pub profile: Profile,
    pub identities: [[u8; 32]; 2],
    pub public_key: Vec<u8>,
}
impl Descriptor {
    /// 将当前描述符和角色绑定到设备存储或备份用途。
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    /// - `role`（`Role`） 在组内使用的逻辑角色（硬件 A 或手机 B）。
    /// - `domain`（`&[u8]`） 区分哈希或封装用途的域标签。
    ///
    /// # 返回值
    ///
    /// `Result<[u8; 32]>`。成功返回封装用途、描述符与角色的认证绑定值；编码失败返回 Invalid。
    pub(crate) fn binding(&self, role: Role, domain: &[u8]) -> Result<[u8; 32]> {
        Ok(hash(domain, &[&encode(self)?, &[role as u8]]))
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Ticket {
    pub descriptor: Descriptor,
    pub backups: [[u8; 32]; 2],
    pub lost: Role,
    pub replacement: [u8; 32],
    pub challenge: [u8; 32],
    pub signature: Vec<u8>,
}
impl Ticket {
    /// 计算恢复授权覆盖的描述符、备份摘要、丢失角色、替换身份与挑战摘要。
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    ///
    /// # 返回值
    ///
    /// `Result<[u8; 32]>`。成功返回待签名或校验的 32 字节域分离摘要；编码失败返回 Invalid。
    pub(crate) fn commitment(&self) -> Result<[u8; 32]> {
        Ok(hash(
            b"R1-ticket",
            &[&encode(&(
                &self.descriptor,
                self.backups,
                self.lost,
                self.replacement,
                self.challenge,
            ))?],
        ))
    }
    /// 将带签名的恢复票据编码给替换端。
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    ///
    /// # 返回值
    ///
    /// `Result<Vec<u8>>`。成功返回完整票据的序列化字节；编码失败返回 Invalid。
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        encode(self)
    }
    /// 在 2048 字节上限内解析恢复票据，其授权由导入步骤验证。
    ///
    /// # 入参
    ///
    /// - `b`（`&[u8]`） 序列化的 R1 恢复票据，最多 2048 字节。
    ///
    /// # 返回值
    ///
    /// `Result<Self>`。成功返回解析后的票据；超过 2048 字节、格式错误或有尾随字节返回 Invalid。
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        if b.len() > 2048 {
            return Err(Error::Invalid);
        }
        decode(b)
    }
}
#[derive(Clone, Serialize, Deserialize, Debug, PartialEq, Eq)]
pub struct Signature {
    pub bytes: Vec<u8>,
    pub recovery_id: Option<u8>,
}
#[derive(Clone, Copy, Serialize, Deserialize, Debug, PartialEq, Eq)]
pub enum Stage {
    Candidate,
    Prepared,
    Active,
    Recovering,
    Aborted,
}
