mod backup;
mod channel;
mod commit;
mod create;
mod sign;
mod validate;

use crate::{
    backend::{Key, Party, verify},
    diagnostics::{Method, Operation, Phase, Trace},
    store::{Request, State, Store},
    transport::Pipe,
    types::*,
};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use mpc_crypto::backup::WrappingKey;
use std::{
    os::unix::net::UnixStream,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

pub struct Wallet {
    pub(crate) logs: crate::Diagnostics,
    pub(crate) role: Role,
    pub(crate) identity: SigningKey,
    pub(crate) device_key: WrappingKey,
    pub(crate) challenge: [u8; 32],
    pub(crate) store: Store,
    issuer: VerifyingKey,
    control: crate::SessionControl,
    timeout: std::time::Duration,
}
impl Wallet {
    /// One local directory and one set of trusted native credentials per endpoint and key group.
    ///
    /// # 入参
    ///
    /// - `dir`（`&Path`） 本端独占的状态目录路径。
    /// - `role`（`Role`） 在组内使用的逻辑角色（硬件 A 或手机 B）。
    /// - `identity`（`SigningKey`） 本端用于会话认证和本地状态签名的身份密钥。
    /// - `device_key`（`WrappingKey`） 本设备封装长期协议包的 32 字节密钥。
    /// - `issuer`（`VerifyingKey`） 验证 CNDT 创建许可的受信 Ed25519 公钥。
    ///
    /// # 返回值
    ///
    /// `Result<Self>`。成功返回已持有目录锁的钱包。状态签名、角色、受信公钥、目录访问或取熵异常会返回错误。
    pub fn open(
        dir: &Path,
        role: Role,
        identity: SigningKey,
        device_key: WrappingKey,
        issuer: VerifyingKey,
    ) -> Result<Self> {
        Self::from_store(Store::open(dir)?, role, identity, device_key, issuer)
    }
    /// storage 为独占的 Box<dyn EndpointStorage>，role 为本端 Role，identity 为设备 SigningKey，
    /// device_key 为本机 WrappingKey，issuer 为签发方 VerifyingKey。返回已校验端点或存储、身份、解封错误。
    pub fn open_with_storage(
        storage: Box<dyn crate::EndpointStorage>,
        role: Role,
        identity: SigningKey,
        device_key: WrappingKey,
        issuer: VerifyingKey,
    ) -> Result<Self> {
        Self::from_store(Store::new(storage), role, identity, device_key, issuer)
    }
    /// store（Store）、role（Role）、identity（SigningKey）、device_key（WrappingKey）、issuer（VerifyingKey）
    /// 分别为独占存储、角色、身份、本机密钥与许可公钥。返回钱包或本地状态校验错误。
    fn from_store(
        store: Store,
        role: Role,
        identity: SigningKey,
        device_key: WrappingKey,
        issuer: VerifyingKey,
    ) -> Result<Self> {
        if issuer.is_weak() {
            return Err(Error::Invalid);
        }
        let wallet = Self {
            logs: crate::diagnostics::endpoint_log(role),
            control: Default::default(),
            timeout: std::time::Duration::from_secs(300),
            role,
            identity,
            device_key,
            challenge: random()?,
            store,
            issuer,
        };
        if let Some(s) = wallet.store.read(&wallet.identity)? {
            if s.role != role {
                return Err(Error::State);
            }
            wallet.check_device(&s)?;
        }
        Ok(wallet)
    }
    /// &self 为本端钱包，s（&State）为已验签状态。解封当前包或恢复中的旧包，失败返回 DeviceKey。
    pub(crate) fn check_device(&self, s: &State) -> Result<()> {
        if s.stage == Stage::Aborted {
            return Ok(());
        }
        let (d, blob) = if s.stage == Stage::Recovering {
            let rotation = s.rotation.as_ref().ok_or(Error::State)?;
            (&rotation.ticket.descriptor, &rotation.previous_local)
        } else {
            (&s.descriptor, &s.local)
        };
        self.open_local(d, blob).map(drop)
    }
    /// &self 使用本机密钥解封 d（&Descriptor）绑定的 blob（&[u8]）。返回已核对的 Key 或设备解封错误。
    fn open_local(&self, d: &Descriptor, blob: &[u8]) -> Result<Key> {
        Key::open(
            d,
            self.party(d.identities),
            &self.device_key,
            &d.binding(self.role, b"device")?,
            blob,
        )
        .map_err(|_| Error::DeviceKey)
    }
    /// &self 为端点。返回可共享到控制线程的 SessionControl，仅针对当前通信。
    pub fn session_control(&self) -> crate::SessionControl {
        self.control.clone()
    }
    /// &mut self 为端点。millis（u32）为后续会话总通信时限，单位毫秒。成功返回 ()，零值返回 Invalid。
    pub fn set_timeout_ms(&mut self, millis: u32) -> Result<()> {
        if millis == 0 {
            return Err(Error::Invalid);
        }
        self.timeout = std::time::Duration::from_millis(millis.into());
        Ok(())
    }
    /// 返回本端当前挑战，供签发创建许可或恢复票据使用。
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    ///
    /// # 返回值
    ///
    /// `[u8; 32]`。本端当前的 32 字节挑战。
    pub fn challenge(&self) -> [u8; 32] {
        self.challenge
    }
    /// 返回本端用于会话认证的身份公钥。
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    ///
    /// # 返回值
    ///
    /// `[u8; 32]`。本端身份验证公钥的 32 字节编码。
    pub fn identity(&self) -> [u8; 32] {
        self.identity.verifying_key().to_bytes()
    }
    /// 读取并验证已持久化状态；尚未创建密钥组时返回状态错误。
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    ///
    /// # 返回值
    ///
    /// `Result<State>`。成功返回验过身份签名的本地状态；文件缺失返回 State。
    pub(crate) fn state(&self) -> Result<State> {
        self.store.read(&self.identity)?.ok_or(Error::State)
    }
    /// 返回本端已持久化的阶段和公开描述符。
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    ///
    /// # 返回值
    ///
    /// `Result<(Stage, Descriptor)>`。成功依次返回本端阶段和公开组描述符；无法读取或验证状态时返回错误。
    pub fn status(&self) -> Result<(Stage, Descriptor)> {
        let s = self.state()?;
        Ok((s.stage, s.descriptor))
    }
    /// 从按角色排列的身份公钥中选择对端，准备密码学后端的参与方信息。
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    /// - `roster`（`[[u8; 32]; 2]`） 按 A、B 顺序排列的双方身份公钥。
    ///
    /// # 返回值
    ///
    /// `Party<'_>`。本端角色和身份密钥引用，以及登记的对端身份公钥。
    pub(crate) fn party(&self, roster: [[u8; 32]; 2]) -> Party<'_> {
        Party {
            role: self.role,
            identity: &self.identity,
            peer: roster[self.role.other().index()],
        }
    }
}
