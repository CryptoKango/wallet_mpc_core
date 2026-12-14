use crate::types::{Error, Result, Role, random};
use ed25519_dalek::{SigningKey, VerifyingKey};
use mpc_crypto::{dkls23 as dk, ed25519 as ed, taproot as tr};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use zeroize::Zeroizing;

pub(crate) enum Key {
    Ecdsa(dk::Candidate),
    Ed(ed::CandidateKey),
    Tap(tr::CandidateKey),
}
pub(crate) struct Party<'a> {
    pub role: Role,
    pub identity: &'a SigningKey,
    pub peer: [u8; 32],
}
impl Party<'_> {
    /// 按本地角色和登记的对端公钥构造 DKLs23 参与方。
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    ///
    /// # 返回值
    ///
    /// `Result<dk::Participant>`。成功返回带有双方认证公钥的本端 DKLs23 参与方；公钥无效时返回 Invalid。
    pub(super) fn dk(&self) -> Result<dk::Participant> {
        dk::Participant::new(
            self.role.engine(),
            self.identity.clone(),
            VerifyingKey::from_bytes(&self.peer).map_err(|_| Error::Invalid)?,
        )
        .ok_or(Error::Invalid)
    }
}
/// 从操作系统熵源初始化本次密码学操作的随机数生成器。
///
/// # 入参
///
/// 无。
///
/// # 返回值
///
/// `Result<ChaCha20Rng>`。成功返回以系统随机种子初始化的生成器；无法取熵时返回 Entropy。
pub(super) fn rng() -> Result<ChaCha20Rng> {
    let seed = Zeroizing::new(random()?);
    Ok(ChaCha20Rng::from_seed(*seed))
}

impl Key {
    /// 返回套件规定的组公钥；Taproot 返回已 tweak 的输出公钥。
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    ///
    /// # 返回值
    ///
    /// `Result<Vec<u8>>`。成功返回该套件公开验证密钥的字节编码；编码无效返回错误。
    pub(crate) fn public(&self) -> Result<Vec<u8>> {
        Ok(match self {
            Self::Ecdsa(k) => k.public_key().to_vec(),
            Self::Ed(k) => k.verifying_key()?.to_vec(),
            Self::Tap(k) => k.output_key()?.to_vec(),
        })
    }
    /// 按套件检查候选份额与其公开组信息的一致性。
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    /// - `role`（`Role`） 在组内使用的逻辑角色（硬件 A 或手机 B）。
    ///
    /// # 返回值
    ///
    /// `Result<()>`。成功为 Ok(())；角色、门限或验证份额与组信息不匹配时返回错误。
    pub(crate) fn validate(&self, role: Role) -> Result<()> {
        match self {
            Self::Ecdsa(k) => k.validate()?,
            Self::Ed(k) => k.validate(role as u16)?,
            Self::Tap(k) => k.validate(role as u16)?,
        };
        Ok(())
    }
}
