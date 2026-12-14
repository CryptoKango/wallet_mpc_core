use frost_ed25519::{Ed25519Sha512, Error};
pub type FirstRound = crate::frost::dkg::FirstRound<Ed25519Sha512>;
pub type SecondRound = crate::frost::dkg::SecondRound<Ed25519Sha512>;
pub type CandidateKey = crate::frost::dkg::CandidateKey<Ed25519Sha512>;

impl CandidateKey {
    /// 序列化候选包中的组验证公钥，供外部 Ed25519 验签。
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    ///
    /// # 返回值
    ///
    /// `Result<[u8; 32], Error>`。成功返回 32 字节 Ed25519 组公钥；编码失败返回错误。
    pub fn verifying_key(&self) -> Result<[u8; 32], Error> {
        self.public
            .verifying_key()
            .serialize()?
            .try_into()
            .map_err(|_| Error::MalformedVerifyingKey)
    }
}
