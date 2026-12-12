//! Two-party Taproot key-path adapter for an empty script tree.
use frost_secp256k1_tr::{self as tr, Error, Secp256K1Sha256TR};
pub type FirstRound = crate::frost::dkg::FirstRound<Secp256K1Sha256TR>;
pub type SecondRound = crate::frost::dkg::SecondRound<Secp256K1Sha256TR>;
pub type CandidateKey = crate::frost::dkg::CandidateKey<Secp256K1Sha256TR>;
pub type CommittedSigner<'a> = crate::frost::sign::CommittedSigner<'a, Secp256K1Sha256TR>;
pub type SignedRound<'a> = crate::frost::sign::SignedRound<'a, Secp256K1Sha256TR>;

/// Public group key before post_dkg applies TapTweak. Both packages must belong
/// to the same accepted DKG transcript, in slot order.
///
/// # 入参
///
/// - `slot_one`（`&[u8]`） 同一 DKG 中槽位 1 的第一轮广播包。
/// - `slot_two`（`&[u8]`） 同一 DKG 中槽位 2 的第一轮广播包。
///
/// # 返回值
///
/// `Result<[u8; 33], Error>`。成功返回 33 字节压缩的 tweak 前组公钥；广播包或公钥编码无效时返回错误。
pub fn internal_key(slot_one: &[u8], slot_two: &[u8]) -> Result<[u8; 33], Error> {
    use std::collections::BTreeMap;
    use tr::keys::{PublicKeyPackage, dkg::round1::Package};
    let one = Package::deserialize(slot_one)?;
    let two = Package::deserialize(slot_two)?;
    let raw = PublicKeyPackage::from_dkg_commitments(&BTreeMap::from([
        (1u16.try_into()?, one.commitment()),
        (2u16.try_into()?, two.commitment()),
    ]))?;
    raw.verifying_key()
        .serialize()?
        .try_into()
        .map_err(|_| Error::MalformedVerifyingKey)
}

impl CandidateKey {
    /// Compressed output key returned by the suite's post_dkg hook.
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    ///
    /// # 返回值
    ///
    /// `Result<[u8; 33], Error>`。成功返回 33 字节压缩的 Taproot 输出公钥；编码失败返回错误。
    pub fn output_key(&self) -> Result<[u8; 33], Error> {
        self.public
            .verifying_key()
            .serialize()?
            .try_into()
            .map_err(|_| Error::MalformedVerifyingKey)
    }
}

impl<'a> CommittedSigner<'a> {
    /// 使用调用方准备好的 32 字节 key-path sighash 和对端承诺生成签名份额。
    ///
    /// # 入参
    ///
    /// - `self` 按值移入当前实例，调用后所有权已转移。
    /// - `digest`（`&[u8; 32]`） 本次操作绑定的 32 字节摘要。
    /// - `peer`（`&[u8]`） 对端序列化的本轮签名承诺。
    ///
    /// # 返回值
    ///
    /// `Result<(SignedRound<'a>, Vec<u8>), Error>`。成功依次返回待聚合的本端状态与签名份额字节；承诺无效或签名失败返回错误。
    pub fn sign_sighash(
        self,
        digest: &[u8; 32],
        peer: &[u8],
    ) -> Result<(SignedRound<'a>, Vec<u8>), Error> {
        self.sign_message(digest, peer)
    }
}
