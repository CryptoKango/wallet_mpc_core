use super::dkg::CandidateKey;
use frost_core as frost;
use frost_core::Ciphersuite;
use rand_core::{CryptoRng, RngCore};
use std::collections::BTreeMap;

impl<C: Ciphersuite> CandidateKey<C> {
    /// 生成一次性签名 nonce，仅序列化可发给对端的承诺。
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    /// - `rng`（`&mut (impl CryptoRng + RngCore)`） 调用方提供的密码学安全随机数生成器。
    ///
    /// # 返回值
    ///
    /// `Result<(CommittedSigner<'_, C>, Vec<u8>), frost::Error<C>>`。成功依次返回保存一次性 nonce 的签名状态和可发送的承诺；序列化失败返回错误。
    pub fn commit(
        &self,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<(CommittedSigner<'_, C>, Vec<u8>), frost::Error<C>> {
        let (nonces, own) = frost::round1::commit(self.local.signing_share(), rng);
        let encoded = own.serialize()?;
        Ok((
            CommittedSigner {
                key: self,
                nonces,
                own,
            },
            encoded,
        ))
    }
}

pub struct CommittedSigner<'a, C: Ciphersuite> {
    key: &'a CandidateKey<C>,
    nonces: frost::round1::SigningNonces<C>,
    own: frost::round1::SigningCommitments<C>,
}

impl<'a, C: Ciphersuite> CommittedSigner<'a, C> {
    /// Ownership consumes this nonce even when a malformed peer commitment is rejected.
    ///
    /// # 入参
    ///
    /// - `self` 按值移入当前实例，调用后所有权已转移。
    /// - `message`（`&[u8]`） 参与双方签名的原始消息字节。
    /// - `peer_commitment`（`&[u8]`） 对端本轮公开 nonce 承诺的序列化字节。
    ///
    /// # 返回值
    ///
    /// `Result<(SignedRound<'a, C>, Vec<u8>), frost::Error<C>>`。成功依次返回待聚合的签名状态与本端签名份额字节；承诺或签名运算无效时返回错误。
    pub(crate) fn sign_message(
        self,
        message: &[u8],
        peer_commitment: &[u8],
    ) -> Result<(SignedRound<'a, C>, Vec<u8>), frost::Error<C>> {
        let commitments = BTreeMap::from([
            (*self.key.local.identifier(), self.own),
            (
                self.key.peer,
                frost::round1::SigningCommitments::deserialize(peer_commitment)?,
            ),
        ]);
        let package = frost::SigningPackage::new(commitments, message);
        let own = frost::round2::sign(&package, &self.nonces, &self.key.local)?;
        Ok((
            SignedRound {
                key: self.key,
                package,
                own,
            },
            own.serialize(),
        ))
    }
}

pub struct SignedRound<'a, C: Ciphersuite> {
    key: &'a CandidateKey<C>,
    package: frost::SigningPackage<C>,
    own: frost::round2::SignatureShare<C>,
}

impl<C: Ciphersuite> SignedRound<'_, C> {
    /// 消费本轮状态，验证并聚合双方签名份额，返回 64 字节组签名。
    ///
    /// # 入参
    ///
    /// - `self` 按值移入当前实例，调用后所有权已转移。
    /// - `peer_share`（`&[u8]`） 对端本轮签名份额的序列化字节。
    ///
    /// # 返回值
    ///
    /// `Result<[u8; 64], frost::Error<C>>`。成功返回 64 字节聚合签名；份额解码或聚合失败返回错误。
    pub fn finish(self, peer_share: &[u8]) -> Result<[u8; 64], frost::Error<C>> {
        let shares = BTreeMap::from([
            (*self.key.local.identifier(), self.own),
            (
                self.key.peer,
                frost::round2::SignatureShare::deserialize(peer_share)?,
            ),
        ]);
        frost::aggregate(&self.package, &shares, &self.key.public)?
            .serialize()?
            .try_into()
            .map_err(|_| frost::Error::MalformedSignature)
    }
}
