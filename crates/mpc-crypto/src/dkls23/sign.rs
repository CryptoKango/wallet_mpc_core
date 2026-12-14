use super::Candidate;
use ed25519_dalek::Signature;
use rand_core::{CryptoRng, RngCore};
use sl_dkls23::{
    setup::{self, ArcSigner},
    sign,
};
use sl_mpc_mate::{coord::Relay, message::InstanceId};
use std::sync::Arc;
use zeroize::Zeroizing;

impl Candidate {
    /// 把实例标识和 32 字节摘要绑定到一次待执行的签名。
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    /// - `instance`（`[u8; 32]`） 为当前协议执行分配的新鲜 32 字节实例标识。
    /// - `digest`（`[u8; 32]`） 本次操作绑定的 32 字节摘要。
    ///
    /// # 返回值
    ///
    /// `SigningSession<'_>`。借用本端候选包并绑定实例和摘要的一次性签名会话。
    pub fn signing_session(&self, instance: [u8; 32], digest: [u8; 32]) -> SigningSession<'_> {
        SigningSession {
            key: self,
            instance,
            digest,
        }
    }

    /// Convenience for callers that discard the candidate after a single signature.
    ///
    /// # 入参
    ///
    /// - `self` 按值移入当前实例，调用后所有权已转移。
    /// - `instance`（`[u8; 32]`） 为当前协议执行分配的新鲜 32 字节实例标识。
    /// - `digest`（`[u8; 32]`） 本次操作绑定的 32 字节摘要。
    /// - `relay`（`impl Relay`） 负责收发当前 DKLs23 会话消息的中继。
    /// - `rng`（`&mut (impl RngCore + CryptoRng)`） 调用方提供的密码学安全随机数生成器。
    ///
    /// # 返回值
    ///
    /// `Result<([u8; 64], u8), sign::SignError>`。成功依次返回 64 字节 ECDSA 签名与恢复编号；协议执行失败返回 SignError。
    pub async fn sign_once(
        self,
        instance: [u8; 32],
        digest: [u8; 32],
        relay: impl Relay,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<([u8; 64], u8), sign::SignError> {
        self.signing_session(instance, digest).run(relay, rng).await
    }
}

/// Borrows the key package. Each run consumes its session and seeds a new upstream protocol.
pub struct SigningSession<'a> {
    key: &'a Candidate,
    instance: [u8; 32],
    digest: [u8; 32],
}

impl SigningSession<'_> {
    /// 消耗签名会话，使用独立随机种子执行协议并返回紧凑签名和恢复编号。
    ///
    /// # 入参
    ///
    /// - `self` 按值移入当前实例，调用后所有权已转移。
    /// - `relay`（`impl Relay`） 负责收发当前 DKLs23 会话消息的中继。
    /// - `rng`（`&mut (impl RngCore + CryptoRng)`） 调用方提供的密码学安全随机数生成器。
    ///
    /// # 返回值
    ///
    /// `Result<([u8; 64], u8), sign::SignError>`。成功依次返回 64 字节 ECDSA 签名与恢复编号；协议执行失败返回 SignError。
    pub async fn run(
        self,
        relay: impl Relay,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<([u8; 64], u8), sign::SignError> {
        let setup = setup::sign::SetupMessage::<_, _, Signature>::new(
            InstanceId::new(self.instance),
            ArcSigner(self.key.owner.signer.clone()),
            self.key.owner.index,
            self.key.owner.verifiers.to_vec(),
            Arc::clone(&self.key.share),
        )
        .with_hash(self.digest);
        let mut seed = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(seed.as_mut());
        let (signature, recovery) = sign::run(setup, *seed, relay).await?;
        Ok((signature.to_bytes().into(), recovery.to_byte()))
    }
}
