use super::Role;
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use k256::elliptic_curve::group::GroupEncoding;
use rand_core::{CryptoRng, RngCore};
use sl_dkls23::{
    keygen,
    setup::{self, ArcSigner},
};
use sl_mpc_mate::{coord::Relay, message::InstanceId};
use std::sync::Arc;
use zeroize::Zeroizing;

pub struct Participant {
    pub(super) index: usize,
    pub(super) signer: Arc<SigningKey>,
    pub(super) verifiers: [VerifyingKey; 2],
}

impl Participant {
    /// 按硬件、手机的固定顺序登记身份，拒绝相同身份和弱对端公钥。
    ///
    /// # 入参
    ///
    /// - `role`（`Role`） 在组内使用的逻辑角色（硬件 A 或手机 B）。
    /// - `signer`（`SigningKey`） 为本端协议消息提供认证的身份签名密钥。
    /// - `peer`（`VerifyingKey`） 已登记的对端身份验证公钥。
    ///
    /// # 返回值
    ///
    /// `Option<Self>`。合法身份返回 Some(参与方)；相同身份或弱对端公钥返回 None。
    pub fn new(role: Role, signer: SigningKey, peer: VerifyingKey) -> Option<Self> {
        let own = signer.verifying_key();
        if own == peer || peer.is_weak() {
            return None;
        }
        let (index, verifiers) = match role {
            Role::Hardware => (0, [own, peer]),
            Role::Phone => (1, [peer, own]),
        };
        Some(Self {
            index,
            signer: Arc::new(signer),
            verifiers,
        })
    }

    /// 将 DKLs23 的零起始参与方编号映射为钱包角色。
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    ///
    /// # 返回值
    ///
    /// `Role`。当前参与方对应的硬件或手机角色。
    pub fn role(&self) -> Role {
        if self.index == 0 {
            Role::Hardware
        } else {
            Role::Phone
        }
    }

    /// 用新鲜随机种子执行绑定实例的两方 DKG，保留本端候选包。
    ///
    /// # 入参
    ///
    /// - `self` 按值移入当前实例，调用后所有权已转移。
    /// - `instance`（`[u8; 32]`） 为当前协议执行分配的新鲜 32 字节实例标识。
    /// - `relay`（`impl Relay`） 负责收发当前 DKLs23 会话消息的中继。
    /// - `rng`（`&mut (impl RngCore + CryptoRng)`） 调用方提供的密码学安全随机数生成器。
    ///
    /// # 返回值
    ///
    /// `Result<Candidate, keygen::KeygenError>`。成功返回本端 DKG 候选包；协议失败返回上游 KeygenError。
    pub async fn generate(
        self,
        instance: [u8; 32],
        relay: impl Relay,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<Candidate, keygen::KeygenError> {
        let setup = setup::keygen::SetupMessage::<_, _, Signature>::new(
            InstanceId::new(instance),
            ArcSigner(self.signer.clone()),
            self.index,
            self.verifiers.to_vec(),
            &[0, 0],
            2,
        );
        let mut seed = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(seed.as_mut());
        let share = keygen::run(setup, *seed, relay).await?;
        Ok(Candidate {
            owner: self,
            share: Arc::new(share),
        })
    }
}

pub struct Candidate {
    pub(super) owner: Participant,
    pub(super) share: Arc<keygen::Keyshare>,
}

impl Candidate {
    /// 返回压缩编码的 secp256k1 组公钥。
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    ///
    /// # 返回值
    ///
    /// `[u8; 33]`。33 字节压缩 secp256k1 组公钥。
    pub fn public_key(&self) -> [u8; 33] {
        self.share.public_key().to_bytes().into()
    }
}
