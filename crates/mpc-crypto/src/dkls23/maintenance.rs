use super::{Candidate, Participant};
use crate::backup::{Error, WrappingKey};
use ed25519_dalek::Signature;
use rand_core::{CryptoRng, RngCore};
use sl_dkls23::keygen::key_refresh::{self, KeyshareForRefresh};
use sl_dkls23::{
    keygen,
    setup::{self, ArcSigner},
};
use sl_mpc_mate::{coord::Relay, message::InstanceId};
use std::sync::Arc;
use zeroize::Zeroizing;

impl Candidate {
    /// 核对两方门限、角色编号及本端标量对应的公开验证点。
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    ///
    /// # 返回值
    ///
    /// `Result<(), Error>`。校验通过返回 Ok(())，角色、门限或密钥包内容不符返回 Invalid。
    pub fn validate(&self) -> Result<(), Error> {
        let share = &self.share;
        if share.total_parties != 2
            || share.threshold != 2
            || usize::from(share.party_id) != self.owner.index
            || !share.zero_ranks()
            || k256::ProjectivePoint::GENERATOR * share.s_i() != share.big_s(share.party_id)
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
    /// 校验本端 DKLs23 包后，按指定用途绑定值加密整个包。
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    /// - `key`（`&WrappingKey`） 用于认证封装或解封本端协议包的密钥。
    /// - `binding`（`&[u8; 32]`） 绑定组描述符、角色和封装用途的 32 字节认证数据。
    ///
    /// # 返回值
    ///
    /// `Result<Vec<u8>, Error>`。成功返回本端长期包的认证密文，封装失败返回错误。
    pub fn backup(&self, key: &WrappingKey, binding: &[u8; 32]) -> Result<Vec<u8>, Error> {
        self.validate()?;
        key.seal(binding, self.share.as_slice())
    }
    /// The host authenticates the committed ciphertext hash before decryption.
    ///
    /// # 入参
    ///
    /// - `owner`（`Participant`） 封装本端身份与角色的 DKLs23 参与方。
    /// - `key`（`&WrappingKey`） 用于认证封装或解封本端协议包的密钥。
    /// - `binding`（`&[u8; 32]`） 绑定组描述符、角色和封装用途的 32 字节认证数据。
    /// - `blob`（`&[u8]`） 待认证解封的协议包密文。
    /// - `public`（`&[u8]`） 用于校验的预期组公钥。
    ///
    /// # 返回值
    ///
    /// `Result<Self, Error>`。成功返回与预期组公钥匹配的本端候选包；解封或一致性校验失败返回错误。
    pub fn restore(
        owner: Participant,
        key: &WrappingKey,
        binding: &[u8; 32],
        blob: &[u8],
        public: &[u8],
    ) -> Result<Self, Error> {
        let raw = key.open(binding, blob)?;
        let share = keygen::Keyshare::from_bytes(&raw).ok_or(Error::Invalid)?;
        let candidate = Self {
            owner,
            share: Arc::new(share),
        };
        candidate.validate()?;
        if candidate.public_key() != public {
            return Err(Error::Invalid);
        }
        Ok(candidate)
    }
    /// 在新会话中使用原份额参与双方刷新，返回替代候选包。
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    /// - `owner`（`Participant`） 封装本端身份与角色的 DKLs23 参与方。
    /// - `instance`（`[u8; 32]`） 为当前协议执行分配的新鲜 32 字节实例标识。
    /// - `relay`（`impl Relay`） 负责收发当前 DKLs23 会话消息的中继。
    /// - `rng`（`&mut (impl RngCore + CryptoRng)`） 调用方提供的密码学安全随机数生成器。
    ///
    /// # 返回值
    ///
    /// `Result<Self, keygen::KeygenError>`。成功返回刷新的本端候选包；轮次交换或刷新失败返回错误。
    pub async fn refresh(
        &self,
        owner: Participant,
        instance: [u8; 32],
        relay: impl Relay,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<Self, keygen::KeygenError> {
        let setup = setup::keygen::SetupMessage::<_, _, Signature>::new(
            InstanceId::new(instance),
            ArcSigner(owner.signer.clone()),
            owner.index,
            owner.verifiers.to_vec(),
            &[0, 0],
            2,
        );
        let mut seed = Zeroizing::new([0; 32]);
        rng.fill_bytes(seed.as_mut());
        let source = KeyshareForRefresh::from_keyshare(&self.share, None);
        let share = key_refresh::run(setup, *seed, relay, source).await?;
        Ok(Self {
            owner,
            share: Arc::new(share),
        })
    }
}
