use super::dkg::CandidateKey;
use crate::backup::{Error, WrappingKey};
use frost_core::{
    Ciphersuite,
    keys::{KeyPackage, PublicKeyPackage, VerifyingShare, dkg, refresh},
};
use rand_core::{CryptoRng, RngCore};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

impl<C: Ciphersuite> CandidateKey<C> {
    /// 核对角色、门限、两端验证份额以及本端私有份额与公开包的一致性。
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    /// - `slot`（`u16`） 本端逻辑槽位，1 为硬件、2 为手机。
    ///
    /// # 返回值
    ///
    /// `Result<(), Error>`。校验通过返回 Ok(())，角色、门限或密钥包内容不符返回 Invalid。
    pub fn validate(&self, slot: u16) -> Result<(), Error> {
        let id = slot.try_into().map_err(|_| Error::Invalid)?;
        let expected = VerifyingShare::from(*self.local.signing_share());
        if !matches!(slot, 1 | 2)
            || self.local.identifier() != &id
            || self.local.min_signers() != &2
            || self.public.min_signers() != Some(2)
            || self.public.verifying_shares().len() != 2
            || self.local.verifying_key() != self.public.verifying_key()
            || self.public.verifying_shares().get(&id) != Some(&expected)
            || !self.public.verifying_shares().contains_key(&self.peer)
            || self.local.verifying_share() != &expected
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
    /// 将本端长期包与公开包一起认证加密，临时秘密缓冲区在释放时清零。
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
        let secret = Zeroizing::new(self.local.serialize().map_err(|_| Error::Invalid)?);
        let public = self.public.serialize().map_err(|_| Error::Invalid)?;
        let mut buf = Zeroizing::new(Vec::with_capacity(4 + secret.len() + public.len()));
        buf.extend_from_slice(&(secret.len() as u32).to_be_bytes());
        buf.extend_from_slice(&secret);
        buf.extend_from_slice(&public);
        key.seal(binding, &buf)
    }
    /// 按角色和用途解封备份，复核本端验证份额和预期组公钥。
    ///
    /// # 入参
    ///
    /// - `slot`（`u16`） 本端逻辑槽位，1 为硬件、2 为手机。
    /// - `key`（`&WrappingKey`） 用于认证封装或解封本端协议包的密钥。
    /// - `binding`（`&[u8; 32]`） 绑定组描述符、角色和封装用途的 32 字节认证数据。
    /// - `blob`（`&[u8]`） 待认证解封的协议包密文。
    /// - `expected`（`&[u8]`） 恢复后必须匹配的组验证公钥。
    ///
    /// # 返回值
    ///
    /// `Result<Self, Error>`。成功返回与预期组公钥匹配的本端候选包；解封或一致性校验失败返回错误。
    pub fn restore(
        slot: u16,
        key: &WrappingKey,
        binding: &[u8; 32],
        blob: &[u8],
        expected: &[u8],
    ) -> Result<Self, Error> {
        let other = match slot {
            1 => 2u16,
            2 => 1u16,
            _ => return Err(Error::Invalid),
        };
        let buf = key.open(binding, blob)?;
        let (len, body) = buf.split_at_checked(4).ok_or(Error::Invalid)?;
        let len = u32::from_be_bytes(len.try_into().map_err(|_| Error::Invalid)?) as usize;
        let (local, public) = body.split_at_checked(len).ok_or(Error::Invalid)?;
        let key = Self {
            peer: other.try_into().map_err(|_| Error::Invalid)?,
            local: KeyPackage::deserialize(local).map_err(|_| Error::Invalid)?,
            public: PublicKeyPackage::deserialize(public).map_err(|_| Error::Invalid)?,
        };
        key.validate(slot)?;
        if key
            .public
            .verifying_key()
            .serialize()
            .map_err(|_| Error::Invalid)?
            != expected
        {
            return Err(Error::Invalid);
        }
        Ok(key)
    }

    /// All packages pass over the caller's confidential, authenticated round transport.
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    /// - `rng`（`&mut (impl RngCore + CryptoRng)`） 调用方提供的密码学安全随机数生成器。
    /// - `exchange`（`impl FnMut(u8, &[u8]) -> Result<Zeroizing<Vec<u8>>, E>`） 按轮次交换序列化数据并返回对端包的回调。
    ///
    /// # 返回值
    ///
    /// `Result<Self, E>`。成功返回刷新的本端候选包；轮次交换或刷新失败返回错误。
    pub fn refresh<E>(
        &self,
        rng: &mut (impl RngCore + CryptoRng),
        mut exchange: impl FnMut(u8, &[u8]) -> Result<Zeroizing<Vec<u8>>, E>,
    ) -> Result<Self, E>
    where
        E: From<frost_core::Error<C>>,
    {
        let (first, package) =
            refresh::refresh_dkg_part1::<C, _>(*self.local.identifier(), 2, 2, rng)?;
        let peer1 = dkg::round1::Package::deserialize(&exchange(1, &package.serialize()?)?)?;
        let peers1 = BTreeMap::from([(self.peer, peer1)]);
        let (second, mut addressed) = refresh::refresh_dkg_part2(first, &peers1)?;
        let out = addressed
            .remove(&self.peer)
            .ok_or(frost_core::Error::UnknownIdentifier)?;
        let data = Zeroizing::new(out.serialize()?);
        let peer2 = dkg::round2::Package::deserialize(&exchange(2, &data)?)?;
        let (local, public) = refresh::refresh_dkg_shares(
            &second,
            &peers1,
            &BTreeMap::from([(self.peer, peer2)]),
            self.public.clone(),
            self.local.clone(),
        )?;
        Ok(Self {
            peer: self.peer,
            local,
            public,
        })
    }
}
