use frost_core::Ciphersuite;
use frost_core::{self as frost, keys::dkg};
use rand_core::{CryptoRng, RngCore};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

/// Serialized private package for the other participant.
type PrivatePackage = Zeroizing<Vec<u8>>;

pub struct FirstRound<C: Ciphersuite> {
    peer: frost::Identifier<C>,
    secret: dkg::round1::SecretPackage<C>,
}

impl<C: Ciphersuite> FirstRound<C> {
    /// Slots 1 and 2 identify the hardware and phone in the host experiment.
    ///
    /// # 入参
    ///
    /// - `slot`（`u16`） 本端逻辑槽位，1 为硬件、2 为手机。
    /// - `rng`（`&mut (impl CryptoRng + RngCore)`） 调用方提供的密码学安全随机数生成器。
    ///
    /// # 返回值
    ///
    /// `Result<(Self, Vec<u8>), frost::Error<C>>`。成功依次返回本端第一轮秘密状态与发给对端的序列化广播包；槽位无效或 DKG 运算失败返回错误。
    pub fn start(
        slot: u16,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<(Self, Vec<u8>), frost::Error<C>> {
        let peer = match slot {
            1 => 2u16,
            2 => 1,
            _ => return Err(frost::Error::UnknownIdentifier),
        }
        .try_into()?;
        let (secret, broadcast) = dkg::part1(slot.try_into()?, 2, 2, rng)?;
        Ok((Self { peer, secret }, broadcast.serialize()?))
    }

    /// The returned round-two package needs a confidential, authenticated path to the peer.
    ///
    /// # 入参
    ///
    /// - `self` 按值移入当前实例，调用后所有权已转移。
    /// - `broadcast`（`&[u8]`） 对端第一轮 DKG 广播包。
    ///
    /// # 返回值
    ///
    /// `Result<(SecondRound<C>, PrivatePackage), frost::Error<C>>`。成功依次返回第二轮本端状态与仅发给对端的私有包；广播包无效或轮次校验失败返回错误。
    pub fn advance(
        self,
        broadcast: &[u8],
    ) -> Result<(SecondRound<C>, PrivatePackage), frost::Error<C>> {
        let received = BTreeMap::from([(self.peer, dkg::round1::Package::deserialize(broadcast)?)]);
        let (secret, mut addressed) = dkg::part2(self.secret, &received)?;
        let package = addressed
            .remove(&self.peer)
            .ok_or(frost::Error::UnknownIdentifier)?;
        Ok((
            SecondRound {
                peer: self.peer,
                secret,
                received,
            },
            Zeroizing::new(package.serialize()?),
        ))
    }
}

pub struct SecondRound<C: Ciphersuite> {
    peer: frost::Identifier<C>,
    received: BTreeMap<frost::Identifier<C>, dkg::round1::Package<C>>,
    secret: dkg::round2::SecretPackage<C>,
}

impl<C: Ciphersuite> SecondRound<C> {
    /// 验证对端发给本角色的第二轮包，得到本端长期份额与公开组信息。
    ///
    /// # 入参
    ///
    /// - `self` 按值移入当前实例，调用后所有权已转移。
    /// - `private_package`（`&[u8]`） 对端发给本角色的第二轮私有 DKG 包。
    ///
    /// # 返回值
    ///
    /// `Result<CandidateKey<C>, frost::Error<C>>`。成功返回本端长期包及组公开信息组成的候选对象；第二轮包无效时返回错误。
    pub fn finish(self, private_package: &[u8]) -> Result<CandidateKey<C>, frost::Error<C>> {
        let packages = BTreeMap::from([(
            self.peer,
            dkg::round2::Package::deserialize(private_package)?,
        )]);
        let (local, public) = dkg::part3(&self.secret, &self.received, &packages)?;
        Ok(CandidateKey {
            peer: self.peer,
            local,
            public,
        })
    }
}

pub struct CandidateKey<C: Ciphersuite> {
    pub(crate) peer: frost::Identifier<C>,
    pub(crate) local: frost::keys::KeyPackage<C>,
    pub(crate) public: frost::keys::PublicKeyPackage<C>,
}
