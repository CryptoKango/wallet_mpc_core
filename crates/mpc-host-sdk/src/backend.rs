mod verify;
use crate::{
    diagnostics::Method,
    transport::{MemoryCheckpoints, Pipe},
    types::*,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use futures_executor::block_on;
use mpc_crypto::{backup::WrappingKey, dkls23 as dk, ed25519 as ed, taproot as tr};
use mpc_runtime::dkls23::SessionRelay;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use secp256k1::{Message, PublicKey, Secp256k1, schnorr};
pub use verify::verify;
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
    fn dk(&self) -> Result<dk::Participant> {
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
fn rng() -> Result<ChaCha20Rng> {
    let seed = Zeroizing::new(random()?);
    Ok(ChaCha20Rng::from_seed(*seed))
}
macro_rules! frost_dkg {
    ($suite:ident,$slot:expr,$rng:expr,$pipe:expr) => {{
        $pipe.entering(Method::FrostStart);
        let (first, one) = $suite::FirstRound::start($slot, $rng)?;
        let (second, two) = first.advance(&$pipe.exchange_for(&one, Method::FrostAdvance)?)?;
        second.finish(&$pipe.exchange_for(&two, Method::FrostFinish)?)?
    }};
}
impl Key {
    /// 按配置运行真正的两方 DKG，返回仅属于本端的长期协议包。
    ///
    /// # 入参
    ///
    /// - `profile`（`Profile`） 选择链用途和密码学套件的签名配置。
    /// - `p`（`Party<'_>`） 本端角色、身份签名密钥和已登记的对端身份。
    /// - `session`（`[u8; 32]`） 绑定当前双端协议的 32 字节会话标识。
    /// - `pipe`（`&mut Pipe`） 承载双方本次协议消息的专用连接。
    ///
    /// # 返回值
    ///
    /// `Result<Self>`。成功返回本端候选协议包；通信、取熵或 DKG 失败返回错误。
    pub(crate) fn generate(
        profile: Profile,
        p: Party<'_>,
        session: [u8; 32],
        pipe: &mut Pipe,
    ) -> Result<Self> {
        let mut rng = rng()?;
        let slot = p.role as u16;
        Ok(match profile {
            Profile::Sol | Profile::Sui => Self::Ed(frost_dkg!(ed, slot, &mut rng, pipe)),
            Profile::BtcTaproot => Self::Tap(frost_dkg!(tr, slot, &mut rng, pipe)),
            _ => {
                let mut store = MemoryCheckpoints::default();
                pipe.entering(Method::DklsGenerate);
                let relay = SessionRelay::new(&mut *pipe, session, p.role.engine(), &mut store);
                Self::Ecdsa(
                    block_on(p.dk()?.generate(session, relay, &mut rng))
                        .map_err(|_| pipe.backend_error())?,
                )
            }
        })
    }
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
    /// 用指定封装密钥和绑定值为本端协议包创建认证密文。
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    /// - `key`（`&WrappingKey`） 用于认证封装或解封本端协议包的密钥。
    /// - `binding`（`&[u8; 32]`） 绑定组描述符、角色和封装用途的 32 字节认证数据。
    ///
    /// # 返回值
    ///
    /// `Result<Vec<u8>>`。成功返回将本端协议包按用途认证加密后的字节；序列化、取熵或加密失败返回错误。
    pub(crate) fn seal(&self, key: &WrappingKey, binding: &[u8; 32]) -> Result<Vec<u8>> {
        Ok(match self {
            Self::Ecdsa(k) => k.backup(key, binding)?,
            Self::Ed(k) => k.backup(key, binding)?,
            Self::Tap(k) => k.backup(key, binding)?,
        })
    }
    /// 按描述符选择套件并解封密文，核对角色及预期组公钥。
    ///
    /// # 入参
    ///
    /// - `d`（`&Descriptor`） 包含组公钥、角色身份和代次的描述符。
    /// - `p`（`Party<'_>`） 本端角色、身份签名密钥和已登记的对端身份。
    /// - `key`（`&WrappingKey`） 用于认证封装或解封本端协议包的密钥。
    /// - `binding`（`&[u8; 32]`） 绑定组描述符、角色和封装用途的 32 字节认证数据。
    /// - `blob`（`&[u8]`） 待认证解封的协议包密文。
    ///
    /// # 返回值
    ///
    /// `Result<Self>`。成功返回经认证并复核的本端协议包；错误凭证、绑定值、角色或组公钥会导致失败。
    pub(crate) fn open(
        d: &Descriptor,
        p: Party<'_>,
        key: &WrappingKey,
        binding: &[u8; 32],
        blob: &[u8],
    ) -> Result<Self> {
        Ok(match d.profile {
            Profile::Sol | Profile::Sui => Self::Ed(ed::CandidateKey::restore(
                p.role as u16,
                key,
                binding,
                blob,
                &d.public_key,
            )?),
            Profile::BtcTaproot => Self::Tap(tr::CandidateKey::restore(
                p.role as u16,
                key,
                binding,
                blob,
                &d.public_key,
            )?),
            _ => Self::Ecdsa(dk::Candidate::restore(
                p.dk()?,
                key,
                binding,
                blob,
                &d.public_key,
            )?),
        })
    }
    /// 双方刷新后验证本端新包，并检查组公钥与刷新前一致。
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    /// - `p`（`Party<'_>`） 本端角色、身份签名密钥和已登记的对端身份。
    /// - `session`（`[u8; 32]`） 绑定当前双端协议的 32 字节会话标识。
    /// - `pipe`（`&mut Pipe`） 承载双方本次协议消息的专用连接。
    ///
    /// # 返回值
    ///
    /// `Result<Self>`。成功返回刷新后仍对应原组公钥的本端协议包；交互或校验失败返回错误。
    pub(crate) fn refresh(&self, p: Party<'_>, session: [u8; 32], pipe: &mut Pipe) -> Result<Self> {
        let mut rng = rng()?;
        if matches!(self, Self::Ed(_) | Self::Tap(_)) {
            pipe.entering(Method::FrostRefresh);
        }
        let next = match self {
            Self::Ed(k) => Self::Ed(k.refresh(&mut rng, |_, b| Ok::<_, Error>(pipe.exchange(b)?))?),
            Self::Tap(k) => {
                Self::Tap(k.refresh(&mut rng, |_, b| Ok::<_, Error>(pipe.exchange(b)?))?)
            }
            Self::Ecdsa(k) => {
                let mut store = MemoryCheckpoints::default();
                pipe.entering(Method::DklsRefresh);
                let relay = SessionRelay::new(&mut *pipe, session, p.role.engine(), &mut store);
                Self::Ecdsa(
                    block_on(k.refresh(p.dk()?, session, relay, &mut rng))
                        .map_err(|_| pipe.backend_error())?,
                )
            }
        };
        next.validate(p.role)?;
        if next.public()? != self.public()? {
            return Err(Error::Protocol);
        }
        Ok(next)
    }
    /// 按持有的份额类型执行双方签名；ECDSA 另返回公钥恢复编号。
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    /// - `role`（`Role`） 在组内使用的逻辑角色（硬件 A 或手机 B）。
    /// - `msg`（`&[u8]`） 该配置的签名输入；SOL 接受 1 至 65535 字节原始消息，其他配置要求 32 字节摘要。
    /// - `session`（`[u8; 32]`） 绑定当前双端协议的 32 字节会话标识。
    /// - `pipe`（`&mut Pipe`） 承载双方本次协议消息的专用连接。
    ///
    /// # 返回值
    ///
    /// `Result<Signature>`。成功返回组签名和适用的恢复编号；输入、协议交互或签名运算失败返回错误。
    pub(crate) fn sign(
        &self,
        role: Role,
        msg: &[u8],
        session: [u8; 32],
        pipe: &mut Pipe,
    ) -> Result<Signature> {
        let mut rng = rng()?;
        let (signature, recovery) = match self {
            Self::Ed(k) => {
                pipe.entering(Method::FrostCommit);
                let (one, c) = k.commit(&mut rng)?;
                let (two, s) = one.sign(msg, &pipe.exchange_for(&c, Method::FrostSign)?)?;
                (
                    two.finish(&pipe.exchange_for(&s, Method::FrostAggregate)?)?,
                    None,
                )
            }
            Self::Tap(k) => {
                let digest = msg.try_into().map_err(|_| Error::Invalid)?;
                pipe.entering(Method::FrostCommit);
                let (one, c) = k.commit(&mut rng)?;
                let (two, s) =
                    one.sign_sighash(digest, &pipe.exchange_for(&c, Method::FrostSign)?)?;
                (
                    two.finish(&pipe.exchange_for(&s, Method::FrostAggregate)?)?,
                    None,
                )
            }
            Self::Ecdsa(k) => {
                let mut store = MemoryCheckpoints::default();
                pipe.entering(Method::DklsSign);
                let relay = SessionRelay::new(&mut *pipe, session, role.engine(), &mut store);
                let (s, id) = block_on(
                    k.signing_session(session, msg.try_into().map_err(|_| Error::Invalid)?)
                        .run(relay, &mut rng),
                )
                .map_err(|_| pipe.backend_error())?;
                (s, Some(id))
            }
        };
        let result = Signature {
            bytes: signature.to_vec(),
            recovery_id: recovery,
        };
        Ok(result)
    }
}
