use super::key::rng;
use super::{Key, Party};
use crate::diagnostics::Method;
use crate::transport::{MemoryCheckpoints, Pipe};
use crate::types::{Profile, Result};
use futures_executor::block_on;
use mpc_crypto::{ed25519 as ed, taproot as tr};
use mpc_runtime::dkls23::SessionRelay;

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
}
