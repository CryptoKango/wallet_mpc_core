use super::key::rng;
use super::{Key, Party};
use crate::diagnostics::Method;
use crate::transport::{MemoryCheckpoints, Pipe};
use crate::types::{Error, Result};
use futures_executor::block_on;
use mpc_runtime::dkls23::SessionRelay;

impl Key {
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
}
