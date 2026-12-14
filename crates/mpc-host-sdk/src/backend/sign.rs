use super::Key;
use super::key::rng;
use crate::diagnostics::Method;
use crate::transport::{MemoryCheckpoints, Pipe};
use crate::types::{Error, Result, Role, Signature};
use futures_executor::block_on;
use mpc_runtime::dkls23::SessionRelay;

impl Key {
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
