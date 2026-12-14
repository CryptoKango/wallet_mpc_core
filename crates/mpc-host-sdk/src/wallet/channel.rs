use super::Wallet;
use crate::diagnostics::{Phase, Trace};
use crate::transport::Pipe;
use crate::types::{Error, Result, Role, hash, random};
use ed25519_dalek::{Signer, VerifyingKey};
use std::os::unix::net::UnixStream;

impl Wallet {
    /// The caller supplies a private local socket. Both parties prove ownership of their enrolled identity keys.
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    /// - `socket`（`UnixStream`） 由调用方提供并交给本次操作使用的已连接 Unix 流。
    /// - `roster`（`[[u8; 32]; 2]`） 按 A、B 顺序排列的双方身份公钥。
    /// - `op`（`[u8; 32]`） 绑定本次操作的 32 字节承诺。
    /// - `trace`（`&Trace`） 关联当前端点、操作及请求号的诊断上下文。
    ///
    /// # 返回值
    ///
    /// `Result<(Pipe, [u8; 32])>`。成功依次返回已认证的双端通道和新鲜会话标识。身份或签名校验失败返回 Unauthorized，收发失败返回 IO 错误。
    pub(super) fn channel(
        &self,
        socket: UnixStream,
        roster: [[u8; 32]; 2],
        op: [u8; 32],
        trace: &Trace,
    ) -> Result<(Pipe, [u8; 32])> {
        trace.step(Phase::AuthenticatingPeer);
        socket.peer_addr()?;
        if roster[self.role.index()] != self.identity() || roster[0] == roster[1] {
            return Err(Error::Unauthorized);
        }
        let peer = VerifyingKey::from_bytes(&roster[self.role.other().index()])
            .map_err(|_| Error::Unauthorized)?;
        if peer.is_weak() {
            return Err(Error::Unauthorized);
        }
        let mut pipe = Pipe::controlled(socket, &self.control, self.timeout)?;
        pipe.attach_trace(trace.clone());
        let nonce = random()?;
        let other = pipe.exchange(&nonce)?;
        if other.len() != 32 {
            return Err(Error::Unauthorized);
        }
        let (a, b) = if self.role == Role::Hardware {
            (&nonce[..], other.as_slice())
        } else {
            (other.as_slice(), &nonce[..])
        };
        let session = hash(b"session-v2", &[&op, &roster[0], &roster[1], a, b]);
        let sig = self.identity.sign(&session);
        let other = pipe.exchange(&sig.to_bytes())?;
        peer.verify_strict(
            &session,
            &ed25519_dalek::Signature::from_slice(&other).map_err(|_| Error::Unauthorized)?,
        )
        .map_err(|_| Error::Unauthorized)?;
        trace.step(Phase::PeerAuthenticated);
        Ok((pipe, session))
    }
}
