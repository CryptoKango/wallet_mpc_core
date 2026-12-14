use frost_ed25519::{Ed25519Sha512, Error};
pub type CommittedSigner<'a> = crate::frost::sign::CommittedSigner<'a, Ed25519Sha512>;
pub type SignedRound<'a> = crate::frost::sign::SignedRound<'a, Ed25519Sha512>;

impl<'a> CommittedSigner<'a> {
    /// 消费本轮 nonce，根据消息和对端承诺计算本端签名份额。
    ///
    /// # 入参
    ///
    /// - `self` 按值移入当前实例，调用后所有权已转移。
    /// - `message`（`&[u8]`） 参与双方签名的原始消息字节。
    /// - `peer`（`&[u8]`） 对端序列化的本轮签名承诺。
    ///
    /// # 返回值
    ///
    /// `Result<(SignedRound<'a>, Vec<u8>), Error>`。成功依次返回待聚合的本轮状态和可发给对端的签名份额；承诺无效或签名失败返回错误。
    pub fn sign(self, message: &[u8], peer: &[u8]) -> Result<(SignedRound<'a>, Vec<u8>), Error> {
        self.sign_message(message, peer)
    }
}
