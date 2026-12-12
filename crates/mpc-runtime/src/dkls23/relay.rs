//! Session envelope for a private, authenticated, direct peer connection in the lab.
//! DKLs23 still performs its own protocol message authentication and round checks.
use mpc_engine::{CheckpointStore, Delivery, Endpoint, Receipt, Role, SessionInbox};
use sha2::{Digest, Sha256};
use sl_mpc_mate::{
    coord::{MaybeFeed, MessageSendError, Relay, Sink, Stream},
    message::MsgId,
};
use std::{
    pin::Pin,
    task::{Context, Poll, ready},
};

pub struct SessionRelay<'a, R, S> {
    inner: R,
    session: [u8; 32],
    local: Endpoint,
    next: u32,
    inbox: SessionInbox,
    store: &'a mut S,
    stopped: bool,
}

/// 返回中继帧协议规定的角色字节。
///
/// # 入参
///
/// - `role`（`Role`） 在组内使用的逻辑角色（硬件 A 或手机 B）。
///
/// # 返回值
///
/// `u8`。硬件为 1，手机为 2。
fn role_byte(role: Role) -> u8 {
    match role {
        Role::Hardware => 1,
        Role::Phone => 2,
    }
}

impl<'a, R, S: CheckpointStore> SessionRelay<'a, R, S> {
    /// 将专用连接绑定到会话、角色和检查点存储，并初始化双方序号。
    ///
    /// # 入参
    ///
    /// - `inner`（`R`） 承载协议消息的底层中继连接。
    /// - `session`（`[u8; 32]`） 绑定当前双端协议的 32 字节会话标识。
    /// - `role`（`Role`） 在组内使用的逻辑角色（硬件 A 或手机 B）。
    /// - `store`（`&'a mut S`） 保存和核对接收回执的检查点存储。
    ///
    /// # 返回值
    ///
    /// `Self`。绑定会话、角色和检查点存储的消息中继。
    pub fn new(inner: R, session: [u8; 32], role: Role, store: &'a mut S) -> Self {
        let mut prefix = [0; 16];
        prefix.copy_from_slice(&session[..16]);
        let local = Endpoint {
            session: u128::from_be_bytes(prefix),
            role,
        };
        Self {
            inner,
            session,
            local,
            next: 1,
            inbox: SessionInbox::new(local),
            store,
            stopped: false,
        }
    }
    /// 验证并提交入站帧，区分可交付消息、已收重复帧和无效帧。
    ///
    /// # 入参
    ///
    /// - `&mut self` 独占借用当前实例。
    /// - `frame`（`Vec<u8>`） 待校验会话、角色和序号的完整中继帧。
    ///
    /// # 返回值
    ///
    /// `Option<Result<Vec<u8>, ()>>`。首次合法帧返回 Some(Ok(载荷))，重复帧返回 None，非法帧返回 Some(Err(()))。
    fn accept(&mut self, mut frame: Vec<u8>) -> Option<Result<Vec<u8>, ()>> {
        if frame.len() <= 37 || frame[..32] != self.session {
            return Some(Err(()));
        }
        let role = match frame[32] {
            1 => Role::Hardware,
            2 => Role::Phone,
            _ => return Some(Err(())),
        };
        let sequence = u32::from_be_bytes([frame[33], frame[34], frame[35], frame[36]]);
        let received = Receipt {
            sequence,
            identity: Sha256::digest(&frame).into(),
        };
        match self
            .inbox
            .receive(Endpoint { role, ..self.local }, received, self.store)
        {
            Ok(Delivery::Accepted) => {
                frame.drain(..37);
                Some(Ok(frame))
            }
            Ok(Delivery::Duplicate) => None,
            Err(_) => Some(Err(())),
        }
    }
}

impl<R: Relay, S: CheckpointStore> Stream for SessionRelay<'_, R, S> {
    type Item = Vec<u8>;
    /// 读取下一个通过验证的协议载荷，非法交付使此流停止。
    ///
    /// # 入参
    ///
    /// - `self`（`Pin<&mut Self>`） 固定地址的可变接收者，用于轮询底层连接。
    /// - `cx`（`&mut Context<'_>`） 当前任务的异步轮询上下文。
    ///
    /// # 返回值
    ///
    /// `Poll<Option<Self::Item>>`。有帧时返回 Ready(Some(帧))，流结束时返回 Ready(None)；异步底层尚未就绪时可返回 Pending。
    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        while !self.stopped {
            let Some(frame) = ready!(Pin::new(&mut self.inner).poll_next(cx)) else {
                break;
            };
            match self.accept(frame) {
                None => continue,
                Some(Ok(bytes)) => return Poll::Ready(Some(bytes)),
                Some(Err(())) => break,
            }
        }
        self.stopped = true;
        Poll::Ready(None)
    }
}

impl<R: Relay, S: CheckpointStore> Sink<Vec<u8>> for SessionRelay<'_, R, S> {
    type Error = MessageSendError;
    /// 确认会话可继续发送，并转发底层连接的就绪状态。
    ///
    /// # 入参
    ///
    /// - `self`（`Pin<&mut Self>`） 固定地址的可变接收者，用于轮询底层连接。
    /// - `cx`（`&mut Context<'_>`） 当前任务的异步轮询上下文。
    ///
    /// # 返回值
    ///
    /// `Poll<Result<(), Self::Error>>`。就绪返回 Ready(Ok(()))；异步底层可返回 Pending 或发送错误。
    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        if self.stopped {
            return Poll::Ready(Err(MessageSendError));
        }
        Pin::new(&mut self.inner).poll_ready(cx)
    }
    /// 为出站载荷附加会话、角色和递增序号，再提交给底层连接。
    ///
    /// # 入参
    ///
    /// - `self`（`Pin<&mut Self>`） 固定地址的可变接收者，用于轮询底层连接。
    /// - `bytes`（`Vec<u8>`） 待发送的协议载荷。
    ///
    /// # 返回值
    ///
    /// `Result<(), Self::Error>`。已接收待发帧时返回 Ok(())；传输或会话失败返回发送错误。
    fn start_send(mut self: Pin<&mut Self>, bytes: Vec<u8>) -> Result<(), Self::Error> {
        if self.stopped {
            return Err(MessageSendError);
        }
        let sequence = self.next;
        self.next = sequence.checked_add(1).ok_or(MessageSendError)?;
        let mut frame = Vec::with_capacity(37 + bytes.len());
        frame.extend_from_slice(&self.session);
        frame.push(role_byte(self.local.role));
        frame.extend_from_slice(&sequence.to_be_bytes());
        frame.extend_from_slice(&bytes);
        Pin::new(&mut self.inner).start_send(frame)
    }
    /// 等待底层发送队列冲刷完毕。
    ///
    /// # 入参
    ///
    /// - `self`（`Pin<&mut Self>`） 固定地址的可变接收者，用于轮询底层连接。
    /// - `cx`（`&mut Context<'_>`） 当前任务的异步轮询上下文。
    ///
    /// # 返回值
    ///
    /// `Poll<Result<(), Self::Error>>`。表示发送缓冲区是否已冲刷完毕及底层错误的轮询结果。
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    /// 将关闭请求转发给底层消息连接。
    ///
    /// # 入参
    ///
    /// - `self`（`Pin<&mut Self>`） 固定地址的可变接收者，用于轮询底层连接。
    /// - `cx`（`&mut Context<'_>`） 当前任务的异步轮询上下文。
    ///
    /// # 返回值
    ///
    /// `Poll<Result<(), Self::Error>>`。表示关闭操作是否已完成及底层错误的轮询结果。
    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.inner).poll_close(cx)
    }
}

impl<R: Relay, S: CheckpointStore> Relay for SessionRelay<'_, R, S> {
    /// 在主动推送的两方连接上跳过额外的按需拉取。
    ///
    /// # 入参
    ///
    /// - `&mut self` 独占借用当前实例。
    /// - `_`（`&MsgId`） 待拉取消息的标识（本实现忽略）。
    /// - `_`（`u32`） 上游拉取参数（本实现忽略）。
    ///
    /// # 返回值
    ///
    /// `MaybeFeed<'_, Self>`。返回跳过拉取的标记，当前两方连接采用主动推送。
    fn ask(&mut self, _: &MsgId, _: u32) -> MaybeFeed<'_, Self> {
        MaybeFeed::skip()
    }
}

#[cfg(test)]
mod tests;
