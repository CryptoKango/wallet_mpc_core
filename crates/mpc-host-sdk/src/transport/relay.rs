use super::Pipe;
use sl_mpc_mate::{
    coord::{MaybeFeed, MessageSendError, Relay, Sink, Stream},
    message::MsgId,
};
use std::{
    pin::Pin,
    task::{Context, Poll},
};

impl Stream for Pipe {
    type Item = Vec<u8>;
    /// 向上游协议交付下一帧，连接结束时返回流结束标记。
    ///
    /// # 入参
    ///
    /// - `self`（`Pin<&mut Self>`） 固定地址的可变接收者，用于轮询底层连接。
    /// - `_`（`&mut Context<'_>`） 异步轮询上下文（同步连接忽略）。
    ///
    /// # 返回值
    ///
    /// `Poll<Option<Self::Item>>`。同步等待接收队列，返回 Ready(Some(帧))；断连时返回 Ready(None)。
    fn poll_next(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Poll::Ready(
            self.receive()
                .map_err(|e| self.last_io = Some(e.kind()))
                .ok(),
        )
    }
}

impl Sink<Vec<u8>> for Pipe {
    type Error = MessageSendError;
    /// 同步写入器可直接接受下一帧；实际 IO 错误由发送调用返回。
    ///
    /// # 入参
    ///
    /// - `self`（`Pin<&mut Self>`） 固定地址的可变接收者，用于轮询底层连接。
    /// - `_`（`&mut Context<'_>`） 异步轮询上下文（同步连接忽略）。
    ///
    /// # 返回值
    ///
    /// `Poll<Result<(), Self::Error>>`。同步写入器始终返回 Ready(Ok(()))，实际写入错误由 start_send 返回。
    fn poll_ready(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }
    /// 使用相同的限长帧格式发送上游协议消息。
    ///
    /// # 入参
    ///
    /// - `self`（`Pin<&mut Self>`） 固定地址的可变接收者，用于轮询底层连接。
    /// - `item`（`Vec<u8>`） 上游提交的一条待发送协议消息。
    ///
    /// # 返回值
    ///
    /// `Result<(), Self::Error>`。已接收待发帧时返回 Ok(())；传输或会话失败返回发送错误。
    fn start_send(mut self: Pin<&mut Self>, item: Vec<u8>) -> Result<(), Self::Error> {
        self.send(&item).map_err(|e| {
            self.last_io = Some(e.kind());
            MessageSendError
        })
    }
    /// 同步发送已完成写入，调用此方法无需另行冲刷用户态缓冲。
    ///
    /// # 入参
    ///
    /// - `self`（`Pin<&mut Self>`） 固定地址的可变接收者，用于轮询底层连接。
    /// - `_`（`&mut Context<'_>`） 异步轮询上下文（同步连接忽略）。
    ///
    /// # 返回值
    ///
    /// `Poll<Result<(), Self::Error>>`。写操作同步完成，直接返回 Ready(Ok(()))。
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }
    /// 完成上游的关闭轮询，套接字与读线程在 Pipe 释放时关闭。
    ///
    /// # 入参
    ///
    /// - `self`（`Pin<&mut Self>`） 固定地址的可变接收者，用于轮询底层连接。
    /// - `_`（`&mut Context<'_>`） 异步轮询上下文（同步连接忽略）。
    ///
    /// # 返回值
    ///
    /// `Poll<Result<(), Self::Error>>`。直接返回 Ready(Ok(()))；底层连接由 Drop 关闭。
    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }
}

impl Relay for &mut Pipe {
    // Push sends every upstream message to the sole peer, including broadcasts.
    /// 点对点连接已主动推送每条消息，因此跳过按消息标识拉取。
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
