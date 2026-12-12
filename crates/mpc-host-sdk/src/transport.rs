//! Direct push relay for a single inherited two-party socket. A reader thread
//! drains large simultaneous sends. Each peer has a dedicated protocol executor.
mod reader;
use crate::diagnostics::{Method, Phase, Trace};
use reader::{FrameReader, IO_TIMEOUT};
use sl_mpc_mate::{
    coord::{MaybeFeed, MessageSendError, Relay, Sink, Stream},
    message::MsgId,
};
use std::{
    io::{self, Read, Write},
    net::Shutdown,
    os::unix::net::UnixStream,
    pin::Pin,
    sync::mpsc::{self, Receiver},
    task::{Context, Poll},
    thread,
};

const MAX_FRAME: usize = 512 * 1024;
const MAX_TOTAL: usize = 4 * 1024 * 1024;
const MAX_FRAMES: usize = 128;

pub struct Pipe {
    trace: Option<Trace>,
    socket: UnixStream,
    inbox: Receiver<Vec<u8>>,
    reader: Option<thread::JoinHandle<()>>,
    cancel_reader: Option<UnixStream>,
    pub sent: usize,
    pub largest: usize,
}

impl Pipe {
    /// 设置收发超时并启动有界读线程，允许双方同时发送较大的帧。
    ///
    /// # 入参
    ///
    /// - `socket`（`UnixStream`） 由调用方提供并交给本次操作使用的已连接 Unix 流。
    ///
    /// # 返回值
    ///
    /// `io::Result<Self>`。成功返回使用给定套接字的传输实例；套接字设置或初始化失败返回 IO 错误。
    pub fn new(socket: UnixStream) -> io::Result<Self> {
        socket.set_write_timeout(Some(IO_TIMEOUT))?;
        let (cancel_reader, cancelled) = UnixStream::pair()?;
        let mut input = FrameReader {
            data: socket.try_clone()?,
            cancelled,
        };
        let (sender, inbox) = mpsc::sync_channel(16);
        let reader = thread::Builder::new()
            .name("dkls-lab-reader".into())
            .spawn(move || {
                let mut budget = MAX_TOTAL;
                for _ in 0..MAX_FRAMES {
                    let mut header = [0u8; 4];
                    if input.read_exact(&mut header).is_err() {
                        break;
                    }
                    let len = u32::from_be_bytes(header) as usize;
                    if !(1..=MAX_FRAME.min(budget)).contains(&len) {
                        break;
                    }
                    budget -= len;
                    let mut frame = vec![0; len];
                    if input.read_exact(&mut frame).is_err() || sender.try_send(frame).is_err() {
                        break;
                    }
                }
            })?;
        Ok(Self {
            trace: None,
            socket,
            inbox,
            reader: Some(reader),
            cancel_reader: Some(cancel_reader),
            sent: 0,
            largest: 0,
        })
    }

    /// 将本次操作的诊断上下文关联到该专用连接。
    ///
    /// # 入参
    ///
    /// - `&mut self` 独占借用当前实例。
    /// - `trace`（`Trace`） 关联当前端点、操作及请求号的诊断上下文。
    ///
    /// # 返回值
    ///
    /// `()`。无返回值。
    pub(crate) fn attach_trace(&mut self, trace: Trace) {
        self.trace = Some(trace);
    }

    /// Mark the algorithm entered by this endpoint without exposing protocol input bytes.
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    /// - `method`（`Method`） 将要执行的固定方法标识。
    ///
    /// # 返回值
    ///
    /// `()`。无返回值。
    pub(crate) fn entering(&self, method: Method) {
        if let Some(trace) = &self.trace {
            trace.step(Phase::Method(method));
        }
    }

    /// Mark the consuming algorithm only after the matching peer frame has arrived.
    ///
    /// # 入参
    ///
    /// - `&mut self` 独占借用当前实例。
    /// - `data`（`&[u8]`） 本轮发送给对端的字节串。
    /// - `method`（`Method`） 将要执行的固定方法标识。
    ///
    /// # 返回值
    ///
    /// `io::Result<zeroize::Zeroizing<Vec<u8>>>`。成功返回对端帧并记录后续方法入口；交换失败时返回 IO 错误。
    pub(crate) fn exchange_for(
        &mut self,
        data: &[u8],
        method: Method,
    ) -> io::Result<zeroize::Zeroizing<Vec<u8>>> {
        let peer = self.exchange(data)?;
        self.entering(method);
        Ok(peer)
    }

    /// 等待接收队列中的完整帧；读线程退出后返回断连错误。
    ///
    /// # 入参
    ///
    /// - `&mut self` 独占借用当前实例。
    ///
    /// # 返回值
    ///
    /// `io::Result<Vec<u8>>`。成功返回接收到的完整载荷；连接结束、读取或帧校验失败时返回 IO 错误。
    fn receive(&mut self) -> io::Result<Vec<u8>> {
        let frame = self
            .inbox
            .recv()
            .map_err(|_| io::Error::other("peer disconnected"))?;
        if let Some(trace) = &self.trace {
            trace.step(Phase::FrameReceived {
                bytes: frame.len() as u32,
            });
        }
        Ok(frame)
    }

    /// 写入四字节大端长度和完整载荷，成功后更新本端发送计数。
    ///
    /// # 入参
    ///
    /// - `&mut self` 独占借用当前实例。
    /// - `bytes`（`&[u8]`） 待发送的协议载荷。
    ///
    /// # 返回值
    ///
    /// `io::Result<()>`。完整写入返回 Ok(())；写入失败返回 IO 错误。
    fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
        if !(1..=MAX_FRAME).contains(&bytes.len()) {
            return Err(io::Error::other("DKLs lab frame length"));
        }
        self.socket.write_all(&(bytes.len() as u32).to_be_bytes())?;
        self.socket.write_all(bytes)?;
        if let Some(trace) = &self.trace {
            trace.step(Phase::FrameSent {
                bytes: bytes.len() as u32,
            });
        }
        self.sent += 4 + bytes.len();
        self.largest = self.largest.max(bytes.len());
        Ok(())
    }

    /// 先发出本端数据，再取出对端对应的数据，并在接收缓冲释放时清零。
    ///
    /// # 入参
    ///
    /// - `&mut self` 独占借用当前实例。
    /// - `data`（`&[u8]`） 本轮发送给对端的字节串。
    ///
    /// # 返回值
    ///
    /// `io::Result<zeroize::Zeroizing<Vec<u8>>>`。成功返回对端本轮数据，接收缓冲释放时清零；收发失败返回 IO 错误。
    pub(crate) fn exchange(&mut self, data: &[u8]) -> io::Result<zeroize::Zeroizing<Vec<u8>>> {
        self.send(data)?;
        self.receive().map(zeroize::Zeroizing::new)
    }

    /// 交换公开结果并逐字节核对，结果不一致时终止当前步骤。
    ///
    /// # 入参
    ///
    /// - `&mut self` 独占借用当前实例。
    /// - `public`（`&[u8]`） 需要两端逐字节一致的公开值。
    ///
    /// # 返回值
    ///
    /// `io::Result<()>`。对端公开数据逐字节一致返回 Ok(())；收发失败或内容不一致返回 IO 错误。
    pub fn agree(&mut self, public: &[u8]) -> io::Result<()> {
        if self.exchange(public)?.as_slice() != public {
            return Err(io::Error::other("peer public result mismatch"));
        }
        Ok(())
    }
}

impl Drop for Pipe {
    /// 关闭独立的取消通道，等待读线程退出后关闭协议连接。
    ///
    /// # 入参
    ///
    /// - `&mut self` 独占借用当前实例。
    ///
    /// # 返回值
    ///
    /// `()`。无返回值。
    fn drop(&mut self) {
        drop(self.cancel_reader.take());
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
        let _ = self.socket.shutdown(Shutdown::Both);
    }
}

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
        Poll::Ready(self.receive().ok())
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
        self.send(&item).map_err(|_| MessageSendError)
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

pub use crate::checkpoints::MemoryCheckpoints;
