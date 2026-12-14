use super::{
    SessionControl, control,
    reader::{FrameReader, remaining},
};
use crate::diagnostics::{Method, Phase, Trace};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use std::{
    io::{self, Read, Write},
    net::Shutdown,
    os::unix::net::UnixStream,
    sync::mpsc::{self, Receiver},
    thread,
};
use zeroize::Zeroizing;

const MAX_FRAME: usize = 512 * 1024;
const MAX_TOTAL: usize = 4 * 1024 * 1024;
const MAX_FRAMES: usize = 128;

#[derive(Debug, thiserror::Error)]
#[error("local cancel")]
pub(crate) struct Cancelled;

pub struct Pipe {
    trace: Option<Trace>,
    socket: UnixStream,
    inbox: Receiver<io::Result<Zeroizing<Vec<u8>>>>,
    deadline: Instant,
    registration: control::Registration,
    pub(super) last_io: Option<io::ErrorKind>,
    reader: Option<thread::JoinHandle<()>>,
    cancel_reader: Option<UnixStream>,
    pub sent: usize,
    pub largest: usize,
}

impl Pipe {
    /// &self 为当前流。返回剩余可等待时长，已取消或达到截止时间返回错误。
    fn check(&self) -> io::Result<Duration> {
        if self.registration.cancelled.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::ConnectionAborted, Cancelled));
        }
        remaining(self.deadline)
    }
    /// &mut self 为当前流，bytes（&[u8]）为待发送片段。返回完整写入结果，每次部分写后重算截止时间。
    fn write_bytes(&mut self, mut bytes: &[u8]) -> io::Result<()> {
        while !bytes.is_empty() {
            self.socket.set_write_timeout(Some(self.check()?))?;
            let wrote = self.socket.write(bytes);
            self.check()?;
            let n = wrote?;
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            bytes = &bytes[n..];
        }
        Ok(())
    }
    /// &self 为 DKLs 流。恢复被上游流接口折叠的传输错误，无传输错误时返回协议错误。
    pub(crate) fn backend_error(&self) -> crate::Error {
        if self.registration.cancelled.load(Ordering::Acquire) {
            return crate::Error::Cancelled;
        }
        match self.last_io {
            Some(kind) => io::Error::from(kind).into(),
            None => crate::Error::Protocol,
        }
    }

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
        Self::controlled(socket, &SessionControl::default(), Duration::from_secs(300))
    }
    /// socket（UnixStream）为独占流，control（&SessionControl）接收取消，timeout（Duration）限制总通信时间。
    /// 返回读线程及收发端，注册、超时参数或系统错误由 io::Result 返回。
    pub(crate) fn controlled(
        socket: UnixStream,
        control: &SessionControl,
        timeout: Duration,
    ) -> io::Result<Self> {
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or(io::ErrorKind::InvalidInput)?;
        let registration = control.register(&socket)?;
        let (cancel_reader, cancelled) = UnixStream::pair()?;
        let mut input = FrameReader {
            deadline,
            data: socket.try_clone()?,
            cancelled,
        };
        let (sender, inbox) = mpsc::sync_channel(16);
        let reader = thread::Builder::new()
            .name("mpc-reader".into())
            .spawn(move || {
                let mut budget = MAX_TOTAL;
                for _ in 0..MAX_FRAMES {
                    let mut header = [0u8; 4];
                    if let Err(e) = input.read_exact(&mut header) {
                        let _ = sender.try_send(Err(e));
                        break;
                    }
                    let len = u32::from_be_bytes(header) as usize;
                    if !(1..=MAX_FRAME.min(budget)).contains(&len) {
                        let _ = sender.try_send(Err(io::ErrorKind::InvalidData.into()));
                        break;
                    }
                    budget -= len;
                    let mut frame = Zeroizing::new(vec![0; len]);
                    if let Err(e) = input.read_exact(&mut frame) {
                        let _ = sender.try_send(Err(e));
                        break;
                    }
                    if sender.try_send(Ok(frame)).is_err() {
                        break;
                    }
                }
            })?;
        Ok(Self {
            trace: None,
            deadline,
            registration,
            last_io: None,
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
    pub(super) fn receive(&mut self) -> io::Result<Vec<u8>> {
        self.check()?;
        let result = self
            .inbox
            .recv()
            .unwrap_or_else(|_| Err(io::Error::other("peer disconnected")));
        self.check()?;
        let mut guarded = result?;
        let frame = std::mem::take(&mut *guarded);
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
    pub(super) fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
        if !(1..=MAX_FRAME).contains(&bytes.len()) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.write_bytes(&(bytes.len() as u32).to_be_bytes())?;
        self.write_bytes(bytes)?;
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
            return Err(io::ErrorKind::InvalidData.into());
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
