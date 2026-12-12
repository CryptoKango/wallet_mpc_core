use std::{
    io::{self, Read, Write},
    os::unix::net::UnixStream,
    time::Duration,
};
use zeroize::Zeroizing;

const MAX_PAYLOAD: usize = 4096;

pub struct Link {
    socket: UnixStream,
    send_first: bool,
    pub sent: usize,
    pub largest_payload: usize,
}

impl Link {
    /// 配置专用实验连接和本端收发次序。
    ///
    /// # 入参
    ///
    /// - `socket`（`UnixStream`） 由调用方提供并交给本次操作使用的已连接 Unix 流。
    /// - `send_first`（`bool`） 本端是否在每次交换中先发送再接收。
    ///
    /// # 返回值
    ///
    /// `io::Result<Self>`。成功返回使用给定套接字的传输实例；套接字设置或初始化失败返回 IO 错误。
    pub fn new(socket: UnixStream, send_first: bool) -> io::Result<Self> {
        let timeout = Some(Duration::from_secs(15));
        socket.set_read_timeout(timeout)?;
        socket.set_write_timeout(timeout)?;
        Ok(Self {
            socket,
            send_first,
            sent: 0,
            largest_payload: 0,
        })
    }

    // Both directions use one fresh socket for the entire session. Role and session
    // are fixed by the launcher, while the frame tag checks the expected step.
    /// 按角色先发或先收，校验轮次标签并统计成功交换的数据量。
    ///
    /// # 入参
    ///
    /// - `&mut self` 独占借用当前实例。
    /// - `tag`（`u8`） 标识实验协议步骤的单字节标签。
    /// - `payload`（`&[u8]`） 待发送的本轮实验载荷。
    ///
    /// # 返回值
    ///
    /// `io::Result<Zeroizing<Vec<u8>>>`。成功返回对端本轮数据，接收缓冲释放时清零；收发失败返回 IO 错误。
    pub fn exchange(&mut self, tag: u8, payload: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
        if payload.is_empty() || payload.len() > MAX_PAYLOAD {
            return Err(io::Error::other("invalid outgoing lab frame"));
        }
        let received = if self.send_first {
            self.send(tag, payload)?;
            self.receive(tag)?
        } else {
            let received = self.receive(tag)?;
            self.send(tag, payload)?;
            received
        };
        self.sent += 3 + payload.len();
        self.largest_payload = self.largest_payload.max(payload.len());
        Ok(received)
    }

    /// 写入轮次标签、两字节长度及本轮载荷。
    ///
    /// # 入参
    ///
    /// - `&mut self` 独占借用当前实例。
    /// - `tag`（`u8`） 标识实验协议步骤的单字节标签。
    /// - `payload`（`&[u8]`） 待发送的本轮实验载荷。
    ///
    /// # 返回值
    ///
    /// `io::Result<()>`。完整写入返回 Ok(())；写入失败返回 IO 错误。
    fn send(&mut self, tag: u8, payload: &[u8]) -> io::Result<()> {
        let [hi, lo] = (payload.len() as u16).to_be_bytes();
        self.socket.write_all(&[tag, hi, lo])?;
        self.socket.write_all(payload)
    }

    /// 验证轮次标签和长度后读取完整载荷，释放时清零接收缓冲。
    ///
    /// # 入参
    ///
    /// - `&mut self` 独占借用当前实例。
    /// - `tag`（`u8`） 标识实验协议步骤的单字节标签。
    ///
    /// # 返回值
    ///
    /// `io::Result<Zeroizing<Vec<u8>>>`。成功返回接收到的完整载荷；连接结束、读取或帧校验失败时返回 IO 错误。
    fn receive(&mut self, tag: u8) -> io::Result<Zeroizing<Vec<u8>>> {
        let mut header = [0; 3];
        self.socket.read_exact(&mut header)?;
        let len = u16::from_be_bytes([header[1], header[2]]) as usize;
        if header[0] != tag || !(1..=MAX_PAYLOAD).contains(&len) {
            return Err(io::Error::other("invalid incoming lab frame"));
        }
        let mut data = Zeroizing::new(vec![0; len]);
        self.socket.read_exact(&mut data)?;
        Ok(data)
    }
}
