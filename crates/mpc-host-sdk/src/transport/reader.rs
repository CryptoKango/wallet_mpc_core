//! Allow the local endpoint to cancel a read even when the peer keeps its fd open.
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    io::Errno,
    net::{RecvFlags, recv},
};
use std::{
    io::{self, Read},
    os::unix::net::UnixStream,
    time::{Duration, Instant},
};

/// deadline（Instant）为本次会话的单调截止时刻。返回剩余等待时间（不超过空闲超时）或 TimedOut。
pub(super) fn remaining(deadline: Instant) -> io::Result<Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(left.min(IO_TIMEOUT))
}

const IO_TIMEOUT: Duration = Duration::from_secs(45);

pub(super) struct FrameReader {
    pub(super) deadline: std::time::Instant,
    pub(super) data: UnixStream,
    pub(super) cancelled: UnixStream,
}

impl Read for FrameReader {
    /// 等待协议数据或本地取消信号，任意半帧都可中止。
    ///
    /// # 入参
    /// - `self` 是独占的协议读取端和本地取消监听端。
    /// - `buf`（`&mut [u8]`）用于接收下一段协议数据。
    ///
    /// # 返回值
    /// `io::Result<usize>`。返回实际读取量；EOF 或本地取消时为零，空闲超时返回 TimedOut。
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut fds = [
            PollFd::new(&self.data, PollFlags::IN),
            PollFd::new(&self.cancelled, PollFlags::IN),
        ];
        loop {
            let left = remaining(self.deadline)?;
            let timeout = Timespec {
                tv_sec: left.as_secs() as _,
                tv_nsec: left.subsec_nanos() as _,
            };
            if poll(&mut fds, Some(&timeout))? == 0 {
                return Err(io::ErrorKind::TimedOut.into());
            }
            if !fds[1].revents().is_empty() {
                return Ok(0);
            }
            // Per-call nonblocking read leaves the shared writer's fd flags intact.
            match recv(&self.data, &mut *buf, RecvFlags::DONTWAIT) {
                Err(Errno::AGAIN) => continue,
                result => return Ok(result?.0),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::Write, sync::mpsc, thread};

    /// 对端保持连接且帧未读完时，独立取消信号必须唤醒 read_exact。
    ///
    /// # 入参
    /// 无。用本地 Unix 流模拟一个已交付首字节的对端。
    ///
    /// # 返回值
    /// `()`。读线程须在两秒内返回 UnexpectedEof，无需等待协议超时。
    #[test]
    fn cancel_partial_read_with_peer_still_open() {
        let (data, mut peer) = UnixStream::pair().unwrap();
        let (cancel, cancelled) = UnixStream::pair().unwrap();
        let (started, ready) = mpsc::channel();
        let (done, result) = mpsc::channel();
        thread::scope(|scope| {
            scope.spawn(move || {
                let mut reader = FrameReader {
                    data,
                    cancelled,
                    deadline: std::time::Instant::now() + IO_TIMEOUT,
                };
                reader.read_exact(&mut [0]).unwrap();
                started.send(()).unwrap();
                let error = reader.read_exact(&mut [0; 3]).unwrap_err();
                done.send(error.kind()).unwrap();
            });
            peer.write_all(&[1]).unwrap();
            ready.recv_timeout(Duration::from_secs(2)).unwrap();
            drop(cancel);
            assert_eq!(
                result.recv_timeout(Duration::from_secs(2)).unwrap(),
                io::ErrorKind::UnexpectedEof
            );
        });
    }
}
