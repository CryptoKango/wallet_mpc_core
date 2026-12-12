pub mod btc;
mod checkpoints;
pub use checkpoints::MemoryCheckpoints;
mod transport;
use rand_chacha::ChaCha20Rng;
use rand_core::{OsRng, RngCore, SeedableRng};
use std::os::unix::net::UnixStream;
pub use transport::Link;
use zeroize::Zeroizing;
pub type LabResult<T> = Result<T, Box<dyn std::error::Error>>;

/// 使用系统随机性初始化单次实验的 ChaCha20 随机数生成器。
///
/// # 入参
///
/// 无。
///
/// # 返回值
///
/// `LabResult<ChaCha20Rng>`。成功返回以系统熵初始化的 ChaCha20 生成器；无法取熵时返回错误。
pub fn rng() -> LabResult<ChaCha20Rng> {
    let mut seed = Zeroizing::new([0u8; 32]);
    OsRng
        .try_fill_bytes(seed.as_mut())
        .map_err(|_| "OS entropy unavailable")?;
    Ok(ChaCha20Rng::from_seed(*seed))
}

/// 将公开实验结果编码为小写十六进制。
///
/// # 入参
///
/// - `bytes`（`&[u8]`） 需要编码为十六进制的公开字节。
///
/// # 返回值
///
/// `String`。小写十六进制字符串。
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// 启动或接入手机子进程，以专用套接字连接双方并收集退出状态。
///
/// # 入参
///
/// - `participant`（`impl Fn(UnixStream, u16) -> LabResult<R>`） 每端使用专用连接和逻辑槽位运行的实验函数。
/// - `report`（`impl Fn(R, u16)`） 接收实验结果和角色槽位的回调。
///
/// # 返回值
///
/// `LabResult<()>`。实验正常结束返回 Ok(())；执行或进程通信失败时返回错误。
pub fn run_pair<R>(
    participant: impl Fn(UnixStream, u16) -> LabResult<R>,
    report: impl Fn(R, u16),
) -> LabResult<()> {
    use std::os::fd::{AsFd, OwnedFd};
    use std::process::{Command, Stdio};
    let mut args = std::env::args_os().skip(1);
    match (args.next(), args.next()) {
        (Some(arg), None) if arg == "--phone" => {
            let fd = std::io::stdin().as_fd().try_clone_to_owned()?;
            let socket = UnixStream::from(fd);
            socket.peer_addr()?;
            report(participant(socket, 2)?, 2);
        }
        (None, None) => {
            let (local, remote) = UnixStream::pair()?;
            let mut phone = Command::new(std::env::current_exe()?)
                .arg("--phone")
                .stdin(Stdio::from(OwnedFd::from(remote)))
                .spawn()?;
            let result = participant(local, 1);
            // run() drops the socket on every exit so a waiting peer sees EOF.
            let status = phone.wait()?;
            let completed = result?;
            if !status.success() {
                return Err("phone participant failed".into());
            }
            report(completed, 1);
        }
        _ => return Err("unexpected lab arguments".into()),
    }
    Ok(())
}
