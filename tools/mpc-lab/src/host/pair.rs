use std::os::unix::net::UnixStream;
pub type LabResult<T> = Result<T, Box<dyn std::error::Error>>;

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
