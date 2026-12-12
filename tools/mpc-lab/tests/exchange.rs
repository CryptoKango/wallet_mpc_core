//! Each Peer owns one OS process; this test only relays synthetic frames.
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

struct Peer {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
}

impl Peer {
    /// 启动一个隔离的参与方子进程并连接测试输入输出。
    ///
    /// # 入参
    ///
    /// - `role`（`&str`） 实验角色标签 A 或 B。
    /// - `fault`（`Option<&str>`） 可选的存储写入故障注入模式。
    ///
    /// # 返回值
    ///
    /// `Self`。可向实验子进程发送命令并读取应答的控制对象。
    fn spawn(role: &str, fault: Option<&str>) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_mpc-lab"))
            .args(["peer", role, "41"])
            .args(fault)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("start participant");
        Self {
            input: child.stdin.take().expect("piped stdin"),
            output: BufReader::new(child.stdout.take().expect("piped stdout")),
            child,
        }
    }

    /// 读取一条完整的子进程响应，提前结束视为测试失败。
    ///
    /// # 入参
    ///
    /// - `&mut self` 独占借用当前实例。
    ///
    /// # 返回值
    ///
    /// `String`。子进程返回的一行文本，移除行尾换行。
    fn read(&mut self) -> String {
        let mut line = String::new();
        assert!(
            self.output.read_line(&mut line).expect("read reply") > 0,
            "unexpected EOF"
        );
        line.trim_end().to_owned()
    }

    /// 发送一条交付命令并读取对应的应答。
    ///
    /// # 入参
    ///
    /// - `&mut self` 独占借用当前实例。
    /// - `message`（`&str`） 写给实验进程的一行命令。
    ///
    /// # 返回值
    ///
    /// `String`。子进程处理该条命令后的应答行。
    fn send(&mut self, message: &str) -> String {
        writeln!(self.input, "{message}").expect("deliver frame");
        self.input.flush().expect("flush frame");
        self.read()
    }
}

impl Drop for Peer {
    /// 终止测试子进程并回收其退出状态。
    ///
    /// # 入参
    ///
    /// - `&mut self` 独占借用当前实例。
    ///
    /// # 返回值
    ///
    /// `()`。无返回值。
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// 启动 A、B 并取得首帧，可为 B 注入一次持久化故障。
///
/// # 入参
///
/// - `fault_on_b`（`Option<&str>`） 在 B 端启用的可选故障注入模式。
///
/// # 返回值
///
/// `(Peer, Peer, String)`。依次为硬件进程、手机进程、待转发的第一帧。
fn peers(fault_on_b: Option<&str>) -> (Peer, Peer, String) {
    let mut a = Peer::spawn("A", None);
    let mut b = Peer::spawn("B", fault_on_b);
    let first = a.read();
    assert_eq!(b.read(), "READY");
    let frame = first.strip_prefix("START ").expect("initial A frame");
    (a, b, frame.to_owned())
}

/// 从首次接受回执中取出待转发的下一条消息。
///
/// # 入参
///
/// - `reply`（`&str`） 实验进程返回的消息交付应答。
///
/// # 返回值
///
/// `&str`。应答中的待转发消息片段，借用原应答。
fn outgoing(reply: &str) -> &str {
    reply.strip_prefix("ACCEPT ").expect("new outbound frame")
}

/// 验证错投和乱序不会污染独立检查点，随后仍可完成协议。
///
/// # 入参
///
/// 无。
///
/// # 返回值
///
/// `()`。无返回值；断言失败时测试失败。
#[test]
fn peers_finish_with_isolated_checkpoints_despite_bad_deliveries() {
    let (mut a, mut b, first) = peers(None);
    for (frame, error) in [
        ("deliver 42 A 1 17", "WrongSession"),
        ("deliver 41 B 1 17", "WrongSender"),
        ("deliver 41 A 2 17", "UnexpectedSequence"),
    ] {
        assert_eq!(b.send(frame), format!("ERROR {error}"));
    }
    assert_eq!(b.send("status"), "CHECKPOINT 0");
    let b1 = b.send(&first);
    assert_eq!(a.send("status"), "CHECKPOINT 0");
    assert_eq!(b.send("status"), "CHECKPOINT 1");
    assert_eq!(b.send(&first), format!("REPLAY {}", outgoing(&b1)));
    assert_eq!(b.send("deliver 41 A 1 18"), "ERROR ConflictingDuplicate");
    let a2 = a.send(outgoing(&b1));
    let b2 = b.send(outgoing(&a2));
    assert_eq!(a.send(outgoing(&b2)), "ACCEPT END");
    assert_eq!(b.send(&first), "ERROR UnexpectedSequence");
    assert_eq!(a.send(outgoing(&b2)), "REPLAY END");
    assert_eq!(a.send("status"), "CHECKPOINT 2");
    assert_eq!(b.send("status"), "CHECKPOINT 2");
}

/// 验证明确未写入时，同一条帧可以安全重试。
///
/// # 入参
///
/// 无。
///
/// # 返回值
///
/// `()`。无返回值；断言失败时测试失败。
#[test]
fn definitely_failed_write_allows_same_frame_to_retry() {
    let (mut a, mut b, first) = peers(Some("fail-before-write"));
    assert_eq!(b.send(&first), "ERROR StoreUnchanged");
    assert_eq!(b.send("status"), "CHECKPOINT 0");
    let b1 = b.send(&first);
    let a2 = a.send(outgoing(&b1));
    let b2 = b.send(outgoing(&a2));
    assert_eq!(a.send(outgoing(&b2)), "ACCEPT END");
}

/// 验证写入结果未决会阻止继续处理和重复交付。
///
/// # 入参
///
/// 无。
///
/// # 返回值
///
/// `()`。无返回值；断言失败时测试失败。
#[test]
fn lost_commit_confirmation_blocks_replay_and_followup() {
    let (mut a, mut b, first) = peers(Some("fail-after-write"));
    assert_eq!(b.send(&first), "ERROR ReconciliationRequired");
    assert_eq!(b.send("status"), "CHECKPOINT 1");
    assert_eq!(a.send("status"), "CHECKPOINT 0");
    assert_eq!(b.send(&first), "ERROR ReconciliationRequired");
    assert_eq!(b.send("deliver 41 A 2 17"), "ERROR ReconciliationRequired");
    assert_eq!(b.send("status"), "CHECKPOINT 1");
}
