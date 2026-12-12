//! Test-only participant for the host relay. All markers and messages are public fixtures.
#![forbid(unsafe_code)]

use mpc_engine::{CheckpointStore, Delivery, Endpoint, Receipt, Role, SessionInbox, WriteError};
use std::io::{self, BufRead, Write};

const USAGE: &str = "usage: mpc-lab peer A|B SESSION [fail-before-write|fail-after-write]";

struct MemoryStore {
    endpoint: Endpoint,
    saved: Option<Receipt>,
    failure: Option<WriteError>,
}

impl CheckpointStore for MemoryStore {
    /// 核对已有回执并注入指定故障，区分写入前失败和写入结果未决。
    ///
    /// # 入参
    ///
    /// - `&mut self` 独占借用当前实例。
    /// - `local`（`Endpoint`） 本端的会话标识与角色。
    /// - `previous`（`Option<Receipt>`） 预期的上一条回执，首次提交时为 None。
    /// - `next`（`Receipt`） 拟提交的新接收回执。
    ///
    /// # 返回值
    ///
    /// `Result<(), WriteError>`。提交确认时返回 Ok(())；失败结果区分未写入与写入未决。
    fn commit(
        &mut self,
        local: Endpoint,
        previous: Option<Receipt>,
        next: Receipt,
    ) -> Result<(), WriteError> {
        if local != self.endpoint || previous != self.saved {
            return Err(WriteError::Indeterminate);
        }
        let failure = self.failure.take();
        if failure == Some(WriteError::Unchanged) {
            return Err(WriteError::Unchanged);
        }
        self.saved = Some(next);
        failure.map_or(Ok(()), Err)
    }
}

/// 将实验命令行的 A 或 B 解析为硬件或手机角色。
///
/// # 入参
///
/// - `text`（`&str`） 实验协议中的角色标签 A 或 B。
///
/// # 返回值
///
/// `Option<Role>`。A 或 B 对应的逻辑角色；其他文本返回 None。
fn role(text: &str) -> Option<Role> {
    match text {
        "A" => Some(Role::Hardware),
        "B" => Some(Role::Phone),
        _ => None,
    }
}

/// 处理状态查询或合成帧交付，按已提交的回执生成应答。
///
/// # 入参
///
/// - `local`（`Endpoint`） 本端的会话标识与角色。
/// - `inbox`（`&mut SessionInbox`） 接收并检查当前会话消息顺序的状态机。
/// - `store`（`&mut MemoryStore`） 保存和核对接收回执的检查点存储。
/// - `line`（`&str`） 来自实验控制端的一行文本命令。
///
/// # 返回值
///
/// `String`。返回给控制端的状态、交付回执或错误行。
fn reply(local: Endpoint, inbox: &mut SessionInbox, store: &mut MemoryStore, line: &str) -> String {
    let mut fields = line.split_ascii_whitespace();
    if line.trim_end() == "status" {
        return format!("CHECKPOINT {}", store.saved.map_or(0, |r| r.sequence));
    }
    let (Some("deliver"), Some(session), Some(sender), Some(seq), Some(marker), None) = (
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
    ) else {
        return "ERROR InvalidCommand".into();
    };
    let (Ok(session), Some(role), Ok(sequence), Ok(marker)) = (
        session.parse(),
        role(sender),
        seq.parse::<u32>(),
        marker.parse::<u8>(),
    ) else {
        return "ERROR InvalidCommand".into();
    };
    // The fixture has two rounds. One public byte is its entire payload.
    if !(1..=2).contains(&sequence) {
        return "ERROR UnexpectedSequence".into();
    }
    let receipt = Receipt {
        sequence,
        identity: [marker; 32],
    };
    let delivery = match inbox.receive(Endpoint { session, role }, receipt, store) {
        Ok(Delivery::Accepted) => "ACCEPT",
        Ok(Delivery::Duplicate) => "REPLAY",
        Err(e) => return format!("ERROR {e:?}"),
    };
    // All synthetic outputs are deterministic functions of the committed input.
    match (local.role, sequence) {
        (Role::Hardware, 2) => format!("{delivery} END"),
        (Role::Hardware, _) => format!("{delivery} deliver {session} A 2 {marker}"),
        (Role::Phone, _) => format!("{delivery} deliver {session} B {sequence} {marker}"),
    }
}

/// 解析实验参数并经标准输入输出驱动单个参与方。
///
/// # 入参
///
/// 无。
///
/// # 返回值
///
/// `Result<(), Box<dyn std::error::Error>>`。实验正常结束返回 Ok(())；执行或进程通信失败时返回错误。
fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if !(3..=4).contains(&args.len()) || args[0] != "peer" {
        return Err(USAGE.into());
    }
    let local = Endpoint {
        role: role(&args[1]).ok_or(USAGE)?,
        session: args[2].parse()?,
    };
    let failure = match args.get(3).map(String::as_str) {
        None => None,
        Some("fail-before-write") => Some(WriteError::Unchanged),
        Some("fail-after-write") => Some(WriteError::Indeterminate),
        _ => return Err(USAGE.into()),
    };
    let mut inbox = SessionInbox::new(local);
    let mut store = MemoryStore {
        endpoint: local,
        saved: None,
        failure,
    };
    let mut output = io::stdout().lock();
    match local.role {
        Role::Hardware => writeln!(output, "START deliver {} A 1 17", local.session)?,
        Role::Phone => writeln!(output, "READY")?,
    }
    output.flush()?;
    let mut input = io::stdin().lock();
    let mut line = String::new();
    loop {
        line.clear();
        use std::io::Read;
        if input.by_ref().take(129).read_line(&mut line)? == 0 {
            break;
        }
        if line.len() > 128 || !line.ends_with('\n') {
            return Err("invalid lab frame".into());
        }
        writeln!(output, "{}", reply(local, &mut inbox, &mut store, &line))?;
        output.flush()?;
    }
    Ok(())
}

/// 将协议实验的最终结果映射为进程退出状态。
///
/// # 入参
///
/// 无。
///
/// # 返回值
///
/// `std::process::ExitCode`。成功退出码表示实验完成；执行失败或平台不支持时为失败退出码。
fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            std::process::ExitCode::FAILURE
        }
    }
}
