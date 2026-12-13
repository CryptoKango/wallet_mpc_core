//! Bounded, process-local diagnostic records. Only protocol metadata can be recorded.
use mpc_types::Role;
use std::{
    collections::VecDeque,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU8, Ordering},
    },
    time::Instant,
};

const CAPACITY: usize = 128;

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    Off,
    Info,
    Debug,
}

impl LogLevel {
    /// 映射 ABI 级别编号，未知编号由调用方拒绝。
    ///
    /// # 入参
    ///
    /// - `code`（`u32`） 调用方传入的日志级别编号。
    ///
    /// # 返回值
    ///
    /// `Option<Self>`。0、1、2 分别返回 Some(Off)、Some(Info)、Some(Debug)；其他值返回 None。
    pub fn from_code(code: u32) -> Option<Self> {
        match code {
            0 => Some(Self::Off),
            1 => Some(Self::Info),
            2 => Some(Self::Debug),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub enum Operation {
    Discover,
    Create,
    Commit,
    Backup,
    Sign,
    ReconcileSign,
    AbandonSign,
    AbortCreation,
    ValidateShare,
    ValidatePair,
    ValidateBackup,
    AuthorizeRecovery,
    ImportRecovery,
    RefreshRecovery,
}

#[derive(Debug, Clone, Copy)]
pub enum Failure {
    Invalid,
    State,
    Unauthorized,
    Protocol,
    Conflict,
    Backup,
    Io,
    Entropy,
    Timeout,
    Cancelled,
    Pending,
    DeviceKey,
    Storage,
}

/// Fixed source symbols that can appear in DEBUG records on either endpoint.
#[derive(Clone, Copy)]
pub enum Method {
    DklsGenerate,
    DklsSign,
    DklsRefresh,
    FrostStart,
    FrostAdvance,
    FrostFinish,
    FrostCommit,
    FrostSign,
    FrostAggregate,
    FrostRefresh,
    StoreWrite,
    StageKey,
    CheckBackup,
    KeyOpen,
}

impl std::fmt::Debug for Method {
    /// Emit the source symbol without accepting dynamic method names or filesystem paths.
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    /// - `f`（`&mut std::fmt::Formatter<'_>`） 接收固定方法名的格式化目标。
    ///
    /// # 返回值
    ///
    /// `std::fmt::Result`。写入完成为 Ok(())；格式化目标失败时返回 fmt::Error。
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::DklsGenerate => "dkls23::Participant::generate",
            Self::DklsSign => "dkls23::SigningSession::run",
            Self::DklsRefresh => "dkls23::Candidate::refresh",
            Self::FrostStart => "frost::FirstRound::start",
            Self::FrostAdvance => "frost::FirstRound::advance",
            Self::FrostFinish => "frost::SecondRound::finish",
            Self::FrostCommit => "frost::CandidateKey::commit",
            Self::FrostSign => "frost::CommittedSigner::sign_message",
            Self::FrostAggregate => "frost::SignedRound::finish",
            Self::FrostRefresh => "frost::CandidateKey::refresh",
            Self::StoreWrite => "Store::write",
            Self::StageKey => "Wallet::stage_key",
            Self::CheckBackup => "Wallet::check_backup",
            Self::KeyOpen => "Key::open",
        })
    }
}

#[derive(Debug, Clone, Copy)]
pub enum Phase {
    Started,
    Completed,
    Failed(Failure),
    Supported,
    Unsupported,
    Method(Method),
    ReplayLookup,
    RecoveryLocked,
    TicketVerified,
    Profile { code: u8, epoch: u64 },
    PermitVerified,
    AuthenticatingPeer,
    PeerAuthenticated,
    FrameSent { bytes: u32 },
    FrameReceived { bytes: u32 },
    GeneratingShares,
    CheckingBackup,
    CommitBarrier,
    Active,
    RequestReserved,
    Signing,
    VerifyingSignature,
    RestoringShare,
    RefreshingShares,
    CandidateStored,
}

impl Phase {
    /// 确定事件所需的最低日志级别，方法与协议步骤只在 DEBUG 可见。
    ///
    /// # 入参
    ///
    /// - `self` 按值移入当前实例，调用后所有权已转移。
    ///
    /// # 返回值
    ///
    /// `LogLevel`。允许记录该阶段的最低日志级别。
    fn level(self) -> LogLevel {
        match self {
            Self::Started
            | Self::Completed
            | Self::Failed(_)
            | Self::Supported
            | Self::Unsupported => LogLevel::Info,
            _ => LogLevel::Debug,
        }
    }
}

#[derive(Default)]
struct Queue {
    seq: u64,
    records: VecDeque<String>,
}

struct Inner {
    role: Option<Role>,
    origin: Instant,
    level: AtomicU8,
    queue: Mutex<Queue>,
}

/// Clones read the same FIFO. A slow consumer loses the oldest records.
#[derive(Clone)]
pub struct Diagnostics(Arc<Inner>);

impl Diagnostics {
    /// 为本端建立独立的有界队列和单调计时起点。
    ///
    /// # 入参
    ///
    /// - `role`（`Option<Role>`） 可选的钱包角色，None 表示本机能力查询。
    ///
    /// # 返回值
    ///
    /// `Self`。新建的本地诊断队列，初始级别为 OFF。
    pub fn new(role: Option<Role>) -> Self {
        Self(Arc::new(Inner {
            role,
            origin: Instant::now(),
            level: AtomicU8::new(0),
            queue: Mutex::default(),
        }))
    }

    /// 原子更新过滤级别；关闭时同时清空队列中的旧记录。
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    /// - `level`（`LogLevel`） 日志过滤级别（0 关闭、1 INFO、2 DEBUG）。
    ///
    /// # 返回值
    ///
    /// `()`。无返回值。
    pub fn set_level(&self, level: LogLevel) {
        let mut queue = self.0.queue.lock().unwrap_or_else(|e| e.into_inner());
        self.0.level.store(level as u8, Ordering::Relaxed);
        if level == LogLevel::Off {
            queue.records.clear();
        }
    }

    /// 按级别写入固定字段的记录，满队列淘汰最早一行。
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    /// - `op`（`Operation`） 日志所属的钱包操作。
    /// - `phase`（`Phase`） 本次操作所处的阶段或固定错误类别。
    /// - `request`（`Option<u64>`） 可选的签名请求号，供两端日志对照。
    ///
    /// # 返回值
    ///
    /// `()`。无返回值。
    pub fn record(&self, op: Operation, phase: Phase, request: Option<u64>) {
        let min_level = phase.level() as u8;
        if self.0.level.load(Ordering::Relaxed) < min_level {
            return;
        }
        let mut q = self.0.queue.lock().unwrap_or_else(|e| e.into_inner());
        if self.0.level.load(Ordering::Relaxed) < min_level {
            return;
        }
        let role = match self.0.role {
            Some(Role::Hardware) => "hardware",
            Some(Role::Phone) => "phone",
            None => "local",
        };
        q.seq = q.seq.saturating_add(1);
        let seq = q.seq;
        let ms = self.0.origin.elapsed().as_millis();
        let mut line = format!("seq={seq} ms={ms} role={role} op={op:?} phase={phase:?}");
        if let Some(request) = request {
            use std::fmt::Write;
            let _ = write!(line, " request={request}");
        }
        if q.records.len() == CAPACITY {
            q.records.pop_front();
        }
        q.records.push_back(line);
    }

    /// Pops one UTF-8 line without newline. A short buffer leaves the current record queued.
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    /// - `capacity`（`usize`） 调用方可接收的最大字节数。
    ///
    /// # 返回值
    ///
    /// `Result<Option<String>, usize>`。成功返回 Some(一行 UTF-8 日志)，队列为空返回 None；Err 含所需字节数，记录保留。
    pub fn next_line(&self, capacity: usize) -> Result<Option<String>, usize> {
        let mut q = self.0.queue.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(line) = q.records.front()
            && line.len() > capacity
        {
            return Err(line.len());
        }
        Ok(q.records.pop_front())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 验证级别过滤、容量不足重读、溢出、关闭清空及端点隔离。
    ///
    /// # 入参
    ///
    /// 无。
    ///
    /// # 返回值
    ///
    /// `()`。无返回值；断言失败时测试失败。
    #[test]
    fn bounded_fifo_filters_and_clears_without_crossing_endpoints() {
        let log = Diagnostics::new(Some(Role::Phone));
        let other = Diagnostics::new(Some(Role::Hardware));
        let emit = |phase| log.record(Operation::Sign, phase, Some(47));
        emit(Phase::Started);
        assert_eq!(log.next_line(0), Ok(None));
        log.set_level(LogLevel::Info);
        emit(Phase::Signing);
        emit(Phase::Failed(Failure::Unauthorized));
        let required = log.next_line(0).unwrap_err();
        assert_eq!(log.next_line(required - 1), Err(required));
        let line = log.next_line(required).unwrap().unwrap();
        assert!(line.starts_with("seq=1 ms="));
        assert!(line.ends_with("role=phone op=Sign phase=Failed(Unauthorized) request=47"));
        assert_eq!(log.next_line(0), Ok(None));
        log.set_level(LogLevel::Debug);
        for _ in 0..=CAPACITY {
            emit(Phase::Signing);
        }
        assert!(log.next_line(256).unwrap().unwrap().starts_with("seq=3 "));
        assert_eq!(other.next_line(0), Ok(None));
        log.set_level(LogLevel::Off);
        assert_eq!(log.next_line(0), Ok(None));
    }
}
