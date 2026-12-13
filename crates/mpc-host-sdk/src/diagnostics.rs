use crate::{Error, Role, Wallet, types::Result};
use mpc_runtime::diagnostics::Failure;
pub use mpc_runtime::diagnostics::{Diagnostics, LogLevel};
pub(crate) use mpc_runtime::diagnostics::{Method, Operation, Phase};

impl Wallet {
    /// Independent log reader for this endpoint, usable while a protocol call is blocked.
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    ///
    /// # 返回值
    ///
    /// `Diagnostics`。与钱包共享同一 FIFO 的独立读取器。
    pub fn diagnostics(&self) -> Diagnostics {
        self.logs.clone()
    }

    /// 将操作类型和可选请求号附加到本端此次调用的所有日志。
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    /// - `op`（`Operation`） 日志所属的钱包操作。
    /// - `request`（`Option<u64>`） 可选的签名请求号，供两端日志对照。
    ///
    /// # 返回值
    ///
    /// `Trace`。继承端点队列并绑定操作与请求号的跟踪上下文。
    pub(crate) fn trace(&self, op: Operation, request: Option<u64>) -> Trace {
        Trace {
            log: self.logs.clone(),
            op,
            request,
        }
    }
}

/// 建立绑定本端角色、初始关闭的诊断队列。
///
/// # 入参
///
/// - `role`（`Role`） 在组内使用的逻辑角色（硬件 A 或手机 B）。
///
/// # 返回值
///
/// `Diagnostics`。绑定本端角色、初始关闭的独立诊断队列。
pub(crate) fn endpoint_log(role: Role) -> Diagnostics {
    Diagnostics::new(Some(role.engine()))
}

#[derive(Clone)]
pub(crate) struct Trace {
    log: Diagnostics,
    op: Operation,
    request: Option<u64>,
}

impl Trace {
    /// 将一个固定类型的阶段写入本端队列，沿用同一操作与请求号。
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    /// - `phase`（`Phase`） 本次操作所处的阶段或固定错误类别。
    ///
    /// # 返回值
    ///
    /// `()`。无返回值。
    pub(crate) fn step(&self, phase: Phase) {
        self.log.record(self.op, phase, self.request);
    }

    /// 记录开始和完成或错误类别，并将操作原始结果交回调用方。
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    /// - `work`（`impl FnOnce() -> Result<T>`） 需要记录开始和结束阶段的同步操作。
    ///
    /// # 返回值
    ///
    /// `Result<T>`。透传闭包的成功值或原错误，同时记录终态。
    pub(crate) fn run<T>(&self, work: impl FnOnce() -> Result<T>) -> Result<T> {
        self.step(Phase::Started);
        let result = work();
        let phase = match &result {
            Ok(_) => Phase::Completed,
            Err(error) => Phase::Failed(match error {
                Error::Invalid => Failure::Invalid,
                Error::State => Failure::State,
                Error::Unauthorized => Failure::Unauthorized,
                Error::Protocol => Failure::Protocol,
                Error::Conflict => Failure::Conflict,
                Error::Backup => Failure::Backup,
                Error::Io(_) => Failure::Io,
                Error::Entropy => Failure::Entropy,
                Error::Timeout => Failure::Timeout,
                Error::Cancelled => Failure::Cancelled,
                Error::Pending => Failure::Pending,
                Error::DeviceKey => Failure::DeviceKey,
                Error::Storage(_) => Failure::Storage,
            }),
        };
        self.step(phase);
        result
    }
}
