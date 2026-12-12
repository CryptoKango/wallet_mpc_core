//! One volatile checkpoint per session on a single participant.
use mpc_engine::{CheckpointStore, Endpoint, Receipt, WriteError};
use std::collections::BTreeMap;

#[derive(Default)]
pub struct MemoryCheckpoints(BTreeMap<u128, (Endpoint, Receipt)>);

impl CheckpointStore for MemoryCheckpoints {
    /// 核对上一条易失检查点后记录新回执；不匹配表示交付结果未决。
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
        if self.0.get(&local.session).copied() != previous.map(|old| (local, old)) {
            return Err(WriteError::Indeterminate);
        }
        self.0.insert(local.session, (local, next));
        Ok(())
    }
}
