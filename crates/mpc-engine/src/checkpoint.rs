use crate::message::{Endpoint, Receipt};

pub trait CheckpointStore {
    /// Compare the endpoint's stored receipt with previous and replace it with next.
    /// Return success only after commit. A conflict or indeterminate write must
    /// return Indeterminate, even if the new value might already be visible.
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
    ) -> Result<(), WriteError>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteError {
    Unchanged,
    Indeterminate,
}
