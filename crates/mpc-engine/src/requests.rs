//! Volatile requests scoped to one live key group. Retain reservations on abort.
use std::collections::{BTreeMap, btree_map::Entry};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestError {
    DigestConflict,
    Uncertain,
    Full,
}

pub enum RequestStatus<'a, T> {
    Cached(T),
    Fresh(Reservation<'a, T>),
}

pub struct Reservation<'a, T>(&'a mut Option<T>);

impl<T> Reservation<'_, T> {
    /// 将占用的请求槽提交为可重放的公开结果。
    ///
    /// # 入参
    ///
    /// - `self` 按值移入当前实例，调用后所有权已转移。
    /// - `value`（`T`） 该请求已完成并可重放的结果。
    ///
    /// # 返回值
    ///
    /// `()`。无返回值。
    pub fn complete(self, value: T) {
        *self.0 = Some(value);
    }
}

pub struct RequestBook<T> {
    entries: BTreeMap<u128, ([u8; 32], Option<T>)>,
    limit: usize,
}

impl<T: Copy> RequestBook<T> {
    /// 建立指定容量的请求记录表，供一个活动密钥组使用。
    ///
    /// # 入参
    ///
    /// - `limit`（`usize`） 此请求表最多保留的记录数。
    ///
    /// # 返回值
    ///
    /// `Self`。按 limit 限定容量的空请求记录表。
    pub fn new(limit: usize) -> Self {
        Self {
            entries: BTreeMap::new(),
            limit,
        }
    }

    /// 按请求号与摘要识别新请求、已完成重放、占位未决或冲突。
    ///
    /// # 入参
    ///
    /// - `&mut self` 独占借用当前实例。
    /// - `request`（`u128`） 在当前密钥组内标识签名操作的请求号。
    /// - `digest`（`[u8; 32]`） 与请求号绑定的 32 字节摘要，重放时须一致。
    ///
    /// # 返回值
    ///
    /// `Result<RequestStatus<'_, T>, RequestError>`。首次请求返回 Fresh 占位，已完成的相同请求返回 Cached；摘要冲突、占位未决或表满时返回错误。
    pub fn begin(
        &mut self,
        request: u128,
        digest: [u8; 32],
    ) -> Result<RequestStatus<'_, T>, RequestError> {
        let full = self.entries.len() >= self.limit;
        match self.entries.entry(request) {
            Entry::Occupied(entry) => {
                let (original, result) = entry.get();
                if original != &digest {
                    return Err(RequestError::DigestConflict);
                }
                result
                    .map(RequestStatus::Cached)
                    .ok_or(RequestError::Uncertain)
            }
            Entry::Vacant(_) if full => Err(RequestError::Full),
            Entry::Vacant(entry) => {
                let (_, result) = entry.insert((digest, None));
                Ok(RequestStatus::Fresh(Reservation(result)))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 验证中断保留占位，表满仍允许返回已完成请求的旧结果。
    ///
    /// # 入参
    ///
    /// 无。
    ///
    /// # 返回值
    ///
    /// `()`。无返回值；断言失败时测试失败。
    #[test]
    fn interrupted_request_stays_reserved_and_full_book_preserves_replays() {
        let mut book = RequestBook::new(2);
        assert!(matches!(
            book.begin(1, [1; 32]),
            Ok(RequestStatus::Fresh(_))
        ));
        assert!(matches!(
            book.begin(1, [1; 32]),
            Err(RequestError::Uncertain)
        ));
        let Ok(RequestStatus::Fresh(slot)) = book.begin(2, [2; 32]) else {
            panic!("fresh request")
        };
        slot.complete(45);
        assert!(matches!(book.begin(3, [3; 32]), Err(RequestError::Full)));
        assert!(matches!(
            book.begin(2, [3; 32]),
            Err(RequestError::DigestConflict)
        ));
        assert!(matches!(
            book.begin(2, [2; 32]),
            Ok(RequestStatus::Cached(45))
        ));
    }
}

/// 本代最近一次业务签名的持久阶段。已作废的请求号保持占用。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SignPhase {
    Reserved = 1,
    Stored = 2,
    Completed = 3,
    Abandoned = 4,
}
impl SignPhase {
    /// has_result（bool）表示已有验签结果，settled（bool）表示已确认结束。返回唯一对应的 SignPhase。
    pub fn from_record(has_result: bool, settled: bool) -> Self {
        match (has_result, settled) {
            (false, false) => Self::Reserved,
            (true, false) => Self::Stored,
            (true, true) => Self::Completed,
            (false, true) => Self::Abandoned,
        }
    }
    /// self 为当前 SignPhase。返回是否允许用新请求号取代最近记录。
    pub fn terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Abandoned)
    }
}
