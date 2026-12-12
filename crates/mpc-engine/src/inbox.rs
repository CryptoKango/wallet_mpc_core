use crate::checkpoint::{CheckpointStore, WriteError};
use crate::message::{Endpoint, Receipt};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Delivery {
    Accepted,
    Duplicate,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReceiveError {
    WrongSession,
    WrongSender,
    UnexpectedSequence,
    ConflictingDuplicate,
    StoreUnchanged,
    ReconciliationRequired,
}

pub struct SessionInbox {
    local: Endpoint,
    last: Option<Receipt>,
    reconciliation_required: bool,
}

impl SessionInbox {
    /// Starts a fresh inbox. The store must reject an existing checkpoint on first commit.
    ///
    /// # 入参
    ///
    /// - `local`（`Endpoint`） 本端的会话标识与角色。
    ///
    /// # 返回值
    ///
    /// `Self`。绑定本端会话和角色的新接收状态机。
    pub fn new(local: Endpoint) -> Self {
        Self {
            local,
            last: None,
            reconciliation_required: false,
        }
    }

    /// Only an Accepted result permits a new effect. An exact retry of the most
    /// recent message may replay its already committed response.
    ///
    /// # 入参
    ///
    /// - `&mut self` 独占借用当前实例。
    /// - `sender`（`Endpoint`） 发送本条消息的端点或角色。
    /// - `incoming`（`Receipt`） 入站消息的序号与身份摘要。
    /// - `store`（`&mut impl CheckpointStore`） 保存和核对接收回执的检查点存储。
    ///
    /// # 返回值
    ///
    /// `Result<Delivery, ReceiveError>`。成功区分首次交付与已收重复帧；身份、序号或检查点错误时拒绝交付。
    pub fn receive(
        &mut self,
        sender: Endpoint,
        incoming: Receipt,
        store: &mut impl CheckpointStore,
    ) -> Result<Delivery, ReceiveError> {
        if self.reconciliation_required {
            return Err(ReceiveError::ReconciliationRequired);
        }
        if sender.session != self.local.session {
            return Err(ReceiveError::WrongSession);
        }
        if sender.role == self.local.role {
            return Err(ReceiveError::WrongSender);
        }
        if let Some(last) = self.last
            && incoming.sequence == last.sequence
        {
            return if incoming == last {
                Ok(Delivery::Duplicate)
            } else {
                Err(ReceiveError::ConflictingDuplicate)
            };
        }
        let sequence = self.last.map_or(0, |last| last.sequence);
        if sequence.checked_add(1) != Some(incoming.sequence) {
            return Err(ReceiveError::UnexpectedSequence);
        }
        match store.commit(self.local, self.last, incoming) {
            Ok(()) => {
                self.last = Some(incoming);
                Ok(Delivery::Accepted)
            }
            Err(WriteError::Unchanged) => Err(ReceiveError::StoreUnchanged),
            Err(WriteError::Indeterminate) => {
                self.reconciliation_required = true;
                Err(ReceiveError::ReconciliationRequired)
            }
        }
    }
}
