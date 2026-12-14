use super::{SessionRelay, envelope::role_byte};
use mpc_engine::{CheckpointStore, Endpoint, Receipt, Role, WriteError};

#[derive(Default)]
struct Store(Option<Receipt>);
impl CheckpointStore for Store {
    /// 在模拟存储中记录可比较的前后检查点。
    ///
    /// # 入参
    ///
    /// - `&mut self` 独占借用当前实例。
    /// - `_`（`Endpoint`） 本次提交的端点（测试桩忽略）。
    /// - `previous`（`Option<Receipt>`） 预期的上一条回执，首次提交时为 None。
    /// - `next`（`Receipt`） 拟提交的新接收回执。
    ///
    /// # 返回值
    ///
    /// `Result<(), WriteError>`。提交确认时返回 Ok(())；失败结果区分未写入与写入未决。
    fn commit(
        &mut self,
        _: Endpoint,
        previous: Option<Receipt>,
        next: Receipt,
    ) -> Result<(), WriteError> {
        assert_eq!(self.0, previous);
        self.0 = Some(next);
        Ok(())
    }
}

/// 用测试会话、角色和序号构造一条未经解析的中继帧。
///
/// # 入参
///
/// - `session`（`[u8; 32]`） 绑定当前双端协议的 32 字节会话标识。
/// - `sender`（`Role`） 发送本条消息的端点或角色。
/// - `seq`（`u32`） 中继帧的接收序号。
/// - `data`（`&[u8]`） 用于构造测试帧的载荷。
///
/// # 返回值
///
/// `Vec<u8>`。含会话、角色、序号和测试载荷的中继帧。
fn frame(session: [u8; 32], sender: Role, seq: u32, data: &[u8]) -> Vec<u8> {
    [
        session.as_slice(),
        &[role_byte(sender)],
        &seq.to_be_bytes(),
        data,
    ]
    .concat()
}

/// 验证已提交的合法有序帧只交付一次，冲突与错序受到拒绝。
///
/// # 入参
///
/// 无。
///
/// # 返回值
///
/// `()`。无返回值。
#[test]
fn only_a_committed_in_order_peer_frame_is_delivered_once() {
    let session = [7; 32];
    let mut store = Store::default();
    let mut relay = SessionRelay::new((), session, Role::Hardware, &mut store);
    let original = frame(session, Role::Phone, 1, &[42]);
    assert_eq!(relay.accept(original.clone()), Some(Ok(vec![42])));
    assert_eq!(relay.accept(original), None);
    assert_eq!(
        relay.accept(frame(session, Role::Phone, 1, &[43])),
        Some(Err(()))
    );
    assert_eq!(
        relay.accept(frame(session, Role::Hardware, 2, &[44])),
        Some(Err(()))
    );
    assert_eq!(
        relay.accept(frame(session, Role::Phone, 3, &[44])),
        Some(Err(()))
    );
    let mut other = session;
    other[31] ^= 1;
    assert_eq!(
        relay.accept(frame(other, Role::Phone, 2, &[44])),
        Some(Err(()))
    );
    assert_eq!(store.0.unwrap().sequence, 1);
}
