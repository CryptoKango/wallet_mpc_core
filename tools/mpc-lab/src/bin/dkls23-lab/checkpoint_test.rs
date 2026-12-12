//! Run the actual upstream DKG with a store that cannot confirm its first write.
use super::relay::Pipe;
use ed25519_dalek::SigningKey;
use futures_executor::block_on;
use mpc_crypto::dkls23::{Participant, Role};
use mpc_engine::{CheckpointStore, Endpoint, Receipt, WriteError};
use mpc_lab::host::rng;
use mpc_runtime::dkls23::{Runtime, RuntimeError};
use std::{cell::Cell, os::unix::net::UnixStream, thread};

struct FailedWrite<'a>(&'a Cell<bool>);
impl CheckpointStore for FailedWrite<'_> {
    /// 模拟首次写入结果未决，记录确实已尝试保存回执。
    ///
    /// # 入参
    ///
    /// - `&mut self` 独占借用当前实例。
    /// - `_`（`Endpoint`） 本次提交的端点（测试桩忽略）。
    /// - `_`（`Option<Receipt>`） 预期前序回执（故障注入桩忽略）。
    /// - `_`（`Receipt`） 新回执（故障注入桩忽略）。
    ///
    /// # 返回值
    ///
    /// `Result<(), WriteError>`。注入写入结果未决的错误，用于验证 DKG 中止路径。
    fn commit(&mut self, _: Endpoint, _: Option<Receipt>, _: Receipt) -> Result<(), WriteError> {
        self.0.set(true);
        Err(WriteError::Indeterminate)
    }
}

/// 验证检查点无法确认时 DKG 中止，重试不会重启同一实例。
///
/// # 入参
///
/// 无。
///
/// # 返回值
///
/// `()`。无返回值；断言失败时测试失败。
#[test]
fn indeterminate_receive_aborts_real_dkg_and_blocks_restart() {
    let (left, right) = UnixStream::pair().unwrap();
    let a = SigningKey::from_bytes(&[1; 32]);
    let b = SigningKey::from_bytes(&[2; 32]);
    let pk_a = a.verifying_key();
    let pk_b = b.verifying_key();
    let attempt = |socket, role, signer, peer| {
        let wrote = Cell::new(false);
        let party = Participant::new(role, signer, peer).unwrap();
        let mut runtime = Runtime::new([3; 32], party, FailedWrite(&wrote));
        let mut pipe = Pipe::new(socket).unwrap();
        let mut rng = rng().unwrap();
        assert!(matches!(
            block_on(runtime.generate(&mut pipe, &mut rng)),
            Err(RuntimeError::Keygen)
        ));
        let sent = pipe.sent;
        assert!(matches!(
            block_on(runtime.generate(&mut pipe, &mut rng)),
            Err(RuntimeError::Uncertain)
        ));
        assert_eq!(sent, pipe.sent);
        wrote.get()
    };
    thread::scope(|scope| {
        let peer = scope.spawn(|| attempt(right, Role::Phone, b, pk_a));
        let local_write = attempt(left, Role::Hardware, a, pk_b);
        assert!(peer.join().unwrap() || local_write);
    });
}
