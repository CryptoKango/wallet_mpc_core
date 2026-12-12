use mpc_crypto::ed25519::FirstRound;
use rand_core::OsRng;

/// 验证另一场 DKG 的第二轮消息无法生成当前会话的候选份额。
///
/// # 入参
///
/// 无。
///
/// # 返回值
///
/// `()`。无返回值；断言失败时测试失败。
#[test]
fn round_two_from_another_run_does_not_create_a_candidate() {
    let (a, a1) = FirstRound::start(1, &mut OsRng).unwrap();
    let (_, b1) = FirstRound::start(2, &mut OsRng).unwrap();
    let (a, _) = a.advance(&b1).unwrap();
    let (foreign_b, _) = FirstRound::start(2, &mut OsRng).unwrap();
    let (_, unrelated_package) = foreign_b.advance(&a1).unwrap();
    assert!(a.finish(&unrelated_package).is_err());
}

/// 验证本端广播回送时不能充当另一角色的第一轮输入。
///
/// # 入参
///
/// 无。
///
/// # 返回值
///
/// `()`。无返回值；断言失败时测试失败。
#[test]
fn reject_own_round_one_broadcast_as_the_peer() {
    let (a, a1) = FirstRound::start(1, &mut OsRng).unwrap();
    assert!(a.advance(&a1).is_err());
}
