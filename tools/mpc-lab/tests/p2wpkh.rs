use bitcoin::{
    Amount, CompressedPublicKey, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, absolute,
    secp256k1::{Message, Secp256k1, SecretKey},
    transaction,
};
use mpc_lab::btc::p2wpkh::{PlanError, SigningPlan};

/// 构造可复现的前序交易、待签交易和合成签名密钥。
///
/// # 入参
///
/// 无。
///
/// # 返回值
///
/// `(Transaction, Transaction, CompressedPublicKey, SecretKey)`。依次为待签交易、前序交易、压缩公钥和测试私钥。
fn fixtures() -> (Transaction, Transaction, CompressedPublicKey, SecretKey) {
    let secret = SecretKey::from_slice(&[7; 32]).unwrap();
    let key = CompressedPublicKey(secret.public_key(&Secp256k1::new()));
    let funding = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn::default()],
        output: vec![TxOut {
            value: Amount::from_sat(2500),
            script_pubkey: ScriptBuf::new_p2wpkh(&key.wpubkey_hash()),
        }],
    };
    let mut spend = funding.clone();
    spend.input[0].previous_output = OutPoint::new(funding.compute_txid(), 0);
    spend.output[0].value = Amount::from_sat(2000);
    (spend, funding, key, secret)
}

/// 验证错误前序引用、错误公钥以及超额花费在准备阶段受到拒绝。
///
/// # 入参
///
/// 无。
///
/// # 返回值
///
/// `()`。无返回值；断言失败时测试失败。
#[test]
fn rejects_wrong_funding_reference_wrong_key_and_overspend() {
    let (mut tx, funding, key, _) = fixtures();
    let other = SecretKey::from_slice(&[8; 32]).unwrap();
    let other_key = CompressedPublicKey(other.public_key(&Secp256k1::new()));
    assert!(matches!(
        SigningPlan::prepare(tx.clone(), &funding, other_key),
        Err(PlanError::WrongKey)
    ));
    tx.input[0].previous_output.vout = 1;
    assert!(matches!(
        SigningPlan::prepare(tx.clone(), &funding, key),
        Err(PlanError::WrongPrevout)
    ));
    tx.input[0].previous_output.vout = 0;
    assert!(matches!(
        SigningPlan::prepare(tx.clone(), &tx, key),
        Err(PlanError::WrongPrevout)
    ));
    tx.output[0].value = Amount::from_sat(2501);
    assert!(matches!(
        SigningPlan::prepare(tx, &funding, key),
        Err(PlanError::Amount)
    ));
}

/// 验证已有 witness 的输入及错误恢复编号均无法完成签名计划。
///
/// # 入参
///
/// 无。
///
/// # 返回值
///
/// `()`。无返回值；断言失败时测试失败。
#[test]
fn rejects_already_signed_inputs_and_incorrect_recovery_id() {
    let (tx, funding, key, secret) = fixtures();
    let plan = SigningPlan::prepare(tx.clone(), &funding, key).unwrap();
    let sig =
        Secp256k1::new().sign_ecdsa_recoverable(&Message::from_digest(plan.digest()), &secret);
    let (id, compact) = sig.serialize_compact();
    let recovery = id.to_i32() as u8;
    assert!(matches!(
        plan.finalize(&compact, recovery ^ 1),
        Err(PlanError::Recovery)
    ));
    let signed = SigningPlan::prepare(tx, &funding, key)
        .unwrap()
        .finalize(&compact, recovery)
        .unwrap();
    assert!(matches!(
        SigningPlan::prepare(signed, &funding, key),
        Err(PlanError::UnsupportedSpend)
    ));
}
