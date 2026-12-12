use bitcoin::{
    Amount, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, absolute,
    key::TapTweak,
    secp256k1::{Keypair, Message, Secp256k1, SecretKey},
    transaction,
};
use mpc_lab::btc::{PlanError, taproot::SigningPlan};

/// 构造由固定测试密钥控制的空树 Taproot 前序输出与花费交易。
///
/// # 入参
///
/// 无。
///
/// # 返回值
///
/// `(Transaction, Transaction, Keypair)`。依次为待签交易、前序交易和测试 Taproot 密钥对。
fn fixture() -> (Transaction, Transaction, Keypair) {
    let secp = Secp256k1::new();
    let key = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[7; 32]).unwrap());
    let funding = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn::default()],
        output: vec![TxOut {
            value: Amount::from_sat(15_000),
            script_pubkey: ScriptBuf::new_p2tr(&secp, key.x_only_public_key().0, None),
        }],
    };
    let mut tx = funding.clone();
    tx.input[0].previous_output = OutPoint::new(funding.compute_txid(), 0);
    tx.output[0].value = Amount::from_sat(14_000);
    (tx, funding, key)
}

/// 验证准备计划绑定引用的前序输出并要求提供 tweak 前的内部公钥。
///
/// # 入参
///
/// 无。
///
/// # 返回值
///
/// `()`。无返回值；断言失败时测试失败。
#[test]
fn prepare_binds_funding_and_accepts_only_the_internal_key() {
    let (tx, mut funding, key) = fixture();
    let internal = key.x_only_public_key().0;
    let (tweaked, _) = internal.tap_tweak(&Secp256k1::verification_only(), None);
    assert!(matches!(
        SigningPlan::prepare(tx.clone(), &funding, tweaked.to_x_only_public_key()),
        Err(PlanError::WrongKey)
    ));
    let mut extra_input = tx.clone();
    extra_input.input.push(TxIn::default());
    assert!(matches!(
        SigningPlan::prepare(extra_input, &funding, internal),
        Err(PlanError::UnsupportedSpend)
    ));
    funding.output[0].value += Amount::ONE_SAT;
    assert!(matches!(
        SigningPlan::prepare(tx, &funding, internal),
        Err(PlanError::WrongPrevout)
    ));
}

/// 验证安装默认 witness 前会校验输出公钥与签名摘要。
///
/// # 入参
///
/// 无。
///
/// # 返回值
///
/// `()`。无返回值；断言失败时测试失败。
#[test]
fn finalize_checks_output_key_and_digest_before_installing_a_default_witness() {
    let (mut tx, funding, key) = fixture();
    let secp = Secp256k1::new();
    let internal = key.x_only_public_key().0;
    let plan = SigningPlan::prepare(tx.clone(), &funding, internal).unwrap();
    let msg = Message::from_digest(plan.digest());
    let wrong_signature = secp.sign_schnorr_no_aux_rand(&msg, &key);
    assert!(matches!(
        plan.finalize(wrong_signature.as_ref()),
        Err(PlanError::Signature(_))
    ));

    let signature = secp.sign_schnorr_no_aux_rand(&msg, key.tap_tweak(&secp, None).as_keypair());
    let signed = SigningPlan::prepare(tx.clone(), &funding, internal)
        .unwrap()
        .finalize(signature.as_ref())
        .unwrap();
    assert_eq!(signed.input[0].witness.len(), 1);
    assert_eq!(&signed.input[0].witness[0], signature.as_ref());
    tx.output[0].value -= Amount::ONE_SAT;
    let changed = SigningPlan::prepare(tx, &funding, internal).unwrap();
    assert!(matches!(
        changed.finalize(signature.as_ref()),
        Err(PlanError::Signature(_))
    ));
}
