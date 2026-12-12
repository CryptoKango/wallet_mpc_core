#![cfg(unix)]

use bitcoin::{
    Amount, CompressedPublicKey, EcdsaSighashType, ScriptBuf, Transaction,
    consensus::encode::deserialize_hex,
    hashes::Hash,
    secp256k1::{
        Message, Secp256k1,
        ecdsa::{RecoverableSignature, RecoveryId},
    },
    sighash::SighashCache,
};
use std::process::Command;

/// 验证双进程生成的 P2WPKH 交易见证及恢复编号均绑定同一组公钥。
///
/// # 入参
///
/// 无。
///
/// # 返回值
///
/// `()`。无返回值；断言失败时测试失败。
#[test]
fn p2wpkh_witness_and_recovery_bind_the_group_key_and_spend() {
    let run = Command::new(env!("CARGO_BIN_EXE_dkls23-lab"))
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    let log = String::from_utf8(run.stdout).unwrap();
    let field = |prefix: &str| {
        log.lines()
            .find_map(|line| line.strip_prefix(prefix))
            .unwrap()
    };
    let pk: CompressedPublicKey = field("public_key=").parse().unwrap();
    let decode = |rid, raw| {
        let id = RecoveryId::from_i32(field(rid).parse().unwrap()).unwrap();
        let tx: Transaction = deserialize_hex(field(raw)).unwrap();
        (tx, id)
    };
    let (first, id1) = decode("recovery_id=", "transaction=");
    let (second, id2) = decode("second_recovery_id=", "second_transaction=");
    assert_ne!(
        first.input[0].previous_output,
        second.input[0].previous_output
    );
    let r1 = check_signature(pk, first, id1);
    let r2 = check_signature(pk, second, id2);
    assert_ne!(r1, r2, "two signing sessions produced the same ECDSA r");
}

/// 从实验交易取出签名并独立检查其 sighash 及公钥恢复结果。
///
/// # 入参
///
/// - `pk`（`CompressedPublicKey`） 预期控制 P2WPKH 输出的组公钥。
/// - `tx`（`Transaction`） 当前要构造签名计划或验证签名的交易。
/// - `rid`（`RecoveryId`） 签名返回的 ECDSA 公钥恢复编号。
///
/// # 返回值
///
/// `[u8; 32]`。验签后返回 ECDSA 签名的 32 字节 r 分量，以便比较两次签名。
fn check_signature(pk: CompressedPublicKey, tx: Transaction, rid: RecoveryId) -> [u8; 32] {
    assert_eq!(tx.input.len(), 1);
    let witness = &tx.input[0].witness;
    assert_eq!(witness.len(), 2);
    assert_eq!(witness[1], pk.to_bytes());
    let sig = bitcoin::ecdsa::Signature::from_slice(&witness[0]).unwrap();
    assert_eq!(sig.sighash_type, EcdsaSighashType::All);
    let secp = Secp256k1::verification_only();
    let script = ScriptBuf::new_p2wpkh(&pk.wpubkey_hash());
    let digest = |tx: &Transaction, sats| {
        Message::from_digest(
            SighashCache::new(tx)
                .p2wpkh_signature_hash(0, &script, Amount::from_sat(sats), sig.sighash_type)
                .unwrap()
                .to_byte_array(),
        )
    };
    let message = digest(&tx, 100_000);
    secp.verify_ecdsa(&message, &sig.signature, &pk.0).unwrap();
    let rs = RecoverableSignature::from_compact(&sig.signature.serialize_compact(), rid).unwrap();
    assert_eq!(secp.recover_ecdsa(&message, &rs).unwrap(), pk.0);
    assert!(
        secp.verify_ecdsa(&digest(&tx, 100_001), &sig.signature, &pk.0)
            .is_err()
    );
    let mut changed = tx;
    changed.output[0].value += Amount::ONE_SAT;
    assert!(
        secp.verify_ecdsa(&digest(&changed, 100_000), &sig.signature, &pk.0)
            .is_err()
    );
    sig.signature.serialize_compact()[..32].try_into().unwrap()
}
