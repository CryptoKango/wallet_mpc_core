#![cfg(unix)]

use bitcoin::{
    Amount, ScriptBuf, Transaction, TxOut,
    consensus::encode::deserialize_hex,
    hashes::Hash,
    key::TapTweak,
    secp256k1::{Message, Secp256k1, XOnlyPublicKey, schnorr::Signature},
    sighash::{Prevouts, SighashCache, TapSighashType},
};
use std::process::Command;

/// 依据实际花费的前序输出重算 BIP341 key-path sighash。
///
/// # 入参
///
/// - `tx`（`&Transaction`） 当前要构造签名计划或验证签名的交易。
/// - `prevout`（`&TxOut`） 本次花费的前序交易输出。
///
/// # 返回值
///
/// `Message`。按该测试前序输出计算的 BIP341 签名消息。
fn digest(tx: &Transaction, prevout: &TxOut) -> Message {
    let hash = SighashCache::new(tx)
        .taproot_key_spend_signature_hash(
            0,
            &Prevouts::All(std::slice::from_ref(prevout)),
            TapSighashType::Default,
        )
        .unwrap();
    Message::from_digest(hash.to_byte_array())
}

/// 检查 witness 可由只 tweak 一次的输出公钥验证，且签名绑定金额。
///
/// # 入参
///
/// 无。
///
/// # 返回值
///
/// `()`。无返回值；断言失败时测试失败。
#[test]
fn witness_spends_the_once_tweaked_output_and_binds_amounts() {
    let run = Command::new(env!("CARGO_BIN_EXE_frost-taproot-lab"))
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
    let secp = Secp256k1::verification_only();
    let internal: XOnlyPublicKey = field("internal_key=").parse().unwrap();
    let (key, _) = internal.tap_tweak(&secp, None);
    let output = key.to_x_only_public_key();
    assert_eq!(
        output,
        field("output_key=").parse::<XOnlyPublicKey>().unwrap()
    );
    let mut prevout = TxOut {
        value: Amount::from_sat(100_000),
        script_pubkey: ScriptBuf::new_p2tr(&secp, internal, None),
    };
    let mut tx: Transaction = deserialize_hex(field("transaction=")).unwrap();
    assert_eq!(tx.input.len(), 1);
    let witness = &tx.input[0].witness;
    assert_eq!(witness.len(), 1);
    let signature = Signature::from_slice(witness.iter().next().unwrap()).unwrap();
    let message = digest(&tx, &prevout);
    secp.verify_schnorr(&signature, &message, &output).unwrap();
    assert!(
        secp.verify_schnorr(&signature, &message, &internal)
            .is_err()
    );
    let twice = output.tap_tweak(&secp, None).0.to_x_only_public_key();
    assert!(secp.verify_schnorr(&signature, &message, &twice).is_err());
    prevout.value = Amount::from_sat(100_001);
    assert!(
        secp.verify_schnorr(&signature, &digest(&tx, &prevout), &output)
            .is_err()
    );
    prevout.value = Amount::from_sat(100_000);
    tx.output[0].value = Amount::from_sat(99_001);
    assert!(
        secp.verify_schnorr(&signature, &digest(&tx, &prevout), &output)
            .is_err()
    );
}
