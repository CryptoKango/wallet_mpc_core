//! Synthetic two-output funding transaction and a spend of the requested output.
use bitcoin::{
    Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness, absolute, transaction,
};

/// 生成双输出的合成前序交易和花费指定输出的单输入交易。
///
/// # 入参
///
/// - `script`（`ScriptBuf`） 合成前序输出使用的锁定脚本。
/// - `vout`（`u32`） 前序交易中被花费输出的索引。
///
/// # 返回值
///
/// `(Transaction, Transaction)`。依次为待签交易和提供其前序输出的合成交易。
pub fn single_input_spend(script: ScriptBuf, vout: u32) -> (Transaction, Transaction) {
    let output = TxOut {
        value: Amount::from_sat(100_000),
        script_pubkey: script,
    };
    let funding = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::from_bytes(vec![1, 1]),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![output.clone(), output.clone()],
    };
    let tx = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(funding.compute_txid(), vout),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(99_000 + u64::from(vout)),
            ..output
        }],
    };
    (tx, funding)
}
