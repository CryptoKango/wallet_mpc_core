use bitcoin::{Amount, Script, Transaction, TxOut, secp256k1};

#[derive(Debug, thiserror::Error)]
pub enum PlanError {
    #[error("expected one unsigned native input and at least one output")]
    UnsupportedSpend,
    #[error("previous transaction does not supply the referenced output")]
    WrongPrevout,
    #[error("previous output does not pay the group key")]
    WrongKey,
    #[error("transaction amounts exceed available funds or Bitcoin's money range")]
    Amount,
    #[error("invalid Bitcoin signing script or sighash context")]
    Script,
    #[error("invalid transaction signature: {0}")]
    Signature(#[from] secp256k1::Error),
    #[error("recovered public key differs from group key")]
    Recovery,
}

/// 检查单输入交易、前序输出、锁定脚本及可用金额，返回可信的 sighash 输入。
///
/// # 入参
///
/// - `tx`（`&Transaction`） 当前要构造签名计划或验证签名的交易。
/// - `funding`（`&'a Transaction`） 包含被花费输出的完整前序交易。
/// - `expected_script`（`&Script`） 前序输出应当使用的锁定脚本。
///
/// # 返回值
///
/// `Result<&'a TxOut, PlanError>`。成功返回借用自 funding 的对应 TxOut；引用、脚本、金额或输入结构无效时返回 PlanError。
pub(super) fn checked_prevout<'a>(
    tx: &Transaction,
    funding: &'a Transaction,
    expected_script: &Script,
) -> Result<&'a TxOut, PlanError> {
    let [input] = tx.input.as_slice() else {
        return Err(PlanError::UnsupportedSpend);
    };
    if !input.script_sig.is_empty() || !input.witness.is_empty() || tx.output.is_empty() {
        return Err(PlanError::UnsupportedSpend);
    }
    let outpoint = input.previous_output;
    if funding.compute_txid() != outpoint.txid {
        return Err(PlanError::WrongPrevout);
    }
    let prevout = funding
        .output
        .get(outpoint.vout as usize)
        .ok_or(PlanError::WrongPrevout)?;
    if prevout.script_pubkey.as_script() != expected_script {
        return Err(PlanError::WrongKey);
    }
    let total = tx
        .output
        .iter()
        .try_fold(Amount::ZERO, |sum, output| sum.checked_add(output.value))
        .ok_or(PlanError::Amount)?;
    if prevout.value > Amount::MAX_MONEY || total > prevout.value {
        return Err(PlanError::Amount);
    }
    Ok(prevout)
}
