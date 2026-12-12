use bitcoin::{CompressedPublicKey, ScriptBuf};
use mpc_lab::btc::p2wpkh::{PlanError, SigningPlan};
use mpc_lab::host::btc::single_input_spend;

/// 构造支付给组公钥的 P2WPKH 测试输出，并准备单输入签名计划。
///
/// # 入参
///
/// - `key`（`CompressedPublicKey`） 控制前序 P2WPKH 输出的压缩组公钥。
/// - `vout`（`u32`） 前序交易中被花费输出的索引。
///
/// # 返回值
///
/// `Result<SigningPlan, PlanError>`。成功返回相应输出的 P2WPKH 签名计划；构造或输出校验失败返回 PlanError。
pub fn fixture(key: CompressedPublicKey, vout: u32) -> Result<SigningPlan, PlanError> {
    let (tx, funding) = single_input_spend(ScriptBuf::new_p2wpkh(&key.wpubkey_hash()), vout);
    SigningPlan::prepare(tx, &funding, key)
}
