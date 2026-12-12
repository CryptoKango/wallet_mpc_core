//! Single-input native P2TR key-path plan, empty script tree and SIGHASH_DEFAULT.
use super::{PlanError, spend::checked_prevout};
use bitcoin::{
    ScriptBuf, Transaction,
    hashes::Hash,
    key::{TapTweak, TweakedPublicKey},
    secp256k1::{Message, Secp256k1, XOnlyPublicKey, schnorr::Signature},
    sighash::{Prevouts, SighashCache, TapSighashType},
};

pub struct SigningPlan {
    tx: Transaction,
    output_key: TweakedPublicKey,
    digest: [u8; 32],
}

impl SigningPlan {
    /// Supply the pre-tweak internal key from the group's DKG transcript.
    /// The caller establishes funding provenance and approves the spending policy.
    ///
    /// # 入参
    ///
    /// - `tx`（`Transaction`） 当前要构造签名计划或验证签名的交易。
    /// - `funding`（`&Transaction`） 包含被花费输出的完整前序交易。
    /// - `internal_key`（`XOnlyPublicKey`） TapTweak 前的内部 x-only 组公钥。
    ///
    /// # 返回值
    ///
    /// `Result<Self, PlanError>`。成功返回已绑定前序输出的单输入签名计划；交易结构、输出、金额或脚本校验失败返回 PlanError。
    pub fn prepare(
        tx: Transaction,
        funding: &Transaction,
        internal_key: XOnlyPublicKey,
    ) -> Result<Self, PlanError> {
        let (output_key, _) = internal_key.tap_tweak(&Secp256k1::verification_only(), None);
        let script = ScriptBuf::new_p2tr_tweaked(output_key);
        let prevout = checked_prevout(&tx, funding, &script)?;
        let digest = SighashCache::new(&tx)
            .taproot_key_spend_signature_hash(
                0,
                &Prevouts::All(std::slice::from_ref(prevout)),
                TapSighashType::Default,
            )
            .map_err(|_| PlanError::Script)?
            .to_byte_array();
        Ok(Self {
            tx,
            output_key,
            digest,
        })
    }

    /// 返回已绑定前序输出与金额的 Taproot key-path 签名摘要。
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    ///
    /// # 返回值
    ///
    /// `[u8; 32]`。该计划绑定的 32 字节交易签名摘要。
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }

    /// 用输出公钥验证 Schnorr 签名，再写入 SIGHASH_DEFAULT 的 witness。
    ///
    /// # 入参
    ///
    /// - `mut self` 按值移入可变实例。
    /// - `signature`（`&[u8; 64]`） 64 字节 BIP340 签名。
    ///
    /// # 返回值
    ///
    /// `Result<Transaction, PlanError>`。成功返回已填入 witness 的交易；签名或公钥校验失败返回 PlanError。
    pub fn finalize(mut self, signature: &[u8; 64]) -> Result<Transaction, PlanError> {
        Secp256k1::verification_only().verify_schnorr(
            &Signature::from_slice(signature)?,
            &Message::from_digest(self.digest),
            &self.output_key.to_x_only_public_key(),
        )?;
        self.tx.input[0].witness.push(signature);
        Ok(self.tx)
    }
}
