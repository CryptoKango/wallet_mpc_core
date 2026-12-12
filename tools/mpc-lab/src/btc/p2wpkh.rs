//! Single-input native P2WPKH, compressed root key and SIGHASH_ALL.
use bitcoin::{
    CompressedPublicKey, EcdsaSighashType, ScriptBuf, Transaction,
    hashes::Hash,
    secp256k1::{
        Message, Secp256k1,
        ecdsa::{RecoverableSignature, RecoveryId},
    },
    sighash::SighashCache,
};

pub use super::PlanError;
use super::spend::checked_prevout;

pub struct SigningPlan {
    tx: Transaction,
    public: CompressedPublicKey,
    digest: [u8; 32],
}

impl SigningPlan {
    /// Binds the prevout by txid and vout. The caller supplies funding provenance and spending policy.
    ///
    /// # 入参
    ///
    /// - `tx`（`Transaction`） 当前要构造签名计划或验证签名的交易。
    /// - `funding`（`&Transaction`） 包含被花费输出的完整前序交易。
    /// - `public`（`CompressedPublicKey`） 用于校验的预期组公钥。
    ///
    /// # 返回值
    ///
    /// `Result<Self, PlanError>`。成功返回已绑定前序输出的单输入签名计划；交易结构、输出、金额或脚本校验失败返回 PlanError。
    pub fn prepare(
        tx: Transaction,
        funding: &Transaction,
        public: CompressedPublicKey,
    ) -> Result<Self, PlanError> {
        let script = ScriptBuf::new_p2wpkh(&public.wpubkey_hash());
        let prevout = checked_prevout(&tx, funding, &script)?;
        let digest = SighashCache::new(&tx)
            .p2wpkh_signature_hash(
                0,
                &prevout.script_pubkey,
                prevout.value,
                EcdsaSighashType::All,
            )
            .map_err(|_| PlanError::Script)?
            .to_byte_array();
        Ok(Self { tx, public, digest })
    }

    /// 返回已核对前序输出并按 BIP143 计算的签名摘要。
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

    /// 验签并核对恢复出的公钥，再为单输入交易写入 P2WPKH witness。
    ///
    /// # 入参
    ///
    /// - `mut self` 按值移入可变实例。
    /// - `compact`（`&[u8; 64]`） 按 r、s 顺序组成的 64 字节 ECDSA 签名。
    /// - `recovery`（`u8`） 用于恢复公钥的 ECDSA 编号。
    ///
    /// # 返回值
    ///
    /// `Result<Transaction, PlanError>`。成功返回已填入 witness 的交易；签名或公钥校验失败返回 PlanError。
    pub fn finalize(mut self, compact: &[u8; 64], recovery: u8) -> Result<Transaction, PlanError> {
        let id = RecoveryId::from_i32(i32::from(recovery))?;
        let recoverable = RecoverableSignature::from_compact(compact, id)?;
        let signature = recoverable.to_standard();
        let verifier = Secp256k1::verification_only();
        let message = Message::from_digest(self.digest);
        verifier.verify_ecdsa(&message, &signature, &self.public.0)?;
        if verifier.recover_ecdsa(&message, &recoverable)? != self.public.0 {
            return Err(PlanError::Recovery);
        }
        let witness = &mut self.tx.input[0].witness;
        witness.push(bitcoin::ecdsa::Signature::sighash_all(signature).to_vec());
        witness.push(self.public.to_bytes());
        Ok(self.tx)
    }
}
