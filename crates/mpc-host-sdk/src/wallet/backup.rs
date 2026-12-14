use super::Wallet;
use crate::backend::Key;
use crate::diagnostics::{Method, Operation, Phase, Trace};
use crate::store::State;
use crate::types::{Descriptor, Error, Result, Stage, hash};
use mpc_crypto::backup::WrappingKey;

impl Wallet {
    /// 读取当前代的备份密文，供宿主独立保存和读回。
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    ///
    /// # 返回值
    ///
    /// `Result<Vec<u8>>`。成功返回本端当前代的完整备份密文；恢复中、已中止或本地状态不可用时返回错误。
    pub fn backup(&self) -> Result<Vec<u8>> {
        let trace = self.trace(Operation::Backup, None);
        trace.run(|| {
            let state = self.state()?;
            if matches!(state.stage, Stage::Aborted | Stage::Recovering) {
                return Err(Error::State);
            }
            Ok(state.backup)
        })
    }
    /// Verify the retrieved ciphertext against the durable descriptor and local role without changing state.
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    /// - `readback`（`&[u8]`） 从备份介质实际读回的本端完整密文。
    /// - `credential`（`&WrappingKey`） 与该端该代备份对应的高熵恢复凭证。
    ///
    /// # 返回值
    ///
    /// `Result<Descriptor>`。成功返回该备份对应的组描述符；摘要、凭证或绑定校验失败时返回错误。
    pub fn validate_backup(&self, readback: &[u8], credential: &WrappingKey) -> Result<Descriptor> {
        let trace = self.trace(Operation::ValidateBackup, None);
        trace.run(|| {
            let state = self.state()?;
            trace.step(Phase::CheckingBackup);
            self.check_backup(&state, readback, credential, &trace)?;
            Ok(state.descriptor)
        })
    }
    /// 先验证读回密文摘要，再以恢复凭证和角色绑定值验证备份内容。
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    /// - `s`（`&State`） 当前端点的持久化状态记录。
    /// - `readback`（`&[u8]`） 从备份介质实际读回的本端完整密文。
    /// - `credential`（`&WrappingKey`） 与该端该代备份对应的高熵恢复凭证。
    /// - `trace`（`&Trace`） 关联当前端点、操作及请求号的诊断上下文。
    ///
    /// # 返回值
    ///
    /// `Result<()>`。成功为 Ok(())。当前状态不允许校验，或密文摘要、解封凭证及组信息不匹配时返回错误。
    pub(super) fn check_backup(
        &self,
        s: &State,
        readback: &[u8],
        credential: &WrappingKey,
        trace: &Trace,
    ) -> Result<()> {
        trace.step(Phase::Method(Method::CheckBackup));
        if matches!(s.stage, Stage::Recovering | Stage::Aborted) {
            return Err(Error::State);
        }
        let d = &s.descriptor;
        if hash(b"ciphertext", &[readback]) != s.hashes[self.role.index()] {
            return Err(Error::Backup);
        }
        trace.step(Phase::Method(Method::KeyOpen));
        Key::open(
            d,
            self.party(d.identities),
            credential,
            &d.binding(self.role, b"backup")?,
            readback,
        )?;
        Ok(())
    }
}
