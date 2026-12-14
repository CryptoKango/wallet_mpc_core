use super::Wallet;
use crate::diagnostics::{Operation, Phase};
use crate::types::{Error, Result, Stage, encode, hash};
use mpc_crypto::backup::WrappingKey;
use std::os::unix::net::UnixStream;

impl Wallet {
    /// Both clients supply the exact remotely read-back bytes for their own backup.
    /// Prepared/Active endpoints may replay this barrier after a disconnect.
    ///
    /// # 入参
    ///
    /// - `&mut self` 独占借用当前实例。
    /// - `socket`（`UnixStream`） 由调用方提供并交给本次操作使用的已连接 Unix 流。
    /// - `readback`（`&[u8]`） 从备份介质实际读回的本端完整密文。
    /// - `credential`（`&WrappingKey`） 与该端该代备份对应的高熵恢复凭证。
    ///
    /// # 返回值
    ///
    /// `Result<()>`。成功为 Ok(())，表示本端已持久化 Active 并完成最后一轮确认。连接中断时可能已部分提交，调用方应先对账。
    pub fn commit(
        &mut self,
        socket: UnixStream,
        readback: &[u8],
        credential: &WrappingKey,
    ) -> Result<()> {
        let trace = self.trace(Operation::Commit, None);
        trace.run(|| {
            let mut s = self.state()?;
            if matches!(s.stage, Stage::Recovering | Stage::Aborted) {
                return Err(Error::State);
            }
            let d = &s.descriptor;
            trace.step(Phase::CheckingBackup);
            self.check_device(&s)?;
            self.check_backup(&s, readback, credential, &trace)?;
            let (mut pipe, _) = self.channel(
                socket,
                d.identities,
                hash(b"commit", &[&encode(d)?]),
                &trace,
            )?;
            // Once our backup hash is sent, the peer may persist Prepared.
            // Mark the point of no local abort before allowing that message out.
            if s.stage == Stage::Candidate && !s.journal.commit_started {
                s.journal.commit_started = true;
                self.store.write(&s, &self.identity, &trace)?;
            }
            let peer_hash: [u8; 32] = pipe
                .exchange(&s.hashes[self.role.index()])?
                .as_slice()
                .try_into()
                .map_err(|_| Error::Protocol)?;
            if s.stage != Stage::Candidate && peer_hash != s.hashes[self.role.other().index()] {
                return Err(Error::Conflict);
            }
            s.hashes[self.role.other().index()] = peer_hash;
            if s.stage == Stage::Candidate {
                s.stage = Stage::Prepared;
                self.store.write(&s, &self.identity, &trace)?;
            }
            trace.step(Phase::CommitBarrier);
            pipe.agree(&hash(
                b"prepared",
                &[&encode(&s.descriptor)?, &s.hashes[0], &s.hashes[1]],
            ))?;
            s.stage = Stage::Active;
            s.rotation = None;
            self.store.write(&s, &self.identity, &trace)?;
            trace.step(Phase::Active);
            pipe.agree(b"committed")?;
            Ok(())
        })
    }
}
