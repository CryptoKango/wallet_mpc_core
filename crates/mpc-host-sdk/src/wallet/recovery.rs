//! R1 uses a surviving native endpoint and an independently encrypted lost-role backup.
use super::Wallet;
use crate::backend::{Key, verify};
use crate::diagnostics::{Method, Operation, Phase};
use crate::store::{Rotation, State};
use crate::types::{Descriptor, Error, Result, Stage, Ticket, encode, hash, random};
use ed25519_dalek::{Signer, VerifyingKey};
use mpc_crypto::backup::WrappingKey;
use std::os::unix::net::UnixStream;

impl Wallet {
    /// Call only after local user approval of the actual replacement identity and challenge.
    /// Persist the lock before releasing the signed ticket; exact retries return the same ticket.
    ///
    /// # 入参
    ///
    /// - `&mut self` 独占借用当前实例。
    /// - `expected_epoch`（`u64`） 存活端必须匹配的当前份额代次。
    /// - `replacement`（`[u8; 32]`） 替换设备的 32 字节身份公钥。
    /// - `challenge`（`[u8; 32]`） 替换端为本次恢复生成的新鲜挑战。
    ///
    /// # 返回值
    ///
    /// `Result<Ticket>`。成功返回存活端签署的票据，同一挑战可重取原票据。旧代次、身份不符或恢复冲突时返回错误。
    pub fn authorize_recovery(
        &mut self,
        expected_epoch: u64,
        replacement: [u8; 32],
        challenge: [u8; 32],
    ) -> Result<Ticket> {
        self.issue_recovery(expected_epoch, None, replacement, challenge)
    }
    /// &self 为存活端。返回当前 Recovering 票据的 32 字节承诺，其他阶段或角色返回 State。
    pub fn recovery_id(&self) -> Result<[u8; 32]> {
        let s = self.state()?;
        let rotation = s.rotation.ok_or(Error::State)?;
        if s.stage != Stage::Recovering || rotation.ticket.lost == self.role {
            return Err(Error::State);
        }
        rotation.ticket.commitment()
    }
    /// &mut self 为存活端。经本地再次审批后，以 expected_epoch（u64）及 current（原票据承诺 32 字节）
    /// 作条件，将授权改为 replacement（新身份公钥 32 字节）、challenge（新挑战 32 字节）。
    /// 返回稳定保存的新 Ticket，旧票据、已刷新或提交中均拒绝。
    pub fn replace_recovery(
        &mut self,
        expected_epoch: u64,
        current: [u8; 32],
        replacement: [u8; 32],
        challenge: [u8; 32],
    ) -> Result<Ticket> {
        self.issue_recovery(expected_epoch, Some(current), replacement, challenge)
    }
    /// &mut self 为存活端。核对 expected_epoch（u64）、current（可选 32 字节旧承诺）、
    /// replacement 与 challenge（各 32 字节）。返回签名票据或阶段、身份、存储错误。
    fn issue_recovery(
        &mut self,
        expected_epoch: u64,
        current: Option<[u8; 32]>,
        replacement: [u8; 32],
        challenge: [u8; 32],
    ) -> Result<Ticket> {
        let trace = self.trace(Operation::AuthorizeRecovery, None);
        trace.run(|| {
            let mut s = self.state()?;
            if s.descriptor.epoch != expected_epoch {
                return Err(Error::State);
            }
            self.check_device(&s)?;
            let previous_local = match s.stage {
                Stage::Recovering => {
                    let rotation = s.rotation.take().ok_or(Error::State)?;
                    let previous = rotation.ticket;
                    let previous_id = previous.commitment()?;
                    if previous.lost == self.role
                        || current.is_some_and(|id| id != previous_id)
                        || (previous.replacement != replacement && current.is_none())
                    {
                        return Err(Error::Conflict);
                    }
                    if previous.challenge == challenge {
                        return if previous.replacement == replacement {
                            Ok(previous)
                        } else {
                            Err(Error::Conflict)
                        };
                    }
                    s.journal.revoked.push(previous_id);
                    rotation.previous_local
                }
                Stage::Active if current.is_none() => std::mem::take(&mut s.local),
                _ => return Err(Error::State),
            };
            if s.descriptor.identities.contains(&replacement)
                || VerifyingKey::from_bytes(&replacement)
                    .map_err(|_| Error::Invalid)?
                    .is_weak()
            {
                return Err(Error::Invalid);
            }
            let mut t = Ticket {
                descriptor: s.descriptor.clone(),
                backups: s.hashes,
                lost: self.role.other(),
                replacement,
                challenge,
                signature: Vec::new(),
            };
            let id = t.commitment()?;
            if s.journal.revoked.contains(&id) {
                return Err(Error::Conflict);
            }
            t.signature = self.identity.sign(&id).to_bytes().to_vec();
            s.stage = Stage::Recovering;
            s.rotation = Some(Rotation {
                ticket: t.clone(),
                previous_local,
            });
            self.store.write(&s, &self.identity, &trace)?;
            trace.step(Phase::RecoveryLocked);
            Ok(t)
        })
    }
    /// Import always lands in Recovering. A replacement cannot sign with the imported share.
    ///
    /// # 入参
    ///
    /// - `&mut self` 独占借用当前实例。
    /// - `t`（`&Ticket`） 由存活端签发并绑定替换身份的 R1 票据。
    /// - `backup`（`&[u8]`） 丢失端的备份密文。
    /// - `credential`（`&WrappingKey`） 与该端该代备份对应的高熵恢复凭证。
    ///
    /// # 返回值
    ///
    /// `Result<()>`。成功为 Ok(())，替换端进入 Recovering。票据、挑战、密文或恢复凭证验证失败时返回错误。
    pub fn import_recovery(
        &mut self,
        t: &Ticket,
        backup: &[u8],
        credential: &WrappingKey,
    ) -> Result<()> {
        let trace = self.trace(Operation::ImportRecovery, None);
        trace.run(|| {
            if self.store.read(&self.identity)?.is_some() {
                return Err(Error::State);
            }
            if self.role != t.lost
                || self.identity() != t.replacement
                || self.challenge != t.challenge
            {
                return Err(Error::Unauthorized);
            }
            let d = &t.descriptor;
            let survivor = VerifyingKey::from_bytes(&d.identities[self.role.other().index()])
                .map_err(|_| Error::Invalid)?;
            if survivor.is_weak() {
                return Err(Error::Unauthorized);
            }
            survivor
                .verify_strict(
                    &t.commitment()?,
                    &ed25519_dalek::Signature::from_slice(&t.signature)
                        .map_err(|_| Error::Unauthorized)?,
                )
                .map_err(|_| Error::Unauthorized)?;
            trace.step(Phase::TicketVerified);
            if hash(b"ciphertext", &[backup]) != t.backups[self.role.index()] {
                return Err(Error::Backup);
            }
            trace.step(Phase::RestoringShare);
            trace.step(Phase::Method(Method::KeyOpen));
            let k = Key::open(
                d,
                self.party(d.identities),
                credential,
                &d.binding(self.role, b"backup")?,
                backup,
            )?;
            let local = k.seal(&self.device_key, &d.binding(self.role, b"device")?)?;
            let s = State {
                stage: Stage::Recovering,
                descriptor: d.clone(),
                role: self.role,
                local: Vec::new(),
                backup: backup.to_vec(),
                hashes: t.backups,
                rotation: Some(Rotation {
                    ticket: t.clone(),
                    previous_local: local,
                }),
                last: None,
                journal: Default::default(),
            };
            let next = random()?;
            self.store.write(&s, &self.identity, &trace)?;
            self.challenge = next;
            Ok(())
        })
    }
    /// If a peer lost confirmation before commit, both may repeat refresh from the locked epoch.
    /// Prepared/Active participants instead replay the commit barrier.
    ///
    /// # 入参
    ///
    /// - `&mut self` 独占借用当前实例。
    /// - `socket`（`UnixStream`） 由调用方提供并交给本次操作使用的已连接 Unix 流。
    /// - `new_credential`（`&WrappingKey`） 用于刷新后新一代备份的本端恢复凭证。
    ///
    /// # 返回值
    ///
    /// `Result<Descriptor>`。成功返回公钥保持一致、epoch 增加 1 的新候选描述符。协议、持有性校验或持久化失败返回错误。
    pub fn refresh_recovery(
        &mut self,
        socket: UnixStream,
        new_credential: &WrappingKey,
    ) -> Result<Descriptor> {
        let trace = self.trace(Operation::RefreshRecovery, None);
        trace.run(|| {
            let mut s = self.state()?;
            if !matches!(s.stage, Stage::Recovering | Stage::Candidate) {
                return Err(Error::State);
            }
            let rotation = s.rotation.take().ok_or(Error::State)?;
            let t = &rotation.ticket;
            let old = &t.descriptor;
            trace.step(Phase::Profile {
                code: old.profile as u8,
                epoch: old.epoch,
            });
            let mut roster = old.identities;
            roster[t.lost.index()] = t.replacement;
            let (mut pipe, session) = self.channel(
                socket,
                roster,
                hash(b"refresh", &[&t.commitment()?]),
                &trace,
            )?;
            trace.step(Phase::Method(Method::KeyOpen));
            let k = Key::open(
                old,
                self.party(roster),
                &self.device_key,
                &old.binding(self.role, b"device")?,
                &rotation.previous_local,
            )?;
            trace.step(Phase::RefreshingShares);
            let next = k.refresh(self.party(roster), session, &mut pipe)?;
            let proof = hash(b"refresh-check", &[&session, &old.public_key]);
            let sig = next.sign(
                self.role,
                &proof,
                hash(b"proof-instance", &[&session]),
                &mut pipe,
            )?;
            trace.step(Phase::VerifyingSignature);
            verify(old.profile, &old.public_key, &proof, &sig)?;
            let d = Descriptor {
                generation: session,
                epoch: old.epoch.checked_add(1).ok_or(Error::State)?,
                identities: roster,
                ..old.clone()
            };
            let mut staged = self.stage_key(d.clone(), &next, new_credential, &trace)?;
            staged.rotation = Some(rotation);
            self.store.write(&staged, &self.identity, &trace)?;
            trace.step(Phase::CandidateStored);
            pipe.agree(&encode(&d)?)?;
            Ok(d)
        })
    }
}
