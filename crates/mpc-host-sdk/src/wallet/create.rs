use super::Wallet;
use crate::backend::Key;
use crate::diagnostics::{Method, Operation, Phase, Trace};
use crate::store::State;
use crate::types::{Descriptor, Error, Permit, Result, Stage, encode, hash, random};
use mpc_crypto::backup::WrappingKey;
use std::os::unix::net::UnixStream;
use std::time::{SystemTime, UNIX_EPOCH};

impl Wallet {
    /// 验证候选包并分别生成设备密文和备份密文，交由调用方持久化。
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    /// - `d`（`Descriptor`） 包含组公钥、角色身份和代次的描述符。
    /// - `k`（`&Key`） 本端待验证和封装的候选协议包。
    /// - `recovery`（`&WrappingKey`） 本端独立的高熵备份封装凭证。
    /// - `trace`（`&Trace`） 关联当前端点、操作及请求号的诊断上下文。
    ///
    /// # 返回值
    ///
    /// `Result<State>`。成功返回含本机密文和备份密文的候选状态；包校验、公钥比对或封装失败时返回错误。
    pub(super) fn stage_key(
        &self,
        d: Descriptor,
        k: &Key,
        recovery: &WrappingKey,
        trace: &Trace,
    ) -> Result<State> {
        trace.step(Phase::Method(Method::StageKey));
        k.validate(self.role)?;
        if k.public()? != d.public_key {
            return Err(Error::Protocol);
        }
        let backup = k.seal(recovery, &d.binding(self.role, b"backup")?)?;
        let local = k.seal(&self.device_key, &d.binding(self.role, b"device")?)?;
        let mut hashes = [[0; 32]; 2];
        hashes[self.role.index()] = hash(b"ciphertext", &[&backup]);
        Ok(State {
            stage: Stage::Candidate,
            role: self.role,
            descriptor: d,
            local,
            backup,
            hashes,
            rotation: None,
            last: None,
            journal: Default::default(),
        })
    }
    /// 验证创建许可与对端身份，完成 DKG 后将两端确认的组信息写为候选状态。
    ///
    /// # 入参
    ///
    /// - `&mut self` 独占借用当前实例。
    /// - `socket`（`UnixStream`） 由调用方提供并交给本次操作使用的已连接 Unix 流。
    /// - `permit`（`&Permit`） 绑定配置、双方身份、挑战和有效期的创建许可。
    /// - `signature`（`&[u8; 64]`） 签发方对许可承诺的 64 字节 Ed25519 签名。
    /// - `recovery`（`&WrappingKey`） 本端独立的高熵备份封装凭证。
    ///
    /// # 返回值
    ///
    /// `Result<Descriptor>`。双方确认候选落盘后返回公开描述符。许可、状态、协议或存储失败返回错误，回执丢失需查询双方状态。
    pub fn create(
        &mut self,
        socket: UnixStream,
        permit: &Permit,
        signature: &[u8; 64],
        recovery: &WrappingKey,
    ) -> Result<Descriptor> {
        let trace = self.trace(Operation::Create, None);
        trace.run(|| {
            if self
                .store
                .read(&self.identity)?
                .is_some_and(|s| s.stage != Stage::Aborted)
            {
                return Err(Error::State);
            }
            let group = permit.commitment()?;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| Error::State)?
                .as_secs();
            if permit.expires_unix <= now || permit.challenges[self.role.index()] != self.challenge
            {
                return Err(Error::Unauthorized);
            }
            self.issuer
                .verify_strict(&group, &ed25519_dalek::Signature::from_bytes(signature))
                .map_err(|_| Error::Unauthorized)?;
            trace.step(Phase::PermitVerified);
            trace.step(Phase::Profile {
                code: permit.profile as u8,
                epoch: 1,
            });
            self.challenge = random()?;
            let (mut pipe, session) = self.channel(socket, permit.identities, group, &trace)?;
            trace.step(Phase::GeneratingShares);
            let k = Key::generate(
                permit.profile,
                self.party(permit.identities),
                session,
                &mut pipe,
            )?;
            let d = Descriptor {
                group,
                generation: session,
                epoch: 1,
                profile: permit.profile,
                identities: permit.identities,
                public_key: k.public()?,
            };
            pipe.agree(&encode(&d)?)?;
            let s = self.stage_key(d.clone(), &k, recovery, &trace)?;
            self.store.write(&s, &self.identity, &trace)?;
            trace.step(Phase::CandidateStored);
            pipe.agree(b"candidate-durable-v2")?;
            Ok(d)
        })
    }
    /// &mut self 为创建端。仅在本地批准且核对两端未进入提交后使用。
    /// generation（32 字节）必须命中首次 DKG 候选。返回 () 或状态、代次、落盘错误，重复中止幂等。
    pub fn abort_creation(&mut self, generation: [u8; 32]) -> Result<()> {
        let trace = self.trace(Operation::AbortCreation, None);
        trace.run(|| {
            let mut s = self.state()?;
            if s.descriptor.generation != generation
                || s.descriptor.epoch != 1
                || s.rotation.is_some()
                || s.journal.commit_started
            {
                return Err(Error::State);
            }
            match s.stage {
                Stage::Aborted => return Ok(()),
                Stage::Candidate => (),
                _ => return Err(Error::State),
            }
            let next = random()?;
            s.stage = Stage::Aborted;
            s.local = Vec::new();
            s.backup = Vec::new();
            s.hashes = [[0; 32]; 2];
            self.store.write(&s, &self.identity, &trace)?;
            self.challenge = next;
            Ok(())
        })
    }
}
