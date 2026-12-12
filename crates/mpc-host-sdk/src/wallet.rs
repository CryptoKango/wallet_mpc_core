use crate::{
    backend::{Key, Party, verify},
    diagnostics::{Method, Operation, Phase, Trace},
    store::{Request, State, Store},
    transport::Pipe,
    types::*,
};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use mpc_crypto::backup::WrappingKey;
use std::{
    os::unix::net::UnixStream,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

pub struct Wallet {
    pub(crate) logs: crate::Diagnostics,
    pub(crate) role: Role,
    pub(crate) identity: SigningKey,
    pub(crate) device_key: WrappingKey,
    pub(crate) challenge: [u8; 32],
    pub(crate) store: Store,
    issuer: VerifyingKey,
}
impl Wallet {
    /// One local directory and one set of trusted native credentials per endpoint and key group.
    ///
    /// # 入参
    ///
    /// - `dir`（`&Path`） 本端独占的状态目录路径。
    /// - `role`（`Role`） 在组内使用的逻辑角色（硬件 A 或手机 B）。
    /// - `identity`（`SigningKey`） 本端用于会话认证和本地状态签名的身份密钥。
    /// - `device_key`（`WrappingKey`） 本设备封装长期协议包的 32 字节密钥。
    /// - `issuer`（`VerifyingKey`） 验证 CNDT 创建许可的受信 Ed25519 公钥。
    ///
    /// # 返回值
    ///
    /// `Result<Self>`。成功返回已持有目录锁的钱包。状态签名、角色、受信公钥、目录访问或取熵异常会返回错误。
    pub fn open(
        dir: &Path,
        role: Role,
        identity: SigningKey,
        device_key: WrappingKey,
        issuer: VerifyingKey,
    ) -> Result<Self> {
        let store = Store::open(dir)?;
        if issuer.is_weak() {
            return Err(Error::Invalid);
        }
        if let Some(s) = store.read(&identity)?
            && s.role != role
        {
            return Err(Error::State);
        }
        Ok(Self {
            logs: crate::diagnostics::endpoint_log(role),
            role,
            identity,
            device_key,
            challenge: random()?,
            store,
            issuer,
        })
    }
    /// 返回本端当前挑战，供签发创建许可或恢复票据使用。
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    ///
    /// # 返回值
    ///
    /// `[u8; 32]`。本端当前的 32 字节挑战。
    pub fn challenge(&self) -> [u8; 32] {
        self.challenge
    }
    /// 返回本端用于会话认证的身份公钥。
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    ///
    /// # 返回值
    ///
    /// `[u8; 32]`。本端身份验证公钥的 32 字节编码。
    pub fn identity(&self) -> [u8; 32] {
        self.identity.verifying_key().to_bytes()
    }
    /// 读取并验证已持久化状态；尚未创建密钥组时返回状态错误。
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    ///
    /// # 返回值
    ///
    /// `Result<State>`。成功返回验过身份签名的本地状态；文件缺失返回 State。
    pub(crate) fn state(&self) -> Result<State> {
        self.store.read(&self.identity)?.ok_or(Error::State)
    }
    /// 返回本端已持久化的阶段和公开描述符。
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    ///
    /// # 返回值
    ///
    /// `Result<(Stage, Descriptor)>`。成功依次返回本端阶段和公开组描述符；无法读取或验证状态时返回错误。
    pub fn status(&self) -> Result<(Stage, Descriptor)> {
        let s = self.state()?;
        Ok((s.stage, s.descriptor))
    }
    /// 从按角色排列的身份公钥中选择对端，准备密码学后端的参与方信息。
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    /// - `roster`（`[[u8; 32]; 2]`） 按 A、B 顺序排列的双方身份公钥。
    ///
    /// # 返回值
    ///
    /// `Party<'_>`。本端角色和身份密钥引用，以及登记的对端身份公钥。
    pub(crate) fn party(&self, roster: [[u8; 32]; 2]) -> Party<'_> {
        Party {
            role: self.role,
            identity: &self.identity,
            peer: roster[self.role.other().index()],
        }
    }
    /// The caller supplies a private local socket. Both parties prove ownership of their enrolled identity keys.
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    /// - `socket`（`UnixStream`） 由调用方提供并交给本次操作使用的已连接 Unix 流。
    /// - `roster`（`[[u8; 32]; 2]`） 按 A、B 顺序排列的双方身份公钥。
    /// - `op`（`[u8; 32]`） 绑定本次操作的 32 字节承诺。
    /// - `trace`（`&Trace`） 关联当前端点、操作及请求号的诊断上下文。
    ///
    /// # 返回值
    ///
    /// `Result<(Pipe, [u8; 32])>`。成功依次返回已认证的双端通道和新鲜会话标识。身份或签名校验失败返回 Unauthorized，收发失败返回 IO 错误。
    pub(crate) fn channel(
        &self,
        socket: UnixStream,
        roster: [[u8; 32]; 2],
        op: [u8; 32],
        trace: &Trace,
    ) -> Result<(Pipe, [u8; 32])> {
        trace.step(Phase::AuthenticatingPeer);
        socket.peer_addr()?;
        if roster[self.role.index()] != self.identity() || roster[0] == roster[1] {
            return Err(Error::Unauthorized);
        }
        let peer = VerifyingKey::from_bytes(&roster[self.role.other().index()])
            .map_err(|_| Error::Unauthorized)?;
        if peer.is_weak() {
            return Err(Error::Unauthorized);
        }
        let mut pipe = Pipe::new(socket)?;
        pipe.attach_trace(trace.clone());
        let nonce = random()?;
        let other = pipe.exchange(&nonce)?;
        if other.len() != 32 {
            return Err(Error::Unauthorized);
        }
        let (a, b) = if self.role == Role::Hardware {
            (&nonce[..], other.as_slice())
        } else {
            (other.as_slice(), &nonce[..])
        };
        let session = hash(b"session", &[&op, &roster[0], &roster[1], a, b]);
        let sig = self.identity.sign(&session);
        let other = pipe.exchange(&sig.to_bytes())?;
        peer.verify_strict(
            &session,
            &ed25519_dalek::Signature::from_slice(&other).map_err(|_| Error::Unauthorized)?,
        )
        .map_err(|_| Error::Unauthorized)?;
        trace.step(Phase::PeerAuthenticated);
        Ok((pipe, session))
    }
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
    pub(crate) fn stage_key(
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
    /// `Result<Descriptor>`。成功返回已持久化候选组的公开描述符。许可失效或不匹配、已存在密钥组、DKG 或持久化失败时返回错误。
    pub fn create(
        &mut self,
        socket: UnixStream,
        permit: &Permit,
        signature: &[u8; 64],
        recovery: &WrappingKey,
    ) -> Result<Descriptor> {
        let trace = self.trace(Operation::Create, None);
        trace.run(|| {
            if self.store.read(&self.identity)?.is_some() {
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
            Ok(d)
        })
    }
    /// 读取当前代的备份密文，供宿主独立保存和读回。
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    ///
    /// # 返回值
    ///
    /// `Result<Vec<u8>>`。成功返回本端当前代的完整备份密文；本地状态不可用时返回错误。
    pub fn backup(&self) -> Result<Vec<u8>> {
        let trace = self.trace(Operation::Backup, None);
        trace.run(|| Ok(self.state()?.backup))
    }
    /// 解封本端长期包并核对角色及公开组信息，恢复阶段拒绝此操作。
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    ///
    /// # 返回值
    ///
    /// `Result<Descriptor>`。成功返回通过校验的组描述符；恢复阶段或本端协议包无法验证时返回错误。
    pub fn validate_share(&self) -> Result<Descriptor> {
        let trace = self.trace(Operation::ValidateShare, None);
        trace.run(|| {
            let s = self.state()?;
            if s.stage == Stage::Recovering {
                return Err(Error::State);
            }
            let d = &s.descriptor;
            trace.step(Phase::Method(Method::KeyOpen));
            let k = Key::open(
                d,
                self.party(d.identities),
                &self.device_key,
                &d.binding(self.role, b"device")?,
                &s.local,
            )?;
            k.validate(self.role)?;
            Ok(s.descriptor)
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
    fn check_backup(
        &self,
        s: &State,
        readback: &[u8],
        credential: &WrappingKey,
        trace: &Trace,
    ) -> Result<()> {
        trace.step(Phase::Method(Method::CheckBackup));
        if s.stage == Stage::Recovering {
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
            if s.stage == Stage::Recovering {
                return Err(Error::State);
            }
            let d = &s.descriptor;
            trace.step(Phase::CheckingBackup);
            self.check_backup(&s, readback, credential, &trace)?;
            let (mut pipe, _) = self.channel(
                socket,
                d.identities,
                hash(b"commit", &[&encode(d)?]),
                &trace,
            )?;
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
    /// The native caller authorizes this exact payload and context before invoking sign.
    ///
    /// # 入参
    ///
    /// - `&mut self` 独占借用当前实例。
    /// - `socket`（`UnixStream`） 由调用方提供并交给本次操作使用的已连接 Unix 流。
    /// - `epoch`（`u64`） 调用方预期的活动份额代次。
    /// - `request`（`u64`） 签名请求号，与原请求内容绑定；新签名使用非零递增值。
    /// - `payload`（`&[u8]`） 该配置的签名输入；SOL 接受 1 至 65535 字节原始消息，其他配置要求 32 字节摘要。
    /// - `approval_context`（`[u8; 32]`） 绑定上层已确认业务请求的 32 字节上下文。
    ///
    /// # 返回值
    ///
    /// `Result<Signature>`。成功返回已验证的组签名；ECDSA 包含恢复编号。相同已完成请求可返回原签名，请求冲突或只留占位时返回 Conflict。
    pub fn sign(
        &mut self,
        socket: UnixStream,
        epoch: u64,
        request: u64,
        payload: &[u8],
        approval_context: [u8; 32],
    ) -> Result<Signature> {
        let trace = self.trace(Operation::Sign, Some(request));
        trace.run(|| {
            let mut s = self.state()?;
            let d = s.descriptor.clone();
            trace.step(Phase::Profile {
                code: d.profile as u8,
                epoch: d.epoch,
            });
            if s.stage != Stage::Active || d.epoch != epoch {
                return Err(Error::State);
            }
            if request == 0
                || payload.is_empty()
                || payload.len() > 65535
                || (d.profile != Profile::Sol && payload.len() != 32)
            {
                return Err(Error::Invalid);
            }
            let commitment = signing_commitment(&d, request, payload, approval_context)?;
            if let Some(last) = &s.last {
                if request < last.id || (request == last.id && last.commitment != commitment) {
                    return Err(Error::Conflict);
                }
                if request == last.id {
                    trace.step(Phase::ReplayLookup);
                    return last.signature.clone().ok_or(Error::Conflict);
                }
            }
            trace.step(Phase::Method(Method::KeyOpen));
            let k = Key::open(
                &d,
                self.party(d.identities),
                &self.device_key,
                &d.binding(self.role, b"device")?,
                &s.local,
            )?;
            let (mut pipe, session) = self.channel(socket, d.identities, commitment, &trace)?;
            s.last = Some(Request {
                id: request,
                commitment,
                signature: None,
            });
            self.store.write(&s, &self.identity, &trace)?;
            trace.step(Phase::RequestReserved);
            pipe.agree(b"reserved")?;
            trace.step(Phase::Signing);
            let signature = k.sign(self.role, payload, session, &mut pipe)?;
            trace.step(Phase::VerifyingSignature);
            verify(d.profile, &d.public_key, payload, &signature)?;
            s.last = Some(Request {
                id: request,
                commitment,
                signature: Some(signature.clone()),
            });
            self.store.write(&s, &self.identity, &trace)?;
            pipe.agree(&encode(&signature)?)?;
            Ok(signature)
        })
    }
}

/// 将组描述符、请求号、消息和批准上下文绑定到同一签名请求。
///
/// # 入参
///
/// - `d`（`&Descriptor`） 包含组公钥、角色身份和代次的描述符。
/// - `request`（`u64`） 参与承诺计算的签名请求号。
/// - `payload`（`&[u8]`） 需绑定到本次请求的原始签名输入字节。
/// - `context`（`[u8; 32]`） 原签名请求绑定的 32 字节批准上下文。
///
/// # 返回值
///
/// `Result<[u8; 32]>`。成功返回该组、请求号、消息及确认上下文的 32 字节承诺；编码失败返回 Invalid。
fn signing_commitment(
    d: &Descriptor,
    request: u64,
    payload: &[u8],
    context: [u8; 32],
) -> Result<[u8; 32]> {
    Ok(hash(
        b"sign",
        &[&encode(d)?, &request.to_be_bytes(), &context, payload],
    ))
}
impl Wallet {
    /// Resolve a lost final result without starting the signing backend again.
    ///
    /// # 入参
    ///
    /// - `&mut self` 独占借用当前实例。
    /// - `socket`（`UnixStream`） 由调用方提供并交给本次操作使用的已连接 Unix 流。
    /// - `epoch`（`u64`） 调用方预期的活动份额代次。
    /// - `request`（`u64`） 签名请求号，与原请求内容绑定；新签名使用非零递增值。
    /// - `payload`（`&[u8]`） 该配置的签名输入；SOL 接受 1 至 65535 字节原始消息，其他配置要求 32 字节摘要。
    /// - `context`（`[u8; 32]`） 原签名请求绑定的 32 字节批准上下文。
    ///
    /// # 返回值
    ///
    /// `Result<Signature>`。成功返回双方能确认且已通过验签的原签名；两端均无结果或结果冲突时返回 Conflict。
    pub fn reconcile_sign(
        &mut self,
        socket: UnixStream,
        epoch: u64,
        request: u64,
        payload: &[u8],
        context: [u8; 32],
    ) -> Result<Signature> {
        let trace = self.trace(Operation::ReconcileSign, Some(request));
        trace.run(|| {
            let mut state = self.state()?;
            let d = &state.descriptor;
            if state.stage != Stage::Active || epoch != d.epoch {
                return Err(Error::State);
            }
            let commitment = signing_commitment(d, request, payload, context)?;
            let record = state.last.as_mut().ok_or(Error::Conflict)?;
            if record.id != request || record.commitment != commitment {
                return Err(Error::Conflict);
            }
            let (mut pipe, _) = self.channel(
                socket,
                d.identities,
                hash(b"reconcile", &[&commitment]),
                &trace,
            )?;
            let remote: Option<Signature> = decode(&pipe.exchange(&encode(&record.signature)?)?)?;
            if let (Some(local), Some(peer)) = (&record.signature, &remote)
                && local != peer
            {
                return Err(Error::Conflict);
            }
            let result = record.signature.clone().or(remote).ok_or(Error::Conflict)?;
            verify(d.profile, &d.public_key, payload, &result)?;
            record.signature = Some(result.clone());
            self.store.write(&state, &self.identity, &trace)?;
            Ok(result)
        })
    }
}

impl Wallet {
    /// Verify possession of compatible active shares with a fresh peer-bound challenge.
    /// The diagnostic proof stays internal and cannot sign a caller-chosen payload.
    ///
    /// # 入参
    ///
    /// - `&mut self` 独占借用当前实例。
    /// - `socket`（`UnixStream`） 由调用方提供并交给本次操作使用的已连接 Unix 流。
    /// - `epoch`（`u64`） 调用方预期的活动份额代次。
    ///
    /// # 返回值
    ///
    /// `Result<Descriptor>`。成功返回通过双端持有性挑战的公开组描述符；代次、阶段或挑战验签不满足条件时返回错误。
    pub fn validate_pair(&mut self, socket: UnixStream, epoch: u64) -> Result<Descriptor> {
        let trace = self.trace(Operation::ValidatePair, None);
        trace.run(|| {
            let s = self.state()?;
            let d = s.descriptor;
            if s.stage != Stage::Active || d.epoch != epoch {
                return Err(Error::State);
            }
            trace.step(Phase::Method(Method::KeyOpen));
            let key = Key::open(
                &d,
                self.party(d.identities),
                &self.device_key,
                &d.binding(self.role, b"device")?,
                &s.local,
            )?;
            let (mut pipe, session) = self.channel(
                socket,
                d.identities,
                hash(b"pair-validation", &[&encode(&d)?]),
                &trace,
            )?;
            let msg = hash(b"possession-proof", &[&session]);
            let sig = key.sign(self.role, &msg, session, &mut pipe)?;
            verify(d.profile, &d.public_key, &msg, &sig)?;
            pipe.agree(&hash(b"verified", &[&encode(&sig)?]))?;
            Ok(d)
        })
    }
}
