use super::Wallet;
use crate::backend::verify;
use crate::diagnostics::{Method, Operation, Phase};
use crate::store::Request;
use crate::types::{Descriptor, Error, Profile, Result, Signature, Stage, decode, encode, hash};
use std::os::unix::net::UnixStream;

impl Wallet {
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
    /// `Result<Signature>`。返回已验证签名及适用的恢复编号。已完成请求可重取；冲突或同号占位返回 Conflict，未决记录阻止新请求并返回 Pending。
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
            validate_input(d.profile, request, payload)?;
            let commitment = signing_commitment(&d, request, payload, approval_context)?;
            if let Some(last) = &s.last {
                if request < last.id || (request == last.id && last.commitment != commitment) {
                    return Err(Error::Conflict);
                }
                if request == last.id {
                    trace.step(Phase::ReplayLookup);
                    if !s.journal.settled && last.signature.is_some() {
                        return Err(Error::Pending);
                    }
                    return last.signature.clone().ok_or(Error::Conflict);
                }
                if !crate::SignPhase::from_record(last.signature.is_some(), s.journal.settled)
                    .terminal()
                {
                    return Err(Error::Pending);
                }
            }
            trace.step(Phase::Method(Method::KeyOpen));
            let k = self.open_local(&d, &s.local)?;
            let (mut pipe, session) = self.channel(socket, d.identities, commitment, &trace)?;
            s.journal.settled = false;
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
            s.journal.settled = true;
            self.store.write(&s, &self.identity, &trace)?;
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
            validate_input(d.profile, request, payload)?;
            let commitment = signing_commitment(d, request, payload, context)?;
            let record = state.last.as_mut().ok_or(Error::Conflict)?;
            if record.id != request
                || record.commitment != commitment
                || (state.journal.settled && record.signature.is_none())
            {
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
            state.journal.settled = true;
            self.store.write(&state, &self.identity, &trace)?;
            Ok(result)
        })
    }
}

impl Wallet {
    /// &self 为活动钱包，epoch（u64）为预期代次。返回最近的请求号及阶段，无记录返回 None。
    pub fn sign_status(&self, epoch: u64) -> Result<Option<(u64, crate::SignPhase)>> {
        let s = self.state()?;
        if s.stage != Stage::Active || epoch != s.descriptor.epoch {
            return Err(Error::State);
        }
        Ok(s.last.map(|r| {
            (
                r.id,
                crate::SignPhase::from_record(r.signature.is_some(), s.journal.settled),
            )
        }))
    }
    /// &mut self 为已在业务层确认放弃的端点。socket（UnixStream）为一次性连接，epoch 和 request（u64）
    /// 为预期代次和请求号，payload（&[u8]）为原消息，context（32 字节）为原批准上下文。
    /// 仅双方都没有已保存签名时允许封存请求号，成功返回 ()。不证明链上未执行。
    pub fn abandon_sign(
        &mut self,
        socket: UnixStream,
        epoch: u64,
        request: u64,
        payload: &[u8],
        context: [u8; 32],
    ) -> Result<()> {
        let trace = self.trace(Operation::AbandonSign, Some(request));
        trace.run(|| {
            let mut s = self.state()?;
            let d = &s.descriptor;
            if s.stage != Stage::Active || epoch != d.epoch {
                return Err(Error::State);
            }
            validate_input(d.profile, request, payload)?;
            let commitment = signing_commitment(d, request, payload, context)?;
            let reserved = match &s.last {
                Some(last)
                    if last.id == request
                        && last.commitment == commitment
                        && last.signature.is_none() =>
                {
                    true
                }
                Some(last) if last.id >= request || !s.journal.settled => {
                    return Err(Error::Conflict);
                }
                _ => false,
            };
            let (mut pipe, _) = self.channel(
                socket,
                d.identities,
                hash(b"abandon-sign", &[&commitment]),
                &trace,
            )?;
            match pipe.exchange(&[u8::from(reserved)])?.as_slice() {
                [1] => (),
                [0] if reserved => (),
                _ => return Err(Error::Conflict),
            }
            s.last = Some(Request {
                id: request,
                commitment,
                signature: None,
            });
            s.journal.settled = true;
            self.store.write(&s, &self.identity, &trace)?;
            pipe.agree(b"abandoned")?;
            Ok(())
        })
    }
}
/// profile（Profile）、request（u64）和 payload（&[u8]）为链用途、请求号和签名输入。合法返回 ()，否则 Invalid。
fn validate_input(profile: Profile, request: u64, payload: &[u8]) -> Result<()> {
    if request == 0
        || payload.is_empty()
        || payload.len() > 65535
        || (profile != Profile::Sol && payload.len() != 32)
    {
        return Err(Error::Invalid);
    }
    Ok(())
}
