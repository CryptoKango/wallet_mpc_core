//! In-process host experiment. One runtime per role and fresh candidate group.
mod relay;
use mpc_crypto::dkls23::{Candidate, Participant};
use mpc_engine::{CheckpointStore, RequestBook, RequestError, RequestStatus, Role};
use rand_core::{CryptoRng, RngCore};
pub use relay::SessionRelay;
use sha2::{Digest, Sha256};
use sl_mpc_mate::coord::Relay;

#[derive(Debug, thiserror::Error)]
pub enum RuntimeError {
    #[error("operation already started; reconciliation required")]
    Uncertain,
    #[error("DKG candidate missing")]
    MissingKey,
    #[error("DKG aborted")]
    Keygen,
    #[error("signing request rejected: {0:?}")]
    Request(RequestError),
    #[error("signing aborted")]
    Signing,
}

pub struct Runtime<S> {
    group: [u8; 32],
    role: Role,
    store: S,
    participant: Option<Participant>,
    candidate: Option<Candidate>,
    requests: RequestBook<([u8; 64], u8)>,
}

impl<S: CheckpointStore> Runtime<S> {
    /// 为指定组和角色建立实验运行时，单独维护参与方与请求占位表。
    ///
    /// # 入参
    ///
    /// - `group`（`[u8; 32]`） 该实验密钥组的 32 字节标识。
    /// - `participant`（`Participant`） 已登记身份与角色的 DKLs23 参与方。
    /// - `store`（`S`） 保存和核对接收回执的检查点存储。
    ///
    /// # 返回值
    ///
    /// `Self`。持有本端参与方、检查点存储和请求表的新实验运行时。
    pub fn new(group: [u8; 32], participant: Participant, store: S) -> Self {
        Self {
            group,
            role: participant.role(),
            store,
            participant: Some(participant),
            candidate: None,
            requests: RequestBook::new(256),
        }
    }
    /// 运行本端 DKG 并缓存候选；未决执行不能以同一实例重新开始。
    ///
    /// # 入参
    ///
    /// - `&mut self` 独占借用当前实例。
    /// - `pipe`（`impl Relay`） 承载双方本次协议消息的专用连接。
    /// - `rng`（`&mut (impl RngCore + CryptoRng)`） 调用方提供的密码学安全随机数生成器。
    ///
    /// # 返回值
    ///
    /// `Result<[u8; 33], RuntimeError>`。成功返回 33 字节压缩组公钥；DKG 失败或此前未决时返回 RuntimeError。
    pub async fn generate(
        &mut self,
        pipe: impl Relay,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<[u8; 33], RuntimeError> {
        if let Some(key) = &self.candidate {
            return Ok(key.public_key());
        }
        let participant = self.participant.take().ok_or(RuntimeError::Uncertain)?;
        let relay = SessionRelay::new(pipe, self.group, self.role, &mut self.store);
        let key = participant
            .generate(self.group, relay, rng)
            .await
            .map_err(|_| RuntimeError::Keygen)?;
        let public = key.public_key();
        self.candidate = Some(key);
        Ok(public)
    }
    /// 绑定组、请求和摘要执行签名；已完成的相同请求直接返回缓存结果。
    ///
    /// # 入参
    ///
    /// - `&mut self` 独占借用当前实例。
    /// - `request`（`u128`） 在当前密钥组内标识签名操作的请求号。
    /// - `digest`（`[u8; 32]`） 本次操作绑定的 32 字节摘要。
    /// - `pipe`（`impl Relay`） 承载双方本次协议消息的专用连接。
    /// - `rng`（`&mut (impl RngCore + CryptoRng)`） 调用方提供的密码学安全随机数生成器。
    ///
    /// # 返回值
    ///
    /// `Result<([u8; 64], u8), RuntimeError>`。成功依次返回 64 字节 ECDSA 签名及恢复编号；缺少候选包、请求冲突或签名失败时返回错误。
    pub async fn sign(
        &mut self,
        request: u128,
        digest: [u8; 32],
        pipe: impl Relay,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<([u8; 64], u8), RuntimeError> {
        let key = self.candidate.as_ref().ok_or(RuntimeError::MissingKey)?;
        let reservation = match self
            .requests
            .begin(request, digest)
            .map_err(RuntimeError::Request)?
        {
            RequestStatus::Cached(signature) => return Ok(signature),
            RequestStatus::Fresh(slot) => slot,
        };
        let instance = Sha256::new()
            .chain_update(b"CNDT/lab/DKLs23/sign/v2")
            .chain_update(self.group)
            .chain_update(request.to_be_bytes())
            .chain_update(digest)
            .finalize()
            .into();
        let relay = SessionRelay::new(pipe, instance, self.role, &mut self.store);
        let signature = key
            .signing_session(instance, digest)
            .run(relay, rng)
            .await
            .map_err(|_| RuntimeError::Signing)?;
        reservation.complete(signature);
        Ok(signature)
    }
}
