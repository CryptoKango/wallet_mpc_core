//! Per-endpoint local state. One process holds the directory lock at a time.
use crate::{
    diagnostics::{Method, Phase, Trace},
    types::*,
};
use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};
use std::{io, path::Path, sync::Mutex};
mod filesystem;

/// 每个实例独占一个角色的一组持久记录。可信平台应原子绑定记录和单调版本，回滚或删除须返回错误。
pub trait EndpointStorage: Send + Sync {
    /// &self 为已锁定端点。limit（usize 字节）限制读取量，返回完整记录或从未初始化的 None。
    fn load(&self, limit: usize) -> io::Result<Option<Vec<u8>>>;
    /// &self 独占端点。record（&[u8]）为签名记录。同步原子提交后返回 Ok，结果不明返回错误。
    fn save(&self, record: &[u8]) -> io::Result<()>;
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Rotation {
    pub ticket: Ticket,
    pub previous_local: Vec<u8>,
}
#[derive(Serialize, Deserialize)]
pub(crate) struct Request {
    pub id: u64,
    pub commitment: [u8; 32],
    pub signature: Option<Signature>,
}
#[derive(Serialize, Deserialize)]
pub(crate) struct State {
    pub stage: Stage,
    pub descriptor: Descriptor,
    pub role: Role,
    pub local: Vec<u8>,
    pub backup: Vec<u8>,
    pub hashes: [[u8; 32]; 2],
    pub rotation: Option<Rotation>,
    pub last: Option<Request>,
    // Kept outside the legacy payload so v1 remains readable without ambiguity.
    #[serde(skip)]
    pub journal: Journal,
}
#[derive(Default, Serialize, Deserialize)]
pub(crate) struct Journal {
    pub settled: bool,
    pub commit_started: bool,
    pub revoked: Vec<[u8; 32]>,
}
pub(crate) struct Store {
    storage: Box<dyn EndpointStorage>,
    // None before the first read. Some(None) pins a previously empty slot.
    current: Mutex<Option<Option<[u8; 32]>>>,
}
impl Store {
    /// dir（&Path）为本端私有目录。返回独占存储，打开或加锁失败返回错误。
    pub fn open(dir: &Path) -> Result<Self> {
        Ok(Self::new(Box::new(
            filesystem::Directory::open(dir).map_err(Error::Storage)?,
        )))
    }
    /// storage（Box<dyn EndpointStorage>）为已独占的存储端口。返回尚未绑定记录的 Store。
    pub fn new(storage: Box<dyn EndpointStorage>) -> Self {
        Self {
            storage,
            current: Mutex::new(None),
        }
    }
    /// 读取有大小限制的状态文件，验证本端身份签名后解码；文件不存在时返回空。
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    /// - `id`（`&SigningKey`） 用于验证或签署本地状态记录的端点身份密钥。
    ///
    /// # 返回值
    ///
    /// `Result<Option<State>>`。成功返回 Some(已验证状态)，文件不存在返回 None；文件损坏、验签或读取失败返回错误。
    pub fn read(&self, id: &SigningKey) -> Result<Option<State>> {
        let data = self.storage.load(2_097_153).map_err(Error::Storage)?;
        let mut pin = self.current.lock().map_err(|_| Error::State)?;
        let digest = data.as_deref().map(|b| hash(b"record", &[b]));
        if pin.is_some_and(|old| old != digest) {
            return Err(Error::Conflict);
        }
        *pin = Some(digest);
        let Some(data) = data else { return Ok(None) };
        if !(65..=2_097_152).contains(&data.len()) {
            return Err(Error::Invalid);
        }
        let (sig, body) = data.split_at(64);
        id.verifying_key()
            .verify_strict(
                &hash(b"disk-state", &[body]),
                &ed25519_dalek::Signature::from_slice(sig).map_err(|_| Error::Invalid)?,
            )
            .map_err(|_| Error::Unauthorized)?;
        let state = if let Some(payload) = body.strip_prefix(b"CNDT\x02") {
            let (mut state, journal): (State, Journal) = decode(payload)?;
            state.journal = journal;
            state
        } else {
            // v1 has no acknowledgement bit. Any existing result needs reconciliation.
            let mut legacy: State = decode(body)?;
            // Older candidates do not prove the absence of a peer prepare.
            legacy.journal.commit_started = true;
            legacy
        };
        Ok(Some(state))
    }
    /// 签署新状态，依次同步临时文件、原子重命名并同步目录。
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    /// - `s`（`&State`） 当前端点的持久化状态记录。
    /// - `id`（`&SigningKey`） 用于验证或签署本地状态记录的端点身份密钥。
    /// - `trace`（`&Trace`） 关联当前端点、操作及请求号的诊断上下文。
    ///
    /// # 返回值
    ///
    /// `Result<()>`。成功为 Ok(())，文件内容和目录均已同步；编码、写入、重命名或同步失败返回错误。
    pub fn write(&self, s: &State, id: &SigningKey, trace: &Trace) -> Result<()> {
        trace.step(Phase::Method(Method::StoreWrite));
        let bytes = encode(&(*b"CNDT\x02", s, &s.journal))?;
        if bytes.len() > 2_097_152 - 64 {
            return Err(Error::State);
        }
        let sig = id.sign(&hash(b"disk-state", &[&bytes]));
        let record = [sig.to_bytes().as_slice(), &bytes].concat();
        self.storage.save(&record).map_err(Error::Storage)?;
        *self.current.lock().map_err(|_| Error::State)? = Some(Some(hash(b"record", &[&record])));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Legacy(Vec<u8>);
    impl EndpointStorage for Legacy {
        /// &self 为只读夹具，limit 是读取上限字节数。返回旧版记录。
        fn load(&self, limit: usize) -> io::Result<Option<Vec<u8>>> {
            assert!(self.0.len() <= limit);
            Ok(Some(self.0.clone()))
        }
        /// &self 为只读夹具，_record 是请求写入的数据。返回只读错误。
        fn save(&self, _record: &[u8]) -> io::Result<()> {
            Err(io::ErrorKind::PermissionDenied.into())
        }
    }
    /// 无入参。验证 v1 已签名结果不能被误判为完成对账，返回 ()。
    #[test]
    fn legacy_result_requires_confirmation() {
        let key = SigningKey::from_bytes(&[1; 32]);
        let d = Descriptor {
            group: [1; 32],
            generation: [2; 32],
            epoch: 1,
            profile: Profile::Sol,
            identities: [[3; 32], [4; 32]],
            public_key: vec![5; 32],
        };
        let request = (
            7u64,
            [6u8; 32],
            Some(Signature {
                bytes: vec![8; 64],
                recovery_id: None,
            }),
        );
        let body = encode(&(
            Stage::Active,
            d,
            Role::Hardware,
            vec![1u8],
            vec![2u8],
            [[3u8; 32]; 2],
            None::<Rotation>,
            Some(request),
        ))
        .unwrap();
        let sig = key.sign(&hash(b"disk-state", &[&body]));
        let store = Store::new(Box::new(Legacy(
            [sig.to_bytes().as_slice(), &body].concat(),
        )));
        let state = store.read(&key).unwrap().unwrap();
        assert!(!state.journal.settled);
        assert!(state.journal.commit_started);
        assert_eq!(state.last.unwrap().id, 7);
    }
}
