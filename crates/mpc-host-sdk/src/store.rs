//! Per-endpoint local state. One process holds the directory lock at a time.
use crate::{
    diagnostics::{Method, Phase, Trace},
    types::*,
};
use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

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
}
pub(crate) struct Store {
    dir: PathBuf,
    _lock: File,
}
impl Store {
    /// 打开本端目录并取得独占文件锁，锁随 Store 的生命周期释放。
    ///
    /// # 入参
    ///
    /// - `dir`（`&Path`） 本端独占的状态目录路径。
    ///
    /// # 返回值
    ///
    /// `Result<Self>`。成功返回独占目录的存储实例；无法加锁或访问目录时返回错误。
    pub fn open(dir: &Path) -> Result<Self> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(dir.join("endpoint.lock"))?;
        lock.try_lock().map_err(|_| Error::State)?;
        Ok(Self {
            dir: dir.to_owned(),
            _lock: lock,
        })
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
        let path = self.dir.join("group.v1");
        let f = match File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let mut data = Vec::new();
        f.take(2_097_153).read_to_end(&mut data)?;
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
        Ok(Some(decode(body)?))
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
        let bytes = encode(s)?;
        let sig = id.sign(&hash(b"disk-state", &[&bytes]));
        let temp = self.dir.join("group.pending");
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&temp)?;
        f.write_all(&sig.to_bytes())?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        fs::rename(temp, self.dir.join("group.v1"))?;
        File::open(&self.dir)?.sync_all()?;
        Ok(())
    }
}
