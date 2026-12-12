use super::{relay::Pipe, spend};
use bitcoin::{
    CompressedPublicKey, Transaction,
    hashes::{Hash, HashEngine, sha256},
    secp256k1::PublicKey,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use futures_executor::block_on;
use mpc_crypto::dkls23::{Participant, Role};
use mpc_engine::RequestError;
use mpc_lab::btc::p2wpkh::SigningPlan;
use mpc_lab::host::MemoryCheckpoints;
use mpc_lab::host::{LabResult, Link, rng};
use mpc_runtime::dkls23::{Runtime, RuntimeError};
use rand_core::{CryptoRng, RngCore};
use std::{
    os::unix::net::UnixStream,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

pub struct Report {
    pub public: [u8; 33],
    pub first: SignedSpend,
    pub second: SignedSpend,
    pub dkg: Duration,
    pub sent: usize,
    pub largest: usize,
}

/// 按用途标签和固定长度字段派生实验实例标识。
///
/// # 入参
///
/// - `tag`（`&[u8]`） 用于区分实验实例的用途标签。
/// - `fields`（`&[[u8; 32]]`） 参与实验标识派生的有序 32 字节字段。
///
/// # 返回值
///
/// `[u8; 32]`。绑定用途标签与字段的 32 字节实验标识。
fn instance(tag: &[u8], fields: &[[u8; 32]]) -> [u8; 32] {
    let mut hash = sha256::Hash::engine();
    hash.input(tag);
    for field in fields {
        hash.input(field);
    }
    sha256::Hash::from_engine(hash).to_byte_array()
}

/// 运行本角色的 DKG 与两次 P2WPKH 签名，收集耗时和传输开销。
///
/// # 入参
///
/// - `socket`（`UnixStream`） 由调用方提供并交给本次操作使用的已连接 Unix 流。
/// - `slot`（`u16`） 本端逻辑槽位，1 为硬件、2 为手机。
///
/// # 返回值
///
/// `LabResult<Report>`。成功返回本角色的公开结果和耗时、流量记录；协议或收发失败返回错误。
pub fn run(socket: UnixStream, slot: u16) -> LabResult<Report> {
    let mut rng = rng()?;
    let identity = {
        let mut seed = Zeroizing::new([0; 32]);
        rng.fill_bytes(seed.as_mut());
        SigningKey::from_bytes(&seed)
    };
    let own = identity.verifying_key().to_bytes();
    let mut setup = Link::new(socket.try_clone()?, slot == 1)?;
    let other = setup.exchange(1, &own)?;
    let peer = VerifyingKey::from_bytes(other.as_slice().try_into()?)?;
    let (role, ordered) = match slot {
        1 => (Role::Hardware, [own, peer.to_bytes()]),
        2 => (Role::Phone, [peer.to_bytes(), own]),
        _ => return Err("invalid participant slot".into()),
    };
    let participant = Participant::new(role, identity, peer).ok_or("invalid identity roster")?;
    let dkg_id = instance(b"CNDT/lab/DKLs23/keygen/v1", &ordered);
    let mut pipe = Pipe::new(socket)?;
    let mut runtime = Runtime::new(dkg_id, participant, MemoryCheckpoints::default());
    let start = Instant::now();
    let public = block_on(runtime.generate(&mut pipe, &mut rng))?;
    pipe.agree(&public)?;
    let dkg = start.elapsed();

    let sent = pipe.sent;
    if block_on(runtime.generate(&mut pipe, &mut rng))? != public || pipe.sent != sent {
        return Err("repeated DKG did not replay locally".into());
    }

    let key = CompressedPublicKey(PublicKey::from_slice(&public)?);
    let first = sign_spend(
        &mut runtime,
        &mut pipe,
        &mut rng,
        1,
        spend::fixture(key, 0)?,
    )?;
    let second = sign_spend(
        &mut runtime,
        &mut pipe,
        &mut rng,
        2,
        spend::fixture(key, 1)?,
    )?;
    let sent = pipe.sent;
    let replay = block_on(runtime.sign(1, first.digest, &mut pipe, &mut rng))?;
    let conflict = block_on(runtime.sign(1, second.digest, &mut pipe, &mut rng));
    if replay != first.signature
        || !matches!(
            conflict,
            Err(RuntimeError::Request(RequestError::DigestConflict))
        )
        || pipe.sent != sent
    {
        return Err("signing request replay or conflict handling failed".into());
    }
    Ok(Report {
        public,
        first,
        second,
        dkg,
        sent: pipe.sent + setup.sent,
        largest: pipe.largest.max(setup.largest_payload),
    })
}

pub struct SignedSpend {
    pub tx: Transaction,
    pub signature: ([u8; 64], u8),
    digest: [u8; 32],
    pub elapsed: Duration,
}

/// 为指定前序输出构建计划并联合签名，返回已签交易及测量结果。
///
/// # 入参
///
/// - `runtime`（`&mut Runtime<MemoryCheckpoints>`） 持有候选组和请求记录的实验运行时。
/// - `pipe`（`&mut Pipe`） 承载双方本次协议消息的专用连接。
/// - `rng`（`&mut (impl RngCore + CryptoRng)`） 调用方提供的密码学安全随机数生成器。
/// - `request`（`u128`） 在当前密钥组内标识签名操作的请求号。
/// - `plan`（`SigningPlan`） 已绑定交易和前序输出的签名计划。
///
/// # 返回值
///
/// `LabResult<SignedSpend>`。成功返回已签交易、签名和耗时；准备计划、签名或结果校验失败返回错误。
fn sign_spend(
    runtime: &mut Runtime<MemoryCheckpoints>,
    pipe: &mut Pipe,
    rng: &mut (impl RngCore + CryptoRng),
    request: u128,
    plan: SigningPlan,
) -> LabResult<SignedSpend> {
    let start = Instant::now();
    let digest = plan.digest();
    let signature = block_on(runtime.sign(request, digest, &mut *pipe, rng))?;
    let tx = plan.finalize(&signature.0, signature.1)?;
    pipe.agree(&tx.compute_wtxid().to_byte_array())?;
    Ok(SignedSpend {
        tx,
        signature,
        digest,
        elapsed: start.elapsed(),
    })
}
