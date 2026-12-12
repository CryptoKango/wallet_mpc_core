use ed25519_dalek::{Signature, VerifyingKey};
use mpc_crypto::ed25519::FirstRound;
use mpc_lab::host::{Link, rng};
use std::{
    os::unix::net::UnixStream,
    time::{Duration, Instant},
};

const MESSAGE: &[u8] = b"CNDT MPC LAB: FROST Ed25519 two-party self-test v1";

pub struct Report {
    pub key: [u8; 32],
    pub signature: [u8; 64],
    dkg: Duration,
    sign: Duration,
    sent: usize,
    largest_payload: usize,
}

impl Report {
    /// 输出当前角色的 DKG、签名耗时和传输计数。
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    /// - `role`（`&str`） 实验角色标签 A 或 B。
    ///
    /// # 返回值
    ///
    /// `()`。无返回值。
    pub fn print_metrics(&self, role: &str) {
        println!(
            "role={role} dkg_us={} sign_us={} sent_bytes={} max_payload_bytes={}",
            self.dkg.as_micros(),
            self.sign.as_micros(),
            self.sent,
            self.largest_payload
        );
    }
}

/// 通过专用套接字完成本角色的 FROST ed25519 DKG 与联合签名。
///
/// # 入参
///
/// - `socket`（`UnixStream`） 由调用方提供并交给本次操作使用的已连接 Unix 流。
/// - `slot`（`u16`） 本端逻辑槽位，1 为硬件、2 为手机。
///
/// # 返回值
///
/// `Result<Report, Box<dyn std::error::Error>>`。成功返回本角色的公开结果和耗时、流量记录；协议或收发失败返回错误。
pub fn run(socket: UnixStream, slot: u16) -> Result<Report, Box<dyn std::error::Error>> {
    let mut link = Link::new(socket, slot == 1)?;
    let mut rng = rng()?;
    let start = Instant::now();
    let (first, broadcast) = FirstRound::start(slot, &mut rng)?;
    let (second, addressed) = first.advance(&link.exchange(1, &broadcast)?)?;
    let key = second.finish(&link.exchange(2, &addressed)?)?;
    drop(addressed);
    let public = key.verifying_key()?;
    if link.exchange(3, &public)?.as_slice() != public {
        return Err("group public keys differ".into());
    }
    let dkg = start.elapsed();

    let start = Instant::now();
    let (committed, commitment) = key.commit(&mut rng)?;
    let (signed, share) = committed.sign(MESSAGE, &link.exchange(4, &commitment)?)?;
    let signature = signed.finish(&link.exchange(5, &share)?)?;
    VerifyingKey::from_bytes(&public)?
        .verify_strict(MESSAGE, &Signature::from_bytes(&signature))?;
    Ok(Report {
        key: public,
        signature,
        dkg,
        sign: start.elapsed(),
        sent: link.sent,
        largest_payload: link.largest_payload,
    })
}
