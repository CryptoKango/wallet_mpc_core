use bitcoin::{
    ScriptBuf, Transaction,
    hashes::Hash,
    key::TapTweak,
    secp256k1::{PublicKey, Secp256k1, XOnlyPublicKey},
};
use mpc_lab::btc::taproot::SigningPlan;
use mpc_lab::host::btc::single_input_spend;
use mpc_lab::host::{Link, rng};

use mpc_crypto::taproot::{FirstRound, internal_key};
use std::{
    os::unix::net::UnixStream,
    time::{Duration, Instant},
};

pub struct Report {
    pub internal: XOnlyPublicKey,
    pub output: XOnlyPublicKey,
    pub tx: Transaction,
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

/// 通过专用套接字完成本角色的 FROST taproot DKG 与联合签名。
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
    let other = link.exchange(1, &broadcast)?;
    let (second, addressed) = first.advance(&other)?;
    let key = second.finish(&link.exchange(2, &addressed)?)?;
    drop(addressed);
    let (one, two) = if slot == 1 {
        (&broadcast[..], &other[..])
    } else {
        (&other[..], &broadcast[..])
    };
    let internal = PublicKey::from_slice(&internal_key(one, two)?)?
        .x_only_public_key()
        .0;
    let secp = Secp256k1::verification_only();
    let (tweaked, parity) = internal.tap_tweak(&secp, None);
    let output = tweaked.to_x_only_public_key();
    let candidate = PublicKey::from_slice(&key.output_key()?)?;
    if candidate.x_only_public_key() != (output, parity)
        || link.exchange(3, &candidate.serialize())?.as_slice() != candidate.serialize()
    {
        return Err("Taproot output key mismatch".into());
    }
    let dkg = start.elapsed();

    let start = Instant::now();
    let (tx, funding) = single_input_spend(ScriptBuf::new_p2tr_tweaked(tweaked), 0);
    let plan = SigningPlan::prepare(tx, &funding, internal)?;
    let digest = plan.digest();
    let (committed, commitment) = key.commit(&mut rng)?;
    let (signed, share) = committed.sign_sighash(&digest, &link.exchange(4, &commitment)?)?;
    let signature = signed.finish(&link.exchange(5, &share)?)?;
    let tx = plan.finalize(&signature)?;
    let wtxid = tx.compute_wtxid().to_byte_array();
    if link.exchange(6, &wtxid)?.as_slice() != wtxid {
        return Err("Taproot signed transaction mismatch".into());
    }
    Ok(Report {
        internal,
        output,
        tx,
        signature,
        dkg,
        sign: start.elapsed(),
        sent: link.sent,
        largest_payload: link.largest_payload,
    })
}
