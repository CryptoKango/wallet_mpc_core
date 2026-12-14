use super::Wallet;
use crate::backend::verify;
use crate::diagnostics::{Method, Operation, Phase};
use crate::types::{Descriptor, Error, Result, Stage, encode, hash};
use std::os::unix::net::UnixStream;

impl Wallet {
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
            if matches!(s.stage, Stage::Recovering | Stage::Aborted) {
                return Err(Error::State);
            }
            let d = &s.descriptor;
            trace.step(Phase::Method(Method::KeyOpen));
            self.open_local(d, &s.local)?;
            Ok(s.descriptor)
        })
    }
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
            let key = self.open_local(&d, &s.local)?;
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
