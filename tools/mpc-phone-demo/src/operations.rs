//! Commands for a single active test group. Private material stays on its owning endpoint.
use crate::{address, session, tunnel, usb};
use ed25519_dalek::VerifyingKey;
use mpc_host_sdk::{
    Descriptor, LogLevel, Profile, Role, Signature, Stage, Ticket, Wallet, WrappingKey, verify,
};
use serde_json::{Value, json};
use sha3::{Digest, Sha3_256};
use std::{fs, io::Read, net::TcpStream, path::PathBuf};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
pub(crate) struct Group {
    pub wallet: Wallet,
    pub credential: WrappingKey,
    pub dir: PathBuf,
    role: Role,
    issuer: VerifyingKey,
    device_dir: PathBuf,
    sequence: u64,
    last: Option<Signature>,
}

impl Group {
    /// Take ownership of an endpoint, its independent recovery credential, the private
    /// profile directory, role and verifying key. Returns the per-group test state.
    pub fn new(
        wallet: Wallet,
        credential: WrappingKey,
        dir: PathBuf,
        role: Role,
        issuer: VerifyingKey,
    ) -> Self {
        wallet.diagnostics().set_level(LogLevel::Info);
        Self {
            wallet,
            credential,
            device_dir: dir.join(if role == Role::Phone {
                "phone"
            } else {
                "hardware"
            }),
            dir,
            role,
            issuer,
            sequence: 0,
            last: None,
        }
    }

    /// Encode the group, epoch and current request from d into the public test input.
    /// Returns raw SOL bytes or a 32-byte test digest for the other profiles.
    fn message(&self, d: &Descriptor) -> Vec<u8> {
        let mut msg = b"CNDT MPC demo signature v1\0".to_vec();
        msg.extend(d.group);
        msg.push(d.profile as u8);
        msg.extend(d.epoch.to_be_bytes());
        msg.extend(self.sequence.to_be_bytes());
        if d.profile == Profile::Sol {
            msg
        } else {
            Sha3_256::digest(msg).to_vec()
        }
    }

    /// Check an operation code against this group's latest signature. Errors are
    /// local precondition failures; the caller can correct them within this session.
    pub fn check(&self, op: u8) -> Result<()> {
        match op {
            7 | 8 if self.last.is_none() => Err("请先为该组生成测试签名".into()),
            1..=11 => Ok(()),
            _ => Err("未知操作".into()),
        }
    }

    /// Execute op on this endpoint using s for paired SDK steps. Returns a public
    /// JSON receipt. After an execution error the caller must close this test session.
    pub fn execute(&mut self, s: &TcpStream, op: u8) -> Result<Value> {
        self.check(op)?;
        let (stage, d) = self.wallet.status()?;
        if stage != Stage::Active {
            return Err("密钥组尚未激活".into());
        }
        let path = self.dir.join("local-backup");
        let mut result = json!({});
        match op {
            1 => {}
            2 => {
                if self.wallet.validate_share()? != d {
                    return Err("本地分片不匹配".into());
                }
                result["shareCheck"] = json!("local");
            }
            3 => {
                let actual =
                    tunnel::exchange(s, |p| self.wallet.validate_pair(p, d.epoch), "联合校验")?;
                if actual != d {
                    return Err("联合分片不匹配".into());
                }
                result["shareCheck"] = json!("pair");
            }
            4 => {
                let bytes = session::readback(&self.wallet, &self.credential, &path)?;
                result["backupBytes"] = json!(bytes.len());
            }
            5 => {
                let bytes = fs::read(path)?;
                if self.wallet.validate_backup(&bytes, &self.credential)? != d {
                    return Err("备份描述符不匹配".into());
                }
                result["backupBytes"] = json!(bytes.len());
            }
            6..=8 => {
                if op == 6 {
                    self.sequence = self.sequence.checked_add(1).ok_or("请求号已用尽")?;
                }
                let msg = self.message(&d);
                let ctx = Sha3_256::digest(b"CNDT authorized synthetic test only").into();
                let signature = match op {
                    6 => tunnel::exchange(
                        s,
                        |p| self.wallet.sign(p, d.epoch, self.sequence, &msg, ctx),
                        "签名",
                    )?,
                    8 => tunnel::exchange(
                        s,
                        |p| {
                            self.wallet
                                .reconcile_sign(p, d.epoch, self.sequence, &msg, ctx)
                        },
                        "签名对账",
                    )?,
                    _ => self.last.clone().ok_or("没有签名")?,
                };
                verify(d.profile, &d.public_key, &msg, &signature)?;
                if op == 8 && self.last.as_ref() != Some(&signature) {
                    return Err("签名对账不一致".into());
                }
                result = json!({"requestId":self.sequence,"payload":hex::encode(msg),"signature":hex::encode(&signature.bytes),"recoveryId":signature.recovery_id,"verified":true});
                self.last = Some(signature);
            }
            9 | 10 => {
                let lost = if op == 9 { Role::Hardware } else { Role::Phone };
                self.recover(s, &d, lost)?;
                result["previousEpoch"] = json!(d.epoch);
                result["replacedRole"] = json!(if op == 9 { "A" } else { "B" });
            }
            11 => {
                let logs = self.wallet.diagnostics();
                let mut lines = Vec::new();
                while let Some(line) = logs.next_line(256).map_err(|_| "诊断日志读取失败")?
                {
                    lines.push(line);
                }
                let start = lines.len().saturating_sub(12);
                result["logs"] = json!(lines[start..]);
            }
            _ => unreachable!(),
        }
        let (stage, d) = self.wallet.status()?;
        if matches!(op, 1..=3 | 9 | 10) {
            result["groupId"] = json!(hex::encode(d.group));
            result["generationId"] = json!(hex::encode(d.generation));
            result["shareRole"] = json!(match self.role {
                Role::Hardware => "A",
                Role::Phone => "B",
            });
            result["ownerPublicKey"] = json!(hex::encode(self.wallet.identity()));
        }
        result["stage"] = json!(format!("{stage:?}"));
        result["epoch"] = json!(d.epoch);
        result["profile"] = json!(d.profile as u8);
        result["publicKey"] = json!(hex::encode(&d.public_key));
        result["address"] = json!(address::encode(d.profile, &d.public_key)?);
        Ok(result)
    }

    /// Use s to coordinate replacement of lost at descriptor old. Returns success
    /// only after refreshing both shares, verifying the public key and committing.
    fn recover(&mut self, mut s: &TcpStream, old: &Descriptor, lost: Role) -> Result<()> {
        let next_epoch = old.epoch.checked_add(1).ok_or("epoch 溢出")?;
        let fresh = session::recovery_key(self.role)?;
        if self.role == lost {
            let (replacement, _) = session::endpoint(
                &self.dir.join(format!("replacement-{next_epoch}")),
                lost,
                self.issuer,
            )?;
            let previous = std::mem::replace(&mut self.wallet, replacement);
            drop(previous);
            fs::remove_dir_all(&self.device_dir)?;
            self.device_dir = self.dir.join(format!("replacement-{next_epoch}"));
            self.wallet.diagnostics().set_level(LogLevel::Info);
            usb::put(s, &self.wallet.identity())?;
            usb::put(s, &self.wallet.challenge())?;
            let n = u16::from_be_bytes(usb::bytes(s)?) as usize;
            if n == 0 || n > 2048 {
                return Err("恢复票据长度无效".into());
            }
            let mut data = vec![0; n];
            s.read_exact(&mut data)?;
            let ticket = Ticket::from_bytes(&data)?;
            if ticket.descriptor != *old || ticket.lost != lost {
                return Err("恢复票据与原组不符".into());
            }
            self.wallet.import_recovery(
                &ticket,
                &fs::read(self.dir.join("local-backup"))?,
                &self.credential,
            )?;
        } else {
            let ticket = self
                .wallet
                .authorize_recovery(old.epoch, usb::bytes(s)?, usb::bytes(s)?)?
                .to_bytes()?;
            if ticket.len() > 2048 {
                return Err("恢复票据超限".into());
            }
            usb::put(s, &(ticket.len() as u16).to_be_bytes())?;
            usb::put(s, &ticket)?;
        }
        let next = tunnel::exchange(s, |p| self.wallet.refresh_recovery(p, &fresh), "R1 刷新")?;
        if next.group != old.group
            || next.public_key != old.public_key
            || next.profile != old.profile
            || next.epoch != next_epoch
            || next.generation == old.generation
        {
            return Err("恢复后密钥组复核失败".into());
        }
        let backup = session::readback(&self.wallet, &fresh, &self.dir.join("local-backup"))?;
        tunnel::exchange(s, |p| self.wallet.commit(p, &backup, &fresh), "R1 激活")?;
        if self.wallet.status()? != (Stage::Active, next) {
            return Err("新代次未激活".into());
        }
        self.last = None;
        self.credential = fresh;
        Ok(())
    }
}
